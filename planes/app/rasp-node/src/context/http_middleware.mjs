/**
 * `node:http` server middleware, Express/Connect middleware, guarded JSON body reader,
 * and `node:diagnostics_channel` (`http.server.request.start`) instrumentation.
 *
 * Establishes an isolated {@link RequestScope} per incoming HTTP request, enforces workload
 * HTTP 503 circuit isolation and entry virtual patches, extracts tainted query/body/header
 * parameters, and translates thrown {@link RaspSecurityError} / {@link RaspCircuitIsolatedError}
 * into clean 403 / 503 HTTP responses.
 */

import diagnosticsChannel from "node:diagnostics_channel";
import http from "node:http";
import https from "node:https";

import {
  RaspCircuitIsolatedError,
  RaspSecurityError,
  resolveAgent,
} from "../bridge/native.mjs";
import {
  RequestScope,
  getRequestScope,
  parseTraceparent,
  requestStorage,
  runWithRequestScope,
} from "./async_scope.mjs";
import {
  scanObjectForProtoPollution,
  scanQueryStringForProtoPollution,
} from "../detectors_vm/prototype_pollution.mjs";

const DEFAULT_MAX_BODY_BYTES = 1024 * 1024; // 1 MiB
const SERVER_EMIT_HOOK_SYM = Symbol.for("xdr.rasp.httpServerEmitWrapped");

/**
 * Per-IncomingMessage scope map ensuring distinct HTTP requests on a keep-alive TCP socket
 * NEVER share or poison each other's AsyncLocalStorage {@link RequestScope}.
 * @type {WeakMap<object, RequestScope>}
 */
const incomingMessageScopes = new WeakMap();

/**
 * Per-(IncomingMessage, RaspAgent) entry verdict cache to avoid duplicate entry OCSF events
 * when both server-level instrumentation and per-handler middleware wrap the same request.
 * @type {WeakMap<object, WeakMap<object, { route: string, verdict: ReturnType<import("../bridge/tlv.mjs").decodeVerdictWire> }>>}
 */
const entryVerdictCache = new WeakMap();

/** @type {Set<{ agent: import("../bridge/native.mjs").RaspAgent|null, options: object }>} */
const activeServerHooks = new Set();

/** @type {Array<{ proto: object, hadOwn: boolean, origDesc: PropertyDescriptor|null, wrapper: Function }> | null} */
let installedEmitPatches = null;

function extractRawQueryFromUrl(rawUrl) {
  if (typeof rawUrl !== "string") {
    return "";
  }
  const qIdx = rawUrl.indexOf("?");
  if (qIdx < 0) {
    return "";
  }
  const hashIdx = rawUrl.indexOf("#", qIdx + 1);
  return hashIdx >= 0 ? rawUrl.slice(qIdx + 1, hashIdx) : rawUrl.slice(qIdx + 1);
}

function extractPeerIp(req) {
  const remote = req?.socket?.remoteAddress;
  if (typeof remote !== "string") {
    return "";
  }
  const trimmed = remote.trim();
  if (trimmed.length === 0) {
    return "";
  }
  if (trimmed.toLowerCase().startsWith("::ffff:")) {
    const rest = trimmed.slice(7);
    if (rest.includes(".") && !rest.includes(":")) {
      return rest;
    }
  }
  return trimmed;
}

/**
 * Extracts a {@link RequestScope} from a `node:http` `IncomingMessage` (including Express/Koa
 * augmented properties such as `req.route`, `req.params`, and `req.body` when present).
 *
 * @param {import("node:http").IncomingMessage & Record<string, any>} req
 * @param {{ route?: string, extractUserId?: (req: any) => string }} [options={}]
 * @returns {RequestScope}
 */
export function extractScopeFromIncomingMessage(req, options = {}) {
  const rawUrl = typeof req.url === "string" && req.url.length > 0 ? req.url : "/";
  let parsedUrl;
  try {
    parsedUrl = new URL(rawUrl, "http://localhost");
  } catch {
    parsedUrl = new URL("/", "http://localhost");
  }

  const headers = [];
  if (Array.isArray(req.rawHeaders) && req.rawHeaders.length >= 2) {
    for (let i = 0; i + 1 < req.rawHeaders.length; i += 2) {
      headers.push([String(req.rawHeaders[i]).toLowerCase(), String(req.rawHeaders[i + 1])]);
    }
  } else if (req.headers && typeof req.headers === "object") {
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) {
        continue;
      }
      const name = String(k).toLowerCase();
      if (Array.isArray(v)) {
        if (name === "x-forwarded-for") {
          for (const item of v) {
            headers.push([name, String(item)]);
          }
        } else {
          headers.push([name, v.join(", ")]);
        }
      } else {
        headers.push([name, String(v)]);
      }
    }
  }

  const trace = parseTraceparent(req.headers?.traceparent);
  const reqIdHeader = req.headers?.["x-request-id"];
  const requestId = typeof reqIdHeader === "string" && reqIdHeader.trim().length > 0
    ? reqIdHeader.trim()
    : undefined;

  const query = parsedUrl.search.startsWith("?")
    ? parsedUrl.search.slice(1)
    : parsedUrl.search;

  const route = options.route
    || (typeof req.route?.path === "string" ? req.route.path : parsedUrl.pathname);

  const userId = typeof options.extractUserId === "function"
    ? String(options.extractUserId(req) ?? "")
    : (typeof req.headers?.["x-user-id"] === "string" ? req.headers["x-user-id"] : "");

  const peerIp = extractPeerIp(req);
  const scope = new RequestScope({
    requestId,
    traceId: trace?.traceId ?? "",
    spanId: trace?.spanId ?? "",
    clientIp: peerIp,
    peerIp,
    clientIpTrust: 0,
    method: req.method || "GET",
    path: parsedUrl.pathname,
    route,
    query,
    userId,
    headers,
    active: true,
  });

  // Extract both decoded searchParams values and raw query values (for double-encoded traversal checks).
  scope.addParamValues(parsedUrl.searchParams);
  if (query.length > 0) {
    for (const pair of query.split("&")) {
      const eq = pair.indexOf("=");
      if (eq >= 0 && eq + 1 < pair.length) {
        scope.addParamValue(pair.slice(eq + 1));
      }
    }
  }
  if (req.query && typeof req.query === "object") {
    scope.addParamValues(req.query);
  }
  if (req.params && typeof req.params === "object") {
    scope.addParamValues(req.params);
  }
  if (req.body !== undefined && req.body !== null) {
    scope.addParamValues(req.body);
  }

  return scope;
}

function getOrCreateScopeForRequest(req, options = {}) {
  if (req && typeof req === "object") {
    const existing = incomingMessageScopes.get(req);
    if (existing) {
      // Sync late-bound Express/Koa fields (route, params, query, body) onto the same request's scope.
      if (typeof options.route === "string" && options.route.length > 0) {
        existing.route = options.route;
      } else if (typeof req.route?.path === "string" && req.route.path.length > 0) {
        existing.route = req.route.path;
      }
      if (req.query && typeof req.query === "object") {
        existing.addParamValues(req.query);
      }
      if (req.params && typeof req.params === "object") {
        existing.addParamValues(req.params);
      }
      if (req.body !== undefined && req.body !== null) {
        existing.addParamValues(req.body);
      }
      return existing;
    }
  }

  const scope = extractScopeFromIncomingMessage(req, options);
  if (req && typeof req === "object") {
    incomingMessageScopes.set(req, scope);
  }
  return scope;
}

function evaluateEntryOnce(req, resolvedAgent, scope) {
  if (req && typeof req === "object" && resolvedAgent && typeof resolvedAgent === "object") {
    let perAgent = entryVerdictCache.get(req);
    if (perAgent) {
      const cached = perAgent.get(resolvedAgent);
      if (cached && cached.route === scope.route) {
        return cached.verdict;
      }
    } else {
      perAgent = new WeakMap();
      entryVerdictCache.set(req, perAgent);
    }
    const verdict = resolvedAgent.checkEntry(scope);
    perAgent.set(resolvedAgent, { route: scope.route, verdict });
    return verdict;
  }
  return resolvedAgent.checkEntry(scope);
}

function scanRequestProtoPollution(req, resolvedAgent, scope) {
  const rawQuery = extractRawQueryFromUrl(req?.url) || scope?.query || "";
  if (rawQuery.length > 0) {
    scanQueryStringForProtoPollution(rawQuery, resolvedAgent, { scope });
  }
  if (req?.query !== undefined && req.query !== null && typeof req.query === "object") {
    scanObjectForProtoPollution(req.query, resolvedAgent, { scope });
  }
  if (req?.params !== undefined && req.params !== null && typeof req.params === "object") {
    scanObjectForProtoPollution(req.params, resolvedAgent, { scope });
  }
  if (req?.body !== undefined && req.body !== null) {
    scanObjectForProtoPollution(req.body, resolvedAgent, { scope });
  }
}

/**
 * Writes a structured 403 or 503 JSON block response when headers have not yet been sent.
 *
 * @param {import("node:http").ServerResponse} res
 * @param {RaspSecurityError | ReturnType<import("../bridge/tlv.mjs").decodeVerdictWire>} errOrVerdict
 */
export function writeBlockedResponse(res, errOrVerdict) {
  if (!res || res.writableEnded || res.headersSent) {
    return;
  }

  const isIsolated =
    errOrVerdict instanceof RaspCircuitIsolatedError ||
    Boolean(errOrVerdict?.circuitIsolated) ||
    errOrVerdict?.httpStatus === 503;

  const statusCode = isIsolated ? 503 : (errOrVerdict?.httpStatus || 403);
  const ruleId = errOrVerdict?.ruleId || errOrVerdict?.verdict?.ruleId || "";
  const ioaId = errOrVerdict?.ioaId || errOrVerdict?.verdict?.ioaId || "";

  const body = JSON.stringify({
    error: isIsolated ? "workload_isolated" : "blocked_by_xdr_rasp",
    status: statusCode,
    rule_id: ruleId,
    ioa_id: ioaId,
  });

  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Length", Buffer.byteLength(body));
  res.end(body);
}

/**
 * Wraps a `node:http` `(req, res)` server request listener with:
 * - Isolated `AsyncLocalStorage` {@link RequestScope} propagation across `async`/`await`;
 * - Entry-point check (`503` workload circuit isolation + virtual patches);
 * - Automatic `403` / `503` HTTP error mapping when any downstream RASP sink or VM detector blocks.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {(req: import("node:http").IncomingMessage, res: import("node:http").ServerResponse) => any} handler
 * @param {{ route?: string, extractUserId?: (req: any) => string, scanProtoPollution?: boolean }} [options={}]
 */
export function wrapHttpHandler(agent, handler, options = {}) {
  return function raspHttpHandler(req, res) {
    const resolvedAgent = resolveAgent(agent);
    const scope = getOrCreateScopeForRequest(req, options);

    return runWithRequestScope(scope, async () => {
      try {
        if (resolvedAgent) {
          const entryVerdict = evaluateEntryOnce(req, resolvedAgent, scope);
          if (entryVerdict.shouldBlock) {
            writeBlockedResponse(res, entryVerdict);
            return;
          }
          if (options.scanProtoPollution !== false) {
            scanRequestProtoPollution(req, resolvedAgent, scope);
          }
        }
        await handler(req, res);
      } catch (err) {
        if (err instanceof RaspSecurityError) {
          writeBlockedResponse(res, err);
          return;
        }
        throw err;
      }
    });
  };
}

/**
 * Reads an HTTP request's UTF-8 JSON body up to `maxBytes`, scans it through the Layer 1
 * Prototype Pollution Guard (`scanObjectForProtoPollution`), records leaf string fields into
 * the active {@link RequestScope}, and returns the parsed JSON object.
 *
 * @param {import("node:http").IncomingMessage} req
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{ maxBytes?: number, scope?: RequestScope|null }} [options={}]
 * @returns {Promise<unknown>}
 */
export async function readJsonBodyGuarded(req, agent = null, options = {}) {
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BODY_BYTES;
  const chunks = [];
  let total = 0;

  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.length;
    if (total > maxBytes) {
      throw new RangeError(`request body exceeds maximum allowed size (${maxBytes} bytes)`);
    }
    chunks.push(buf);
  }

  const rawText = Buffer.concat(chunks).toString("utf8").trim();
  if (rawText.length === 0) {
    return null;
  }

  const resolvedAgent = resolveAgent(agent);
  const scope = options.scope !== undefined ? options.scope : getRequestScope();
  const scanResult = scanObjectForProtoPollution(rawText, resolvedAgent, { scope });

  const parsed = scanResult.parsed !== undefined ? scanResult.parsed : JSON.parse(rawText);
  if (scope) {
    scope.addParamValues(parsed);
  }
  return parsed;
}

/**
 * Express / Connect `(req, res, next)` middleware establishing {@link RequestScope}, enforcing
 * HTTP 503 circuit isolation and entry virtual patches, and scanning already-parsed bodies for
 * prototype pollution.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{ route?: string, extractUserId?: (req: any) => string, scanProtoPollution?: boolean }} [options={}]
 */
export function createConnectMiddleware(agent = null, options = {}) {
  return function raspConnectMiddleware(req, res, next) {
    const resolvedAgent = resolveAgent(agent);
    const scope = getOrCreateScopeForRequest(req, options);

    return runWithRequestScope(scope, () => {
      try {
        if (resolvedAgent) {
          const entryVerdict = evaluateEntryOnce(req, resolvedAgent, scope);
          if (entryVerdict.shouldBlock) {
            writeBlockedResponse(res, entryVerdict);
            return;
          }
          if (options.scanProtoPollution !== false) {
            scanRequestProtoPollution(req, resolvedAgent, scope);
          }
        }
        next();
      } catch (err) {
        if (err instanceof RaspSecurityError) {
          writeBlockedResponse(res, err);
          return;
        }
        next(err);
      }
    });
  };
}

/**
 * Express / Connect error-handling middleware `(err, req, res, next)` converting thrown
 * {@link RaspSecurityError} / {@link RaspCircuitIsolatedError} into 403 / 503 JSON responses.
 */
export function createErrorMiddleware() {
  return function raspErrorMiddleware(err, _req, res, next) {
    if (err instanceof RaspSecurityError) {
      writeBlockedResponse(res, err);
      return;
    }
    next(err);
  };
}

function installServerEmitPatches() {
  if (installedEmitPatches) {
    return;
  }

  const patches = [];
  const serverPrototypes = [http.Server?.prototype, https.Server?.prototype];

  for (const proto of serverPrototypes) {
    if (!proto || typeof proto.emit !== "function" || proto.emit[SERVER_EMIT_HOOK_SYM]) {
      continue;
    }

    const hadOwn = Object.prototype.hasOwnProperty.call(proto, "emit");
    const origDesc = hadOwn ? Object.getOwnPropertyDescriptor(proto, "emit") : null;
    const origEmit = proto.emit;

    function xdrRaspServerEmit(event, ...args) {
      if (event !== "request" || activeServerHooks.size === 0) {
        return origEmit.call(this, event, ...args);
      }
      const req = args[0];
      const res = args[1];
      if (!req || typeof req !== "object") {
        return origEmit.call(this, event, ...args);
      }

      const hooks = Array.from(activeServerHooks);
      const primaryHook = hooks[hooks.length - 1];
      const scope = getOrCreateScopeForRequest(req, primaryHook.options);

      return requestStorage.run(scope, () => {
        for (let i = 0; i < hooks.length; i++) {
          const hook = hooks[i];
          const resolvedAgent = resolveAgent(hook.agent);
          if (!resolvedAgent) {
            continue;
          }
          const entryVerdict = evaluateEntryOnce(req, resolvedAgent, scope);
          if (entryVerdict.shouldBlock) {
            if (res) {
              writeBlockedResponse(res, entryVerdict);
            }
            // Short-circuit BEFORE invoking any user `'request'` listeners.
            return true;
          }
          if (hook.options.scanProtoPollution !== false) {
            try {
              scanRequestProtoPollution(req, resolvedAgent, scope);
            } catch (err) {
              if (err instanceof RaspSecurityError) {
                if (res) {
                  writeBlockedResponse(res, err);
                }
                return true;
              }
              throw err;
            }
          }
        }

        if (typeof this.rawListeners !== "function") {
          try {
            return origEmit.call(this, event, ...args);
          } catch (err) {
            if (err instanceof RaspSecurityError && res && !res.writableEnded && !res.headersSent) {
              writeBlockedResponse(res, err);
              return true;
            }
            throw err;
          }
        }

        const listeners = this.rawListeners(event);
        if (listeners.length === 0) {
          return false;
        }

        const server = this;
        for (let i = 0; i < listeners.length; i++) {
          let result;
          try {
            result = Reflect.apply(listeners[i], server, args);
          } catch (err) {
            if (err instanceof RaspSecurityError) {
              if (res && !res.writableEnded) {
                if (!res.headersSent) {
                  writeBlockedResponse(res, err);
                } else {
                  res.end();
                }
              }
              return true;
            }
            throw err;
          }

          if (
            result !== null &&
            (typeof result === "object" || typeof result === "function") &&
            typeof result.then === "function"
          ) {
            result.then(undefined, (err) => {
              if (err instanceof RaspSecurityError) {
                if (res && !res.writableEnded) {
                  if (!res.headersSent) {
                    writeBlockedResponse(res, err);
                  } else {
                    res.end();
                  }
                }
                return;
              }
              if (typeof server.listenerCount === "function" && server.listenerCount("error") > 0) {
                if (res && !res.writableEnded) {
                  res.destroy();
                }
                server.emit("error", err);
                return;
              }
              if (res && !res.writableEnded) {
                res.destroy();
              }
              throw err;
            });
          }
        }

        return true;
      });
    }

    xdrRaspServerEmit[SERVER_EMIT_HOOK_SYM] = true;
    proto.emit = xdrRaspServerEmit;
    patches.push({ proto, hadOwn, origDesc, wrapper: xdrRaspServerEmit });
  }

  installedEmitPatches = patches;
}

function uninstallServerEmitPatches() {
  if (!installedEmitPatches) {
    return;
  }
  const patches = installedEmitPatches;
  installedEmitPatches = null;

  for (let i = patches.length - 1; i >= 0; i--) {
    const { proto, hadOwn, origDesc, wrapper } = patches[i];
    if (proto.emit !== wrapper) {
      continue;
    }
    if (hadOwn && origDesc) {
      Object.defineProperty(proto, "emit", origDesc);
    } else {
      delete proto.emit;
    }
  }
}

/**
 * Installs reversible, idempotent `http.Server.prototype.emit` / `https.Server.prototype.emit`
 * `'request'` interception alongside Node.js `http.server.request.start` `diagnostics_channel`
 * instrumentation so every distinct `IncomingMessage` (including sequential requests over a
 * keep-alive TCP socket) executes inside its own fresh `AsyncLocalStorage` {@link RequestScope},
 * enforces HTTP 503 circuit isolation / entry virtual patches, and short-circuits before user
 * `'request'` listeners whenever blocked.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{ extractUserId?: (req: any) => string, scanProtoPollution?: boolean }} [options={}]
 * @returns {{ unsubscribe: () => void }}
 */
export function attachHttpDiagnosticsChannel(agent = null, options = {}) {
  const hookEntry = { agent, options };
  activeServerHooks.add(hookEntry);
  installServerEmitPatches();

  function onRequestStart(message) {
    const req = message?.request;
    if (!req || typeof req !== "object") {
      return;
    }
    // Pre-extract a fresh RequestScope bound strictly to this IncomingMessage in the WeakMap.
    // Never call AsyncLocalStorage.enterWith() here (which would poison keep-alive sockets)
    // and never reuse an existing AsyncLocalStorage store across distinct IncomingMessages.
    getOrCreateScopeForRequest(req, options);
  }

  diagnosticsChannel.subscribe("http.server.request.start", onRequestStart);
  let unsubscribed = false;

  return {
    unsubscribe() {
      if (unsubscribed) {
        return;
      }
      unsubscribed = true;
      diagnosticsChannel.unsubscribe("http.server.request.start", onRequestStart);
      activeServerHooks.delete(hookEntry);
      if (activeServerHooks.size === 0) {
        uninstallServerEmitPatches();
      }
    },
  };
}
