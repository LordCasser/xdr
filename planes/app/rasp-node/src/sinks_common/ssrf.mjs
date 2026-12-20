/**
 * Post-DNS SSRF & Cloud IMDS Guard (`169.254.169.254`, `::ffff:169.254.169.254`, loopback,
 * link-local, RFC1918/ULA, and legacy numeric/octal/hex IPv4 encodings).
 *
 * Resolves DNS via `node:dns` `lookup({ all: true, verbatim: true })`, validates every resolved
 * IPv4/IPv6 address through the Rust SSRF engine BEFORE `net.Socket.connect()`, and pins the
 * validated IP into the socket connection to eliminate DNS-rebinding TOCTOU races.
 */

import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";
import { checkPrototypeGadgets } from "../detectors_vm/prototype_pollution.mjs";

function resolveAgentInput(agentOrGetter) {
  return typeof agentOrGetter === "function" ? agentOrGetter() : agentOrGetter;
}

function splitHostAndPort(rawHost, fallbackPort) {
  const s = String(rawHost ?? "").trim();
  if (s.length === 0) {
    return { host: "", port: fallbackPort };
  }
  if (s.startsWith("[")) {
    const closeIdx = s.indexOf("]");
    if (closeIdx > 0) {
      const host = s.slice(1, closeIdx);
      const rest = s.slice(closeIdx + 1);
      if (rest.startsWith(":")) {
        const parsedPort = Number.parseInt(rest.slice(1), 10);
        return { host, port: Number.isInteger(parsedPort) ? parsedPort : fallbackPort };
      }
      return { host, port: fallbackPort };
    }
  }
  // Bare IPv6 address (contains multiple colons) has no port suffix.
  const firstColon = s.indexOf(":");
  if (firstColon >= 0 && s.indexOf(":", firstColon + 1) < 0) {
    const host = s.slice(0, firstColon);
    const parsedPort = Number.parseInt(s.slice(firstColon + 1), 10);
    return { host, port: Number.isInteger(parsedPort) ? parsedPort : fallbackPort };
  }
  return { host: stripBrackets(s), port: fallbackPort };
}

function stripBrackets(host) {
  if (host.startsWith("[") && host.endsWith("]")) {
    return host.slice(1, -1);
  }
  return host;
}

function parseTarget(target, defaultPort = 80) {
  if (typeof target === "string") {
    const trimmed = target.trim();
    if (trimmed.includes("://")) {
      const parsed = new URL(trimmed);
      const port = parsed.port
        ? Number.parseInt(parsed.port, 10)
        : (parsed.protocol === "https:" ? 443 : defaultPort);
      return {
        hostOrUrl: trimmed,
        host: stripBrackets(parsed.hostname),
        port: Number.isInteger(port) ? port : defaultPort,
      };
    }
    return {
      hostOrUrl: trimmed,
      host: stripBrackets(trimmed),
      port: defaultPort,
    };
  }

  if (target instanceof URL) {
    const port = target.port
      ? Number.parseInt(target.port, 10)
      : (target.protocol === "https:" ? 443 : defaultPort);
    return {
      hostOrUrl: target.href,
      host: stripBrackets(target.hostname),
      port: Number.isInteger(port) ? port : defaultPort,
    };
  }

  if (target && typeof target === "object") {
    const host = stripBrackets(String(target.host ?? target.hostname ?? ""));
    const port = Number.isInteger(target.port) ? target.port : defaultPort;
    const hostOrUrl = typeof target.url === "string" && target.url.length > 0
      ? target.url
      : host;
    return { hostOrUrl, host, port };
  }

  throw new TypeError("SSRF target must be a URL string, URL instance, or { host, port } object");
}

function defaultDnsLookupAll(hostname) {
  return new Promise((resolve, reject) => {
    dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
      if (err) {
        reject(err);
      } else {
        resolve(addresses);
      }
    });
  });
}

function normalizeLookupEntries(entries) {
  if (!Array.isArray(entries)) {
    return [];
  }
  const out = [];
  for (const item of entries) {
    if (typeof item === "string" && item.length > 0) {
      const fam = net.isIP(item);
      if (fam !== 0) {
        out.push({ address: item, family: fam });
      }
    } else if (item && typeof item === "object" && typeof item.address === "string") {
      const fam = net.isIP(item.address);
      if (fam !== 0) {
        out.push({
          address: item.address,
          family: item.family || fam,
        });
      }
    }
  }
  return out;
}

/**
 * Evaluates a pre-resolved SSRF target directly against the Rust engine and runs the
 * Layer 2 `Object.prototype` Gadget Sentinel before outbound network I/O.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|(() => import("../bridge/native.mjs").RaspAgent|null)|null} agent
 * @param {{ hostOrUrl: string, resolvedIps?: string[], port?: number, scope?: object|null, skipGadgetCheck?: boolean }} opts
 */
export function checkSsrf(agent, opts) {
  const resolvedAgent = resolveAgent(resolveAgentInput(agent));
  if (!resolvedAgent) {
    return null;
  }
  const scope = opts.scope !== undefined ? opts.scope : getRequestScope();
  if (!opts.skipGadgetCheck) {
    checkPrototypeGadgets(resolvedAgent, "ssrf", { scope });
  }
  const verdict = resolvedAgent.evalSsrf({
    hostOrUrl: opts.hostOrUrl,
    resolvedIps: opts.resolvedIps ?? [],
    port: opts.port ?? 0,
    scope,
  });
  return resolvedAgent.enforceVerdict(verdict, "ssrf");
}

/**
 * Performs post-DNS resolution via `dns.lookup` (or an injected custom `lookup` function),
 * validates every resolved IPv4/IPv6 address against the Rust SSRF engine, rejects empty DNS
 * lookup results instead of falling back to an unverified hostname, and returns the validated
 * pinned address ready for `net.Socket.connect()`.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {string|URL|{ host?: string, hostname?: string, port?: number, url?: string }} target
 * @param {{
 *   port?: number,
 *   lookup?: (hostname: string) => Promise<Array<{ address: string, family?: number } | string>>,
 *   scope?: object|null,
 * }} [options={}]
 * @returns {Promise<{
 *   host: string,
 *   port: number,
 *   resolvedIps: string[],
 *   pinnedAddress: string,
 *   pinnedFamily: number,
 *   verdict: ReturnType<import("../bridge/tlv.mjs").decodeVerdictWire> | null,
 * }>}
 */
export async function resolveAndCheckSsrf(agent, target, options = {}) {
  const { hostOrUrl, host, port } = parseTarget(target, options.port ?? 80);
  const ipFamily = net.isIP(host);

  /** @type {Array<{ address: string, family: number }>} */
  let entries;
  if (ipFamily !== 0) {
    entries = [{ address: host, family: ipFamily }];
  } else {
    // Check literal hostname / legacy numeric IP forms BEFORE issuing DNS lookup so IMDS hostnames
    // and decimal/hex/octal IPs (`0xa9fea9fe`, `2852039166`) are blocked immediately without DNS.
    checkSsrf(agent, {
      hostOrUrl,
      resolvedIps: [],
      port,
      scope: options.scope,
    });

    const lookupFn = options.lookup ?? defaultDnsLookupAll;
    const rawEntries = await lookupFn(host);
    entries = normalizeLookupEntries(rawEntries);
    if (entries.length === 0) {
      const dnsErr = new Error(`DNS lookup returned no addresses for ${host}`);
      dnsErr.code = "ENOTFOUND";
      throw dnsErr;
    }
  }

  const resolvedIps = entries.map((e) => e.address);
  const verdict = checkSsrf(agent, {
    hostOrUrl,
    resolvedIps,
    port,
    scope: options.scope,
    skipGadgetCheck: ipFamily === 0,
  });

  const primary = entries[0];
  return {
    host,
    port,
    resolvedIps,
    pinnedAddress: primary.address,
    pinnedFamily: primary.family,
    verdict,
  };
}

/**
 * Creates a Node.js `net.connect` / `http.Agent` / `http.request` compatible `lookup` callback
 * that enforces post-DNS SSRF validation before any TCP socket `connect(2)` occurs.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {{
 *   port?: number,
 *   baseLookup?: typeof dns.lookup,
 *   scope?: object|null,
 * }} [options={}]
 */
export function createGuardedLookup(agent, options = {}) {
  const baseLookup = options.baseLookup ?? dns.lookup;

  return function guardedLookup(hostname, lookupOpts, callback) {
    let opts = lookupOpts;
    let cb = callback;
    if (typeof lookupOpts === "function") {
      cb = lookupOpts;
      opts = {};
    }
    const wantAll = Boolean(opts && opts.all);
    const reqScope = options.scope !== undefined ? options.scope : getRequestScope();
    const port = options.port ?? 0;

    const ipFamily = net.isIP(stripBrackets(hostname));
    if (ipFamily !== 0) {
      const addr = stripBrackets(hostname);
      try {
        checkSsrf(agent, {
          hostOrUrl: hostname,
          resolvedIps: [addr],
          port,
          scope: reqScope,
        });
      } catch (err) {
        process.nextTick(() => cb(err));
        return;
      }
      process.nextTick(() => {
        if (wantAll) {
          cb(null, [{ address: addr, family: ipFamily }]);
        } else {
          cb(null, addr, ipFamily);
        }
      });
      return;
    }

    baseLookup(hostname, { ...(opts ?? {}), all: true, verbatim: true }, (err, addresses) => {
      if (err) {
        cb(err);
        return;
      }
      const normalized = normalizeLookupEntries(addresses);
      if (normalized.length === 0) {
        const dnsErr = new Error(`DNS lookup returned no addresses for ${hostname}`);
        dnsErr.code = "ENOTFOUND";
        cb(dnsErr);
        return;
      }
      const resolvedIps = normalized.map((e) => e.address);
      try {
        checkSsrf(agent, {
          hostOrUrl: hostname,
          resolvedIps,
          port,
          scope: reqScope,
        });
      } catch (blockErr) {
        cb(blockErr);
        return;
      }

      if (wantAll) {
        cb(null, normalized);
      } else {
        cb(null, normalized[0].address, normalized[0].family);
      }
    });
  };
}

/**
 * Performs post-DNS SSRF verification and opens a `net.Socket` directly to the pinned validated IP
 * so the socket cannot re-resolve a DNS-rebinded record.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {string|URL|{ host: string, port: number, lookup?: Function }} target
 * @param {Function} [connectionListener]
 * @returns {Promise<net.Socket>}
 */
export async function safeConnect(agent, target, connectionListener) {
  const customLookup = target && typeof target === "object" && !(target instanceof URL)
    ? target.lookup
    : undefined;
  const checked = await resolveAndCheckSsrf(agent, target, {
    lookup: customLookup,
  });

  return net.createConnection(
    {
      host: checked.pinnedAddress,
      port: checked.port,
      family: checked.pinnedFamily,
    },
    connectionListener,
  );
}

/**
 * Creates a `node:http` `Agent` whose outbound connections enforce SSRF validation both for
 * direct IP literals (where `net.Socket` skips `lookup`) and post-DNS hostnames.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {http.AgentOptions & { baseLookup?: typeof dns.lookup }} [agentOptions={}]
 * @returns {http.Agent}
 */
export function createGuardedHttpAgent(agent, agentOptions = {}) {
  const { baseLookup, ...rest } = agentOptions;
  const guardedLookup = createGuardedLookup(agent, { baseLookup });
  const httpAgent = new http.Agent({
    ...rest,
    lookup: guardedLookup,
  });

  const baseCreateConnection = httpAgent.createConnection.bind(httpAgent);
  httpAgent.createConnection = function guardedCreateConnection(options, callback) {
    const rawHost = stripBrackets(String(options?.hostname ?? options?.host ?? ""));
    const port = Number.isInteger(options?.port) ? options.port : 80;
    const ipFamily = rawHost.length > 0 ? net.isIP(rawHost) : 0;
    if (rawHost.length > 0) {
      checkSsrf(agent, {
        hostOrUrl: rawHost,
        resolvedIps: ipFamily !== 0 ? [rawHost] : [],
        port,
      });
    }
    return baseCreateConnection({ ...options, lookup: guardedLookup }, callback);
  };

  return httpAgent;
}

/**
 * Creates a `node:https` `Agent` whose outbound TLS connections enforce SSRF validation both
 * for direct IP literals and post-DNS hostnames while explicitly preserving TLS `servername`
 * (SNI) for hostname targets.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {https.AgentOptions & { baseLookup?: typeof dns.lookup }} [agentOptions={}]
 * @returns {https.Agent}
 */
export function createGuardedHttpsAgent(agent, agentOptions = {}) {
  const { baseLookup, ...rest } = agentOptions;
  const guardedLookup = createGuardedLookup(agent, { baseLookup });
  const httpsAgent = new https.Agent({
    ...rest,
    lookup: guardedLookup,
  });

  const baseCreateConnection = httpsAgent.createConnection.bind(httpsAgent);
  httpsAgent.createConnection = function guardedHttpsCreateConnection(options, callback) {
    const rawHost = stripBrackets(String(options?.hostname ?? options?.host ?? ""));
    const port = Number.isInteger(options?.port) ? options.port : 443;
    const ipFamily = rawHost.length > 0 ? net.isIP(rawHost) : 0;

    if (rawHost.length > 0) {
      checkSsrf(agent, {
        hostOrUrl: rawHost,
        resolvedIps: ipFamily !== 0 ? [rawHost] : [],
        port,
      });
    }

    const connOpts = {
      ...options,
      lookup: guardedLookup,
    };
    // Preserve TLS SNI servername for DNS hostnames (RFC 6066 prohibits IP literals in SNI).
    if (!connOpts.servername && rawHost.length > 0 && ipFamily === 0) {
      connOpts.servername = rawHost;
    }

    return baseCreateConnection(connOpts, callback);
  };

  return httpsAgent;
}

/**
 * Wraps `http.request` / `http.get` / `https.request` / `https.get` with synchronous pre-connect
 * SSRF validation (IP literals, IMDS hostnames, legacy numeric IPs, prototype gadgets) and
 * post-DNS guarded `lookup` injection (preserving TLS SNI `servername` for HTTPS).
 *
 * @param {Function} origFn
 * @param {{
 *   isHttps?: boolean,
 *   agent?: import("../bridge/native.mjs").RaspAgent|(() => import("../bridge/native.mjs").RaspAgent|null)|null,
 * }} [config={}]
 */
export function createGuardedHttpRequest(origFn, config = {}) {
  const isHttps = Boolean(config.isHttps);
  const defaultPort = isHttps ? 443 : 80;
  const agentOrGetter = config.agent ?? null;

  return function guardedHttpRequest(arg0, arg1, arg2) {
    const resolved = resolveAgent(resolveAgentInput(agentOrGetter));
    if (!resolved) {
      return origFn.apply(this, arguments);
    }

    if (typeof arg0 === "string" || arg0 instanceof URL) {
      const urlObj = arg0 instanceof URL ? arg0 : new URL(arg0);
      let opts = {};
      let cb;
      if (typeof arg1 === "function") {
        cb = arg1;
      } else if (arg1 && typeof arg1 === "object") {
        opts = arg1;
        cb = typeof arg2 === "function" ? arg2 : undefined;
      }

      if (opts.socketPath) {
        return origFn.apply(this, arguments);
      }

      const rawHostField = opts.hostname ?? opts.host ?? urlObj.hostname ?? "";
      const urlPort = urlObj.port ? Number.parseInt(urlObj.port, 10) : defaultPort;
      const { host, port: hostPort } = splitHostAndPort(rawHostField, urlPort);
      const port = Number.isInteger(Number(opts.port)) && Number(opts.port) > 0
        ? Number(opts.port)
        : hostPort;
      const ipFamily = host.length > 0 ? net.isIP(host) : 0;

      if (host.length > 0) {
        checkSsrf(resolved, {
          hostOrUrl: urlObj.href,
          resolvedIps: ipFamily !== 0 ? [host] : [],
          port,
        });
      }

      const nextOpts = {
        ...opts,
        lookup: createGuardedLookup(resolved, { port, baseLookup: opts.lookup }),
      };
      if (isHttps && !nextOpts.servername && host.length > 0 && ipFamily === 0) {
        nextOpts.servername = host;
      }

      return cb ? origFn.call(this, arg0, nextOpts, cb) : origFn.call(this, arg0, nextOpts);
    }

    if (arg0 && typeof arg0 === "object") {
      const opts = arg0;
      const cb = typeof arg1 === "function" ? arg1 : undefined;
      if (opts.socketPath) {
        return origFn.apply(this, arguments);
      }

      const rawHostField = opts.hostname ?? opts.host ?? "localhost";
      const { host, port: hostPort } = splitHostAndPort(rawHostField, defaultPort);
      const port = Number.isInteger(Number(opts.port)) && Number(opts.port) > 0
        ? Number(opts.port)
        : hostPort;
      const ipFamily = host.length > 0 ? net.isIP(host) : 0;

      if (host.length > 0) {
        checkSsrf(resolved, {
          hostOrUrl: host,
          resolvedIps: ipFamily !== 0 ? [host] : [],
          port,
        });
      }

      const nextOpts = {
        ...opts,
        lookup: createGuardedLookup(resolved, { port, baseLookup: opts.lookup }),
      };
      if (isHttps && !nextOpts.servername && host.length > 0 && ipFamily === 0) {
        nextOpts.servername = host;
      }

      return cb ? origFn.call(this, nextOpts, cb) : origFn.call(this, nextOpts);
    }

    return origFn.apply(this, arguments);
  };
}

/**
 * Wraps `net.connect` / `net.createConnection` with pre-connect SSRF checks and post-DNS
 * guarded `lookup` injection while transparently passing through Unix/IPC socket paths.
 *
 * @param {Function} origFn
 * @param {import("../bridge/native.mjs").RaspAgent|(() => import("../bridge/native.mjs").RaspAgent|null)|null} [agentOrGetter=null]
 */
export function createGuardedNetConnect(origFn, agentOrGetter = null) {
  return function guardedNetConnect(arg0, arg1, arg2) {
    const resolved = resolveAgent(resolveAgentInput(agentOrGetter));
    if (!resolved) {
      return origFn.apply(this, arguments);
    }

    // IPC Unix socket / named pipe string path -> pass through.
    if (typeof arg0 === "string") {
      return origFn.apply(this, arguments);
    }

    if (typeof arg0 === "number") {
      const port = arg0;
      const host = typeof arg1 === "string" && arg1.length > 0 ? stripBrackets(arg1) : "localhost";
      const listener = typeof arg1 === "function" ? arg1 : (typeof arg2 === "function" ? arg2 : undefined);
      const ipFamily = net.isIP(host);

      checkSsrf(resolved, {
        hostOrUrl: host,
        resolvedIps: ipFamily !== 0 ? [host] : [],
        port,
      });

      const opts = {
        host,
        port,
        lookup: createGuardedLookup(resolved, { port }),
      };
      return listener ? origFn.call(this, opts, listener) : origFn.call(this, opts);
    }

    if (arg0 && typeof arg0 === "object") {
      // IPC socket options `{ path: "/var/run/..." }` without TCP host/port -> pass through.
      if (typeof arg0.path === "string" && arg0.host === undefined && arg0.port === undefined) {
        return origFn.apply(this, arguments);
      }

      const rawHost = stripBrackets(String(arg0.host ?? "localhost"));
      const port = Number.isInteger(Number(arg0.port)) ? Number(arg0.port) : 0;
      const ipFamily = rawHost.length > 0 ? net.isIP(rawHost) : 0;

      if (rawHost.length > 0) {
        checkSsrf(resolved, {
          hostOrUrl: rawHost,
          resolvedIps: ipFamily !== 0 ? [rawHost] : [],
          port,
        });
      }

      const nextOpts = {
        ...arg0,
        lookup: createGuardedLookup(resolved, { port, baseLookup: arg0.lookup }),
      };
      const listener = typeof arg1 === "function" ? arg1 : undefined;
      return listener ? origFn.call(this, nextOpts, listener) : origFn.call(this, nextOpts);
    }

    return origFn.apply(this, arguments);
  };
}

/**
 * Returns SSRF guard utilities bound to a specific {@link RaspAgent}.
 * @param {import("../bridge/native.mjs").RaspAgent} agent
 */
export function createSsrfGuards(agent) {
  return {
    checkSsrf: (opts) => checkSsrf(agent, opts),
    resolveAndCheckSsrf: (target, opts) => resolveAndCheckSsrf(agent, target, opts),
    createGuardedLookup: (opts) => createGuardedLookup(agent, opts),
    safeConnect: (target, listener) => safeConnect(agent, target, listener),
    createGuardedHttpAgent: (opts) => createGuardedHttpAgent(agent, opts),
    createGuardedHttpsAgent: (opts) => createGuardedHttpsAgent(agent, opts),
  };
}
