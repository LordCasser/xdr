/**
 * Native Node-API v8 bridge to `xdr_rasp.node`, `RaspAgent` lifecycle wrapper,
 * and typed RASP enforcement errors.
 */

import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { getRequestScope } from "../context/async_scope.mjs";
import {
  OCSF_CLASS_RASP_DETECTION,
  VERDICT_WIRE_LEN,
  decodeVerdictWire,
  encodeCheckEntryFrame,
  encodeCommandFrame,
  encodeFileAccessFrame,
  encodeSqlFrame,
  encodeSsrfFrame,
  encodeVmReportFrame,
  makeAllowVerdict,
} from "./tlv.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const requireAddon = createRequire(import.meta.url);

export const EXPECTED_ABI_VERSION = 1;
export const GLOBAL_AGENT_SYMBOL = Symbol.for("xdr.rasp.agent");

const REQUIRED_NAPI_EXPORTS = [
  "abiVersion",
  "init",
  "applyPolicyDsse",
  "setWorkloadIsolation",
  "evalTlv",
  "stageClassDump",
  "popEventsJsonl",
  "healthJson",
  "shutdown",
];

/** @type {Map<string, object>} */
const addonCache = new Map();

/** @type {RaspAgent|null} */
let globalAgent = null;

/**
 * Error thrown when the XDR RASP engine blocks an in-flight attack at a sink or VM detector.
 */
export class RaspSecurityError extends Error {
  /**
   * @param {ReturnType<typeof decodeVerdictWire>} verdict
   * @param {string} [sink="rasp"]
   * @param {string} [message]
   */
  constructor(verdict, sink = "rasp", message) {
    const rule = verdict?.ruleId || "unknown_rule";
    const ioa = verdict?.ioaId || "unknown_ioa";
    super(message || `XDR RASP blocked ${sink} operation (rule=${rule}, ioa=${ioa})`);
    this.name = "RaspSecurityError";
    this.code = "ERR_XDR_RASP_BLOCKED";
    this.verdict = verdict;
    this.sink = sink;
    this.httpStatus = verdict?.httpStatus || 403;
    this.ruleId = rule;
    this.ioaId = ioa;
    this.classUid = verdict?.classUid || OCSF_CLASS_RASP_DETECTION;
  }
}

/**
 * Error thrown when workload entrance circuit isolation (HTTP 503) is active.
 */
export class RaspCircuitIsolatedError extends RaspSecurityError {
  /**
   * @param {ReturnType<typeof decodeVerdictWire>} verdict
   * @param {string} [sink="http_entry"]
   */
  constructor(verdict, sink = "http_entry") {
    super(
      verdict,
      sink,
      "XDR RASP workload entrance isolated by control plane (HTTP 503)",
    );
    this.name = "RaspCircuitIsolatedError";
    this.code = "ERR_XDR_RASP_CIRCUIT_ISOLATED";
    this.httpStatus = verdict?.httpStatus || 503;
  }
}

/**
 * Resolves the absolute path to the prebuilt `xdr_rasp.node` native addon.
 * Order: explicit argument -> `XDR_RASP_NODE_ADDON` -> repo `target/node-addon/xdr_rasp.node`.
 * @param {string} [explicitPath]
 * @returns {string}
 */
export function resolveAddonPath(explicitPath) {
  if (typeof explicitPath === "string" && explicitPath.trim().length > 0) {
    return path.resolve(explicitPath.trim());
  }
  const envPath = process.env.XDR_RASP_NODE_ADDON;
  if (typeof envPath === "string" && envPath.trim().length > 0) {
    return path.resolve(envPath.trim());
  }
  return path.resolve(__dirname, "../../../../../target/node-addon/xdr_rasp.node");
}

/**
 * Loads and validates the Node-API v8 `xdr_rasp.node` binary via `createRequire`.
 * @param {string} [explicitPath]
 * @returns {object}
 */
export function loadNativeAddon(explicitPath) {
  const resolved = resolveAddonPath(explicitPath);
  const cached = addonCache.get(resolved);
  if (cached) {
    return cached;
  }
  if (!existsSync(resolved)) {
    throw new Error(
      `XDR RASP native addon not found at ${resolved}; build it or set XDR_RASP_NODE_ADDON`,
    );
  }
  const addon = requireAddon(resolved);
  for (const name of REQUIRED_NAPI_EXPORTS) {
    if (typeof addon[name] !== "function") {
      throw new Error(`XDR RASP native addon missing required Node-API export: ${name}`);
    }
  }
  const abi = addon.abiVersion();
  if (abi !== EXPECTED_ABI_VERSION) {
    throw new Error(
      `XDR RASP native addon ABI mismatch: expected ${EXPECTED_ABI_VERSION}, got ${abi}`,
    );
  }
  addonCache.set(resolved, addon);
  return addon;
}

/**
 * Sets the process-wide default {@link RaspAgent} instance used when sink wrappers are called
 * without an explicit agent parameter.
 * @param {RaspAgent|null} agent
 */
export function setGlobalAgent(agent) {
  globalAgent = agent ?? null;
  if (globalAgent) {
    globalThis[GLOBAL_AGENT_SYMBOL] = globalAgent;
  } else {
    delete globalThis[GLOBAL_AGENT_SYMBOL];
  }
}

/**
 * Returns the process-wide default {@link RaspAgent} instance, or `null` if not configured.
 * @returns {RaspAgent|null}
 */
export function getGlobalAgent() {
  return globalAgent ?? globalThis[GLOBAL_AGENT_SYMBOL] ?? null;
}

/**
 * Resolves an explicit agent argument or falls back to the process-wide default agent.
 * @param {RaspAgent|null|undefined} agent
 * @returns {RaspAgent|null}
 */
export function resolveAgent(agent) {
  return agent ?? globalAgent ?? globalThis[GLOBAL_AGENT_SYMBOL] ?? null;
}

function toUtf8Buffer(input) {
  if (Buffer.isBuffer(input)) {
    return input;
  }
  if (input instanceof Uint8Array) {
    return Buffer.from(input);
  }
  if (typeof input === "string") {
    return Buffer.from(input, "utf8");
  }
  if (input && typeof input === "object") {
    return Buffer.from(JSON.stringify(input), "utf8");
  }
  return Buffer.alloc(0);
}

/**
 * Managed handle around a live `RaspRuntime` instance hosted inside `xdr_rasp.node`.
 */
export class RaspAgent {
  #addon;
  #handle;
  #closed = false;

  /**
   * @param {object|string|Buffer} [config={}] JSON config matching `RaspConfig`
   * @param {{ addonPath?: string }} [options={}]
   */
  constructor(config = {}, options = {}) {
    this.#addon = loadNativeAddon(options.addonPath);

    let cfgBuf;
    if (Buffer.isBuffer(config) || config instanceof Uint8Array || typeof config === "string") {
      cfgBuf = toUtf8Buffer(config);
    } else {
      const normalized = {
        runtime_kind: "nodejs",
        runtime_version: process.version,
        ...(config && typeof config === "object" ? config : {}),
      };
      cfgBuf = Buffer.from(JSON.stringify(normalized), "utf8");
    }

    const handle = this.#addon.init(cfgBuf);
    if (handle === undefined || handle === null) {
      throw new Error("XDR RASP native runtime initialization failed (invalid RaspConfig JSON)");
    }
    this.#handle = handle;
  }

  /** @returns {boolean} */
  get closed() {
    return this.#closed;
  }

  /** @returns {object} Direct reference to the underlying Node-API exports. */
  get native() {
    return this.#addon;
  }

  /** @returns {number} Native ABI version (`1`). */
  abiVersion() {
    return this.#addon.abiVersion();
  }

  /**
   * Verifies and hot-applies a DSSE-signed `app_policy` bundle JSON (and optional `TrustState`
   * override JSON). Returns `{ accepted: boolean, code: number }` where `code === 0` means applied.
   *
   * @param {string|Buffer|object} dsseDoc
   * @param {string|Buffer|object|null} [trustState]
   * @returns {{ accepted: boolean, code: number }}
   */
  applyPolicyDsse(dsseDoc, trustState = null) {
    this.#assertOpen();
    const dsseBuf = toUtf8Buffer(dsseDoc);
    let code;
    if (trustState !== null && trustState !== undefined) {
      const trustBuf = toUtf8Buffer(trustState);
      code = this.#addon.applyPolicyDsse(this.#handle, dsseBuf, trustBuf);
    } else {
      code = this.#addon.applyPolicyDsse(this.#handle, dsseBuf);
    }
    return { accepted: code === 0, code };
  }

  /**
   * Atomically enables or disables workload entrance HTTP 503 circuit isolation.
   * @param {boolean} isolated
   */
  setWorkloadIsolation(isolated) {
    this.#assertOpen();
    const rc = this.#addon.setWorkloadIsolation(this.#handle, isolated ? 1 : 0);
    if (rc !== 0) {
      throw new Error(`setWorkloadIsolation failed with code ${rc}`);
    }
  }

  /**
   * Evaluates a pre-encoded `"XDRB"` binary TLV frame and returns a decoded 64B `VerdictWire`.
   * Fails open (`ALLOW`) if the runtime is closed or the native call returns an empty buffer.
   *
   * @param {Buffer|Uint8Array} frameBuf
   * @returns {ReturnType<typeof decodeVerdictWire>}
   */
  evalTlv(frameBuf) {
    if (this.#closed || !this.#handle) {
      return makeAllowVerdict();
    }
    const input = Buffer.isBuffer(frameBuf) ? frameBuf : Buffer.from(frameBuf);
    const out = this.#addon.evalTlv(this.#handle, input);
    if (!Buffer.isBuffer(out) || out.length !== VERDICT_WIRE_LEN) {
      return makeAllowVerdict();
    }
    return decodeVerdictWire(out);
  }

  /**
   * Throws {@link RaspCircuitIsolatedError} or {@link RaspSecurityError} if `verdict.shouldBlock`.
   * Otherwise returns `verdict`.
   *
   * @param {ReturnType<typeof decodeVerdictWire>} verdict
   * @param {string} [sinkName="rasp"]
   */
  enforceVerdict(verdict, sinkName = "rasp") {
    if (verdict.circuitIsolated) {
      throw new RaspCircuitIsolatedError(verdict, sinkName);
    }
    if (verdict.shouldBlock) {
      throw new RaspSecurityError(verdict, sinkName);
    }
    return verdict;
  }

  /**
   * Evaluates an HTTP request entry (`CheckEntry`, OCSF 6003) including 503 circuit isolation
   * and entry-point virtual patches.
   * @param {object} [scope]
   */
  checkEntry(scope = getRequestScope()) {
    if (!scope) {
      return makeAllowVerdict(6003);
    }
    return this.evalTlv(encodeCheckEntryFrame(scope));
  }

  /**
   * Evaluates an SQL sink query (`SinkKind.SQL`).
   * @param {{ query: string, dialect?: number|string, parameterized?: boolean, scope?: object|null }} opts
   */
  evalSql(opts) {
    const scope = opts.scope !== undefined ? opts.scope : getRequestScope();
    return this.evalTlv(
      encodeSqlFrame(scope, {
        dialect: opts.dialect,
        query: opts.query,
        parameterized: Boolean(opts.parameterized),
      }),
    );
  }

  /**
   * Evaluates an OS command execution sink (`SinkKind.COMMAND_EXEC`).
   * @param {{ program: string, args?: string[], viaShell?: boolean, scope?: object|null }} opts
   */
  evalCommand(opts) {
    const scope = opts.scope !== undefined ? opts.scope : getRequestScope();
    return this.evalTlv(
      encodeCommandFrame(scope, {
        program: opts.program,
        args: opts.args ?? [],
        viaShell: Boolean(opts.viaShell),
      }),
    );
  }

  /**
   * Evaluates a filesystem open/read/write or archive extraction sink (`SinkKind.FILE_ACCESS`).
   * @param {{ path: string, write?: boolean, archiveRoot?: string|null, scope?: object|null }} opts
   */
  evalFileAccess(opts) {
    const scope = opts.scope !== undefined ? opts.scope : getRequestScope();
    return this.evalTlv(
      encodeFileAccessFrame(scope, {
        path: opts.path,
        write: Boolean(opts.write),
        archiveRoot: opts.archiveRoot ?? null,
      }),
    );
  }

  /**
   * Evaluates a post-DNS outbound connection target (`SinkKind.SSRF_CONNECT`).
   * @param {{ hostOrUrl: string, resolvedIps?: string[], port?: number, scope?: object|null }} opts
   */
  evalSsrf(opts) {
    const scope = opts.scope !== undefined ? opts.scope : getRequestScope();
    return this.evalTlv(
      encodeSsrfFrame(scope, {
        hostOrUrl: opts.hostOrUrl,
        resolvedIps: opts.resolvedIps ?? [],
        port: opts.port ?? 0,
      }),
    );
  }

  /**
   * Reports a Node.js V8/runtime VM detector finding (`ReportVmDetection`, OCSF 6002).
   * @param {{
   *   detectorId: string,
   *   category?: string,
   *   highConfidence?: boolean,
   *   summary?: string,
   *   evidence?: string,
   *   stackFrames?: string[],
   *   dumpId?: string,
   *   runtime?: string,
   *   scope?: object|null,
   * }} report
   */
  reportVmDetection(report) {
    const scope = report.scope !== undefined ? report.scope : getRequestScope();
    const verdict = this.evalTlv(
      encodeVmReportFrame(scope, {
        runtime: report.runtime ?? "nodejs",
        detectorId: report.detectorId,
        category: report.category ?? "vm_runtime_detection",
        highConfidence: report.highConfidence !== false,
        summary: report.summary ?? "",
        evidence: report.evidence ?? "",
        stackFrames: report.stackFrames ?? [],
        dumpId: report.dumpId ?? "",
      }),
    );
    // VerdictWire.rule_id is fixed at 28 UTF-8 bytes; when the engine's decision matches the
    // submitted VM detector ID verbatim and was truncated to 28 bytes on the wire, restore the
    // full detector ID so JS errors match the untruncated OCSF JSONL `xdr_rasp.rule_id`.
    if (
      verdict.ruleId &&
      typeof report.detectorId === "string" &&
      Buffer.byteLength(report.detectorId, "utf8") > 28 &&
      Buffer.byteLength(verdict.ruleId, "utf8") === 28 &&
      report.detectorId.startsWith(verdict.ruleId)
    ) {
      verdict.ruleId = report.detectorId;
    }
    return verdict;
  }

  /**
   * Stages a forensic script/bytecode dump in the bounded SHA-256 deduplicated store.
   * Returns the 64-char hex SHA-256 dump ID, or `null` if staging failed.
   *
   * @param {string} label
   * @param {Buffer|Uint8Array|string} data
   * @returns {string|null}
   */
  stageClassDump(label, data) {
    if (this.#closed || !this.#handle) {
      return null;
    }
    const labelBuf = Buffer.from(String(label), "utf8");
    const dataBuf = toUtf8Buffer(data);
    const out = this.#addon.stageClassDump(this.#handle, labelBuf, dataBuf);
    if (!Buffer.isBuffer(out) || out.length === 0) {
      return null;
    }
    return out.toString("utf8");
  }

  /**
   * Drains up to `maxEvents` OCSF JSONL records as a raw newline-separated UTF-8 string.
   * @param {number} [maxEvents=256]
   * @returns {string}
   */
  popEventsJsonl(maxEvents = 256) {
    this.#assertOpen();
    const n = Number.isInteger(maxEvents) && maxEvents > 0 ? maxEvents : 0;
    const out = this.#addon.popEventsJsonl(this.#handle, n);
    return Buffer.isBuffer(out) ? out.toString("utf8") : "";
  }

  /**
   * Drains up to `maxEvents` OCSF JSONL records and parses each line into a JS object.
   * @param {number} [maxEvents=256]
   * @returns {object[]}
   */
  popEvents(maxEvents = 256) {
    const raw = this.popEventsJsonl(maxEvents);
    if (!raw) {
      return [];
    }
    return raw
      .split("\n")
      .filter((line) => line.length > 0)
      .map((line) => JSON.parse(line));
  }

  /**
   * Returns the raw UTF-8 JSON health snapshot from the native runtime.
   * @returns {string}
   */
  healthJson() {
    this.#assertOpen();
    const out = this.#addon.healthJson(this.#handle);
    return Buffer.isBuffer(out) ? out.toString("utf8") : "{}";
  }

  /**
   * Returns the parsed health snapshot object.
   * @returns {object}
   */
  health() {
    return JSON.parse(this.healthJson());
  }

  /**
   * Shuts down the native runtime handle cleanly (idempotent).
   */
  shutdown() {
    if (this.#closed) {
      return;
    }
    this.#closed = true;
    const h = this.#handle;
    this.#handle = null;
    if (globalAgent === this) {
      globalAgent = null;
    }
    if (globalThis[GLOBAL_AGENT_SYMBOL] === this) {
      delete globalThis[GLOBAL_AGENT_SYMBOL];
    }
    if (h) {
      this.#addon.shutdown(h);
    }
  }

  [Symbol.dispose]() {
    this.shutdown();
  }

  #assertOpen() {
    if (this.#closed || !this.#handle) {
      throw new Error("RaspAgent has already been shut down");
    }
  }
}
