/**
 * Dual-Layer V8 Prototype Pollution Guard:
 *
 * - Layer 1 (Inbound Payload Guard): `scanObjectForProtoPollution` inspects raw JSON strings
 *   or parsed JS objects recursively for own-property `"__proto__"` keys, `"constructor.prototype"`
 *   traversal chains, and suspicious custom prototype overrides, reporting
 *   `"nodejs.proto_pollution.payload"` via Path B (`ReportVmDetection`).
 *
 * - Layer 2 (Runtime `Object.prototype` Gadget Sentinel): snapshots baseline
 *   `Object.getOwnPropertyNames(Object.prototype)` at startup and verifies before high-risk sinks
 *   (`child_process`, template engines, etc.) that `Object.prototype` has not been poisoned with
 *   gadgets such as `shell`, `NODE_OPTIONS`, `env`, `argv0`, `execPath`, `outputFunctionName`,
 *   `client`, `escapeFunction`, `compileDebug`, or `mainModule`. Captures safe evidence without
 *   invoking attacker getters, optionally auto-cleans the polluted keys from `Object.prototype`,
 *   reports `"nodejs.proto_pollution.gadget"`, and enforces the engine verdict.
 */

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";

export const DETECTOR_ID_PROTO_PAYLOAD = "nodejs.proto_pollution.payload";
export const DETECTOR_ID_PROTO_OVERFLOW = "nodejs.proto_pollution.depth_or_node_overflow";
export const DETECTOR_ID_PROTO_GADGET = "nodejs.proto_pollution.gadget";

/** High-risk Node.js RCE, child_process, and template-engine prototype pollution gadget keys. */
export const DANGEROUS_PROTO_GADGET_KEYS = Object.freeze(
  new Set([
    "shell",
    "NODE_OPTIONS",
    "env",
    "argv0",
    "execPath",
    "execArgv",
    "input",
    "file",
    "outputFunctionName",
    "client",
    "escapeFunction",
    "compileDebug",
    "destructuredLocals",
    "localsName",
    "mainModule",
    "exports",
    "imports",
    "sourceURL",
    "block",
    "line",
    "contextExtensions",
    "allowProtoPropertiesByDefault",
    "allowProtoMethodsByDefault",
  ]),
);

const BASELINE_OBJECT_PROTO_KEYS = new Set(Object.getOwnPropertyNames(Object.prototype));
const DEFAULT_MAX_DEPTH = 32;
const DEFAULT_MAX_NODES = 4096;

/**
 * Returns a copy of the baseline `Object.prototype` own property names captured at startup.
 * @returns {Set<string>}
 */
export function snapshotObjectPrototypeBaseline() {
  return new Set(BASELINE_OBJECT_PROTO_KEYS);
}

function captureStackFrames(limit = 8) {
  const raw = new Error().stack;
  if (typeof raw !== "string") {
    return [];
  }
  return raw
    .split("\n")
    .slice(2, 2 + limit)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

const MAX_POLLUTED_LEAVES = 16;

function collectLeafPaths(obj, prefix, out, maxDepth = 4) {
  if (!obj || typeof obj !== "object" || maxDepth <= 0 || out.length >= MAX_POLLUTED_LEAVES) {
    return;
  }
  const names = Object.getOwnPropertyNames(obj);
  for (let i = 0; i < names.length && out.length < MAX_POLLUTED_LEAVES; i++) {
    const name = names[i];
    if (Array.isArray(obj) && name === "length") {
      continue;
    }
    const nextPath = prefix ? `${prefix}.${name}` : name;
    const desc = Object.getOwnPropertyDescriptor(obj, name);
    if (!desc || !("value" in desc)) {
      out.push({ leafPath: nextPath, leafKey: name });
      continue;
    }
    const val = desc.value;
    if (val && typeof val === "object" && !Array.isArray(val) && Object.getOwnPropertyNames(val).length > 0) {
      collectLeafPaths(val, nextPath, out, maxDepth - 1);
    } else {
      out.push({ leafPath: nextPath, leafKey: name });
    }
  }
}

function pushPollutedBranchFindings(findings, basePath, key, kind, branchValue) {
  const leaves = [];
  collectLeafPaths(branchValue, "", leaves);
  if (leaves.length === 0) {
    findings.push({
      path: basePath,
      key,
      leafKey: null,
      kind,
    });
    return;
  }
  // Prioritize known dangerous gadget keys first so multi-key smuggling cannot hide behind benign keys.
  leaves.sort((a, b) => {
    const aDanger = DANGEROUS_PROTO_GADGET_KEYS.has(a.leafKey) ? 0 : 1;
    const bDanger = DANGEROUS_PROTO_GADGET_KEYS.has(b.leafKey) ? 0 : 1;
    return aDanger - bDanger;
  });
  for (const { leafPath, leafKey } of leaves) {
    findings.push({
      path: `${basePath}.${leafPath}`,
      key,
      leafKey,
      kind,
    });
  }
}

function decodeJsonStringLiteral(rawJson, startQuote, endQuote) {
  const inner = rawJson.slice(startQuote + 1, endQuote);
  if (!inner.includes("\\")) {
    return inner;
  }
  try {
    return JSON.parse(rawJson.slice(startQuote, endQuote + 1));
  } catch {
    return inner;
  }
}

/**
 * Linear-time, ReDoS-free JSON object-key scanner used as fallback when JSON parsing fails or
 * when object-graph traversal exceeds `maxDepth` / `maxNodes`. Respects JSON string literal
 * boundaries (ignoring string values) and decodes `\uXXXX` escapes inside keys.
 *
 * @param {string} rawJson
 * @returns {Array<{ path: string, key: string, leafKey: string|null, kind: string, detectorId: string }>}
 */
function scanRawJsonForProtoKeys(rawJson) {
  const findings = [];
  if (typeof rawJson !== "string" || rawJson.length === 0) {
    return findings;
  }

  const len = rawJson.length;
  /** @type {Array<string|null>} */
  const objectKeyStack = [];
  /** @type {string|null} */
  let pendingKey = null;
  let foundProto = false;
  let foundConstructorProto = false;

  for (let i = 0; i < len && findings.length < MAX_POLLUTED_LEAVES; i++) {
    const ch = rawJson[i];
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      continue;
    }
    if (ch === "{") {
      objectKeyStack.push(pendingKey);
      pendingKey = null;
      continue;
    }
    if (ch === "}") {
      objectKeyStack.pop();
      pendingKey = null;
      continue;
    }
    if (ch === "," || ch === "[" || ch === "]") {
      pendingKey = null;
      continue;
    }
    if (ch === '"') {
      let j = i + 1;
      while (j < len) {
        const c = rawJson[j];
        if (c === "\\") {
          j += 2;
          continue;
        }
        if (c === '"') {
          break;
        }
        j++;
      }
      if (j >= len) {
        break;
      }

      // Check whether the next non-whitespace character is `:` (indicating a JSON object key).
      let k = j + 1;
      while (
        k < len &&
        (rawJson[k] === " " || rawJson[k] === "\t" || rawJson[k] === "\n" || rawJson[k] === "\r")
      ) {
        k++;
      }

      if (k < len && rawJson[k] === ":") {
        const keyName = decodeJsonStringLiteral(rawJson, i, j);
        if (keyName === "__proto__" && !foundProto) {
          foundProto = true;
          findings.push({
            path: "$.__proto__",
            key: "__proto__",
            leafKey: "__proto__",
            kind: "raw_json_proto_key",
            detectorId: DETECTOR_ID_PROTO_PAYLOAD,
          });
        } else if (
          keyName === "prototype" &&
          !foundConstructorProto &&
          objectKeyStack.length > 0 &&
          objectKeyStack[objectKeyStack.length - 1] === "constructor"
        ) {
          foundConstructorProto = true;
          findings.push({
            path: "$.constructor.prototype",
            key: "constructor.prototype",
            leafKey: "prototype",
            kind: "raw_json_constructor_prototype",
            detectorId: DETECTOR_ID_PROTO_PAYLOAD,
          });
        }
        pendingKey = keyName;
        i = k;
      } else {
        i = j;
      }
    }
  }

  return findings;
}

/**
 * Pure scanner walking a raw JSON string or JS object graph for prototype pollution payloads.
 * Does NOT trigger getters, guards against cyclic object graphs, and never silently returns
 * `{ detected: false }` when `maxDepth` or `maxNodes` is exceeded.
 *
 * @param {unknown} rawJsonOrObj
 * @param {{ maxDepth?: number, maxNodes?: number }} [options={}]
 * @returns {{
 *   detected: boolean,
 *   findings: Array<{ path: string, key: string, leafKey: string|null, kind: string, detectorId?: string }>,
 *   overflowed: boolean,
 *   parsed?: unknown,
 * }}
 */
export function inspectProtoPollution(rawJsonOrObj, options = {}) {
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxNodes = options.maxNodes ?? DEFAULT_MAX_NODES;
  const findings = [];
  let target = rawJsonOrObj;
  let parsed;
  /** @type {string|null} */
  let rawJsonString = null;

  if (typeof rawJsonOrObj === "string") {
    const trimmed = rawJsonOrObj.trim();
    if (trimmed.length === 0) {
      return { detected: false, findings, overflowed: false };
    }
    rawJsonString = trimmed;
    try {
      // Per ECMA-262, JSON.parse creates "__proto__" via CreateDataProperty (own property),
      // so inspecting the parsed tree detects key attacks with zero false positives on string values.
      parsed = JSON.parse(trimmed);
      target = parsed;
    } catch {
      // Malformed JSON fallback: lex explicit JSON object keys without matching string values.
      const rawHits = scanRawJsonForProtoKeys(trimmed);
      for (const hit of rawHits) {
        findings.push(hit);
      }
      return { detected: findings.length > 0, findings, overflowed: false };
    }
  }

  if (!target || typeof target !== "object") {
    return { detected: false, findings, overflowed: false, parsed };
  }

  const visited = new WeakSet();
  let visitedCount = 0;
  let overflowed = false;
  let overflowReason = "";
  let overflowPath = "$";

  /**
   * @param {object} node
   * @param {string} currentPath
   * @param {number} depth
   */
  function walk(node, currentPath, depth) {
    if (!node || typeof node !== "object") {
      return;
    }
    if (depth > maxDepth) {
      overflowed = true;
      if (!overflowReason) {
        overflowReason = "max_depth_exceeded";
        overflowPath = currentPath;
      }
      return;
    }
    if (visited.has(node)) {
      return;
    }
    if (visitedCount >= maxNodes) {
      overflowed = true;
      if (!overflowReason) {
        overflowReason = "max_nodes_exceeded";
        overflowPath = currentPath;
      }
      return;
    }
    visited.add(node);
    visitedCount++;

    // Detect non-standard plain object prototype injected via `{ __proto__: { ... } }` literal.
    if (!Array.isArray(node)) {
      const proto = Object.getPrototypeOf(node);
      if (proto !== null && proto !== Object.prototype && proto !== Array.prototype) {
        const protoProto = Object.getPrototypeOf(proto);
        if (protoProto === Object.prototype || protoProto === null) {
          const protoKeys = Object.getOwnPropertyNames(proto);
          const suspicious = protoKeys.find((k) => DANGEROUS_PROTO_GADGET_KEYS.has(k));
          if (suspicious) {
            findings.push({
              path: `${currentPath}.__proto__.${suspicious}`,
              key: "__proto__",
              leafKey: suspicious,
              kind: "custom_prototype_gadget",
            });
          }
        }
      }
    }

    const keys = Object.getOwnPropertyNames(node);
    for (let i = 0; i < keys.length; i++) {
      const key = keys[i];
      if (Array.isArray(node) && key === "length") {
        continue;
      }
      const desc = Object.getOwnPropertyDescriptor(node, key);
      if (!desc || !("value" in desc)) {
        continue;
      }
      const value = desc.value;

      if (key === "__proto__") {
        pushPollutedBranchFindings(findings, `${currentPath}.__proto__`, "__proto__", "own_proto_key", value);
        continue;
      }

      if (key === "constructor" && value && typeof value === "object") {
        const hasPrototype = Object.prototype.hasOwnProperty.call(value, "prototype");
        if (hasPrototype) {
          const protoDesc = Object.getOwnPropertyDescriptor(value, "prototype");
          const protoVal = protoDesc && "value" in protoDesc ? protoDesc.value : null;
          pushPollutedBranchFindings(
            findings,
            `${currentPath}.constructor.prototype`,
            "constructor.prototype",
            "constructor_prototype_chain",
            protoVal,
          );
          continue;
        }
      }

      if (value && typeof value === "object") {
        const nextPath = Array.isArray(node) ? `${currentPath}[${key}]` : `${currentPath}.${key}`;
        walk(value, nextPath, depth + 1);
      }
    }
  }

  walk(target, "$", 0);

  if (overflowed) {
    let rawHitCount = 0;
    if (typeof rawJsonString === "string" && rawJsonString.length > 0) {
      const rawHits = scanRawJsonForProtoKeys(rawJsonString);
      rawHitCount = rawHits.length;
      for (const hit of rawHits) {
        findings.push(hit);
      }
    }
    if (!rawJsonString || rawHitCount === 0) {
      findings.push({
        path: overflowPath,
        key: overflowReason || "depth_or_node_overflow",
        leafKey: null,
        kind: "depth_or_node_overflow",
        detectorId: DETECTOR_ID_PROTO_OVERFLOW,
      });
    }
  }

  return { detected: findings.length > 0, findings, overflowed, parsed };
}

function safeDecodeQueryKey(rawKey) {
  const plusAsSpace = rawKey.replace(/\+/g, " ");
  try {
    return decodeURIComponent(plusAsSpace);
  } catch {
    return plusAsSpace;
  }
}

/**
 * Pure scanner inspecting a raw URL query string (`?__proto__[shell]=1`,
 * `?constructor[prototype][env]=1`, `?__proto__.isAdmin=true`, or URL-encoded equivalents)
 * for prototype-pollution parameter keys while ignoring benign occurrences inside values.
 *
 * @param {string} rawQuery
 * @returns {{
 *   detected: boolean,
 *   findings: Array<{ path: string, key: string, leafKey: string|null, kind: string, detectorId: string }>,
 * }}
 */
export function inspectQueryStringForProtoPollution(rawQuery) {
  const findings = [];
  if (typeof rawQuery !== "string" || rawQuery.length === 0) {
    return { detected: false, findings };
  }
  const query = rawQuery.startsWith("?") ? rawQuery.slice(1) : rawQuery;
  if (query.length === 0) {
    return { detected: false, findings };
  }

  const pairs = query.split("&");
  for (let p = 0; p < pairs.length && findings.length < MAX_POLLUTED_LEAVES; p++) {
    const pair = pairs[p];
    if (pair.length === 0) {
      continue;
    }
    const eq = pair.indexOf("=");
    const rawKey = eq >= 0 ? pair.slice(0, eq) : pair;
    if (rawKey.length === 0) {
      continue;
    }

    const decodedKey = safeDecodeQueryKey(rawKey);
    const segments = decodedKey.split(/[\.\[\]]+/).filter((s) => s.length > 0);
    if (segments.length === 0) {
      continue;
    }

    const protoIdx = segments.indexOf("__proto__");
    if (protoIdx >= 0) {
      const leafKey = segments.length > protoIdx + 1 ? segments[segments.length - 1] : null;
      findings.push({
        path: `$.query.${segments.join(".")}`,
        key: "__proto__",
        leafKey,
        kind: "query_proto_key",
        detectorId: DETECTOR_ID_PROTO_PAYLOAD,
      });
      continue;
    }

    for (let s = 0; s + 1 < segments.length; s++) {
      if (segments[s] === "constructor" && segments[s + 1] === "prototype") {
        const leafKey = segments.length > s + 2 ? segments[segments.length - 1] : null;
        findings.push({
          path: `$.query.${segments.join(".")}`,
          key: "constructor.prototype",
          leafKey,
          kind: "query_constructor_prototype_chain",
          detectorId: DETECTOR_ID_PROTO_PAYLOAD,
        });
        break;
      }
    }
  }

  // Prioritize known dangerous gadget leaves first so multi-key smuggling cannot hide behind allowlisted keys.
  if (findings.length > 1) {
    findings.sort((a, b) => {
      const aDanger = a.leafKey && DANGEROUS_PROTO_GADGET_KEYS.has(a.leafKey) ? 0 : 1;
      const bDanger = b.leafKey && DANGEROUS_PROTO_GADGET_KEYS.has(b.leafKey) ? 0 : 1;
      return aDanger - bDanger;
    });
  }

  return { detected: findings.length > 0, findings };
}

/**
 * Scans a raw HTTP query string for prototype-pollution keys (`?__proto__[...]`,
 * `?constructor[prototype][...]`), reports findings via `ReportVmDetection`, and enforces verdicts.
 *
 * @param {string} rawQuery
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{ scope?: object|null }} [options={}]
 */
export function scanQueryStringForProtoPollution(rawQuery, agent = null, options = {}) {
  const result = inspectQueryStringForProtoPollution(rawQuery);
  if (!result.detected) {
    return { ...result, verdict: null };
  }

  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    return { ...result, verdict: null };
  }

  const scope = options.scope !== undefined ? options.scope : getRequestScope();
  const stackFrames = captureStackFrames();
  let lastVerdict = null;

  for (let i = 0; i < result.findings.length; i++) {
    const finding = result.findings[i];
    const summary = `V8 prototype pollution query payload detected at ${finding.path} (${result.findings.length} vector(s))`;
    const verdict = resolvedAgent.reportVmDetection({
      runtime: "nodejs",
      detectorId: finding.detectorId ?? DETECTOR_ID_PROTO_PAYLOAD,
      category: "prototype_pollution",
      highConfidence: true,
      summary,
      evidence: finding.path,
      stackFrames,
      scope,
    });
    lastVerdict = verdict;
    resolvedAgent.enforceVerdict(verdict, "prototype_pollution:query");
  }

  return { ...result, verdict: lastVerdict };
}

/**
 * Layer 1 Inbound Payload Guard: scans a raw JSON payload or parsed object for prototype
 * pollution vectors (`__proto__`, `constructor.prototype`, or depth/node-limit overflow),
 * reports to the Rust RASP engine, and enforces the verdict.
 *
 * @param {unknown} rawJsonOrObj
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 * @param {{ scope?: object|null, maxDepth?: number, maxNodes?: number }} [options={}]
 * @returns {{
 *   detected: boolean,
 *   findings: Array<{ path: string, key: string, leafKey: string|null, kind: string, detectorId?: string }>,
 *   overflowed: boolean,
 *   verdict: ReturnType<import("../bridge/tlv.mjs").decodeVerdictWire> | null,
 *   parsed?: unknown,
 * }}
 */
export function scanObjectForProtoPollution(rawJsonOrObj, agent = null, options = {}) {
  const result = inspectProtoPollution(rawJsonOrObj, options);
  if (!result.detected) {
    return { ...result, verdict: null };
  }

  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    return { ...result, verdict: null };
  }

  const scope = options.scope !== undefined ? options.scope : getRequestScope();
  const stackFrames = captureStackFrames();
  let lastVerdict = null;

  // Evaluate every polluted leaf vector individually so a malicious key cannot hide behind
  // an allowlisted key in `runtime_overrides.nodejs.allowed_proto_keys`.
  for (let i = 0; i < result.findings.length; i++) {
    const finding = result.findings[i];
    const detectorId = finding.detectorId ?? DETECTOR_ID_PROTO_PAYLOAD;
    const summary = detectorId === DETECTOR_ID_PROTO_OVERFLOW
      ? `V8 prototype pollution scanner budget exceeded (${finding.key}) at ${finding.path}`
      : `V8 prototype pollution payload detected at ${finding.path} (${result.findings.length} vector(s))`;
    const verdict = resolvedAgent.reportVmDetection({
      runtime: "nodejs",
      detectorId,
      category: "prototype_pollution",
      highConfidence: true,
      summary,
      evidence: detectorId === DETECTOR_ID_PROTO_OVERFLOW ? `${finding.key}:${finding.path}` : finding.path,
      stackFrames,
      scope,
    });
    lastVerdict = verdict;
    resolvedAgent.enforceVerdict(verdict, "prototype_pollution:payload");
  }

  return { ...result, verdict: lastVerdict };
}

/**
 * Pure inspection comparing live `Object.prototype` own property names against the startup
 * baseline snapshot.
 *
 * @param {{ allowedKeys?: Iterable<string> }} [options={}]
 * @returns {{
 *   polluted: boolean,
 *   addedKeys: string[],
 *   dangerousKeys: string[],
 * }}
 */
export function detectPrototypeGadgets(options = {}) {
  const allowed = options.allowedKeys ? new Set(options.allowedKeys) : null;
  const currentKeys = Object.getOwnPropertyNames(Object.prototype);
  const addedKeys = [];
  const dangerousKeys = [];

  for (let i = 0; i < currentKeys.length; i++) {
    const key = currentKeys[i];
    if (BASELINE_OBJECT_PROTO_KEYS.has(key)) {
      continue;
    }
    if (allowed && allowed.has(key)) {
      continue;
    }
    addedKeys.push(key);
    if (DANGEROUS_PROTO_GADGET_KEYS.has(key)) {
      dangerousKeys.push(key);
    }
  }

  return {
    polluted: addedKeys.length > 0,
    addedKeys,
    dangerousKeys,
  };
}

function describeProtoPropertySafely(key) {
  const desc = Object.getOwnPropertyDescriptor(Object.prototype, key);
  if (!desc) {
    return `${key}=<missing>`;
  }
  if (!("value" in desc)) {
    return `${key}=<accessor>`;
  }
  const val = desc.value;
  if (typeof val === "string") {
    const truncated = val.length > 48 ? `${val.slice(0, 48)}...` : val;
    return `${key}=${JSON.stringify(truncated)}`;
  }
  if (typeof val === "number" || typeof val === "boolean" || val === null) {
    return `${key}=${String(val)}`;
  }
  return `${key}=<${typeof val}>`;
}

/**
 * Layer 2 Runtime `Object.prototype` Gadget Sentinel: runs immediately before sensitive sinks
 * (`child_process`, template engines, etc.). If `Object.prototype` has acquired unexpected or
 * dangerous gadget own properties:
 * 1. Captures safe evidence (without triggering getter side effects);
 * 2. Optionally cleans polluted keys from `Object.prototype` (`autoClean: true` by default) so
 *    the V8 process is not left permanently poisoned;
 * 3. Reports `"nodejs.proto_pollution.gadget"` via `ReportVmDetection`;
 * 4. Throws `RaspSecurityError` when the Rust engine blocks.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 * @param {string} [sinkName="runtime"]
 * @param {{
 *   autoClean?: boolean,
 *   blockOnUnexpected?: boolean,
 *   allowedKeys?: Iterable<string>,
 *   scope?: object|null,
 * }} [options={}]
 * @returns {{
 *   polluted: boolean,
 *   addedKeys: string[],
 *   dangerousKeys: string[],
 *   cleanedKeys: string[],
 *   verdict: ReturnType<import("../bridge/tlv.mjs").decodeVerdictWire> | null,
 * }}
 */
export function checkPrototypeGadgets(agent = null, sinkName = "runtime", options = {}) {
  const inspection = detectPrototypeGadgets(options);
  if (!inspection.polluted) {
    return {
      ...inspection,
      cleanedKeys: [],
      verdict: null,
    };
  }

  const autoClean = options.autoClean !== false;
  const blockOnUnexpected = options.blockOnUnexpected !== false;
  const cleanedKeys = [];

  // Prioritize known dangerous gadget keys first so multi-key pollution is caught immediately.
  const orderedKeys = [
    ...inspection.dangerousKeys,
    ...inspection.addedKeys.filter((k) => !DANGEROUS_PROTO_GADGET_KEYS.has(k)),
  ];

  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    // Never mutate Object.prototype without an active blocking engine verdict.
    return {
      ...inspection,
      cleanedKeys,
      verdict: null,
    };
  }

  const scope = options.scope !== undefined ? options.scope : getRequestScope();
  const stackFrames = captureStackFrames();
  let lastVerdict = null;
  let blockingVerdict = null;

  for (let i = 0; i < orderedKeys.length; i++) {
    const key = orderedKeys[i];
    const keyDescSummary = describeProtoPropertySafely(key);
    const isDangerous = DANGEROUS_PROTO_GADGET_KEYS.has(key);
    const highConfidence = isDangerous || blockOnUnexpected;
    const verdict = resolvedAgent.reportVmDetection({
      runtime: "nodejs",
      detectorId: DETECTOR_ID_PROTO_GADGET,
      category: "prototype_pollution",
      highConfidence,
      summary: `Object.prototype pollution gadget detected before ${sinkName}: ${keyDescSummary}`,
      evidence: `Object.prototype.${key}`,
      stackFrames,
      scope,
    });
    lastVerdict = verdict;

    // Restrict autoClean strictly to blocking verdicts (never mutate Object.prototype in observe_only mode).
    if (autoClean && verdict.shouldBlock) {
      const desc = Object.getOwnPropertyDescriptor(Object.prototype, key);
      if (desc && desc.configurable) {
        try {
          delete Object.prototype[key];
          cleanedKeys.push(key);
        } catch {
          // Ignore non-deletable descriptors; finding is still reported and enforced.
        }
      }
    }

    if (verdict.shouldBlock && !blockingVerdict) {
      blockingVerdict = verdict;
    }
  }

  if (blockingVerdict) {
    resolvedAgent.enforceVerdict(blockingVerdict, `prototype_pollution:${sinkName}`);
  }

  return {
    ...inspection,
    cleanedKeys,
    verdict: lastVerdict,
  };
}
