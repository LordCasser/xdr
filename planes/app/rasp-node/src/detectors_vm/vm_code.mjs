/**
 * Request-scoped tainted `node:vm` (`runInNewContext`, `runInThisContext`, `runInContext`,
 * `Script`, `compileFunction`) and dynamic `Function` constructor guard.
 *
 * Benign application startup codegen outside an active HTTP/RPC request scope is allowed with
 * zero false positives. Inside an active request scope, tainted code or V8 sandbox-escape
 * gadgets are staged for forensics, reported via `ReportVmDetection`, and blocked.
 */

import vm from "node:vm";

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";
import { checkPrototypeGadgets } from "./prototype_pollution.mjs";

export const DETECTOR_ID_VM_CODE_EXEC = "nodejs.vm.code_execution";

const SANDBOX_ESCAPE_PATTERNS = [
  /constructor\s*\.\s*constructor/i,
  /process\s*\.\s*mainModule/i,
  /globalThis\s*\.\s*process/i,
  /require\s*\(\s*['"`]child_process['"`]\s*\)/i,
  /process\s*\.\s*binding\s*\(/i,
  /execSync\s*\(|spawnSync\s*\(/i,
  /Error\s*\.\s*prepareStackTrace/i,
  /\bReflect\s*\./,
  /process\s*\.\s*dlopen/i,
  /\bimport\s*\(/,
];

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

function hasSandboxEscapePattern(code) {
  for (let i = 0; i < SANDBOX_ESCAPE_PATTERNS.length; i++) {
    if (SANDBOX_ESCAPE_PATTERNS[i].test(code)) {
      return true;
    }
  }
  return false;
}

/**
 * Evaluates a dynamic JS compilation/execution call (`node:vm` or `Function`).
 * Outside an active request scope, returns `null` immediately (benign startup allowed).
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {string} code
 * @param {string} [apiName="vm.runInNewContext"]
 * @param {{ scope?: object|null, blockUntaintedInRequest?: boolean }} [options={}]
 */
export function checkVmCode(agent, code, apiName = "vm.runInNewContext", options = {}) {
  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    return null;
  }

  const scope = options.scope !== undefined ? options.scope : getRequestScope();
  if (!scope || !scope.active) {
    // Startup / background compilation outside active request context: zero false positives.
    return null;
  }

  const source = typeof code === "string" ? code : String(code ?? "");
  if (source.length === 0) {
    return null;
  }

  const tainted = typeof scope.isTainted === "function" ? scope.isTainted(source) : false;
  const escapePattern = hasSandboxEscapePattern(source);

  if (!tainted && !escapePattern && !options.blockUntaintedInRequest) {
    return null;
  }

  const dumpId = resolvedAgent.stageClassDump(`nodejs:${apiName}`, Buffer.from(source, "utf8")) ?? "";
  const preview = source.length > 160 ? `${source.slice(0, 160)}...` : source;
  const reason = tainted
    ? "request-tainted script code"
    : (escapePattern ? "V8 vm sandbox-escape pattern" : "dynamic code evaluation mid-request");

  const verdict = resolvedAgent.reportVmDetection({
    runtime: "nodejs",
    detectorId: DETECTOR_ID_VM_CODE_EXEC,
    category: "code_injection",
    highConfidence: tainted || escapePattern,
    summary: `blocked ${apiName} executing ${reason}`,
    evidence: `${apiName}: ${preview}`,
    stackFrames: captureStackFrames(),
    dumpId,
    scope,
  });

  return resolvedAgent.enforceVerdict(verdict, apiName);
}

/**
 * Guarded wrapper around `vm.runInNewContext`.
 * @param {string} code
 * @param {object} [contextObject]
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 */
export function safeRunInNewContext(code, contextObject, options, agent = null) {
  checkPrototypeGadgets(agent, "vm.runInNewContext");
  checkVmCode(agent, code, "vm.runInNewContext");
  return vm.runInNewContext(code, contextObject, options);
}

/**
 * Guarded wrapper around `vm.runInThisContext`.
 * @param {string} code
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 */
export function safeRunInThisContext(code, options, agent = null) {
  checkPrototypeGadgets(agent, "vm.runInThisContext");
  checkVmCode(agent, code, "vm.runInThisContext");
  return vm.runInThisContext(code, options);
}

/**
 * Guarded wrapper around `vm.runInContext`.
 * @param {string} code
 * @param {vm.Context} contextifiedObject
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 */
export function safeRunInContext(code, contextifiedObject, options, agent = null) {
  checkPrototypeGadgets(agent, "vm.runInContext");
  checkVmCode(agent, code, "vm.runInContext");
  return vm.runInContext(code, contextifiedObject, options);
}

/**
 * Guarded factory around `new vm.Script(code, options)`.
 * @param {string} code
 * @param {object} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 */
export function safeCreateScript(code, options, agent = null) {
  checkPrototypeGadgets(agent, "vm.Script");
  checkVmCode(agent, code, "vm.Script");
  return new vm.Script(code, options);
}

/**
 * Creates a guarded `vm.Script` subclass enforcing prototype-gadget and mid-request
 * code-injection checks before V8 compiles the script.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|(() => import("../bridge/native.mjs").RaspAgent|null)|null} [agentOrGetter=null]
 * @param {typeof vm.Script} [BaseScript=vm.Script]
 */
export function createGuardedScriptClass(agentOrGetter = null, BaseScript = vm.Script) {
  return class GuardedScript extends BaseScript {
    constructor(code, options) {
      const resolved = typeof agentOrGetter === "function" ? agentOrGetter() : agentOrGetter;
      checkPrototypeGadgets(resolved, "vm.Script");
      checkVmCode(resolved, code, "vm.Script");
      super(code, options);
    }
  };
}

/**
 * Guarded wrapper around `vm.compileFunction`.
 * @param {string} code
 * @param {string[]} [params]
 * @param {object} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent]
 */
export function safeCompileFunction(code, params, options, agent = null) {
  checkPrototypeGadgets(agent, "vm.compileFunction");
  const combined = Array.isArray(params) && params.length > 0
    ? `${params.map((p) => String(p ?? "")).join(",")}\n${String(code ?? "")}`
    : code;
  checkVmCode(agent, combined, "vm.compileFunction");
  return vm.compileFunction(code, params, options);
}

/**
 * Guarded wrapper around `new Function(...args)`.
 * Inspects ALL arguments (both parameter default initializers and body).
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {...string} args
 */
export function safeNewFunction(agent, ...args) {
  checkPrototypeGadgets(agent, "Function");
  const combined = args.map((arg) => String(arg ?? "")).join("\n");
  checkVmCode(agent, combined, "Function");
  return new Function(...args);
}

/**
 * Returns `node:vm` and `Function` guard wrappers bound to a specific {@link RaspAgent}.
 * @param {import("../bridge/native.mjs").RaspAgent} agent
 */
export function createVmGuards(agent) {
  return {
    checkVmCode: (code, apiName, opts) => checkVmCode(agent, code, apiName, opts),
    safeRunInNewContext: (code, ctx, opts) => safeRunInNewContext(code, ctx, opts, agent),
    safeRunInThisContext: (code, opts) => safeRunInThisContext(code, opts, agent),
    safeRunInContext: (code, ctx, opts) => safeRunInContext(code, ctx, opts, agent),
    safeCreateScript: (code, opts) => safeCreateScript(code, opts, agent),
    safeCompileFunction: (code, params, opts) => safeCompileFunction(code, params, opts, agent),
    safeNewFunction: (...args) => safeNewFunction(agent, ...args),
    Script: createGuardedScriptClass(agent, vm.Script),
  };
}
