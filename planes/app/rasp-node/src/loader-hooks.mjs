/**
 * Node.js 18.19+ / 20+ / 22+ ESM customization hook registered via
 * `module.register("./loader-hooks.mjs", import.meta.url)`.
 *
 * Implements real ESM `resolve()` + `load()` virtual module wrapping for security-sensitive
 * built-ins (`node:child_process`, `node:vm`, `node:fs`, `node:fs/promises`, `node:http`,
 * `node:https`, `node:net`) using a clean `?xdr_orig=1` bypass query to import the real built-in
 * and re-export guarded wrappers backed by the live agent on `globalThis[Symbol.for("xdr.rasp.agent")]`.
 */

const ORIG_QUERY_SUFFIX = "?xdr_orig=1";
const VIRTUAL_URL_PREFIX = "xdr-rasp:";

const RASP_SRC_DIR_URL = new URL("./", import.meta.url).href;
const COMMAND_MODULE_URL = new URL("./sinks_common/command.mjs", import.meta.url).href;
const VM_MODULE_URL = new URL("./detectors_vm/vm_code.mjs", import.meta.url).href;
const FS_MODULE_URL = new URL("./sinks_common/filesystem.mjs", import.meta.url).href;
const SSRF_MODULE_URL = new URL("./sinks_common/ssrf.mjs", import.meta.url).href;

/** Map from user import specifier to canonical built-in module key. */
const WRAPPED_BUILTINS = new Map([
  ["child_process", "child_process"],
  ["node:child_process", "child_process"],
  ["vm", "vm"],
  ["node:vm", "vm"],
  ["fs", "fs"],
  ["node:fs", "fs"],
  ["fs/promises", "fs/promises"],
  ["node:fs/promises", "fs/promises"],
  ["http", "http"],
  ["node:http", "http"],
  ["https", "https"],
  ["node:https", "https"],
  ["net", "net"],
  ["node:net", "net"],
]);

const DEFAULT_MONITORED_SPECIFIERS = new Set([
  ...WRAPPED_BUILTINS.keys(),
  "dns",
  "node:dns",
  "pg",
  "mysql",
  "mysql2",
  "mysql2/promise",
]);

/** @type {Set<string>} */
let monitoredSpecifiers = DEFAULT_MONITORED_SPECIFIERS;
/** @type {import("node:worker_threads").MessagePort | null} */
let telemetryPort = null;

function notifyTelemetry(specifier, url, parentURL) {
  if (!telemetryPort || !monitoredSpecifiers.has(specifier)) {
    return;
  }
  try {
    telemetryPort.postMessage({
      type: "xdr.rasp.esm.resolve",
      specifier,
      url,
      parentURL: parentURL ?? null,
    });
  } catch {
    // Never disturb application module resolution if the notification channel is closed.
  }
}

function generateWrappedBuiltinSource(canonical) {
  switch (canonical) {
    case "child_process":
      return `
export * from "node:child_process${ORIG_QUERY_SUFFIX}";
import origDefault from "node:child_process${ORIG_QUERY_SUFFIX}";
import util from "node:util";
import {
  safeExec as _safeExec,
  safeExecAsync as _safeExecAsync,
  safeExecFile as _safeExecFile,
  safeExecFileSync as _safeExecFileSync,
  safeExecSync as _safeExecSync,
  safeFork as _safeFork,
  safeSpawn as _safeSpawn,
  safeSpawnSync as _safeSpawnSync,
} from ${JSON.stringify(COMMAND_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const getAgent = () => globalThis[AGENT_SYM] ?? null;

export function exec(command, optionsOrCallback, maybeCallback) {
  const agent = getAgent();
  if (!agent) {
    return origDefault.exec.apply(origDefault, arguments);
  }
  if (typeof optionsOrCallback === "function") {
    return _safeExec(command, { raspAgent: agent }, optionsOrCallback);
  }
  return _safeExec(command, { ...(optionsOrCallback ?? {}), raspAgent: agent }, maybeCallback);
}
exec[util.promisify.custom] = function execPromisified(command, options) {
  const agent = getAgent();
  return agent
    ? _safeExecAsync(command, options, agent)
    : util.promisify(origDefault.exec)(command, options);
};

export function execSync(command, options) {
  const agent = getAgent();
  return agent
    ? _safeExecSync(command, options, agent)
    : origDefault.execSync.apply(origDefault, arguments);
}

export function spawn(command, argsOrOptions, maybeOptions) {
  const agent = getAgent();
  return agent
    ? _safeSpawn(command, argsOrOptions, maybeOptions, agent)
    : origDefault.spawn.apply(origDefault, arguments);
}

export function spawnSync(command, argsOrOptions, maybeOptions) {
  const agent = getAgent();
  return agent
    ? _safeSpawnSync(command, argsOrOptions, maybeOptions, agent)
    : origDefault.spawnSync.apply(origDefault, arguments);
}

export function execFile(file, argsOrOptionsOrCb, optionsOrCb, maybeCb) {
  const agent = getAgent();
  return agent
    ? _safeExecFile(file, argsOrOptionsOrCb, optionsOrCb, maybeCb, agent)
    : origDefault.execFile.apply(origDefault, arguments);
}

export function execFileSync(file, argsOrOptions, maybeOptions) {
  const agent = getAgent();
  return agent
    ? _safeExecFileSync(file, argsOrOptions, maybeOptions, agent)
    : origDefault.execFileSync.apply(origDefault, arguments);
}

export function fork(modulePath, argsOrOptions, maybeOptions) {
  const agent = getAgent();
  return agent
    ? _safeFork(modulePath, argsOrOptions, maybeOptions, agent)
    : origDefault.fork.apply(origDefault, arguments);
}

const _overrides = { exec, execSync, spawn, spawnSync, execFile, execFileSync, fork };
export default new Proxy(origDefault, {
  get(target, prop, receiver) {
    if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(_overrides, prop)) {
      return _overrides[prop];
    }
    return Reflect.get(target, prop, receiver);
  },
});
`;

    case "vm":
      return `
export * from "node:vm${ORIG_QUERY_SUFFIX}";
import origDefault, { Script as _OrigScript } from "node:vm${ORIG_QUERY_SUFFIX}";
import {
  createGuardedScriptClass as _createGuardedScriptClass,
  safeCompileFunction as _safeCompileFunction,
  safeCreateScript as _safeCreateScript,
  safeRunInContext as _safeRunInContext,
  safeRunInNewContext as _safeRunInNewContext,
  safeRunInThisContext as _safeRunInThisContext,
} from ${JSON.stringify(VM_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const getAgent = () => globalThis[AGENT_SYM] ?? null;

export const Script = _createGuardedScriptClass(getAgent, _OrigScript);

export function runInNewContext(code, contextObject, options) {
  const agent = getAgent();
  return agent
    ? _safeRunInNewContext(code, contextObject, options, agent)
    : origDefault.runInNewContext.apply(origDefault, arguments);
}

export function runInThisContext(code, options) {
  const agent = getAgent();
  return agent
    ? _safeRunInThisContext(code, options, agent)
    : origDefault.runInThisContext.apply(origDefault, arguments);
}

export function runInContext(code, contextifiedObject, options) {
  const agent = getAgent();
  return agent
    ? _safeRunInContext(code, contextifiedObject, options, agent)
    : origDefault.runInContext.apply(origDefault, arguments);
}

export function compileFunction(code, params, options) {
  const agent = getAgent();
  return agent
    ? _safeCompileFunction(code, params, options, agent)
    : origDefault.compileFunction.apply(origDefault, arguments);
}

export function createScript(code, options) {
  const agent = getAgent();
  return agent
    ? _safeCreateScript(code, options, agent)
    : origDefault.createScript.apply(origDefault, arguments);
}

const _overrides = {
  Script,
  runInNewContext,
  runInThisContext,
  runInContext,
  compileFunction,
  createScript,
};
export default new Proxy(origDefault, {
  get(target, prop, receiver) {
    if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(_overrides, prop)) {
      return _overrides[prop];
    }
    return Reflect.get(target, prop, receiver);
  },
});
`;

    case "fs":
      return `
export * from "node:fs${ORIG_QUERY_SUFFIX}";
import origDefault from "node:fs${ORIG_QUERY_SUFFIX}";
import { wrapFsModule as _wrapFsModule } from ${JSON.stringify(FS_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const _wrapped = _wrapFsModule(origDefault, () => globalThis[AGENT_SYM] ?? null);

export const readFile = _wrapped.readFile;
export const readFileSync = _wrapped.readFileSync;
export const writeFile = _wrapped.writeFile;
export const writeFileSync = _wrapped.writeFileSync;
export const appendFile = _wrapped.appendFile;
export const appendFileSync = _wrapped.appendFileSync;
export const open = _wrapped.open;
export const openSync = _wrapped.openSync;
export const unlink = _wrapped.unlink;
export const unlinkSync = _wrapped.unlinkSync;
export const rm = _wrapped.rm;
export const rmSync = _wrapped.rmSync;
export const createReadStream = _wrapped.createReadStream;
export const createWriteStream = _wrapped.createWriteStream;
export const promises = _wrapped.promises;
export default _wrapped;
`;

    case "fs/promises":
      return `
export * from "node:fs/promises${ORIG_QUERY_SUFFIX}";
import origDefault from "node:fs/promises${ORIG_QUERY_SUFFIX}";
import { wrapFsPromisesModule as _wrapFsPromisesModule } from ${JSON.stringify(FS_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const _wrapped = _wrapFsPromisesModule(origDefault, () => globalThis[AGENT_SYM] ?? null);

export const readFile = _wrapped.readFile;
export const writeFile = _wrapped.writeFile;
export const appendFile = _wrapped.appendFile;
export const open = _wrapped.open;
export const unlink = _wrapped.unlink;
export const rm = _wrapped.rm;
export default _wrapped;
`;

    case "http":
      return `
export * from "node:http${ORIG_QUERY_SUFFIX}";
import origDefault from "node:http${ORIG_QUERY_SUFFIX}";
import { createGuardedHttpRequest as _createGuardedHttpRequest } from ${JSON.stringify(SSRF_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const getAgent = () => globalThis[AGENT_SYM] ?? null;

export const request = _createGuardedHttpRequest(origDefault.request.bind(origDefault), {
  isHttps: false,
  agent: getAgent,
});
export const get = _createGuardedHttpRequest(origDefault.get.bind(origDefault), {
  isHttps: false,
  agent: getAgent,
});

const _overrides = { request, get };
export default new Proxy(origDefault, {
  get(target, prop, receiver) {
    if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(_overrides, prop)) {
      return _overrides[prop];
    }
    return Reflect.get(target, prop, receiver);
  },
});
`;

    case "https":
      return `
export * from "node:https${ORIG_QUERY_SUFFIX}";
import origDefault from "node:https${ORIG_QUERY_SUFFIX}";
import { createGuardedHttpRequest as _createGuardedHttpRequest } from ${JSON.stringify(SSRF_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const getAgent = () => globalThis[AGENT_SYM] ?? null;

export const request = _createGuardedHttpRequest(origDefault.request.bind(origDefault), {
  isHttps: true,
  agent: getAgent,
});
export const get = _createGuardedHttpRequest(origDefault.get.bind(origDefault), {
  isHttps: true,
  agent: getAgent,
});

const _overrides = { request, get };
export default new Proxy(origDefault, {
  get(target, prop, receiver) {
    if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(_overrides, prop)) {
      return _overrides[prop];
    }
    return Reflect.get(target, prop, receiver);
  },
});
`;

    case "net":
      return `
export * from "node:net${ORIG_QUERY_SUFFIX}";
import origDefault from "node:net${ORIG_QUERY_SUFFIX}";
import { createGuardedNetConnect as _createGuardedNetConnect } from ${JSON.stringify(SSRF_MODULE_URL)};

const AGENT_SYM = Symbol.for("xdr.rasp.agent");
const getAgent = () => globalThis[AGENT_SYM] ?? null;

export const connect = _createGuardedNetConnect(origDefault.connect.bind(origDefault), getAgent);
export const createConnection = _createGuardedNetConnect(
  origDefault.createConnection.bind(origDefault),
  getAgent,
);

const _overrides = { connect, createConnection };
export default new Proxy(origDefault, {
  get(target, prop, receiver) {
    if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(_overrides, prop)) {
      return _overrides[prop];
    }
    return Reflect.get(target, prop, receiver);
  },
});
`;

    default:
      return null;
  }
}

/**
 * Receives optional hook configuration from `module.register(..., { data, transferList })`.
 * @param {{ monitoredSpecifiers?: string[], port?: import("node:worker_threads").MessagePort }} [data]
 */
export async function initialize(data) {
  if (Array.isArray(data?.monitoredSpecifiers) && data.monitoredSpecifiers.length > 0) {
    monitoredSpecifiers = new Set(data.monitoredSpecifiers);
  }
  if (data?.port && typeof data.port.postMessage === "function") {
    telemetryPort = data.port;
  }
}

/**
 * ESM `resolve` hook: allows `?xdr_orig=1` bypass imports ONLY when the importer is a trusted
 * `xdr-rasp:` virtual wrapper module, redirects external application imports of security-sensitive
 * built-ins (including external `?xdr_orig=1` bypass attempts) to `xdr-rasp:<builtin>` virtual
 * wrapper modules, and skips internal `@xdr/rasp-node/src/` imports to avoid recursion.
 *
 * @param {string} specifier
 * @param {object} context
 * @param {(specifier: string, context: object) => Promise<object>} nextResolve
 */
export async function resolve(specifier, context, nextResolve) {
  const parentURL = typeof context?.parentURL === "string" ? context.parentURL : "";
  const isVirtualRaspParent = parentURL.startsWith(VIRTUAL_URL_PREFIX);
  const isInternalRaspImporter =
    parentURL.startsWith(RASP_SRC_DIR_URL) || isVirtualRaspParent;

  let effectiveSpecifier = specifier;
  if (typeof specifier === "string" && specifier.endsWith(ORIG_QUERY_SUFFIX)) {
    const clean = specifier.slice(0, -ORIG_QUERY_SUFFIX.length);
    if (isVirtualRaspParent) {
      const resolved = await nextResolve(clean, context);
      return { ...resolved, shortCircuit: true };
    }
    // User code attempted `?xdr_orig=1` bypass: strip the query suffix and route through
    // normal guarded virtual-module resolution instead of bypassing RASP hooks.
    effectiveSpecifier = clean;
  }

  const canonical = WRAPPED_BUILTINS.get(effectiveSpecifier);
  if (canonical && !isInternalRaspImporter) {
    const virtualUrl = `${VIRTUAL_URL_PREFIX}${canonical}`;
    notifyTelemetry(effectiveSpecifier, virtualUrl, parentURL);
    return {
      url: virtualUrl,
      shortCircuit: true,
    };
  }

  const resolved = await nextResolve(effectiveSpecifier, context);
  notifyTelemetry(effectiveSpecifier, resolved.url, parentURL);
  return resolved;
}

/**
 * ESM `load` hook: synthesizes guarded ESM virtual modules for `xdr-rasp:<builtin>` URLs
 * while passing real built-ins directly to `nextLoad`.
 *
 * @param {string} url
 * @param {object} context
 * @param {(url: string, context: object) => Promise<object>} nextLoad
 */
export async function load(url, context, nextLoad) {
  if (typeof url === "string" && url.startsWith(VIRTUAL_URL_PREFIX)) {
    const canonical = url.slice(VIRTUAL_URL_PREFIX.length);
    const source = generateWrappedBuiltinSource(canonical);
    if (source !== null) {
      return {
        format: "module",
        shortCircuit: true,
        source,
      };
    }
  }

  return nextLoad(url, context);
}
