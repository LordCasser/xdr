/**
 * Zero-code bootstrap entrypoint for `node --import ./src/register.mjs app.mjs`.
 *
 * Wires together:
 * 1. Global {@link RaspAgent} initialized from neutral `XDR_*` environment variables;
 * 2. ESM `module.register("./loader-hooks.mjs", import.meta.url)` hook registration;
 * 3. `node:diagnostics_channel` HTTP server request instrumentation;
 * 4. Reversible CommonJS `Module._load` hook guarding `child_process` & `vm` for CJS apps;
 * 5. Clean shutdown handler on process exit.
 */

import Module, { createRequire, register } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { RaspAgent, setGlobalAgent } from "./bridge/native.mjs";
import { attachHttpDiagnosticsChannel } from "./context/http_middleware.mjs";
import { createGuardedScriptClass, createVmGuards } from "./detectors_vm/vm_code.mjs";
import { createCommandGuards } from "./sinks_common/command.mjs";
import { wrapFsModule, wrapFsPromisesModule } from "./sinks_common/filesystem.mjs";
import { createGuardedHttpRequest, createGuardedNetConnect } from "./sinks_common/ssrf.mjs";

const requireCjs = createRequire(import.meta.url);
const RASP_SRC_DIR = path.dirname(fileURLToPath(import.meta.url)) + path.sep;

/** @type {{
 *   agent: RaspAgent,
 *   esmRegistered: boolean,
 *   diagnosticsHandle: { unsubscribe: () => void } | null,
 *   cjsUninstall: (() => void) | null,
 *   builtinModuleUninstall: (() => void) | null,
 * } | null} */
let activeState = null;

function isDisabledEnv(raw) {
  if (typeof raw !== "string") {
    return false;
  }
  const v = raw.trim().toLowerCase();
  return v === "0" || v === "false" || v === "off" || v === "no";
}

function buildConfigFromEnv(overrides = {}) {
  let base = {};
  if (typeof process.env.XDR_RASP_CONFIG_JSON === "string" && process.env.XDR_RASP_CONFIG_JSON.trim()) {
    base = JSON.parse(process.env.XDR_RASP_CONFIG_JSON);
  }

  const envMap = {
    agent_id: process.env.XDR_AGENT_ID,
    service_name: process.env.XDR_SERVICE_NAME,
    service_version: process.env.XDR_SERVICE_VERSION,
    hostname: process.env.XDR_HOSTNAME,
    upstream_mode: process.env.XDR_UPSTREAM_MODE,
    control_mode: process.env.XDR_CONTROL_MODE,
    control_endpoint: process.env.XDR_CONTROL_ENDPOINT,
    data_sink: process.env.XDR_DATA_SINK,
    otlp_endpoint: process.env.XDR_OTLP_ENDPOINT,
    jsonl_path: process.env.XDR_JSONL_PATH,
    state_dir: process.env.XDR_STATE_DIR,
    static_policy_dsse_path: process.env.XDR_STATIC_POLICY_DSSE_PATH,
    dump_dir: process.env.XDR_RASP_DUMP_DIR,
    trusted_proxies: process.env.XDR_TRUSTED_PROXIES,
  };

  for (const [key, value] of Object.entries(envMap)) {
    if (typeof value === "string" && value.trim().length > 0 && base[key] === undefined) {
      base[key] = value.trim();
    }
  }

  if (typeof process.env.XDR_GROUP === "string" && process.env.XDR_GROUP.length > 0) {
    const existingLabels =
      base.labels && typeof base.labels === "object" && !Array.isArray(base.labels)
        ? base.labels
        : null;
    const hasGroup = existingLabels !== null
      && Object.keys(existingLabels).some((k) => k.toLowerCase() === "group");
    if (!hasGroup && (base.labels === undefined || existingLabels !== null)) {
      base.labels = { ...(existingLabels || {}), group: process.env.XDR_GROUP };
    }
  }

  return {
    runtime_kind: "nodejs",
    runtime_version: process.version,
    ...base,
    ...overrides,
  };
}

function createBuiltinModuleWrapper(agent) {
  const cmdGuards = createCommandGuards(agent);
  const vmGuards = createVmGuards(agent);

  /** @type {WeakMap<object, object>} */
  const wrappedCache = new WeakMap();

  function wrapChildProcessModule(mod) {
    let wrapped = wrappedCache.get(mod);
    if (!wrapped) {
      wrapped = new Proxy(mod, {
        get(target, prop, receiver) {
          if (prop === "exec") return cmdGuards.safeExec;
          if (prop === "execSync") return cmdGuards.safeExecSync;
          if (prop === "spawn") return cmdGuards.safeSpawn;
          if (prop === "spawnSync") return cmdGuards.safeSpawnSync;
          if (prop === "execFile") return cmdGuards.safeExecFile;
          if (prop === "execFileSync") return cmdGuards.safeExecFileSync;
          if (prop === "fork") return cmdGuards.safeFork;
          return Reflect.get(target, prop, receiver);
        },
      });
      wrappedCache.set(mod, wrapped);
    }
    return wrapped;
  }

  function wrapVmModule(mod) {
    let wrapped = wrappedCache.get(mod);
    if (!wrapped) {
      const GuardedScript = typeof mod.Script === "function"
        ? createGuardedScriptClass(agent, mod.Script)
        : vmGuards.Script;
      wrapped = new Proxy(mod, {
        get(target, prop, receiver) {
          if (prop === "runInNewContext") return vmGuards.safeRunInNewContext;
          if (prop === "runInThisContext") return vmGuards.safeRunInThisContext;
          if (prop === "runInContext") return vmGuards.safeRunInContext;
          if (prop === "compileFunction") return vmGuards.safeCompileFunction;
          if (prop === "createScript") return vmGuards.safeCreateScript;
          if (prop === "Script") return GuardedScript;
          return Reflect.get(target, prop, receiver);
        },
      });
      wrappedCache.set(mod, wrapped);
    }
    return wrapped;
  }

  function wrapCjsFsModule(mod) {
    let wrapped = wrappedCache.get(mod);
    if (!wrapped) {
      wrapped = wrapFsModule(mod, agent);
      wrappedCache.set(mod, wrapped);
    }
    return wrapped;
  }

  function wrapCjsFsPromisesModule(mod) {
    let wrapped = wrappedCache.get(mod);
    if (!wrapped) {
      wrapped = wrapFsPromisesModule(mod, agent);
      wrappedCache.set(mod, wrapped);
    }
    return wrapped;
  }

  function wrapCjsHttpModule(mod, isHttps) {
    let wrapped = wrappedCache.get(mod);
    if (!wrapped) {
      const guardedRequest = createGuardedHttpRequest(mod.request.bind(mod), { isHttps, agent });
      const guardedGet = createGuardedHttpRequest(mod.get.bind(mod), { isHttps, agent });
      wrapped = new Proxy(mod, {
        get(target, prop, receiver) {
          if (prop === "request") return guardedRequest;
          if (prop === "get") return guardedGet;
          return Reflect.get(target, prop, receiver);
        },
      });
      wrappedCache.set(mod, wrapped);
    }
    return wrapped;
  }

  function wrapCjsNetModule(mod) {
    let wrapped = wrappedCache.get(mod);
    if (!wrapped) {
      const guardedConnect = createGuardedNetConnect(mod.connect.bind(mod), agent);
      const guardedCreateConnection = createGuardedNetConnect(mod.createConnection.bind(mod), agent);
      wrapped = new Proxy(mod, {
        get(target, prop, receiver) {
          if (prop === "connect") return guardedConnect;
          if (prop === "createConnection") return guardedCreateConnection;
          return Reflect.get(target, prop, receiver);
        },
      });
      wrappedCache.set(mod, wrapped);
    }
    return wrapped;
  }

  return function wrapBuiltin(request, loaded) {
    if (!loaded || (typeof loaded !== "object" && typeof loaded !== "function")) {
      return loaded;
    }
    if (request === "child_process" || request === "node:child_process") {
      return wrapChildProcessModule(loaded);
    }
    if (request === "vm" || request === "node:vm") {
      return wrapVmModule(loaded);
    }
    if (request === "fs" || request === "node:fs") {
      return wrapCjsFsModule(loaded);
    }
    if (request === "fs/promises" || request === "node:fs/promises") {
      return wrapCjsFsPromisesModule(loaded);
    }
    if (request === "http" || request === "node:http") {
      return wrapCjsHttpModule(loaded, false);
    }
    if (request === "https" || request === "node:https") {
      return wrapCjsHttpModule(loaded, true);
    }
    if (request === "net" || request === "node:net") {
      return wrapCjsNetModule(loaded);
    }
    return loaded;
  };
}

function installCjsHook(wrapBuiltin) {
  const CjsModule = requireCjs("node:module");
  if (!CjsModule || typeof CjsModule._load !== "function") {
    return null;
  }

  const originalLoad = CjsModule._load;

  function xdrRaspCjsLoad(request, parent, isMain) {
    const loaded = originalLoad.call(this, request, parent, isMain);
    if (typeof parent?.filename === "string" && parent.filename.startsWith(RASP_SRC_DIR)) {
      return loaded;
    }
    return wrapBuiltin(request, loaded);
  }

  CjsModule._load = xdrRaspCjsLoad;

  return function uninstallCjsHook() {
    if (CjsModule._load === xdrRaspCjsLoad) {
      CjsModule._load = originalLoad;
    }
  };
}

function installGetBuiltinModuleHook(wrapBuiltin) {
  if (typeof process.getBuiltinModule !== "function") {
    return null;
  }

  const hadOwn = Object.prototype.hasOwnProperty.call(process, "getBuiltinModule");
  const origDesc = hadOwn ? Object.getOwnPropertyDescriptor(process, "getBuiltinModule") : null;
  const originalGetBuiltinModule = process.getBuiltinModule;

  function xdrRaspGetBuiltinModule(id) {
    const loaded = originalGetBuiltinModule.call(this, id);
    return wrapBuiltin(id, loaded);
  }

  process.getBuiltinModule = xdrRaspGetBuiltinModule;

  return function uninstallGetBuiltinModuleHook() {
    if (process.getBuiltinModule !== xdrRaspGetBuiltinModule) {
      return;
    }
    if (hadOwn && origDesc) {
      Object.defineProperty(process, "getBuiltinModule", origDesc);
    } else {
      process.getBuiltinModule = originalGetBuiltinModule;
    }
  };
}

/**
 * Programmatically installs the XDR Node.js RASP runtime, ESM loader hooks, HTTP
 * `diagnostics_channel` listener, and optional CJS `Module._load` hook.
 *
 * @param {{
 *   config?: object,
 *   addonPath?: string,
 *   registerEsm?: boolean,
 *   attachDiagnostics?: boolean,
 *   hookCjs?: boolean,
 * }} [options={}]
 */
export function installRaspHooks(options = {}) {
  if (activeState) {
    return activeState;
  }

  const config = buildConfigFromEnv(options.config);
  const agent = new RaspAgent(config, { addonPath: options.addonPath });
  setGlobalAgent(agent);

  let esmRegistered = false;
  if (options.registerEsm !== false && typeof register === "function") {
    try {
      register("./loader-hooks.mjs", import.meta.url);
      esmRegistered = true;
    } catch {
      esmRegistered = false;
    }
  } else if (options.registerEsm !== false && typeof Module.register === "function") {
    try {
      Module.register("./loader-hooks.mjs", import.meta.url);
      esmRegistered = true;
    } catch {
      esmRegistered = false;
    }
  }

  const diagnosticsHandle = options.attachDiagnostics !== false
    ? attachHttpDiagnosticsChannel(agent)
    : null;

  const wrapBuiltin = createBuiltinModuleWrapper(agent);
  const cjsUninstall = options.hookCjs !== false ? installCjsHook(wrapBuiltin) : null;
  const builtinModuleUninstall =
    options.hookCjs !== false ? installGetBuiltinModuleHook(wrapBuiltin) : null;

  activeState = {
    agent,
    esmRegistered,
    diagnosticsHandle,
    cjsUninstall,
    builtinModuleUninstall,
  };

  process.once("beforeExit", () => {
    uninstallRaspHooks();
  });

  return activeState;
}

/**
 * Tears down installed hooks and shuts down the global {@link RaspAgent}.
 */
export function uninstallRaspHooks() {
  if (!activeState) {
    return;
  }
  const state = activeState;
  activeState = null;

  state.diagnosticsHandle?.unsubscribe();
  state.cjsUninstall?.();
  state.builtinModuleUninstall?.();
  state.agent.shutdown();
}

/**
 * Returns the currently active registration state, or `null`.
 */
export function getRegistrationState() {
  return activeState;
}

// Auto-install when loaded via `node --import ./src/register.mjs` unless explicitly disabled.
if (!isDisabledEnv(process.env.XDR_RASP_ENABLED) && !isDisabledEnv(process.env.XDR_RASP_AUTO_INIT)) {
  installRaspHooks();
}
