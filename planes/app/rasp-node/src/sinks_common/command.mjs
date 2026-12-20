/**
 * OS command execution (`node:child_process`) guards protecting against:
 * 1. V8 `Object.prototype` pollution gadget hijacking (`shell`, `NODE_OPTIONS`, `env`, `argv0`,
 *    `execPath`) via the Layer 2 Gadget Sentinel immediately before process creation;
 * 2. Shell command injection (`exec` / `spawn(..., { shell: true })`);
 * 3. Direct `execve(argv[])` argument injection (`git --upload-pack`, `tar --checkpoint-action`,
 *    `find -exec`, `ssh ProxyCommand`, tainted executables, and shell launchers).
 */

import childProcess from "node:child_process";
import { fileURLToPath } from "node:url";
import util from "node:util";

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";
import { checkPrototypeGadgets } from "../detectors_vm/prototype_pollution.mjs";

/**
 * Runs both the `Object.prototype` Gadget Sentinel and the Rust `CommandExec` sink analyzer.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {{
 *   program: string,
 *   args?: string[],
 *   viaShell?: boolean,
 *   scope?: object|null,
 *   autoCleanProto?: boolean,
 *   sinkName?: string,
 * }} opts
 */
export function checkCommand(agent, opts) {
  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    return null;
  }

  const sinkName = opts.sinkName ?? "child_process";
  const scope = opts.scope !== undefined ? opts.scope : getRequestScope();

  // Layer 2 V8 Prototype Pollution Gadget Sentinel before spawning any child process.
  if (!opts.skipGadgetCheck) {
    checkPrototypeGadgets(resolvedAgent, sinkName, {
      autoClean: opts.autoCleanProto !== false,
      scope,
    });
  }

  const args = Array.isArray(opts.args) ? opts.args.map(String) : [];
  const verdict = resolvedAgent.evalCommand({
    program: String(opts.program ?? ""),
    args,
    viaShell: Boolean(opts.viaShell),
    scope,
  });
  return resolvedAgent.enforceVerdict(verdict, sinkName);
}

function stripRaspOptions(options) {
  if (!options || typeof options !== "object") {
    return { cleanOptions: options, agentOverride: null };
  }
  const { raspAgent, ...rest } = options;
  return {
    cleanOptions: raspAgent !== undefined ? rest : options,
    agentOverride: raspAgent ?? null,
  };
}

/**
 * Guarded wrapper around `child_process.exec`.
 *
 * @param {string} command
 * @param {object|Function} [optionsOrCallback]
 * @param {Function} [maybeCallback]
 */
export function safeExec(command, optionsOrCallback, maybeCallback) {
  let options;
  let callback;
  if (typeof optionsOrCallback === "function") {
    callback = optionsOrCallback;
  } else {
    options = optionsOrCallback;
    callback = maybeCallback;
  }
  const { cleanOptions, agentOverride } = stripRaspOptions(options);

  checkCommand(agentOverride, {
    program: command,
    args: [],
    viaShell: true,
    sinkName: "child_process.exec",
  });

  if (cleanOptions !== undefined) {
    return callback
      ? childProcess.exec(command, cleanOptions, callback)
      : childProcess.exec(command, cleanOptions);
  }
  return callback ? childProcess.exec(command, callback) : childProcess.exec(command);
}

safeExec[util.promisify.custom] = function safeExecPromisified(command, options) {
  return safeExecAsync(command, options);
};

/**
 * Promise-returning guarded wrapper around `child_process.exec`.
 *
 * @param {string} command
 * @param {object} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @returns {Promise<{ stdout: string|Buffer, stderr: string|Buffer }>}
 */
export function safeExecAsync(command, options = {}, agent = null) {
  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  try {
    checkCommand(agent ?? agentOverride, {
      program: command,
      args: [],
      viaShell: true,
      sinkName: "child_process.exec",
    });
  } catch (err) {
    return Promise.reject(err);
  }
  return new Promise((resolve, reject) => {
    childProcess.exec(command, cleanOptions, (err, stdout, stderr) => {
      if (err) {
        reject(err);
      } else {
        resolve({ stdout, stderr });
      }
    });
  });
}

/**
 * Guarded wrapper around `child_process.execSync`.
 *
 * @param {string} command
 * @param {object} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeExecSync(command, options, agent = null) {
  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  checkCommand(agent ?? agentOverride, {
    program: command,
    args: [],
    viaShell: true,
    sinkName: "child_process.execSync",
  });
  return childProcess.execSync(command, cleanOptions);
}

/**
 * Guarded wrapper around `child_process.spawn`.
 *
 * @param {string} command
 * @param {string[]|object} [argsOrOptions=[]]
 * @param {object} [maybeOptions]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeSpawn(command, argsOrOptions = [], maybeOptions, agent = null) {
  let args = [];
  let options;
  if (Array.isArray(argsOrOptions)) {
    args = argsOrOptions;
    options = maybeOptions;
  } else if (argsOrOptions && typeof argsOrOptions === "object") {
    options = argsOrOptions;
  }
  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  const viaShell = Boolean(cleanOptions && cleanOptions.shell);

  checkCommand(agent ?? agentOverride, {
    program: command,
    args,
    viaShell,
    sinkName: "child_process.spawn",
  });

  return cleanOptions !== undefined
    ? childProcess.spawn(command, args, cleanOptions)
    : childProcess.spawn(command, args);
}

/**
 * Guarded wrapper around `child_process.spawnSync`.
 *
 * @param {string} command
 * @param {string[]|object} [argsOrOptions=[]]
 * @param {object} [maybeOptions]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeSpawnSync(command, argsOrOptions = [], maybeOptions, agent = null) {
  let args = [];
  let options;
  if (Array.isArray(argsOrOptions)) {
    args = argsOrOptions;
    options = maybeOptions;
  } else if (argsOrOptions && typeof argsOrOptions === "object") {
    options = argsOrOptions;
  }
  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  const viaShell = Boolean(cleanOptions && cleanOptions.shell);

  checkCommand(agent ?? agentOverride, {
    program: command,
    args,
    viaShell,
    sinkName: "child_process.spawnSync",
  });

  return cleanOptions !== undefined
    ? childProcess.spawnSync(command, args, cleanOptions)
    : childProcess.spawnSync(command, args);
}

/**
 * Guarded wrapper around `child_process.execFile`.
 *
 * @param {string} file
 * @param {string[]|object|Function} [argsOrOptionsOrCb]
 * @param {object|Function} [optionsOrCb]
 * @param {Function} [maybeCb]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeExecFile(file, argsOrOptionsOrCb, optionsOrCb, maybeCb, agent = null) {
  let args = [];
  let options;
  let callback;

  if (Array.isArray(argsOrOptionsOrCb)) {
    args = argsOrOptionsOrCb;
    if (typeof optionsOrCb === "function") {
      callback = optionsOrCb;
    } else {
      options = optionsOrCb;
      callback = maybeCb;
    }
  } else if (typeof argsOrOptionsOrCb === "function") {
    callback = argsOrOptionsOrCb;
  } else if (argsOrOptionsOrCb && typeof argsOrOptionsOrCb === "object") {
    options = argsOrOptionsOrCb;
    if (typeof optionsOrCb === "function") {
      callback = optionsOrCb;
    }
  }

  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  const viaShell = Boolean(cleanOptions && cleanOptions.shell);

  checkCommand(agent ?? agentOverride, {
    program: file,
    args,
    viaShell,
    sinkName: "child_process.execFile",
  });

  if (cleanOptions !== undefined) {
    return callback
      ? childProcess.execFile(file, args, cleanOptions, callback)
      : childProcess.execFile(file, args, cleanOptions);
  }
  return callback ? childProcess.execFile(file, args, callback) : childProcess.execFile(file, args);
}

/**
 * Guarded wrapper around `child_process.execFileSync`.
 *
 * @param {string} file
 * @param {string[]|object} [argsOrOptions=[]]
 * @param {object} [maybeOptions]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeExecFileSync(file, argsOrOptions = [], maybeOptions, agent = null) {
  let args = [];
  let options;
  if (Array.isArray(argsOrOptions)) {
    args = argsOrOptions;
    options = maybeOptions;
  } else if (argsOrOptions && typeof argsOrOptions === "object") {
    options = argsOrOptions;
  }
  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  const viaShell = Boolean(cleanOptions && cleanOptions.shell);

  checkCommand(agent ?? agentOverride, {
    program: file,
    args,
    viaShell,
    sinkName: "child_process.execFileSync",
  });

  return cleanOptions !== undefined
    ? childProcess.execFileSync(file, args, cleanOptions)
    : childProcess.execFileSync(file, args);
}

/**
 * Guarded wrapper around `child_process.fork`.
 * Enforces the Layer 2 `Object.prototype` Gadget Sentinel (`execPath`, `execArgv`, `env`,
 * `NODE_OPTIONS`) and checks both `execPath`/`execArgv` and `modulePath` for command/arg injection.
 *
 * @param {string|URL} modulePath
 * @param {string[]|object} [argsOrOptions=[]]
 * @param {object} [maybeOptions]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeFork(modulePath, argsOrOptions = [], maybeOptions, agent = null) {
  let args = [];
  let options;
  if (Array.isArray(argsOrOptions)) {
    args = argsOrOptions;
    options = maybeOptions;
  } else if (argsOrOptions && typeof argsOrOptions === "object") {
    options = argsOrOptions;
  }

  const { cleanOptions, agentOverride } = stripRaspOptions(options);
  const resolvedAgentOverride = agent ?? agentOverride;
  const modulePathStr = modulePath instanceof URL
    ? (modulePath.protocol === "file:" ? fileURLToPath(modulePath) : modulePath.href)
    : String(modulePath ?? "");
  const execPath =
    typeof cleanOptions?.execPath === "string" && cleanOptions.execPath.length > 0
      ? cleanOptions.execPath
      : process.execPath;
  const execArgv = Array.isArray(cleanOptions?.execArgv)
    ? cleanOptions.execArgv.map(String)
    : [];

  checkCommand(resolvedAgentOverride, {
    program: execPath,
    args: [...execArgv, modulePathStr, ...args],
    viaShell: false,
    sinkName: "child_process.fork",
  });

  if (modulePathStr.length > 0 && modulePathStr !== execPath) {
    checkCommand(resolvedAgentOverride, {
      program: modulePathStr,
      args,
      viaShell: false,
      sinkName: "child_process.fork",
      skipGadgetCheck: true,
    });
  }

  return cleanOptions !== undefined
    ? childProcess.fork(modulePath, args, cleanOptions)
    : childProcess.fork(modulePath, args);
}

/**
 * Returns `child_process` guard wrappers bound to a specific {@link RaspAgent}.
 * @param {import("../bridge/native.mjs").RaspAgent} agent
 */
export function createCommandGuards(agent) {
  const boundExec = (cmd, optsOrCb, cb) => {
    if (typeof optsOrCb === "function") {
      return safeExec(cmd, { raspAgent: agent }, optsOrCb);
    }
    return safeExec(cmd, { ...(optsOrCb ?? {}), raspAgent: agent }, cb);
  };
  boundExec[util.promisify.custom] = (cmd, opts) => safeExecAsync(cmd, opts, agent);

  return {
    checkCommand: (opts) => checkCommand(agent, opts),
    safeExec: boundExec,
    safeExecAsync: (cmd, opts) => safeExecAsync(cmd, opts, agent),
    safeExecSync: (cmd, opts) => safeExecSync(cmd, opts, agent),
    safeSpawn: (cmd, args, opts) => safeSpawn(cmd, args, opts, agent),
    safeSpawnSync: (cmd, args, opts) => safeSpawnSync(cmd, args, opts, agent),
    safeExecFile: (file, args, opts, cb) => safeExecFile(file, args, opts, cb, agent),
    safeExecFileSync: (file, args, opts) => safeExecFileSync(file, args, opts, agent),
    safeFork: (modulePath, argsOrOpts, maybeOpts) => safeFork(modulePath, argsOrOpts, maybeOpts, agent),
  };
}
