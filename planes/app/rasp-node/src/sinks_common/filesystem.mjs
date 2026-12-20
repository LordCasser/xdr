/**
 * Filesystem access (`node:fs` / `node:fs/promises`) and archive extraction (Zip-Slip / Tar-Slip)
 * guards backed by the Rust bounded 2-layer URL-decoding path traversal analyzer.
 */

import fs from "node:fs";
import fsp from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";

function coercePathString(filePath) {
  if (typeof filePath === "string") {
    return filePath;
  }
  if (Buffer.isBuffer(filePath)) {
    return filePath.toString("utf8");
  }
  if (filePath instanceof URL) {
    return filePath.protocol === "file:" ? fileURLToPath(filePath) : filePath.href;
  }
  return String(filePath ?? "");
}

/**
 * Evaluates a filesystem read/write or archive extraction target and enforces the engine verdict.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {{
 *   filePath: string|Buffer|URL,
 *   write?: boolean,
 *   archiveRoot?: string|null,
 *   scope?: object|null,
 * }} opts
 */
export function checkFileAccess(agent, opts) {
  // Numeric file descriptors (e.g. fs.readFileSync(0)) carry no path string to validate.
  if (typeof opts.filePath === "number") {
    return null;
  }
  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    return null;
  }
  const pathStr = coercePathString(opts.filePath);
  const scope = opts.scope !== undefined ? opts.scope : getRequestScope();

  const verdict = resolvedAgent.evalFileAccess({
    path: pathStr,
    write: Boolean(opts.write),
    archiveRoot: opts.archiveRoot ?? null,
    scope,
  });
  return resolvedAgent.enforceVerdict(verdict, opts.archiveRoot ? "archive_extract" : "filesystem");
}

/**
 * Validates an archive entry path against an extraction root directory to block Zip-Slip / Tar-Slip.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {string} entryPath
 * @param {string} archiveRoot
 * @param {{ scope?: object|null }} [options={}]
 */
export function checkArchiveEntry(agent, entryPath, archiveRoot, options = {}) {
  return checkFileAccess(agent, {
    filePath: entryPath,
    write: true,
    archiveRoot,
    scope: options.scope,
  });
}

/**
 * Guarded async wrapper around `fs/promises.readFile`.
 *
 * @param {string|Buffer|URL} filePath
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export async function safeReadFile(filePath, options, agent = null) {
  checkFileAccess(agent, { filePath, write: false });
  return fsp.readFile(filePath, options);
}

/**
 * Guarded synchronous wrapper around `fs.readFileSync`.
 *
 * @param {string|Buffer|URL} filePath
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeReadFileSync(filePath, options, agent = null) {
  checkFileAccess(agent, { filePath, write: false });
  return fs.readFileSync(filePath, options);
}

/**
 * Guarded async wrapper around `fs/promises.writeFile`.
 *
 * @param {string|Buffer|URL} filePath
 * @param {string|Buffer|Uint8Array} data
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export async function safeWriteFile(filePath, data, options, agent = null) {
  checkFileAccess(agent, { filePath, write: true });
  return fsp.writeFile(filePath, data, options);
}

/**
 * Guarded synchronous wrapper around `fs.writeFileSync`.
 *
 * @param {string|Buffer|URL} filePath
 * @param {string|Buffer|Uint8Array} data
 * @param {object|string} [options]
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 */
export function safeWriteFileSync(filePath, data, options, agent = null) {
  checkFileAccess(agent, { filePath, write: true });
  return fs.writeFileSync(filePath, data, options);
}

function isWriteOpenFlags(flags) {
  if (typeof flags === "string") {
    return /[wax+]/.test(flags);
  }
  if (typeof flags === "number") {
    const c = fs.constants;
    return Boolean(
      (flags & c.O_WRONLY) ||
      (flags & c.O_RDWR) ||
      (flags & c.O_CREAT) ||
      (flags & c.O_APPEND) ||
      (flags & c.O_TRUNC),
    );
  }
  return false;
}

function resolveAgentInput(agentOrGetter) {
  return typeof agentOrGetter === "function" ? agentOrGetter() : agentOrGetter;
}

/**
 * Creates a guarded `node:fs/promises` proxy enforcing path-traversal checks before async
 * filesystem operations.
 *
 * @param {typeof fsp} fspMod
 * @param {import("../bridge/native.mjs").RaspAgent|(() => import("../bridge/native.mjs").RaspAgent|null)|null} [agentOrGetter=null]
 */
export function wrapFsPromisesModule(fspMod, agentOrGetter = null) {
  const overrides = {
    async readFile(filePath, ...rest) {
      checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write: false });
      return fspMod.readFile(filePath, ...rest);
    },
    async writeFile(filePath, ...rest) {
      checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write: true });
      return fspMod.writeFile(filePath, ...rest);
    },
    async appendFile(filePath, ...rest) {
      checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write: true });
      return fspMod.appendFile(filePath, ...rest);
    },
    async open(filePath, flags, ...rest) {
      checkFileAccess(resolveAgentInput(agentOrGetter), {
        filePath,
        write: isWriteOpenFlags(flags),
      });
      return fspMod.open(filePath, flags, ...rest);
    },
    async unlink(filePath, ...rest) {
      checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write: true });
      return fspMod.unlink(filePath, ...rest);
    },
    async rm(filePath, ...rest) {
      checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write: true });
      return fspMod.rm(filePath, ...rest);
    },
  };

  return new Proxy(fspMod, {
    get(target, prop, receiver) {
      if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(overrides, prop)) {
        return overrides[prop];
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}

/**
 * Creates a guarded `node:fs` proxy enforcing path-traversal checks across sync, callback,
 * stream, and `.promises` filesystem APIs.
 *
 * @param {typeof fs} fsMod
 * @param {import("../bridge/native.mjs").RaspAgent|(() => import("../bridge/native.mjs").RaspAgent|null)|null} [agentOrGetter=null]
 */
export function wrapFsModule(fsMod, agentOrGetter = null) {
  const guardedPromises = fsMod.promises
    ? wrapFsPromisesModule(fsMod.promises, agentOrGetter)
    : undefined;

  function makeGuardedCallback(methodName, writeFn) {
    return function guardedFsCallback(filePath, ...rest) {
      const write = typeof writeFn === "function" ? writeFn(rest) : Boolean(writeFn);
      try {
        checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write });
      } catch (err) {
        const maybeCb = rest.length > 0 ? rest[rest.length - 1] : null;
        if (typeof maybeCb === "function") {
          process.nextTick(() => maybeCb(err));
          return undefined;
        }
        throw err;
      }
      return fsMod[methodName](filePath, ...rest);
    };
  }

  function makeGuardedSync(methodName, writeFn) {
    return function guardedFsSync(filePath, ...rest) {
      const write = typeof writeFn === "function" ? writeFn(rest) : Boolean(writeFn);
      checkFileAccess(resolveAgentInput(agentOrGetter), { filePath, write });
      return fsMod[methodName](filePath, ...rest);
    };
  }

  const overrides = {
    readFile: makeGuardedCallback("readFile", false),
    readFileSync: makeGuardedSync("readFileSync", false),
    writeFile: makeGuardedCallback("writeFile", true),
    writeFileSync: makeGuardedSync("writeFileSync", true),
    appendFile: makeGuardedCallback("appendFile", true),
    appendFileSync: makeGuardedSync("appendFileSync", true),
    open: makeGuardedCallback("open", (rest) => isWriteOpenFlags(rest[0])),
    openSync: makeGuardedSync("openSync", (rest) => isWriteOpenFlags(rest[0])),
    unlink: makeGuardedCallback("unlink", true),
    unlinkSync: makeGuardedSync("unlinkSync", true),
    rm: makeGuardedCallback("rm", true),
    rmSync: makeGuardedSync("rmSync", true),
    createReadStream: makeGuardedSync("createReadStream", false),
    createWriteStream: makeGuardedSync("createWriteStream", true),
  };

  return new Proxy(fsMod, {
    get(target, prop, receiver) {
      if (prop === "promises" && guardedPromises) {
        return guardedPromises;
      }
      if (typeof prop === "string" && Object.prototype.hasOwnProperty.call(overrides, prop)) {
        return overrides[prop];
      }
      return Reflect.get(target, prop, receiver);
    },
  });
}

/**
 * Returns filesystem & Zip-Slip guard wrappers bound to a specific {@link RaspAgent}.
 * @param {import("../bridge/native.mjs").RaspAgent} agent
 */
export function createFilesystemGuards(agent) {
  return {
    checkFileAccess: (opts) => checkFileAccess(agent, opts),
    checkArchiveEntry: (entryPath, archiveRoot, opts) =>
      checkArchiveEntry(agent, entryPath, archiveRoot, opts),
    safeReadFile: (filePath, opts) => safeReadFile(filePath, opts, agent),
    safeReadFileSync: (filePath, opts) => safeReadFileSync(filePath, opts, agent),
    safeWriteFile: (filePath, data, opts) => safeWriteFile(filePath, data, opts, agent),
    safeWriteFileSync: (filePath, data, opts) => safeWriteFileSync(filePath, data, opts, agent),
  };
}
