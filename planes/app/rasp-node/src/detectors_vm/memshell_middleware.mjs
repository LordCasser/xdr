/**
 * Express / Koa / Fastify dynamic middleware & route stack memory-shell guard.
 *
 * Allows normal route/middleware registration (`app.use()`, `app.get()`, `router.use()`,
 * `fastify.addHook()`, etc.) during application startup, while blocking dynamic middleware
 * injection attempted mid-request (or after an explicit post-startup lock) as
 * `"nodejs.memshell.dynamic_middleware"`.
 */

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";

export const DETECTOR_ID_MEMSHELL_MIDDLEWARE = "nodejs.memshell.dynamic_middleware";

const DEFAULT_REGISTRATION_METHODS = [
  "use",
  "all",
  "get",
  "post",
  "put",
  "patch",
  "delete",
  "head",
  "options",
  "route",
  "addHook",
  "register",
];

const ARRAY_MUTATION_METHODS = ["push", "unshift", "splice"];
const ARRAY_INDEX_RE = /^(?:0|[1-9]\d*)$/;
const STACK_PROXY_TARGET_SYM = Symbol.for("xdr.rasp.middlewareStackTarget");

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

function summarizeRegistrationArgs(args) {
  const parts = [];
  let fnSource = "";

  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (typeof arg === "string" || arg instanceof RegExp) {
      parts.push(String(arg));
    } else if (typeof arg === "function") {
      const label = arg.name ? `fn:${arg.name}` : "fn:<anonymous>";
      parts.push(label);
      if (!fnSource) {
        try {
          fnSource = Function.prototype.toString.call(arg);
        } catch {
          fnSource = label;
        }
      }
    } else if (arg && typeof arg === "object" && typeof arg.handle === "function") {
      parts.push(arg.name || "Layer");
      if (!fnSource) {
        try {
          fnSource = Function.prototype.toString.call(arg.handle);
        } catch {
          fnSource = "Layer";
        }
      }
    }
  }

  return {
    label: parts.join(", ") || "<unknown>",
    fnSource,
  };
}

/**
 * Installs mid-request (and optional post-startup lock) protection on an Express, Koa, or
 * Fastify application/router instance to prevent dynamic memory-shell middleware injection.
 *
 * @param {object} appOrRouter
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{
 *   methods?: string[],
 *   locked?: boolean,
 *   protectInternalStack?: boolean,
 * }} [options={}]
 * @returns {{
 *   lock: () => void,
 *   unlock: () => void,
 *   isLocked: () => boolean,
 *   uninstall: () => void,
 * }}
 */
export function protectMiddlewareStack(appOrRouter, agent = null, options = {}) {
  if (!appOrRouter || (typeof appOrRouter !== "object" && typeof appOrRouter !== "function")) {
    throw new TypeError("protectMiddlewareStack requires an app or router object");
  }

  const methods = options.methods ?? DEFAULT_REGISTRATION_METHODS;
  let locked = Boolean(options.locked);
  /** @type {Array<() => void>} */
  const restorers = [];

  function evaluateDynamicRegistration(methodName, args) {
    const scope = getRequestScope();
    const midRequest = Boolean(scope && scope.active);
    if (!midRequest && !locked) {
      return;
    }

    const resolvedAgent = resolveAgent(agent);
    if (!resolvedAgent) {
      return;
    }

    const { label, fnSource } = summarizeRegistrationArgs(args);
    const dumpId = fnSource
      ? (resolvedAgent.stageClassDump(`nodejs:memshell:${methodName}`, Buffer.from(fnSource, "utf8")) ?? "")
      : "";

    const reason = midRequest
      ? "during active HTTP request"
      : "after router middleware stack was locked";

    const verdict = resolvedAgent.reportVmDetection({
      runtime: "nodejs",
      detectorId: DETECTOR_ID_MEMSHELL_MIDDLEWARE,
      category: "memshell",
      highConfidence: true,
      summary: `dynamic middleware/route injection via ${methodName}() blocked ${reason}`,
      evidence: `${methodName}(${label})`,
      stackFrames: captureStackFrames(),
      dumpId,
      scope,
    });

    resolvedAgent.enforceVerdict(verdict, `memshell:${methodName}`);
  }

  for (const methodName of methods) {
    const original = appOrRouter[methodName];
    if (typeof original !== "function") {
      continue;
    }
    const hadOwn = Object.prototype.hasOwnProperty.call(appOrRouter, methodName);
    const originalDesc = hadOwn ? Object.getOwnPropertyDescriptor(appOrRouter, methodName) : null;

    appOrRouter[methodName] = function guardedMiddlewareRegistration(...args) {
      // Express `app.get("env")` / `app.get("trust proxy")` is a 1-arg settings lookup, not a route.
      const isExpressSettingGetter =
        methodName === "get" && args.length === 1 && typeof args[0] === "string";

      if (!isExpressSettingGetter) {
        evaluateDynamicRegistration(methodName, args);
      }
      return original.apply(this, args);
    };

    restorers.push(() => {
      if (hadOwn && originalDesc) {
        Object.defineProperty(appOrRouter, methodName, originalDesc);
      } else {
        delete appOrRouter[methodName];
      }
    });
  }

  if (options.protectInternalStack !== false) {
    /** @type {WeakSet<object>} */
    const protectedHolders = new WeakSet();
    /** @type {WeakMap<object, object>} */
    const arrayToProxy = new WeakMap();

    function wrapStackArrayWithProxy(rawArray, label) {
      if (!Array.isArray(rawArray)) {
        return rawArray;
      }
      // Unwrap if already a proxy created by this guard.
      const underlying = rawArray[STACK_PROXY_TARGET_SYM] ?? rawArray;
      const existing = arrayToProxy.get(underlying);
      if (existing) {
        return existing;
      }

      let insideApprovedMutator = false;
      const proxy = new Proxy(underlying, {
        get(target, prop, receiver) {
          if (prop === STACK_PROXY_TARGET_SYM) {
            return target;
          }
          if (
            typeof prop === "string" &&
            ARRAY_MUTATION_METHODS.includes(prop) &&
            typeof target[prop] === "function"
          ) {
            return function guardedStackMutation(...args) {
              evaluateDynamicRegistration(`${label}.${prop}`, args);
              insideApprovedMutator = true;
              try {
                return Reflect.apply(target[prop], target, args);
              } finally {
                insideApprovedMutator = false;
              }
            };
          }
          return Reflect.get(target, prop, receiver);
        },
        set(target, prop, value, receiver) {
          // Intercepts BOTH direct index assignment (`stack[stack.length] = layer`) AND
          // `Array.prototype.push/unshift/splice.call(stack, ...)` per ECMA-262 array setters.
          if (!insideApprovedMutator && typeof prop === "string" && ARRAY_INDEX_RE.test(prop)) {
            evaluateDynamicRegistration(`${label}[${prop}]`, [value]);
          }
          return Reflect.set(target, prop, value, receiver);
        },
        defineProperty(target, prop, descriptor) {
          if (!insideApprovedMutator && typeof prop === "string" && ARRAY_INDEX_RE.test(prop)) {
            const val = descriptor && "value" in descriptor ? descriptor.value : undefined;
            evaluateDynamicRegistration(`${label}[${prop}]`, [val]);
          }
          return Reflect.defineProperty(target, prop, descriptor);
        },
      });

      arrayToProxy.set(underlying, proxy);
      return proxy;
    }

    function protectStackProperty(holder, propName, label) {
      if (!holder || (typeof holder !== "object" && typeof holder !== "function")) {
        return;
      }
      const hadOwn = Object.prototype.hasOwnProperty.call(holder, propName);
      const origDesc = hadOwn ? Object.getOwnPropertyDescriptor(holder, propName) : null;
      if (origDesc && !origDesc.configurable) {
        return;
      }

      if (origDesc && (origDesc.get || origDesc.set)) {
        Object.defineProperty(holder, propName, {
          configurable: true,
          enumerable: origDesc.enumerable,
          get() {
            const val = origDesc.get ? origDesc.get.call(this) : undefined;
            return Array.isArray(val) ? wrapStackArrayWithProxy(val, label) : val;
          },
          set(newVal) {
            evaluateDynamicRegistration(`${label}=`, Array.isArray(newVal) ? newVal : [newVal]);
            const wrapped = Array.isArray(newVal) ? wrapStackArrayWithProxy(newVal, label) : newVal;
            if (origDesc.set) {
              origDesc.set.call(this, wrapped);
            }
          },
        });
        restorers.push(() => {
          Object.defineProperty(holder, propName, origDesc);
        });
        return true;
      }

      const initialVal = hadOwn ? origDesc.value : holder[propName];
      if (!Array.isArray(initialVal)) {
        return false;
      }

      let currentRaw = initialVal[STACK_PROXY_TARGET_SYM] ?? initialVal;
      let currentProxy = wrapStackArrayWithProxy(currentRaw, label);

      Object.defineProperty(holder, propName, {
        configurable: true,
        enumerable: origDesc ? origDesc.enumerable : true,
        get() {
          return currentProxy;
        },
        set(newVal) {
          evaluateDynamicRegistration(`${label}=`, Array.isArray(newVal) ? newVal : [newVal]);
          if (Array.isArray(newVal)) {
            currentRaw = newVal[STACK_PROXY_TARGET_SYM] ?? newVal;
            currentProxy = wrapStackArrayWithProxy(currentRaw, label);
          } else {
            currentRaw = newVal;
            currentProxy = newVal;
          }
        },
      });

      restorers.push(() => {
        if (hadOwn && origDesc) {
          Object.defineProperty(holder, propName, {
            ...origDesc,
            value: currentRaw,
          });
        } else {
          delete holder[propName];
        }
      });
      return true;
    }

    function protectRouterObject(routerObj, labelPrefix) {
      if (!routerObj || (typeof routerObj !== "object" && typeof routerObj !== "function")) {
        return;
      }
      if (protectedHolders.has(routerObj)) {
        return;
      }
      if (protectStackProperty(routerObj, "stack", `${labelPrefix}.stack`)) {
        protectedHolders.add(routerObj);
      }
    }

    function watchRouterProperty(propName) {
      const hadOwn = Object.prototype.hasOwnProperty.call(appOrRouter, propName);
      const origDesc = hadOwn ? Object.getOwnPropertyDescriptor(appOrRouter, propName) : null;
      if (origDesc && !origDesc.configurable) {
        if (origDesc.value) {
          protectRouterObject(origDesc.value, propName);
        }
        return;
      }

      if (origDesc && (origDesc.get || origDesc.set)) {
        Object.defineProperty(appOrRouter, propName, {
          configurable: true,
          enumerable: origDesc.enumerable,
          get() {
            const val = origDesc.get ? origDesc.get.call(this) : undefined;
            if (val && (typeof val === "object" || typeof val === "function")) {
              protectRouterObject(val, propName);
            }
            return val;
          },
          set(newVal) {
            if (origDesc.set) {
              origDesc.set.call(this, newVal);
            }
            if (newVal && (typeof newVal === "object" || typeof newVal === "function")) {
              protectRouterObject(newVal, propName);
            }
          },
        });
        restorers.push(() => {
          Object.defineProperty(appOrRouter, propName, origDesc);
        });
        return;
      }

      let currentRouter = hadOwn ? origDesc.value : appOrRouter[propName];
      if (currentRouter && (typeof currentRouter === "object" || typeof currentRouter === "function")) {
        protectRouterObject(currentRouter, propName);
      }

      Object.defineProperty(appOrRouter, propName, {
        configurable: true,
        enumerable: origDesc ? origDesc.enumerable : true,
        get() {
          return currentRouter;
        },
        set(newVal) {
          currentRouter = newVal;
          if (newVal && (typeof newVal === "object" || typeof newVal === "function")) {
            protectRouterObject(newVal, propName);
          }
        },
      });

      restorers.push(() => {
        if (hadOwn && origDesc) {
          Object.defineProperty(appOrRouter, propName, {
            ...origDesc,
            value: currentRouter,
          });
        } else if (currentRouter !== undefined) {
          Object.defineProperty(appOrRouter, propName, {
            value: currentRouter,
            writable: true,
            enumerable: true,
            configurable: true,
          });
        } else {
          delete appOrRouter[propName];
        }
      });
    }

    // Watch `_router` (Express 4) and `router` (Express 5) so apps protected BEFORE their
    // first `.get()` / `.use()` automatically wrap the lazily created router stack.
    watchRouterProperty("_router");
    if (
      Object.prototype.hasOwnProperty.call(appOrRouter, "router") ||
      "router" in appOrRouter
    ) {
      watchRouterProperty("router");
    }

    // Also hook `app.lazyrouter()` explicitly when present on Express apps.
    if (typeof appOrRouter.lazyrouter === "function") {
      const origLazyRouter = appOrRouter.lazyrouter;
      const hadOwnLazy = Object.prototype.hasOwnProperty.call(appOrRouter, "lazyrouter");
      const origLazyDesc = hadOwnLazy ? Object.getOwnPropertyDescriptor(appOrRouter, "lazyrouter") : null;

      appOrRouter.lazyrouter = function guardedLazyRouter(...args) {
        const ret = origLazyRouter.apply(this, args);
        if (this._router) {
          protectRouterObject(this._router, "_router");
        }
        if (this.router) {
          protectRouterObject(this.router, "router");
        }
        return ret;
      };

      restorers.push(() => {
        if (hadOwnLazy && origLazyDesc) {
          Object.defineProperty(appOrRouter, "lazyrouter", origLazyDesc);
        } else {
          delete appOrRouter.lazyrouter;
        }
      });
    }

    // Protect direct `stack` (Express Router) and `middleware` (Koa) arrays.
    protectStackProperty(appOrRouter, "stack", "stack");
    protectStackProperty(appOrRouter, "middleware", "middleware");
  }

  return {
    lock() {
      locked = true;
    },
    unlock() {
      locked = false;
    },
    isLocked() {
      return locked;
    },
    uninstall() {
      while (restorers.length > 0) {
        const restore = restorers.pop();
        restore();
      }
    },
  };
}
