/**
 * AsyncLocalStorage-backed HTTP/RPC request scope propagation and W3C Trace Context
 * (`traceparent`) parser. Preserves request identity, trace lineage, and tainted user
 * parameters transparently across `async`/`await`, Promises, timers, and I/O callbacks.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";

const MAX_PARAM_VALUES = 64;
const MAX_PARAM_DEPTH = 8;
const MAX_PARAM_STRING_LEN = 4096;

const TRACEPARENT_RE =
  /^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$/;
const ALL_ZERO_TRACE_ID = "00000000000000000000000000000000";
const ALL_ZERO_SPAN_ID = "0000000000000000";

const REQUEST_STORAGE_SYMBOL = Symbol.for("xdr.rasp.requestStorage");

/** Shared AsyncLocalStorage holding the active {@link RequestScope} per async execution context. */
export const requestStorage =
  globalThis[REQUEST_STORAGE_SYMBOL] instanceof AsyncLocalStorage
    ? globalThis[REQUEST_STORAGE_SYMBOL]
    : (globalThis[REQUEST_STORAGE_SYMBOL] = new AsyncLocalStorage());

/**
 * Parses a W3C Trace Context `traceparent` header (`version-traceId-spanId-traceFlags`).
 * Returns `null` when missing or malformed per W3C Trace Context Level 1.
 *
 * @param {string|string[]|undefined|null} headerValue
 * @returns {{ version: string, traceId: string, spanId: string, traceFlags: string } | null}
 */
export function parseTraceparent(headerValue) {
  const raw = Array.isArray(headerValue) ? headerValue[0] : headerValue;
  if (typeof raw !== "string") {
    return null;
  }
  const trimmed = raw.trim().toLowerCase();
  const match = TRACEPARENT_RE.exec(trimmed);
  if (!match) {
    return null;
  }
  const [, version, traceId, spanId, traceFlags] = match;
  if (version === "ff" || traceId === ALL_ZERO_TRACE_ID || spanId === ALL_ZERO_SPAN_ID) {
    return null;
  }
  return { version, traceId, spanId, traceFlags };
}

/**
 * Immutable-lineage request context bound to an async execution tree via {@link AsyncLocalStorage}.
 */
export class RequestScope {
  /**
   * @param {{
   *   requestId?: string,
   *   traceId?: string,
   *   spanId?: string,
   *   traceparent?: string,
   *   clientIp?: string,
   *   peerIp?: string,
   *   clientIpTrust?: number,
   *   method?: string,
   *   path?: string,
   *   route?: string,
   *   query?: string,
   *   userId?: string,
   *   headers?: Array<[string, string]> | Record<string, string | string[]>,
   *   paramValues?: string[],
   *   active?: boolean,
   * }} [init={}]
   */
  constructor(init = {}) {
    const parsedTrace = init.traceparent ? parseTraceparent(init.traceparent) : null;

    this.requestId = typeof init.requestId === "string" && init.requestId.length > 0
      ? init.requestId
      : randomUUID();
    this.traceId = typeof init.traceId === "string" && init.traceId.length > 0
      ? init.traceId
      : (parsedTrace?.traceId ?? "");
    this.spanId = typeof init.spanId === "string" && init.spanId.length > 0
      ? init.spanId
      : (parsedTrace?.spanId ?? "");
    this.clientIp = typeof init.clientIp === "string"
      ? init.clientIp
      : (typeof init.client_ip === "string" ? init.client_ip : "");
    this.peerIp = typeof init.peerIp === "string"
      ? init.peerIp
      : (typeof init.peer_ip === "string" ? init.peer_ip : "");
    const rawTrust = init.clientIpTrust ?? init.client_ip_trust;
    this.clientIpTrust =
      typeof rawTrust === "number" && Number.isInteger(rawTrust) && rawTrust >= 0 && rawTrust <= 2
        ? rawTrust
        : 0;
    this.method = typeof init.method === "string" ? init.method.toUpperCase() : "";
    this.path = typeof init.path === "string" ? init.path : "";
    this.route = typeof init.route === "string" && init.route.length > 0
      ? init.route
      : this.path;
    this.query = typeof init.query === "string" ? init.query : "";
    this.userId = typeof init.userId === "string" ? init.userId : "";
    this.active = init.active !== false;

    /** @type {Array<[string, string]>} */
    this.headers = [];
    if (Array.isArray(init.headers)) {
      for (const pair of init.headers) {
        if (Array.isArray(pair) && pair.length >= 2) {
          this.headers.push([String(pair[0]), String(pair[1])]);
        }
      }
    } else if (init.headers && typeof init.headers === "object") {
      for (const [k, v] of Object.entries(init.headers)) {
        if (v !== undefined) {
          if (Array.isArray(v) && k.toLowerCase() === "x-forwarded-for") {
            for (const item of v) {
              this.headers.push([k, String(item)]);
            }
          } else {
            this.headers.push([k, Array.isArray(v) ? v.join(", ") : String(v)]);
          }
        }
      }
    }

    /** @type {string[]} */
    this.paramValues = [];
    /** @type {Set<string>} */
    this.#seenParams = new Set();

    if (Array.isArray(init.paramValues)) {
      this.addParamValues(init.paramValues);
    }
  }

  #seenParams;

  /**
   * Returns `true` if any request metadata, peer IP, header, or parameter value is populated.
   * @returns {boolean}
   */
  isPresent() {
    return Boolean(
      this.requestId
      || this.traceId
      || this.spanId
      || this.clientIp
      || this.peerIp
      || this.method
      || this.path
      || this.route
      || this.query
      || this.userId
      || this.headers.length > 0
      || this.paramValues.length > 0,
    );
  }

  /**
   * Appends a single tainted user parameter value into this request scope (deduplicated & bounded).
   * @param {string} val
   */
  addParamValue(val) {
    if (typeof val !== "string" || val.length === 0) {
      return;
    }
    if (this.paramValues.length >= MAX_PARAM_VALUES) {
      return;
    }
    const bounded = val.length > MAX_PARAM_STRING_LEN ? val.slice(0, MAX_PARAM_STRING_LEN) : val;
    if (this.#seenParams.has(bounded)) {
      return;
    }
    this.#seenParams.add(bounded);
    this.paramValues.push(bounded);
  }

  /**
   * Recursively extracts leaf string values from query/body/route parameters without triggering
   * prototype-chain getters or infinite recursion on circular graphs.
   *
   * @param {unknown} input
   * @param {number} [depth=0]
   * @param {WeakSet<object>} [visited]
   */
  addParamValues(input, depth = 0, visited = new WeakSet()) {
    if (input === null || input === undefined || depth > MAX_PARAM_DEPTH) {
      return;
    }
    if (this.paramValues.length >= MAX_PARAM_VALUES) {
      return;
    }
    if (typeof input === "string") {
      this.addParamValue(input);
      return;
    }
    if (typeof input === "number" || typeof input === "boolean") {
      return;
    }
    if (typeof input !== "object") {
      return;
    }
    if (visited.has(input)) {
      return;
    }
    visited.add(input);

    if (Array.isArray(input)) {
      for (let i = 0; i < input.length && this.paramValues.length < MAX_PARAM_VALUES; i++) {
        this.addParamValues(input[i], depth + 1, visited);
      }
      return;
    }

    if (input instanceof URLSearchParams) {
      for (const value of input.values()) {
        this.addParamValue(value);
      }
      return;
    }

    const keys = Object.getOwnPropertyNames(input);
    for (let i = 0; i < keys.length && this.paramValues.length < MAX_PARAM_VALUES; i++) {
      const desc = Object.getOwnPropertyDescriptor(input, keys[i]);
      if (!desc || !("value" in desc)) {
        continue;
      }
      this.addParamValues(desc.value, depth + 1, visited);
    }
  }

  /**
   * Checks whether `candidate` contains any non-trivial user-controlled parameter from this request.
   * @param {string} candidate
   * @returns {boolean}
   */
  isTainted(candidate) {
    if (typeof candidate !== "string" || candidate.length === 0) {
      return false;
    }
    for (let i = 0; i < this.paramValues.length; i++) {
      const p = this.paramValues[i];
      if (p.length >= 2 && candidate.includes(p)) {
        return true;
      }
    }
    return false;
  }
}

/**
 * Coerces a plain object or existing {@link RequestScope} into a {@link RequestScope}.
 * @param {RequestScope|object} scopeOrInit
 * @returns {RequestScope}
 */
export function ensureRequestScope(scopeOrInit) {
  return scopeOrInit instanceof RequestScope ? scopeOrInit : new RequestScope(scopeOrInit);
}

/**
 * Executes `fn(scope)` inside an isolated `AsyncLocalStorage` request context that propagates
 * across all `await`, Promise, timer, and async I/O continuations spawned within `fn`.
 *
 * @template T
 * @param {RequestScope|object} scopeOrInit
 * @param {(scope: RequestScope) => T} fn
 * @returns {T}
 */
export function runWithRequestScope(scopeOrInit, fn) {
  const scope = ensureRequestScope(scopeOrInit);
  return requestStorage.run(scope, () => fn(scope));
}

/**
 * Enters a request scope on the current synchronous execution context (used by callback-driven
 * `diagnostics_channel` and middleware hooks).
 *
 * @param {RequestScope|object} scopeOrInit
 * @returns {RequestScope}
 */
export function enterRequestScope(scopeOrInit) {
  const scope = ensureRequestScope(scopeOrInit);
  requestStorage.enterWith(scope);
  return scope;
}

/**
 * Returns the active {@link RequestScope} for the current async execution context, or `null`.
 * @returns {RequestScope|null}
 */
export function getRequestScope() {
  return requestStorage.getStore() ?? null;
}

/**
 * Returns `true` when executing inside an active HTTP/RPC request scope.
 * @returns {boolean}
 */
export function isInRequestScope() {
  const scope = requestStorage.getStore();
  return Boolean(scope && scope.active);
}

/**
 * Records additional tainted user values (e.g. parsed JSON body fields or route params) into
 * the currently active {@link RequestScope}, if any.
 *
 * @param {unknown} values
 */
export function recordRequestParams(values) {
  const scope = requestStorage.getStore();
  if (scope) {
    scope.addParamValues(values);
  }
}
