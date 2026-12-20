/**
 * SQL sink guards for PostgreSQL (`pg`), MySQL (`mysql2`/`mysql`), SQLite, and generic SQL
 * drivers. Properly parameterized queries (`$1` / `?` with bound parameter arrays and no literal
 * interpolation) take the zero-false-positive fast path, while concatenated SQLi and unsafe
 * `ORDER BY` / `GROUP BY` expressions are blocked by the Rust multi-dialect SQL lexer.
 */

import { resolveAgent } from "../bridge/native.mjs";
import { getRequestScope } from "../context/async_scope.mjs";

/**
 * Evaluates a SQL query against the XDR RASP engine and enforces the verdict.
 *
 * @param {import("../bridge/native.mjs").RaspAgent|null} agent
 * @param {{
 *   query: string,
 *   dialect?: number|string,
 *   parameterized?: boolean,
 *   values?: unknown[],
 *   scope?: object|null,
 * }} opts
 */
export function checkSql(agent, opts) {
  const resolvedAgent = resolveAgent(agent);
  if (!resolvedAgent) {
    return null;
  }
  const query = typeof opts.query === "string" ? opts.query : String(opts.query ?? "");
  const parameterized = opts.parameterized !== undefined
    ? Boolean(opts.parameterized)
    : (Array.isArray(opts.values) && opts.values.length > 0);
  const scope = opts.scope !== undefined ? opts.scope : getRequestScope();

  const verdict = resolvedAgent.evalSql({
    dialect: opts.dialect ?? "ansi",
    query,
    parameterized,
    scope,
  });
  return resolvedAgent.enforceVerdict(verdict, "sql");
}

function extractPgQueryParts(textOrConfig, valuesOrCb, maybeCb) {
  let query = "";
  let values;
  let callback;

  if (typeof textOrConfig === "string") {
    query = textOrConfig;
    if (typeof valuesOrCb === "function") {
      callback = valuesOrCb;
    } else {
      values = valuesOrCb;
      if (typeof maybeCb === "function") {
        callback = maybeCb;
      }
    }
  } else if (textOrConfig && typeof textOrConfig === "object") {
    query = typeof textOrConfig.text === "string" ? textOrConfig.text : "";
    values = textOrConfig.values;
    if (typeof valuesOrCb === "function") {
      callback = valuesOrCb;
    } else if (typeof maybeCb === "function") {
      callback = maybeCb;
    }
  }

  const hasBoundValues = Array.isArray(values) && values.length > 0;
  return { query, values, hasBoundValues, callback };
}

/**
 * Wraps a `node-postgres` (`pg`) `Client` or `Pool` without mutating global prototypes.
 * Supports string queries, `{ text, values }` query config objects, Promises, and callbacks.
 *
 * @template {object} T
 * @param {T} client
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{ dialect?: string|number }} [options={}]
 * @returns {T}
 */
export function wrapPgClient(client, agent = null, options = {}) {
  if (!client || typeof client.query !== "function") {
    throw new TypeError("wrapPgClient requires an object with a .query() method");
  }
  const dialect = options.dialect ?? "postgres";

  return new Proxy(client, {
    get(target, prop, receiver) {
      if (prop === "query") {
        return function guardedPgQuery(textOrConfig, valuesOrCb, maybeCb) {
          const { query, values, hasBoundValues, callback } = extractPgQueryParts(
            textOrConfig,
            valuesOrCb,
            maybeCb,
          );
          try {
            checkSql(agent, {
              query,
              dialect,
              parameterized: hasBoundValues,
              values,
            });
          } catch (err) {
            if (callback) {
              process.nextTick(() => callback(err));
              return undefined;
            }
            return Promise.reject(err);
          }
          return target.query.apply(target, arguments);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

function extractMysqlQueryParts(sqlOrOptions, valuesOrCb, maybeCb) {
  let query = "";
  let values;
  let callback;

  if (typeof sqlOrOptions === "string") {
    query = sqlOrOptions;
    if (typeof valuesOrCb === "function") {
      callback = valuesOrCb;
    } else {
      values = valuesOrCb;
      if (typeof maybeCb === "function") {
        callback = maybeCb;
      }
    }
  } else if (sqlOrOptions && typeof sqlOrOptions === "object") {
    query = typeof sqlOrOptions.sql === "string" ? sqlOrOptions.sql : "";
    values = sqlOrOptions.values;
    if (typeof valuesOrCb === "function") {
      callback = valuesOrCb;
    } else if (typeof maybeCb === "function") {
      callback = maybeCb;
    }
  }

  const hasBoundValues = Array.isArray(values) && values.length > 0;
  return { query, values, hasBoundValues, callback };
}

/**
 * Wraps a `mysql2` / `mysql` Pool or Connection (`query`, `execute`, and `promise()`).
 *
 * @template {object} T
 * @param {T} pool
 * @param {import("../bridge/native.mjs").RaspAgent|null} [agent=null]
 * @param {{ dialect?: string|number }} [options={}]
 * @returns {T}
 */
export function wrapMysqlPool(pool, agent = null, options = {}) {
  if (!pool || (typeof pool.query !== "function" && typeof pool.execute !== "function")) {
    throw new TypeError("wrapMysqlPool requires an object with .query() or .execute()");
  }
  const dialect = options.dialect ?? "mysql";

  function makeGuardedMethod(methodName) {
    return function guardedMysqlMethod(sqlOrOptions, valuesOrCb, maybeCb) {
      const { query, values, hasBoundValues, callback } = extractMysqlQueryParts(
        sqlOrOptions,
        valuesOrCb,
        maybeCb,
      );
      try {
        checkSql(agent, {
          query,
          dialect,
          parameterized: hasBoundValues,
          values,
        });
      } catch (err) {
        if (callback) {
          process.nextTick(() => callback(err));
          return undefined;
        }
        return Promise.reject(err);
      }
      return pool[methodName].apply(pool, arguments);
    };
  }

  return new Proxy(pool, {
    get(target, prop, receiver) {
      if (prop === "query" && typeof target.query === "function") {
        return makeGuardedMethod("query");
      }
      if (prop === "execute" && typeof target.execute === "function") {
        return makeGuardedMethod("execute");
      }
      if (prop === "promise" && typeof target.promise === "function") {
        return function guardedPromisePool(...args) {
          const inner = target.promise(...args);
          return wrapMysqlPool(inner, agent, options);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
}

/**
 * Returns SQL guard utilities bound to a specific {@link RaspAgent}.
 * @param {import("../bridge/native.mjs").RaspAgent} agent
 */
export function createSqlGuards(agent) {
  return {
    checkSql: (opts) => checkSql(agent, opts),
    wrapPgClient: (client, opts) => wrapPgClient(client, agent, opts),
    wrapMysqlPool: (pool, opts) => wrapMysqlPool(pool, agent, opts),
  };
}
