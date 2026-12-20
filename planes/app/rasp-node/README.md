# `@xdr/rasp-node` — Node.js ESM/CJS In-Process RASP

Zero-dependency Node.js 18–22+ ESM/CJS in-process RASP probe powered by the shared Rust
`xdr-appsec-ffi` Node-API v8 native addon (`xdr_rasp.node`).

## Four-Part Architecture

- **`src/bridge/`** — Zero-JSON binary TLV (`"XDRB"` v1) encoder, 64-byte `VerdictWire` (`"XDRV"`) decoder, and `RaspAgent` Node-API v8 lifecycle wrapper (`RaspSecurityError` / `RaspCircuitIsolatedError`).
- **`src/context/`** — `AsyncLocalStorage` request context with W3C `traceparent` lineage propagation across `async`/`await`, `node:http` & Express/Connect middleware, guarded JSON body reader, and `node:diagnostics_channel` (`http.server.request.start`) instrumentation.
- **`src/sinks_common/`** — Parameterized-aware SQL guards (`pg`, `mysql2`), `child_process` shell & `argv[]` guards (coupled with the `Object.prototype` Gadget Sentinel), path traversal / Zip-Slip guards, and post-DNS IPv4/IPv6 + Cloud IMDS SSRF guards.
- **`src/detectors_vm/`** — Dual-layer V8 Prototype Pollution Guard (inbound `__proto__`/`constructor.prototype` payload scanner + live `Object.prototype` Gadget Sentinel with auto-disinfection), request-scoped `node:vm` / `Function` code-injection guard, and Express/Koa/Fastify mid-request middleware memory-shell guard.

## Quick Start

### Zero-code bootstrap (`node --import`)

```bash
XDR_SERVICE_NAME=orders-api \
XDR_RASP_NODE_ADDON=/path/to/xdr_rasp.node \
node --import ./planes/app/rasp-node/src/register.mjs ./app.mjs
```

### Programmatic Usage

```js
import http from "node:http";
import {
  RaspAgent,
  wrapHttpHandler,
  wrapPgClient,
  protectMiddlewareStack,
  createCommandGuards,
} from "./src/index.mjs";

const agent = new RaspAgent({ service_name: "orders-api" });
const cmd = createCommandGuards(agent);

const server = http.createServer(
  wrapHttpHandler(agent, async (req, res) => {
    // RequestScope (including W3C traceparent) propagates automatically across await.
    res.end("ok");
  }),
);
```

## Building & Testing

```bash
# Build native addon into target/node-addon/xdr_rasp.node (uses isolated target/node-napi-build)
npm --prefix planes/app/rasp-node run build-addon

# Run live node:test verification suite against target/node-addon/xdr_rasp.node
node --test planes/app/rasp-node/test/*.test.mjs
```
