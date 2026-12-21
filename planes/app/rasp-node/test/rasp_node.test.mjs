/**
 * Live `node:test` integration & security suite against the real Node-API v8 native addon
 * (`target/node-addon/xdr_rasp.node`). Zero external npm dependencies.
 */

import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import tls from "node:tls";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

import {
  DETECTOR_ID_MEMSHELL_MIDDLEWARE,
  DETECTOR_ID_PROTO_GADGET,
  DETECTOR_ID_PROTO_OVERFLOW,
  DETECTOR_ID_PROTO_PAYLOAD,
  DETECTOR_ID_VM_CODE_EXEC,
  GLOBAL_AGENT_SYMBOL,
  OCSF_CLASS_RASP_DETECTION,
  RaspAgent,
  RaspCircuitIsolatedError,
  RaspSecurityError,
  RequestScope,
  VerdictAction,
  attachHttpDiagnosticsChannel,
  checkArchiveEntry,
  checkPrototypeGadgets,
  checkSsrf,
  createCommandGuards,
  createConnectMiddleware,
  createFilesystemGuards,
  createGuardedHttpAgent,
  createGuardedHttpsAgent,
  createGuardedLookup,
  createSqlGuards,
  createSsrfGuards,
  createVmGuards,
  getRequestScope,
  inspectProtoPollution,
  loadNativeAddon,
  parseTraceparent,
  protectMiddlewareStack,
  readJsonBodyGuarded,
  runWithRequestScope,
  safeNewFunction,
  safeRunInContext,
  safeRunInNewContext,
  scanObjectForProtoPollution,
  wrapHttpHandler,
} from "../src/index.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REGISTER_URL = path.resolve(__dirname, "../src/register.mjs");

const PAYLOAD_TYPE_POLICY_BUNDLE = "application/vnd.xdr.policy-bundle.v1+json";

/**
 * Generates an Ed25519 keypair using Node's native `node:crypto` and derives the raw 32-byte
 * public key hex & SHA-256 `keyid` matching `crates/xdr-proto/src/dsse.rs`.
 */
function generateEd25519Signer() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const jwk = publicKey.export({ format: "jwk" });
  const rawPub = Buffer.from(jwk.x, "base64url");
  assert.equal(rawPub.length, 32, "raw Ed25519 public key must be 32 bytes");
  const pubkeyHex = rawPub.toString("hex");
  const keyid = crypto.createHash("sha256").update(rawPub).digest("hex");
  return { publicKey, privateKey, rawPub, pubkeyHex, keyid };
}

/**
 * Standard CNCF DSSE v1 PAE: `"DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload`
 */
function dssePae(payloadType, payloadBuf) {
  const typeBuf = Buffer.from(payloadType, "utf8");
  return Buffer.concat([
    Buffer.from(`DSSEv1 ${typeBuf.length} `, "ascii"),
    typeBuf,
    Buffer.from(` ${payloadBuf.length} `, "ascii"),
    payloadBuf,
  ]);
}

/**
 * Signs an `app_policy` PolicyBundlePayload into a standard CNCF DSSE v1 JSON envelope.
 */
function signAppPolicyDsse(signer, { policyVersion, mode = "compatible", extraPolicy = {}, scope = "fleet", keyEpoch = 1 }) {
  const appPolicy = {
    version: policyVersion,
    mode,
    ...extraPolicy,
  };
  const bundlePayload = {
    scope,
    policy_kind: "app_policy",
    policy_version: policyVersion,
    key_epoch: keyEpoch,
    raw_policy: JSON.stringify(appPolicy),
  };
  const payloadBuf = Buffer.from(JSON.stringify(bundlePayload), "utf8");
  const paeBytes = dssePae(PAYLOAD_TYPE_POLICY_BUNDLE, payloadBuf);
  const sigBytes = crypto.sign(null, paeBytes, signer.privateKey);
  assert.equal(sigBytes.length, 64, "Ed25519 signature must be 64 bytes");

  return {
    payloadType: PAYLOAD_TYPE_POLICY_BUNDLE,
    payload: payloadBuf.toString("base64"),
    signatures: [
      {
        keyid: signer.keyid,
        sig: sigBytes.toString("base64"),
      },
    ],
  };
}

function makeTrustState(signer, { keyEpoch = 1, minValidKeyEpoch = 1 } = {}) {
  return {
    policy_signer: {
      pubkey: signer.pubkeyHex,
      key_epoch: keyEpoch,
      min_valid_key_epoch: minValidKeyEpoch,
    },
  };
}

async function startServer(handler) {
  const server = http.createServer(handler);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  return {
    server,
    baseUrl,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

describe("1. N-API v8 Lifecycle & Real Ed25519 DSSE Policy Verification", () => {
  test("loads xdr_rasp.node with abiVersion === 1, init/healthJson/shutdown, and real Ed25519 DSSE accept/tamper/rollback", () => {
    const addon = loadNativeAddon();
    assert.equal(addon.abiVersion(), 1);

    const signer = generateEd25519Signer();
    const attacker = generateEd25519Signer();
    const trustState = makeTrustState(signer);

    const agent = new RaspAgent({
      agent_id: "node-rasp-test-1",
      service_name: "orders-node-api",
      trust_state_json: JSON.stringify(trustState),
    });

    try {
      assert.equal(agent.abiVersion(), 1);
      const initialHealth = agent.health();
      assert.equal(initialHealth.healthState, "active");
      assert.equal(initialHealth.appProtectionMode, "compatible");
      assert.equal(initialHealth.appliedAppPolicyVersion, 0);
      assert.equal(initialHealth.workloadIsolated, false);

      // 1a. Accept valid Ed25519-signed v2 policy switching mode to `enforcing`.
      const dsseV2 = signAppPolicyDsse(signer, { policyVersion: 2, mode: "enforcing" });
      const resV2 = agent.applyPolicyDsse(dsseV2);
      assert.equal(resV2.accepted, true);
      assert.equal(resV2.code, 0);

      const hV2 = agent.health();
      assert.equal(hV2.appliedAppPolicyVersion, 2);
      assert.equal(hV2.appProtectionMode, "enforcing");

      // 1b. Reject tampered payload bytes (signature no longer matches PAE).
      const tamperedBuf = Buffer.from(dsseV2.payload, "base64");
      tamperedBuf[0] ^= 0x01;
      const tamperedDsse = {
        ...dsseV2,
        payload: tamperedBuf.toString("base64"),
      };
      const resTampered = agent.applyPolicyDsse(tamperedDsse);
      assert.equal(resTampered.accepted, false);
      assert.equal(resTampered.code, -2);
      assert.equal(agent.health().appliedAppPolicyVersion, 2);

      // 1c. Reject policy signed by an untrusted Ed25519 key.
      const wrongKeyV3 = signAppPolicyDsse(attacker, { policyVersion: 3, mode: "observe_only" });
      const resWrongKey = agent.applyPolicyDsse(wrongKeyV3);
      assert.equal(resWrongKey.accepted, false);
      assert.equal(resWrongKey.code, -2);
      assert.equal(agent.health().appliedAppPolicyVersion, 2);

      // 1d. Reject version rollback (validly signed v2 duplicate and v1 downgrade).
      const dupV2 = agent.applyPolicyDsse(dsseV2);
      assert.equal(dupV2.accepted, false);
      assert.equal(dupV2.code, -2);

      const dsseV1 = signAppPolicyDsse(signer, { policyVersion: 1, mode: "observe_only" });
      const rollbackV1 = agent.applyPolicyDsse(dsseV1);
      assert.equal(rollbackV1.accepted, false);
      assert.equal(rollbackV1.code, -2);
      assert.equal(agent.health().appliedAppPolicyVersion, 2);
      assert.equal(agent.health().appProtectionMode, "enforcing");

      // 1e. Accept strict monotonic upgrade to v3 back to `compatible`.
      const dsseV3 = signAppPolicyDsse(signer, { policyVersion: 3, mode: "compatible" });
      const resV3 = agent.applyPolicyDsse(dsseV3);
      assert.equal(resV3.accepted, true);
      assert.equal(resV3.code, 0);
      assert.equal(agent.health().appliedAppPolicyVersion, 3);
      assert.equal(agent.health().appProtectionMode, "compatible");
    } finally {
      agent.shutdown();
      // Idempotent second shutdown must not throw or crash.
      agent.shutdown();
      assert.equal(agent.closed, true);
    }
  });
});

describe("2. AsyncLocalStorage Propagation, Concurrent Isolation & 503 Circuit Isolation", () => {
  test("propagates RequestScope & W3C traceparent across await and isolates concurrent malicious (403) vs benign (200) + 503 circuit isolation", async () => {
    const agent = new RaspAgent({ service_name: "concurrent-http-svc" });
    const { wrapPgClient } = createSqlGuards(agent);
    const executedQueries = [];

    const fakePg = wrapPgClient({
      async query(sql, values) {
        executedQueries.push({ sql, values });
        return { rows: [{ ok: true }] };
      },
    });

    const traceMalicious = "00-11111111111111111111111111111111-aaaaaaaaaaaaaaaa-01";
    const traceBenign = "00-22222222222222222222222222222222-bbbbbbbbbbbbbbbb-01";

    const srv = await startServer(
      wrapHttpHandler(agent, async (req, res) => {
        const url = new URL(req.url, "http://localhost");
        const mode = url.searchParams.get("mode");
        const user = url.searchParams.get("user") || "";

        // Simulate async DB/IO hop across timers and microtasks.
        await new Promise((resolve) => setTimeout(resolve, mode === "malicious" ? 25 : 10));
        const scopeAfterAwait = getRequestScope();
        assert.ok(scopeAfterAwait, "AsyncLocalStorage scope must survive await");

        if (mode === "malicious") {
          assert.equal(scopeAfterAwait.traceId, "11111111111111111111111111111111");
          // Vulnerable concatenated query -> must throw RaspSecurityError and return 403.
          await fakePg.query(`SELECT * FROM users WHERE name = '${user}'`);
        } else {
          assert.equal(scopeAfterAwait.traceId, "22222222222222222222222222222222");
          // Safe parameterized query -> must succeed with 200 even concurrently with an attack.
          await fakePg.query("SELECT * FROM users WHERE name = $1", [user]);
        }

        res.statusCode = 200;
        res.setHeader("Content-Type", "application/json");
        res.end(JSON.stringify({ ok: true, traceId: scopeAfterAwait.traceId }));
      }),
    );

    try {
      const [malRes, okRes] = await Promise.all([
        fetch(
          `${srv.baseUrl}/api/users?mode=malicious&user=${encodeURIComponent("admin' OR '1'='1")}`,
          { headers: { traceparent: traceMalicious } },
        ),
        fetch(
          `${srv.baseUrl}/api/users?mode=benign&user=${encodeURIComponent("alice")}`,
          { headers: { traceparent: traceBenign } },
        ),
      ]);

      assert.equal(malRes.status, 403, "malicious async request must be blocked with HTTP 403");
      assert.equal(okRes.status, 200, "concurrent benign async request must succeed with HTTP 200");

      const malBody = await malRes.json();
      assert.equal(malBody.error, "blocked_by_xdr_rasp");
      assert.equal(malBody.rule_id, "sql.token_escape");

      const okBody = await okRes.json();
      assert.equal(okBody.ok, true);
      assert.equal(okBody.traceId, "22222222222222222222222222222222");
      assert.equal(executedQueries.length, 1, "blocked SQL query must never execute against DB");

      // Workload 503 circuit isolation on -> benign request returns 503 immediately.
      agent.setWorkloadIsolation(true);
      assert.equal(agent.health().workloadIsolated, true);

      const isolatedRes = await fetch(`${srv.baseUrl}/api/users?mode=benign&user=bob`, {
        headers: { traceparent: traceBenign },
      });
      assert.equal(isolatedRes.status, 503, "isolated workload must return HTTP 503");
      const isolatedBody = await isolatedRes.json();
      assert.equal(isolatedBody.error, "workload_isolated");

      // Disable isolation -> traffic resumes cleanly with 200.
      agent.setWorkloadIsolation(false);
      const recoveredRes = await fetch(`${srv.baseUrl}/api/users?mode=benign&user=bob`, {
        headers: { traceparent: traceBenign },
      });
      assert.equal(recoveredRes.status, 200);
    } finally {
      await srv.close();
      agent.shutdown();
    }
  });

  test("diagnostics_channel http.server.request.start enforces 503 circuit isolation on unwrapped http.Server", async () => {
    const agent = new RaspAgent({ service_name: "dc-http-svc" });
    const dcHandle = attachHttpDiagnosticsChannel(agent);
    let handlerCalls = 0;

    const srv = await startServer((req, res) => {
      if (res.writableEnded) {
        return;
      }
      handlerCalls++;
      res.statusCode = 200;
      res.end("ok");
    });

    try {
      const r1 = await fetch(`${srv.baseUrl}/ping`);
      assert.equal(r1.status, 200);
      assert.equal(handlerCalls, 1);

      agent.setWorkloadIsolation(true);
      const r2 = await fetch(`${srv.baseUrl}/ping`);
      assert.equal(r2.status, 503);
      assert.equal(handlerCalls, 1, "isolated request must not reach unwrapped handler body");
    } finally {
      dcHandle.unsubscribe();
      await srv.close();
      agent.shutdown();
    }
  });
});

describe("3. SQL Injection Guards (Parameterized Zero-FP vs Concat & ORDER BY SQLi)", () => {
  test("allows parameterized $1 / ? queries with SQLi payload values, blocks concatenated SQLi and ORDER BY injection", async () => {
    const agent = new RaspAgent({ service_name: "sql-guard-svc" });
    const { wrapPgClient, wrapMysqlPool, checkSql } = createSqlGuards(agent);

    const pgExecuted = [];
    const pgClient = wrapPgClient({
      async query(sql, values) {
        pgExecuted.push({ sql, values });
        return { rows: [] };
      },
    });

    const mysqlExecuted = [];
    const mysqlPool = wrapMysqlPool({
      async execute(sql, values) {
        mysqlExecuted.push({ sql, values });
        return [[]];
      },
      async query(sql, values) {
        mysqlExecuted.push({ sql, values });
        return [[]];
      },
    });

    const sqliPayload = "' OR 1=1 --";
    const orderByPayload = "(SELECT CASE WHEN (1=1) THEN id ELSE name END)";

    try {
      await runWithRequestScope(
        new RequestScope({
          method: "GET",
          path: "/api/orders",
          paramValues: [sqliPayload, orderByPayload, "created_at DESC"],
        }),
        async () => {
          // 3a. Parameterized PostgreSQL `$1` with SQLi payload -> MUST SUCCEED (zero FP).
          await pgClient.query("SELECT * FROM users WHERE username = $1", [sqliPayload]);
          assert.equal(pgExecuted.length, 1);

          // 3b. Parameterized MySQL `?` with SQLi payload -> MUST SUCCEED (zero FP).
          await mysqlPool.execute("SELECT * FROM users WHERE username = ?", [sqliPayload]);
          assert.equal(mysqlExecuted.length, 1);

          // 3c. Safe `ORDER BY created_at DESC` -> MUST SUCCEED (zero FP).
          const safeOrderVerdict = checkSql({
            dialect: "postgres",
            query: "SELECT * FROM orders ORDER BY created_at DESC",
            parameterized: false,
          });
          assert.equal(safeOrderVerdict.shouldBlock, false);

          // 3d. Concatenated SQLi -> MUST BE BLOCKED.
          await assert.rejects(
            () => pgClient.query(`SELECT * FROM users WHERE username = '${sqliPayload}'`),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "sql.token_escape");
              assert.equal(err.httpStatus, 403);
              return true;
            },
          );
          assert.equal(pgExecuted.length, 1, "blocked concat query must not hit DB");

          // 3e. `ORDER BY` injection -> MUST BE BLOCKED even if other query params exist.
          await assert.rejects(
            () =>
              mysqlPool.query(`SELECT * FROM orders WHERE tenant_id = ? ORDER BY ${orderByPayload}`, [
                42,
              ]),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "sql.order_by_injection");
              assert.equal(err.httpStatus, 403);
              return true;
            },
          );
          assert.equal(mysqlExecuted.length, 1, "blocked ORDER BY query must not hit DB");
        },
      );
    } finally {
      agent.shutdown();
    }
  });
});

describe("4. OS Command & Direct argv[] Injection Guards", () => {
  test("blocks shell CMDi and direct argv[] git --upload-pack / tar --checkpoint-action while allowing benign execution", async () => {
    const agent = new RaspAgent({ service_name: "cmd-guard-svc" });
    const { safeExecAsync, safeSpawn, safeExecFileSync } = createCommandGuards(agent);

    try {
      // 4a. Benign direct execFile succeeds cleanly.
      const out = safeExecFileSync(process.execPath, ["-e", "process.stdout.write('rasp-ok')"], {
        encoding: "utf8",
      });
      assert.equal(out, "rasp-ok");

      // 4b. Shell command injection (`; id`) inside active request -> BLOCKED.
      const taintedHost = "127.0.0.1; id";
      await runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/api/diagnostics/ping",
          paramValues: [taintedHost],
        }),
        async () => {
          await assert.rejects(
            () => safeExecAsync(`ping -c 1 ${taintedHost}`),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "cmd.shell_injection");
              return true;
            },
          );
        },
      );

      // 4c. Direct `argv[]` injection (`git --upload-pack=...`) -> BLOCKED.
      const maliciousFlag = "--upload-pack=sh -c id";
      runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/api/repos/sync",
          paramValues: [maliciousFlag],
        }),
        () => {
          assert.throws(
            () => safeSpawn("git", ["ls-remote", maliciousFlag, "https://example.invalid/repo.git"]),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "cmd.arg_injection");
              return true;
            },
          );
        },
      );

      // 4d. Direct `argv[]` injection (`tar --checkpoint-action=...` & `find -exec`) -> BLOCKED.
      const tarFlag = "--checkpoint-action=exec=sh";
      runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/api/archive/pack",
          paramValues: [tarFlag, "-exec"],
        }),
        () => {
          assert.throws(
            () => safeSpawn("tar", ["-cf", "/tmp/out.tar", "--checkpoint=1", tarFlag]),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "cmd.arg_injection");
              return true;
            },
          );
          assert.throws(
            () => safeSpawn("find", ["/tmp", "-exec", "sh", "-c", "id", ";"]),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "cmd.arg_injection");
              return true;
            },
          );
        },
      );
    } finally {
      agent.shutdown();
    }
  });
});

describe("5. Filesystem Traversal, Zip-Slip & Post-DNS SSRF / IMDS Guards", () => {
  test("blocks path traversal and Zip-Slip while allowing benign files and safe archive entries", async () => {
    const agent = new RaspAgent({ service_name: "fs-guard-svc" });
    const { safeReadFile } = createFilesystemGuards(agent);
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "xdr-rasp-node-fs-"));
    const safeFile = path.join(tmpDir, "welcome.txt");
    fs.writeFileSync(safeFile, "hello-xdr", "utf8");

    try {
      // 5a. Benign file read succeeds.
      const content = await safeReadFile(safeFile, "utf8");
      assert.equal(content, "hello-xdr");

      // 5b. Path traversal (`../../../../etc/passwd` and double-encoded `%252e%252e%252f`) -> BLOCKED.
      await runWithRequestScope(
        new RequestScope({
          method: "GET",
          path: "/api/files",
          paramValues: ["../../../../etc/passwd", "%252e%252e%252fetc%252fshadow"],
        }),
        async () => {
          await assert.rejects(
            () => safeReadFile("/var/app/public/../../../../etc/passwd", "utf8"),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, "path.traversal");
              return true;
            },
          );
        },
      );

      // 5c. Zip-Slip archive entry escaping extraction root -> BLOCKED; safe entry ALLOWED.
      const okEntry = checkArchiveEntry(agent, "invoices/2026/report.pdf", "/var/app/uploads");
      assert.equal(okEntry.shouldBlock, false);

      assert.throws(
        () => checkArchiveEntry(agent, "../../etc/cron.d/backdoor", "/var/app/uploads"),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "path.zip_slip");
          return true;
        },
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
      agent.shutdown();
    }
  });

  test("blocks Post-DNS 169.254.169.254, ::ffff:169.254.169.254, and loopback SSRF before connect", async () => {
    const agent = new RaspAgent({ service_name: "ssrf-guard-svc" });
    const { resolveAndCheckSsrf } = createSsrfGuards(agent);

    try {
      // 5d. Direct & Post-DNS IPv4 Cloud IMDS (`169.254.169.254`) -> BLOCKED.
      await assert.rejects(
        () =>
          resolveAndCheckSsrf("http://meta.attacker.example/latest/meta-data/", {
            lookup: async () => [{ address: "169.254.169.254", family: 4 }],
          }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "ssrf.cloud_imds");
          return true;
        },
      );

      // 5e. Post-DNS IPv4-mapped IPv6 Cloud IMDS (`::ffff:169.254.169.254`) -> BLOCKED.
      await assert.rejects(
        () =>
          resolveAndCheckSsrf("http://ipv6-imds.attacker.example/latest/meta-data/", {
            lookup: async () => [{ address: "::ffff:169.254.169.254", family: 6 }],
          }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "ssrf.cloud_imds");
          return true;
        },
      );

      // 5f. Guarded net.Socket `lookup` callback blocks DNS rebinding to `127.0.0.1` pre-connect.
      const guardedLookup = createGuardedLookup(agent, {
        port: 8080,
        baseLookup: (_host, _opts, cb) => {
          process.nextTick(() => cb(null, [{ address: "127.0.0.1", family: 4 }]));
        },
      });
      await assert.rejects(
        () =>
          new Promise((resolve, reject) => {
            guardedLookup("rebind.attacker.example", {}, (err, addr) =>
              err ? reject(err) : resolve(addr),
            );
          }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "ssrf.loopback");
          return true;
        },
      );

      // 5g. Public routable IPv4 passes post-DNS verification and returns pinned address.
      const allowed = await resolveAndCheckSsrf("https://api.public.example/v1/status", {
        lookup: async () => [{ address: "93.184.216.34", family: 4 }],
      });
      assert.equal(allowed.pinnedAddress, "93.184.216.34");
      assert.equal(allowed.verdict.shouldBlock, false);

      // 5h. Live `http.get` with `createGuardedHttpAgent` blocks direct IMDS IP literal pre-connect.
      const guardedHttpAgent = createGuardedHttpAgent(agent);
      await assert.rejects(
        () =>
          new Promise((resolve, reject) => {
            const req = http.get(
              "http://169.254.169.254/latest/meta-data/",
              { agent: guardedHttpAgent },
              resolve,
            );
            req.on("error", reject);
          }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "ssrf.cloud_imds");
          return true;
        },
      );
      guardedHttpAgent.destroy();
    } finally {
      agent.shutdown();
    }
  });
});

describe("6. Dual V8 Prototype Pollution Guard (Inbound Payload + Runtime Gadget Sentinel)", () => {
  test("Layer 1 blocks inbound __proto__ & constructor.prototype payloads while allowing benign JSON", async () => {
    const agent = new RaspAgent({ service_name: "proto-layer1-svc" });

    try {
      // 6a. Benign JSON containing "__proto__" purely inside a text string value -> ALLOWED (zero FP).
      const benign = scanObjectForProtoPollution(
        '{"comment":"Understanding __proto__ and constructor.prototype safely"}',
        agent,
      );
      assert.equal(benign.detected, false);
      assert.equal(benign.verdict, null);

      // 6b. Inbound `{"__proto__":{"shell":"/bin/sh"}}` raw JSON -> BLOCKED.
      assert.throws(
        () => scanObjectForProtoPollution('{"__proto__":{"shell":"/bin/sh"}}', agent),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_PAYLOAD);
          assert.equal(err.httpStatus, 403);
          return true;
        },
      );

      // 6c. Nested `constructor.prototype` pollution chain -> BLOCKED.
      assert.throws(
        () =>
          scanObjectForProtoPollution(
            '{"profile":{"constructor":{"prototype":{"NODE_OPTIONS":"--require /tmp/pwn.js"}}}}',
            agent,
          ),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_PAYLOAD);
          return true;
        },
      );

      // 6d. End-to-end HTTP POST with `readJsonBodyGuarded` returns HTTP 403 on __proto__ body.
      const srv = await startServer(
        wrapHttpHandler(agent, async (req, res) => {
          const body = await readJsonBodyGuarded(req, agent);
          res.statusCode = 200;
          res.end(JSON.stringify({ received: body }));
        }),
      );
      try {
        const res = await fetch(`${srv.baseUrl}/api/profile`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: '{"__proto__":{"shell":"/bin/sh"}}',
        });
        assert.equal(res.status, 403);
        const body = await res.json();
        assert.equal(body.rule_id, DETECTOR_ID_PROTO_PAYLOAD);
      } finally {
        await srv.close();
      }
    } finally {
      agent.shutdown();
    }
  });

  test("Layer 2 Gadget Sentinel catches live Object.prototype.shell = '/bin/sh' before child_process and auto-cleans it", () => {
    const agent = new RaspAgent({ service_name: "proto-layer2-svc" });
    const { safeSpawnSync } = createCommandGuards(agent);

    try {
      // Simulate successful prototype pollution prior to a child_process sink call.
      Object.prototype.shell = "/bin/sh";
      assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, "shell"), true);

      assert.throws(
        () => safeSpawnSync(process.execPath, ["-v"], { encoding: "utf8" }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_GADGET);
          assert.equal(err.httpStatus, 403);
          return true;
        },
      );

      // Auto-clean must have disinfected `Object.prototype.shell` so the process is not poisoned!
      assert.equal(
        Object.prototype.hasOwnProperty.call(Object.prototype, "shell"),
        false,
        "Gadget Sentinel must delete polluted `shell` key from Object.prototype",
      );

      // Subsequent benign child_process invocation succeeds cleanly after disinfection.
      const cleanRun = safeSpawnSync(process.execPath, ["-e", "process.stdout.write('healed')"], {
        encoding: "utf8",
      });
      assert.equal(cleanRun.status, 0);
      assert.equal(cleanRun.stdout, "healed");

      // Direct checkPrototypeGadgets sanity check on clean prototype.
      const checkClean = checkPrototypeGadgets(agent, "template");
      assert.equal(checkClean.polluted, false);
    } finally {
      if (Object.prototype.hasOwnProperty.call(Object.prototype, "shell")) {
        delete Object.prototype.shell;
      }
      agent.shutdown();
    }
  });

  test("honors signed allowed_proto_keys policy without allowing multi-key smuggling", () => {
    const signer = generateEd25519Signer();
    const agent = new RaspAgent({
      service_name: "proto-allowlist-svc",
      trust_state_json: JSON.stringify(makeTrustState(signer)),
    });

    try {
      const dsse = signAppPolicyDsse(signer, {
        policyVersion: 2,
        mode: "compatible",
        extraPolicy: {
          runtime_overrides: {
            nodejs: {
              allowed_proto_keys: ["benignCustom"],
            },
          },
        },
      });
      assert.equal(agent.applyPolicyDsse(dsse).accepted, true);

      // Explicitly allowlisted key alone is allowed by Rust policy.
      const allowedRes = scanObjectForProtoPollution('{"__proto__":{"benignCustom":1}}', agent);
      assert.equal(allowedRes.detected, true);
      assert.equal(allowedRes.verdict.shouldBlock, false);

      // Smuggling a dangerous key alongside the allowlisted key MUST still be blocked!
      assert.throws(
        () =>
          scanObjectForProtoPollution(
            '{"__proto__":{"benignCustom":1,"shell":"/bin/sh"}}',
            agent,
          ),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_PAYLOAD);
          return true;
        },
      );
    } finally {
      agent.shutdown();
    }
  });
});

describe("7. Request-Scoped node:vm Guard & Express/Koa/Fastify Middleware Memory-Shell Guard", () => {
  test("allows benign startup vm.runInNewContext and blocks tainted mid-request vm execution", () => {
    const agent = new RaspAgent({ service_name: "vm-guard-svc" });
    const { safeRunInNewContext } = createVmGuards(agent);

    try {
      // 7a. Startup vm evaluation outside request scope -> ALLOWED (zero FP).
      const startupVal = safeRunInNewContext("21 * 2", {});
      assert.equal(startupVal, 42);

      // 7b. Mid-request tainted vm.runInNewContext -> BLOCKED + forensic dump staged.
      const attackerCode = "this.constructor.constructor('return process')().exit(0)";
      runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/api/eval",
          paramValues: [attackerCode],
        }),
        () => {
          assert.throws(
            () => safeRunInNewContext(attackerCode, {}),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_VM_CODE_EXEC);
              return true;
            },
          );
        },
      );

      assert.ok(
        agent.health().stagedDumps >= 1,
        "malicious vm script should be staged in runtime dump store",
      );
    } finally {
      agent.shutdown();
    }
  });

  test("allows Express-style app.use() at startup and blocks dynamic middleware injection mid-request", () => {
    const agent = new RaspAgent({ service_name: "memshell-guard-svc" });

    // Express-compatible lightweight app/router mock (zero external npm deps).
    const app = {
      settings: { env: "production" },
      _router: { stack: [] },
      use(pathOrFn, maybeFn) {
        const layer = typeof pathOrFn === "function" ? { path: "/", handle: pathOrFn } : { path: pathOrFn, handle: maybeFn };
        this._router.stack.push(layer);
        return this;
      },
      get(nameOrPath, handler) {
        if (arguments.length === 1 && typeof nameOrPath === "string") {
          return this.settings[nameOrPath];
        }
        this._router.stack.push({ method: "GET", path: nameOrPath, handle: handler });
        return this;
      },
    };

    const guard = protectMiddlewareStack(app, agent);
    try {
      // 7c. Startup middleware & route registration -> ALLOWED.
      app.use(function requestLogger(_req, _res, next) {
        next();
      });
      app.get("/health", function healthHandler(_req, res) {
        res.end("ok");
      });
      assert.equal(app._router.stack.length, 2);

      // 7d. Mid-request Express setting getter `app.get("env")` -> ALLOWED (zero FP).
      runWithRequestScope(
        new RequestScope({ method: "GET", path: "/api/items" }),
        () => {
          assert.equal(app.get("env"), "production");

          // 7e. Mid-request `app.use(backdoor)` -> BLOCKED as `nodejs.memshell.dynamic_middleware`.
          assert.throws(
            () =>
              app.use("/shell", function backdoor(req, res) {
                res.end("pwned");
              }),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_MEMSHELL_MIDDLEWARE);
              assert.equal(err.httpStatus, 403);
              return true;
            },
          );

          // 7f. Direct internal stack mutation `app._router.stack.push(...)` mid-request -> BLOCKED.
          assert.throws(
            () =>
              app._router.stack.push({
                path: "/hidden",
                handle: function stealthShell() {},
              }),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_MEMSHELL_MIDDLEWARE);
              return true;
            },
          );
        },
      );

      assert.equal(
        app._router.stack.length,
        2,
        "blocked memory-shell middleware must never enter router stack",
      );
    } finally {
      guard.uninstall();
      agent.shutdown();
    }
  });
});

describe("8. OCSF 6002 JSONL Trace Lineage & node --import register.mjs Bootstrap", () => {
  test("OCSF 6002 JSONL event preserves exact W3C traceparent trace_id & span_id", async () => {
    const expectedTraceId = "4bf92f3577b34da6a3ce929d0e0e4736";
    const expectedSpanId = "00f067aa0ba902b7";
    const traceHeader = `00-${expectedTraceId}-${expectedSpanId}-01`;

    const parsed = parseTraceparent(traceHeader);
    assert.deepEqual(parsed, {
      version: "00",
      traceId: expectedTraceId,
      spanId: expectedSpanId,
      traceFlags: "01",
    });

    const agent = new RaspAgent({
      agent_id: "node-trace-test",
      service_name: "billing-api",
    });
    const { wrapPgClient } = createSqlGuards(agent);
    const pg = wrapPgClient({
      async query() {
        return { rows: [] };
      },
    });

    const srv = await startServer(
      wrapHttpHandler(agent, async (req, res) => {
        const url = new URL(req.url, "http://localhost");
        const id = url.searchParams.get("id") || "";
        await new Promise((r) => setTimeout(r, 5));
        await pg.query(`SELECT * FROM invoices WHERE id = '${id}'`);
        res.end("ok");
      }),
    );

    try {
      const res = await fetch(
        `${srv.baseUrl}/api/invoices?id=${encodeURIComponent("1' OR '1'='1")}`,
        { headers: { traceparent: traceHeader } },
      );
      assert.equal(res.status, 403);

      const events = agent.popEvents(32);
      assert.ok(events.length >= 1, "expected at least one OCSF 6002 event");

      const sqliEvent = events.find(
        (ev) => ev.class_uid === OCSF_CLASS_RASP_DETECTION && ev.xdr_rasp?.rule_id === "sql.token_escape",
      );
      assert.ok(sqliEvent, `expected OCSF 6002 sql.token_escape event, got: ${JSON.stringify(events)}`);
      assert.equal(sqliEvent.class_uid, 6002);
      assert.equal(sqliEvent.xdr.trace_id, expectedTraceId);
      assert.equal(sqliEvent.xdr.span_id, expectedSpanId);
      assert.equal(sqliEvent.xdr.attributes.runtime_kind, "nodejs");
      assert.equal(sqliEvent.xdr_rasp.enforcement_action, "block_request");
    } finally {
      await srv.close();
      agent.shutdown();
    }
  });

  test("bootstraps cleanly via `node --import ./src/register.mjs` with ESM loader hooks + CJS guard", () => {
    const script = `
      import { createRequire } from "node:module";
      import { getGlobalAgent, RequestScope, runWithRequestScope, RaspSecurityError } from ${JSON.stringify(path.resolve(__dirname, "../src/index.mjs"))};
      const agent = getGlobalAgent();
      if (!agent || agent.abiVersion() !== 1) throw new Error("global agent not initialized");
      const req = createRequire(import.meta.url);
      const cp = req("node:child_process");
      let blocked = false;
      runWithRequestScope(new RequestScope({ method: "POST", path: "/cmd", paramValues: ["127.0.0.1; id"] }), () => {
        try {
          cp.execSync("ping -c 1 127.0.0.1; id");
        } catch (err) {
          if (err instanceof RaspSecurityError && err.ruleId === "cmd.shell_injection") {
            blocked = true;
          }
        }
      });
      if (!blocked) throw new Error("CJS require(child_process).execSync was not guarded");
      console.log(JSON.stringify({ ok: true, abi: agent.abiVersion(), mode: agent.health().appProtectionMode }));
    `;

    const res = spawnSync(process.execPath, ["--import", REGISTER_URL, "--input-type=module", "-e", script], {
      encoding: "utf8",
      env: {
        ...process.env,
        XDR_SERVICE_NAME: "register-smoke-app",
      },
    });

    assert.equal(res.status, 0, `register.mjs smoke failed: stderr=${res.stderr}\nstdout=${res.stdout}`);
    const parsed = JSON.parse(res.stdout.trim());
    assert.equal(parsed.ok, true);
    assert.equal(parsed.abi, 1);
    assert.equal(parsed.mode, "compatible");
  });
});

function sendHttpRequestWithAgent(url, agent, headers = {}) {
  return new Promise((resolve, reject) => {
    const req = http.request(url, { agent, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        resolve({
          status: res.statusCode,
          body: Buffer.concat(chunks).toString("utf8"),
        });
      });
    });
    req.on("error", reject);
    req.end();
  });
}

describe("9. R-L3 Security Audit Regressions (C-07, H-09, H-10, M-05, M-06)", () => {
  test("C-07: keep-alive socket extracts fresh RequestScope per IncomingMessage and short-circuits handler on 503/403", async () => {
    const origHttpEmit = http.Server.prototype.emit;
    const origHttpsEmit = https.Server.prototype.emit;
    const agent = new RaspAgent({ service_name: "keepalive-c07-svc" });
    const { wrapPgClient } = createSqlGuards(agent);
    const dcHandle1 = attachHttpDiagnosticsChannel(agent);
    // Idempotency check: second attach must not break prototype restoration.
    const dcHandle2 = attachHttpDiagnosticsChannel(agent);

    assert.notEqual(http.Server.prototype.emit, origHttpEmit, "http.Server.prototype.emit must be wrapped");
    assert.notEqual(https.Server.prototype.emit, origHttpsEmit, "https.Server.prototype.emit must be wrapped");

    const observedScopes = [];
    const observedSockets = [];
    let dbCalls = 0;
    let isolatedSideEffects = 0;

    const fakePg = wrapPgClient({
      async query() {
        dbCalls++;
        return { rows: [] };
      },
    });

    // Unwrapped http.Server — handler intentionally does NOT check res.writableEnded.
    const srv = await startServer((req, res) => {
      if (agent.health().workloadIsolated) {
        isolatedSideEffects++;
      }
      const scope = getRequestScope();
      observedScopes.push(scope);
      observedSockets.push(req.socket);

      const url = new URL(req.url, "http://localhost");
      if (url.pathname === "/health") {
        res.statusCode = 200;
        res.end(JSON.stringify({ ok: true, path: scope?.path, requestId: scope?.requestId }));
        return;
      }

      if (url.pathname === "/api/users") {
        const user = url.searchParams.get("user") || "";
        fakePg
          .query(`SELECT * FROM users WHERE name = '${user}'`)
          .then(() => {
            res.statusCode = 200;
            res.end(JSON.stringify({ ok: true }));
          })
          .catch((err) => {
            if (err instanceof RaspSecurityError) {
              res.statusCode = err.httpStatus;
              res.end(JSON.stringify({ error: "blocked", rule_id: err.ruleId }));
              return;
            }
            res.statusCode = 500;
            res.end("error");
          });
      }
    });

    const keepAliveAgent = new http.Agent({ keepAlive: true, maxSockets: 1 });
    const trace1 = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-1111111111111111-01";
    const trace2 = "00-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-2222222222222222-01";

    try {
      // Request 1: benign /health over keep-alive socket.
      const r1 = await sendHttpRequestWithAgent(`${srv.baseUrl}/health`, keepAliveAgent, {
        traceparent: trace1,
        "x-request-id": "req-keepalive-1",
      });
      assert.equal(r1.status, 200);

      // Request 2: malicious SQLi over the EXACT SAME keep-alive TCP socket.
      const r2 = await sendHttpRequestWithAgent(
        `${srv.baseUrl}/api/users?user=${encodeURIComponent("admin' OR '1'='1")}`,
        keepAliveAgent,
        {
          traceparent: trace2,
          "x-request-id": "req-keepalive-2",
        },
      );
      assert.equal(r2.status, 403, "Request 2 SQLi over keep-alive socket must be blocked");
      assert.equal(dbCalls, 0, "blocked SQLi must never reach DB");

      assert.equal(observedScopes.length, 2);
      assert.equal(
        observedSockets[0],
        observedSockets[1],
        "Request 1 and Request 2 must reuse the same HTTP/1.1 keep-alive TCP socket",
      );
      assert.notEqual(observedScopes[0], observedScopes[1], "Request 2 must get a fresh RequestScope");
      assert.equal(observedScopes[0].requestId, "req-keepalive-1");
      assert.equal(observedScopes[0].path, "/health");
      assert.equal(observedScopes[0].traceId, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
      assert.equal(observedScopes[1].requestId, "req-keepalive-2");
      assert.equal(observedScopes[1].path, "/api/users");
      assert.equal(observedScopes[1].traceId, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

      // Request 3: workload_isolated=true over the SAME keep-alive socket must short-circuit
      // BEFORE user `'request'` listener runs (zero side effects!).
      agent.setWorkloadIsolation(true);
      const r3 = await sendHttpRequestWithAgent(`${srv.baseUrl}/health`, keepAliveAgent, {
        "x-request-id": "req-keepalive-3",
      });
      assert.equal(r3.status, 503);
      assert.equal(JSON.parse(r3.body).error, "workload_isolated");
      assert.equal(
        isolatedSideEffects,
        0,
        "user request listener must NOT execute when blocked with HTTP 503",
      );
      assert.equal(observedScopes.length, 2, "short-circuited request must never enter user listener");
    } finally {
      keepAliveAgent.destroy();
      dcHandle1.unsubscribe();
      dcHandle2.unsubscribe();
      // Idempotent double unsubscribe must be safe.
      dcHandle2.unsubscribe();
      assert.equal(
        http.Server.prototype.emit,
        origHttpEmit,
        "http.Server.prototype.emit must be cleanly restored on unsubscribe",
      );
      assert.equal(
        https.Server.prototype.emit,
        origHttpsEmit,
        "https.Server.prototype.emit must be cleanly restored on unsubscribe",
      );
      await srv.close();
      agent.shutdown();
    }
  });

  test("H-09: blocks >4096-node & >32-depth proto payloads, query string ?__proto__[shell]=1, observe_only non-mutation, and vm/ssrf gadget checks", async () => {
    const signer = generateEd25519Signer();
    const agent = new RaspAgent({
      service_name: "proto-h09-svc",
      trust_state_json: JSON.stringify(makeTrustState(signer)),
    });

    try {
      // 1a. >4096-node raw JSON hiding __proto__ past node 4096 -> detected & blocked!
      const paddedNodes = Array.from({ length: 4120 }, () => ({}));
      const paddedJsonWithProto = `{"pad":${JSON.stringify(paddedNodes)},"evil":{"__proto__":{"shell":"/bin/sh"}}}`;
      const inspectNodesWithProto = inspectProtoPollution(paddedJsonWithProto);
      assert.equal(inspectNodesWithProto.detected, true);
      assert.equal(inspectNodesWithProto.overflowed, true);
      assert.throws(
        () => scanObjectForProtoPollution(paddedJsonWithProto, agent),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_PAYLOAD);
          return true;
        },
      );

      // 1b. >4096-node payload without explicit raw JSON key (parsed object) -> flags depth_or_node_overflow!
      const parsedLargeObj = { pad: paddedNodes, evil: { ok: 1 } };
      const inspectLargeObj = inspectProtoPollution(parsedLargeObj);
      assert.equal(inspectLargeObj.detected, true);
      assert.equal(inspectLargeObj.overflowed, true);
      assert.throws(
        () => scanObjectForProtoPollution(parsedLargeObj, agent),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_OVERFLOW);
          return true;
        },
      );

      // 1c. >32-depth raw JSON hiding __proto__ at depth 36 -> detected & blocked!
      let deepJsonWithProto = '{"__proto__":{"shell":"/bin/sh"}}';
      for (let i = 0; i < 36; i++) {
        deepJsonWithProto = `{"d":${deepJsonWithProto}}`;
      }
      const inspectDeepWithProto = inspectProtoPollution(deepJsonWithProto);
      assert.equal(inspectDeepWithProto.detected, true);
      assert.equal(inspectDeepWithProto.overflowed, true);
      assert.throws(
        () => scanObjectForProtoPollution(deepJsonWithProto, agent),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_PAYLOAD);
          return true;
        },
      );

      // 1d. >32-depth JSON/object without explicit __proto__ -> flags depth_or_node_overflow (never silent false)!
      let deepBenignJson = '{"leaf":1}';
      for (let i = 0; i < 36; i++) {
        deepBenignJson = `{"d":${deepBenignJson}}`;
      }
      const inspectDeepOverflow = inspectProtoPollution(deepBenignJson);
      assert.equal(inspectDeepOverflow.detected, true);
      assert.equal(inspectDeepOverflow.overflowed, true);
      assert.throws(
        () => scanObjectForProtoPollution(deepBenignJson, agent),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, DETECTOR_ID_PROTO_OVERFLOW);
          return true;
        },
      );

      // 2. HTTP middleware scans raw query string (`?__proto__[shell]=1`, `?constructor[prototype][env]=1`,
      //    URL-encoded `%5f%5fproto%5f%5f`), `req.query`, and `req.params` while allowing values only.
      let handlerReached = 0;
      const srv = await startServer(
        wrapHttpHandler(agent, async (_req, res) => {
          handlerReached++;
          res.statusCode = 200;
          res.end("ok");
        }),
      );
      try {
        const q1 = await fetch(`${srv.baseUrl}/search?__proto__[shell]=1`);
        assert.equal(q1.status, 403);
        assert.equal((await q1.json()).rule_id, DETECTOR_ID_PROTO_PAYLOAD);

        const q2 = await fetch(`${srv.baseUrl}/search?constructor[prototype][NODE_OPTIONS]=1`);
        assert.equal(q2.status, 403);

        const q3 = await fetch(`${srv.baseUrl}/search?%5f%5fproto%5f%5f%5bshell%5d=1`);
        assert.equal(q3.status, 403);

        assert.equal(handlerReached, 0, "blocked query string proto pollution must not reach handler");

        // Benign query parameter whose VALUE mentions __proto__ (not key) -> ALLOWED.
        const benignQ = await fetch(`${srv.baseUrl}/search?comment=${encodeURIComponent("__proto__[shell]=1")}`);
        assert.equal(benignQ.status, 200);
        assert.equal(handlerReached, 1);
      } finally {
        await srv.close();
      }

      // Connect middleware scans pre-parsed req.query and req.params objects too.
      const connectMw = createConnectMiddleware(agent);
      for (const reqPatch of [
        { query: JSON.parse('{"__proto__":{"shell":"/bin/sh"}}') },
        { params: JSON.parse('{"constructor":{"prototype":{"shell":"/bin/sh"}}}') },
      ]) {
        const fakeRes = {
          statusCode: 200,
          headers: {},
          writableEnded: false,
          headersSent: false,
          setHeader(k, v) {
            this.headers[k] = v;
          },
          end(body) {
            this.body = body;
            this.writableEnded = true;
            this.headersSent = true;
          },
        };
        let nextCalled = false;
        connectMw(
          { method: "GET", url: "/items", headers: {}, ...reqPatch },
          fakeRes,
          () => {
            nextCalled = true;
          },
        );
        assert.equal(nextCalled, false);
        assert.equal(fakeRes.statusCode, 403);
      }

      // Unwrapped http.Server with attachHttpDiagnosticsChannel also blocks ?__proto__[shell]=1
      // BEFORE invoking user `'request'` listeners.
      const dcHandle = attachHttpDiagnosticsChannel(agent);
      let unwrappedHandlerCalls = 0;
      const unwrappedSrv = await startServer((_req, res) => {
        unwrappedHandlerCalls++;
        res.statusCode = 200;
        res.end("ok");
      });
      try {
        const qBlocked = await fetch(`${unwrappedSrv.baseUrl}/items?__proto__[shell]=1`);
        assert.equal(qBlocked.status, 403);
        assert.equal(unwrappedHandlerCalls, 0);
      } finally {
        dcHandle.unsubscribe();
        await unwrappedSrv.close();
      }

      // 3. checkPrototypeGadgets runs before vm_code (`safeRunInContext`, `safeRunInNewContext`,
      //    `safeNewFunction`) and `ssrf` (`checkSsrf`, `resolveAndCheckSsrf`).
      const ctx = vm.createContext({});
      for (const invokeSink of [
        () => safeRunInContext("1 + 1", ctx, undefined, agent),
        () => safeRunInNewContext("1 + 1", {}, undefined, agent),
        () => safeNewFunction(agent, "return 1"),
        () => checkSsrf(agent, { hostOrUrl: "https://api.public.example", resolvedIps: ["93.184.216.34"], port: 443 }),
      ]) {
        Object.prototype.shell = "/bin/sh";
        try {
          assert.throws(invokeSink, (err) => {
            assert.ok(err instanceof RaspSecurityError);
            assert.equal(err.ruleId, DETECTOR_ID_PROTO_GADGET);
            return true;
          });
          // In `compatible` mode (verdict.shouldBlock === true), autoClean removes the gadget.
          assert.equal(Object.prototype.hasOwnProperty.call(Object.prototype, "shell"), false);
        } finally {
          if (Object.prototype.hasOwnProperty.call(Object.prototype, "shell")) {
            delete Object.prototype.shell;
          }
        }
      }

      // 4. `observe_only` mode MUST NOT mutate/clean `Object.prototype`!
      const observeAgent = new RaspAgent({
        service_name: "proto-h09-observe-svc",
        trust_state_json: JSON.stringify(makeTrustState(signer)),
      });
      try {
        const observeDsse = signAppPolicyDsse(signer, { policyVersion: 2, mode: "observe_only" });
        assert.equal(observeAgent.applyPolicyDsse(observeDsse).accepted, true);
        assert.equal(observeAgent.health().appProtectionMode, "observe_only");

        Object.prototype.shell = "/bin/sh";
        try {
          const res = checkPrototypeGadgets(observeAgent, "child_process");
          assert.equal(res.polluted, true);
          assert.equal(res.verdict.shouldBlock, false);
          assert.equal(res.verdict.emitEvent, true);
          assert.deepEqual(
            res.cleanedKeys,
            [],
            "autoClean MUST NOT mutate Object.prototype in observe_only mode",
          );
          assert.equal(
            Object.prototype.hasOwnProperty.call(Object.prototype, "shell"),
            true,
            "Object.prototype.shell must remain intact in observe_only mode",
          );
          const events = observeAgent.popEvents(16);
          const auditEv = events.find((ev) => ev.xdr_rasp?.rule_id === DETECTOR_ID_PROTO_GADGET);
          assert.ok(auditEv, "observe_only mode should still emit OCSF audit event");
          assert.equal(auditEv.xdr_rasp.protection_mode, "observe_only");
          assert.equal(auditEv.xdr_rasp.enforcement_action, "would_block");
        } finally {
          delete Object.prototype.shell;
        }
      } finally {
        observeAgent.shutdown();
      }
    } finally {
      if (Object.prototype.hasOwnProperty.call(Object.prototype, "shell")) {
        delete Object.prototype.shell;
      }
      agent.shutdown();
    }
  });

  test("H-10: real ESM virtual module wrapping & expanded CJS hooks via `node --import ./src/register.mjs`", () => {
    assert.equal(GLOBAL_AGENT_SYMBOL, Symbol.for("xdr.rasp.agent"));
    const indexPath = path.resolve(__dirname, "../src/index.mjs");
    const script = `
      import { execSync, fork } from "node:child_process";
      import { Script, runInNewContext } from "node:vm";
      import { readFileSync } from "node:fs";
      import { readFile as readFileAsync } from "node:fs/promises";
      import http from "node:http";
      import https from "node:https";
      import net from "node:net";
      import { createRequire } from "node:module";
      import {
        RaspSecurityError,
        RequestScope,
        runWithRequestScope,
      } from ${JSON.stringify(indexPath)};

      const globalAgent = globalThis[Symbol.for("xdr.rasp.agent")];
      if (!globalAgent || globalAgent.abiVersion() !== 1) {
        throw new Error("globalThis[Symbol.for('xdr.rasp.agent')] missing");
      }

      const results = {};

      // Benign startup vm.Script outside request scope must succeed.
      const startupScript = new Script("20 + 22");
      results.startupVm = startupScript.runInNewContext({});

      // 1. ESM raw import { execSync, fork } from "node:child_process"
      runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/exec",
          paramValues: ["127.0.0.1; id", "/tmp/evil-worker.mjs"],
        }),
        () => {
          try {
            execSync("ping -c 1 127.0.0.1; id");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.esmExecSync = err.ruleId;
          }
          try {
            fork("/tmp/evil-worker.mjs");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.esmFork = err.ruleId;
          }
        },
      );

      // 2. ESM raw import { Script, runInNewContext } from "node:vm"
      runWithRequestScope(
        new RequestScope({ method: "POST", path: "/vm", paramValues: [] }),
        () => {
          try {
            new Script("process.dlopen({}, '/tmp/a.so')");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.esmVmScript = err.ruleId;
          }
          try {
            runInNewContext("Error.prepareStackTrace = () => process", {});
          } catch (err) {
            if (err instanceof RaspSecurityError) results.esmVmRun = err.ruleId;
          }
        },
      );

      // 3. ESM raw import { readFileSync } from "node:fs" & "node:fs/promises"
      await runWithRequestScope(
        new RequestScope({
          method: "GET",
          path: "/files",
          paramValues: ["../../../../etc/passwd"],
        }),
        async () => {
          try {
            readFileSync("/var/app/../../../../etc/passwd", "utf8");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.esmFsSync = err.ruleId;
          }
          try {
            await readFileAsync("/var/app/../../../../etc/passwd", "utf8");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.esmFsPromises = err.ruleId;
          }
        },
      );

      // 4. ESM raw import http / https / net -> blocks IMDS 169.254.169.254
      try {
        http.get("http://169.254.169.254/latest/meta-data/");
      } catch (err) {
        if (err instanceof RaspSecurityError) results.esmHttp = err.ruleId;
      }
      try {
        https.get("https://169.254.169.254/latest/meta-data/");
      } catch (err) {
        if (err instanceof RaspSecurityError) results.esmHttps = err.ruleId;
      }
      try {
        net.connect(80, "169.254.169.254");
      } catch (err) {
        if (err instanceof RaspSecurityError) results.esmNet = err.ruleId;
      }

      // 5. CJS require() coverage: child_process.fork, vm.Script, fs, http, https, net
      const req = createRequire(import.meta.url);
      const cjsCp = req("child_process");
      const cjsVm = req("vm");
      const cjsFs = req("fs");
      const cjsHttp = req("http");
      const cjsHttps = req("https");
      const cjsNet = req("net");

      runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/cjs",
          paramValues: ["/tmp/cjs-evil.js", "../../../../etc/shadow"],
        }),
        () => {
          try {
            cjsCp.fork("/tmp/cjs-evil.js");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.cjsFork = err.ruleId;
          }
          try {
            new cjsVm.Script("Reflect.construct(Function, ['return process'])()");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.cjsVmScript = err.ruleId;
          }
          try {
            cjsFs.readFileSync("/srv/app/../../../../etc/shadow", "utf8");
          } catch (err) {
            if (err instanceof RaspSecurityError) results.cjsFsSync = err.ruleId;
          }
        },
      );
      try {
        cjsHttp.get("http://169.254.169.254/latest/meta-data/");
      } catch (err) {
        if (err instanceof RaspSecurityError) results.cjsHttp = err.ruleId;
      }
      try {
        cjsHttps.get("https://169.254.169.254/latest/meta-data/");
      } catch (err) {
        if (err instanceof RaspSecurityError) results.cjsHttps = err.ruleId;
      }
      try {
        cjsNet.connect({ host: "169.254.169.254", port: 80 });
      } catch (err) {
        if (err instanceof RaspSecurityError) results.cjsNet = err.ruleId;
      }

      // 6. Zero-code end-to-end: unwrapped http.createServer + raw ESM execSync (no manual RequestScope!)
      const srv = http.createServer((req, res) => {
        const u = new URL(req.url, "http://localhost");
        const host = u.searchParams.get("host") || "127.0.0.1";
        execSync("ping -c 1 " + host);
        res.statusCode = 200;
        res.end("ok");
      });
      await new Promise((resolve) => srv.listen(0, "127.0.0.1", resolve));
      try {
        const httpRes = await fetch(
          "http://127.0.0.1:" + srv.address().port + "/ping?host=" + encodeURIComponent("127.0.0.1; id"),
        );
        results.zeroCodeHttpStatus = httpRes.status;
        results.zeroCodeHttpBody = await httpRes.json();
      } finally {
        await new Promise((resolve) => srv.close(resolve));
      }

      console.log(JSON.stringify(results));
    `;

    const proc = spawnSync(
      process.execPath,
      ["--import", REGISTER_URL, "--input-type=module", "-e", script],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          XDR_SERVICE_NAME: "esm-cjs-h10-app",
        },
      },
    );

    assert.equal(proc.status, 0, `H-10 ESM/CJS integration failed:\nstderr=${proc.stderr}\nstdout=${proc.stdout}`);
    const out = JSON.parse(proc.stdout.trim());
    assert.equal(out.startupVm, 42);
    assert.equal(out.esmExecSync, "cmd.shell_injection");
    assert.equal(out.esmFork, "cmd.tainted_executable");
    assert.equal(out.esmVmScript, DETECTOR_ID_VM_CODE_EXEC);
    assert.equal(out.esmVmRun, DETECTOR_ID_VM_CODE_EXEC);
    assert.equal(out.esmFsSync, "path.traversal");
    assert.equal(out.esmFsPromises, "path.traversal");
    assert.equal(out.esmHttp, "ssrf.cloud_imds");
    assert.equal(out.esmHttps, "ssrf.cloud_imds");
    assert.equal(out.esmNet, "ssrf.cloud_imds");
    assert.equal(out.cjsFork, "cmd.tainted_executable");
    assert.equal(out.cjsVmScript, DETECTOR_ID_VM_CODE_EXEC);
    assert.equal(out.cjsFsSync, "path.traversal");
    assert.equal(out.cjsHttp, "ssrf.cloud_imds");
    assert.equal(out.cjsHttps, "ssrf.cloud_imds");
    assert.equal(out.cjsNet, "ssrf.cloud_imds");
    assert.equal(out.zeroCodeHttpStatus, 403);
    assert.equal(out.zeroCodeHttpBody.rule_id, "cmd.shell_injection");
  });

  test("M-05: blocks safeNewFunction default-param escape, expanded vm patterns, Array.prototype.push.call, direct index assignment, and lazy Express router", () => {
    const agent = new RaspAgent({ service_name: "m05-guard-svc" });

    try {
      // 1. safeNewFunction default parameter initializer & expanded SANDBOX_ESCAPE_PATTERNS.
      runWithRequestScope(new RequestScope({ method: "POST", path: "/fn" }), () => {
        assert.throws(
          () => safeNewFunction(agent, "a = process.mainModule", ""),
          (err) => {
            assert.ok(err instanceof RaspSecurityError);
            assert.equal(err.ruleId, DETECTOR_ID_VM_CODE_EXEC);
            return true;
          },
        );

        for (const escapeCode of [
          "Error.prepareStackTrace = (_, s) => s",
          "Reflect.get(globalThis, 'process')",
          "process.dlopen(module, '/tmp/evil.node')",
          "import('node:child_process')",
        ]) {
          assert.throws(
            () => safeRunInNewContext(escapeCode, {}, undefined, agent),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_VM_CODE_EXEC);
              return true;
            },
            `expected vm escape pattern to be blocked: ${escapeCode}`,
          );
        }
      });

      // 2. Express app protected BEFORE its first `.get()` (lazy `_router` initialization).
      const lazyApp = {
        settings: { env: "production" },
        _router: undefined,
        lazyrouter() {
          if (!this._router) {
            this._router = { stack: [] };
          }
        },
        use(pathOrFn, maybeFn) {
          this.lazyrouter();
          const layer = typeof pathOrFn === "function"
            ? { path: "/", handle: pathOrFn }
            : { path: pathOrFn, handle: maybeFn };
          this._router.stack.push(layer);
          return this;
        },
        get(nameOrPath, handler) {
          if (arguments.length === 1 && typeof nameOrPath === "string") {
            return this.settings[nameOrPath];
          }
          this.lazyrouter();
          this._router.stack.push({ method: "GET", path: nameOrPath, handle: handler });
          return this;
        },
      };

      // Protect BEFORE first `.get()` while `lazyApp._router === undefined`!
      const guard = protectMiddlewareStack(lazyApp, agent);
      try {
        // First `.get()` at startup lazily initializes `lazyApp._router` -> must succeed & auto-wrap stack.
        lazyApp.get("/health", function healthHandler(_req, res) {
          res.end("ok");
        });
        assert.ok(lazyApp._router, "lazyrouter should have initialized _router");
        assert.equal(lazyApp._router.stack.length, 1);

        runWithRequestScope(new RequestScope({ method: "GET", path: "/api/test" }), () => {
          // Bypass attempt A: Array.prototype.push.call(app._router.stack, evilLayer)
          assert.throws(
            () =>
              Array.prototype.push.call(lazyApp._router.stack, {
                path: "/pwn-call",
                handle: function stealthCallShell() {},
              }),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_MEMSHELL_MIDDLEWARE);
              return true;
            },
          );

          // Bypass attempt B: Direct numeric index assignment `stack[stack.length] = evilLayer`
          assert.throws(
            () => {
              lazyApp._router.stack[lazyApp._router.stack.length] = {
                path: "/pwn-idx",
                handle: function stealthIdxShell() {},
              };
            },
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_MEMSHELL_MIDDLEWARE);
              return true;
            },
          );

          // Bypass attempt C: Array.prototype.splice.call(...)
          assert.throws(
            () =>
              Array.prototype.splice.call(lazyApp._router.stack, 0, 0, {
                path: "/pwn-splice",
                handle: function stealthSpliceShell() {},
              }),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_MEMSHELL_MIDDLEWARE);
              return true;
            },
          );

          // Bypass attempt D: `lazyApp.use(...)`
          assert.throws(
            () => lazyApp.use("/pwn-use", function useShell() {}),
            (err) => {
              assert.ok(err instanceof RaspSecurityError);
              assert.equal(err.ruleId, DETECTOR_ID_MEMSHELL_MIDDLEWARE);
              return true;
            },
          );
        });

        assert.equal(
          lazyApp._router.stack.length,
          1,
          "none of the mid-request injection bypasses may mutate router.stack",
        );
      } finally {
        guard.uninstall();
      }
      assert.equal(lazyApp._router.stack.length, 1, "uninstall must preserve registered startup routes");
    } finally {
      agent.shutdown();
    }
  });

  test("M-06: rejects empty DNS lookup arrays in resolveAndCheckSsrf and provides createGuardedHttpsAgent preserving TLS SNI", async () => {
    const signer = generateEd25519Signer();
    const agent = new RaspAgent({
      service_name: "ssrf-m06-svc",
      trust_state_json: JSON.stringify(makeTrustState(signer)),
    });
    const { resolveAndCheckSsrf } = createSsrfGuards(agent);

    try {
      // 1. Empty DNS lookup array MUST reject instead of falling back to unverified `{ address: host }`.
      await assert.rejects(
        () =>
          resolveAndCheckSsrf("https://empty-dns.attacker.example/secret", {
            lookup: async () => [],
          }),
        (err) => {
          assert.match(err.message, /no addresses/i);
          assert.equal(err.code, "ENOTFOUND");
          return true;
        },
      );

      // Guarded lookup callback also rejects empty arrays for both `{ all: true }` and `{ all: false }`.
      const emptyLookup = createGuardedLookup(agent, {
        port: 443,
        baseLookup: (_h, _o, cb) => process.nextTick(() => cb(null, [])),
      });
      await assert.rejects(
        () =>
          new Promise((resolve, reject) => {
            emptyLookup("empty.attacker.example", { all: true }, (err, res) =>
              err ? reject(err) : resolve(res),
            );
          }),
        (err) => err.code === "ENOTFOUND",
      );

      // 2. createGuardedHttpsAgent returns an https.Agent and blocks direct IMDS & DNS rebinding.
      const guardedHttpsAgent = createGuardedHttpsAgent(agent);
      assert.ok(guardedHttpsAgent instanceof https.Agent);

      await assert.rejects(
        () =>
          new Promise((resolve, reject) => {
            const req = https.get(
              "https://169.254.169.254/latest/meta-data/",
              { agent: guardedHttpsAgent },
              resolve,
            );
            req.on("error", reject);
          }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "ssrf.cloud_imds");
          return true;
        },
      );
      guardedHttpsAgent.destroy();

      const rebindHttpsAgent = createGuardedHttpsAgent(agent, {
        baseLookup: (_h, _o, cb) =>
          process.nextTick(() => cb(null, [{ address: "169.254.169.254", family: 4 }])),
      });
      await assert.rejects(
        () =>
          new Promise((resolve, reject) => {
            const req = https.get(
              "https://rebind-tls.attacker.example/latest/meta-data/",
              { agent: rebindHttpsAgent },
              resolve,
            );
            req.on("error", reject);
          }),
        (err) => {
          assert.ok(err instanceof RaspSecurityError);
          assert.equal(err.ruleId, "ssrf.cloud_imds");
          return true;
        },
      );
      rebindHttpsAgent.destroy();

      // 3. Verify createGuardedHttpsAgent preserves TLS `servername` (SNI) on wire via real TLS ClientHello.
      const allowLoopbackDsse = signAppPolicyDsse(signer, {
        policyVersion: 2,
        mode: "compatible",
        extraPolicy: {
          ssrf_policy: {
            allowed_cidrs: ["127.0.0.0/8"],
          },
        },
      });
      assert.equal(agent.applyPolicyDsse(allowLoopbackDsse).accepted, true);

      let capturedSni = null;
      const tlsServer = tls.createServer({
        SNICallback(servername, cb) {
          capturedSni = servername;
          // Abort handshake after capturing SNI so no test certificate is required.
          cb(new Error("sni-captured"));
        },
      });
      await new Promise((resolve) => tlsServer.listen(0, "127.0.0.1", resolve));
      const tlsPort = tlsServer.address().port;

      const sniHttpsAgent = createGuardedHttpsAgent(agent, {
        baseLookup: (_h, _o, cb) =>
          process.nextTick(() => cb(null, [{ address: "127.0.0.1", family: 4 }])),
      });

      try {
        await assert.rejects(
          () =>
            new Promise((resolve, reject) => {
              const req = https.get(
                `https://api.sni-preserved.example:${tlsPort}/v1/ping`,
                { agent: sniHttpsAgent },
                resolve,
              );
              req.on("error", reject);
            }),
        );
        assert.equal(
          capturedSni,
          "api.sni-preserved.example",
          "createGuardedHttpsAgent must preserve TLS SNI servername for hostname targets",
        );
      } finally {
        sniHttpsAgent.destroy();
        await new Promise((resolve) => tlsServer.close(resolve));
      }
    } finally {
      agent.shutdown();
    }
  });
});

describe("10. Wave 2-C Security Regressions (REV-H09, REV-H10)", () => {
  test("REV-H09: blocks external ?xdr_orig=1 ESM bypass and wraps/restores process.getBuiltinModule", () => {
    const script = `
      import {
        RequestScope,
        runWithRequestScope,
      } from ${JSON.stringify(new URL("../src/index.mjs", import.meta.url).href)};
      import { uninstallRaspHooks } from ${JSON.stringify(new URL("../src/register.mjs", import.meta.url).href)};

      const results = {};

      // 1. User attempting ?xdr_orig=1 bypass on node:child_process and child_process MUST be intercepted!
      const bypassNodeCp = await import("node:child_process?xdr_orig=1");
      const bypassBareCp = await import("child_process?xdr_orig=1");
      const bypassFs = await import("node:fs?xdr_orig=1");

      runWithRequestScope(
        new RequestScope({
          method: "POST",
          path: "/api/bypass-check",
          paramValues: ["127.0.0.1; id", "../../../../etc/passwd"],
        }),
        () => {
          try {
            bypassNodeCp.execSync("ping -c 1 127.0.0.1; id");
            results.bypassNodeCp = "NOT_BLOCKED";
          } catch (err) {
            results.bypassNodeCp = err.ruleId || err.message;
          }

          try {
            bypassBareCp.default.execSync("ping -c 1 127.0.0.1; id");
            results.bypassBareCp = "NOT_BLOCKED";
          } catch (err) {
            results.bypassBareCp = err.ruleId || err.message;
          }

          try {
            bypassFs.readFileSync("/var/app/../../../../etc/passwd");
            results.bypassFs = "NOT_BLOCKED";
          } catch (err) {
            results.bypassFs = err.ruleId || err.message;
          }

          // 2. process.getBuiltinModule("child_process") / ("node:child_process") / ("fs") MUST return guarded proxies!
          if (typeof process.getBuiltinModule === "function") {
            results.hasGetBuiltinModule = true;
            const bmBare = process.getBuiltinModule("child_process");
            const bmNode = process.getBuiltinModule("node:child_process");
            const bmFs = process.getBuiltinModule("node:fs");
            results.sameCachedProxy = bmBare === bmNode;

            try {
              bmBare.execSync("ping -c 1 127.0.0.1; id");
              results.bmBare = "NOT_BLOCKED";
            } catch (err) {
              results.bmBare = err.ruleId || err.message;
            }

            try {
              bmNode.execSync("ping -c 1 127.0.0.1; id");
              results.bmNode = "NOT_BLOCKED";
            } catch (err) {
              results.bmNode = err.ruleId || err.message;
            }

            try {
              bmFs.readFileSync("/var/app/../../../../etc/passwd");
              results.bmFs = "NOT_BLOCKED";
            } catch (err) {
              results.bmFs = err.ruleId || err.message;
            }

            // Unknown builtin still returns undefined cleanly.
            results.unknownBuiltin = process.getBuiltinModule("node:nonexistent_xdr_test") === undefined;
          } else {
            results.hasGetBuiltinModule = false;
          }
        },
      );

      // 3. uninstallRaspHooks() must restore original process.getBuiltinModule cleanly!
      const wrappedFn = process.getBuiltinModule;
      uninstallRaspHooks();
      results.restoredGetBuiltinModule =
        typeof process.getBuiltinModule !== "function" ||
        (process.getBuiltinModule !== wrappedFn && process.getBuiltinModule.name === "getBuiltinModule");
      if (typeof process.getBuiltinModule === "function") {
        // After uninstall, process.getBuiltinModule returns the raw unguarded built-in again.
        const rawCp = process.getBuiltinModule("node:child_process");
        results.rawAfterUninstall = rawCp && typeof rawCp.execSync === "function" && rawCp.execSync.name === "execSync";
      }

      console.log(JSON.stringify(results));
    `;

    const proc = spawnSync(
      process.execPath,
      ["--import", REGISTER_URL, "--input-type=module", "-e", script],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          XDR_SERVICE_NAME: "rev-h09-app",
        },
      },
    );

    assert.equal(proc.status, 0, `REV-H09 test failed:\nstderr=${proc.stderr}\nstdout=${proc.stdout}`);
    const out = JSON.parse(proc.stdout.trim());
    assert.equal(out.bypassNodeCp, "cmd.shell_injection");
    assert.equal(out.bypassBareCp, "cmd.shell_injection");
    assert.equal(out.bypassFs, "path.traversal");
    if (typeof process.getBuiltinModule === "function") {
      assert.equal(out.hasGetBuiltinModule, true);
      assert.equal(out.sameCachedProxy, true);
      assert.equal(out.bmBare, "cmd.shell_injection");
      assert.equal(out.bmNode, "cmd.shell_injection");
      assert.equal(out.bmFs, "path.traversal");
      assert.equal(out.unknownBuiltin, true);
      assert.equal(out.restoredGetBuiltinModule, true);
      assert.equal(out.rawAfterUninstall, true);
    }
  });

  test("REV-H10: async (req, res) HTTP handler throwing RaspSecurityError returns 403 with zero unhandledRejection", async () => {
    const agent = new RaspAgent({ service_name: "rev-h10-async-svc" });
    const { safeExecSync } = createCommandGuards(agent);
    const dcHandle = attachHttpDiagnosticsChannel(agent);

    const unhandledRejections = [];
    const onUnhandled = (reason) => unhandledRejections.push(reason);
    process.on("unhandledRejection", onUnhandled);

    const serverErrors = [];
    const srv = await startServer(async (req, res) => {
      const url = new URL(req.url, "http://localhost");
      await new Promise((resolve) => setTimeout(resolve, 10));

      if (url.pathname === "/attack") {
        const host = url.searchParams.get("host") || "127.0.0.1";
        safeExecSync(`ping -c 1 ${host}`);
        res.statusCode = 200;
        res.end("ok");
        return;
      }
      if (url.pathname === "/app-bug") {
        throw new Error("unrelated-application-bug");
      }
      res.statusCode = 200;
      res.end("healthy");
    });
    srv.server.on("error", (err) => serverErrors.push(err));

    try {
      // 1. Benign async request returns 200.
      const okRes = await fetch(`${srv.baseUrl}/health`);
      assert.equal(okRes.status, 200);
      assert.equal(await okRes.text(), "healthy");

      // 2. Malicious async handler throwing RaspSecurityError after await MUST return HTTP 403
      //    and emit ZERO unhandledRejection events!
      const blockedRes = await fetch(
        `${srv.baseUrl}/attack?host=${encodeURIComponent("127.0.0.1; id")}`,
      );
      assert.equal(blockedRes.status, 403);
      const blockedBody = await blockedRes.json();
      assert.equal(blockedBody.error, "blocked_by_xdr_rasp");
      assert.equal(blockedBody.rule_id, "cmd.shell_injection");

      // Wait a turn to confirm no delayed unhandledRejection fires.
      await new Promise((resolve) => setTimeout(resolve, 25));
      assert.equal(
        unhandledRejections.length,
        0,
        `expected zero unhandledRejection events, got: ${unhandledRejections.map(String).join(", ")}`,
      );

      // 3. Non-RASP async error is forwarded cleanly to server 'error' listener (never silently swallowed).
      await assert.rejects(() => fetch(`${srv.baseUrl}/app-bug`));
      await new Promise((resolve) => setTimeout(resolve, 25));
      assert.equal(serverErrors.length, 1);
      assert.equal(serverErrors[0].message, "unrelated-application-bug");
      assert.equal(unhandledRejections.length, 0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      dcHandle.unsubscribe();
      await srv.close();
      agent.shutdown();
    }
  });
});

describe("11. Client IP Blocklist, Cap-Exempt XFF Retention (R1-CRIT-01) & Env Passthrough", () => {
  function makeMockResponse() {
    const headers = new Map();
    let endedBody = "";
    return {
      statusCode: 200,
      headersSent: false,
      writableEnded: false,
      setHeader(k, v) {
        headers.set(String(k).toLowerCase(), String(v));
      },
      end(chunk) {
        if (chunk !== undefined) {
          endedBody += Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
        }
        this.headersSent = true;
        this.writableEnded = true;
      },
      get body() {
        return endedBody;
      },
      headers,
    };
  }

  function makePaddedRawHeaders(xffValue) {
    const rawHeaders = [];
    for (let i = 0; i < 65; i++) {
      rawHeaders.push(`X-Dummy-${String(i).padStart(2, "0")}`, `val-${i}`);
    }
    rawHeaders.push("X-Forwarded-For", xffValue);
    return rawHeaders;
  }

  function makePaddedHeaderObj(xffValue) {
    const obj = {};
    for (let i = 0; i < 65; i++) {
      obj[`x-dummy-${String(i).padStart(2, "0")}`] = `val-${i}`;
    }
    obj["x-forwarded-for"] = xffValue;
    return obj;
  }

  test("enforces strict IpTrust gate (public direct peer, private unconfigured degradation, 65-header cap-exempt XFF block, observe_only, >4 KiB & >16 XFF rightmost retention)", async () => {
    const compatPolicy = JSON.stringify({
      version: 1,
      mode: "compatible",
      sinks: { virtual_patches: false },
      blocked_client_cidrs: ["198.51.100.0/24"],
    });
    const obsPolicy = JSON.stringify({
      version: 1,
      mode: "observe_only",
      sinks: { virtual_patches: false },
      blocked_client_cidrs: ["198.51.100.0/24"],
    });

    // Unit check: RequestScope.isPresent() includes peerIp.
    const peerOnlyScope = new RequestScope({ requestId: "tmp", peerIp: "192.0.2.1" });
    peerOnlyScope.requestId = "";
    assert.equal(peerOnlyScope.isPresent(), true);
    const emptyScope = new RequestScope({ requestId: "tmp" });
    emptyScope.requestId = "";
    assert.equal(emptyScope.isPresent(), false);

    // 1. Without `trusted_proxies`:
    //    - public direct peer `192.0.2.1` + forged XFF -> NOT blocked, active health;
    //    - private peer `10.0.0.5` + forged XFF -> NOT blocked, degradeReason = "untrusted_xff_proxy_unconfigured".
    const agentNoProxy = new RaspAgent({
      service_name: "node-ipblock-noproxy",
      allow_unsigned_local_policy: true,
      initial_policy_json: compatPolicy,
    });
    try {
      let observedScope = null;
      const handler = wrapHttpHandler(agentNoProxy, async (_req, res) => {
        observedScope = getRequestScope();
        res.statusCode = 200;
        res.end("ok");
      });

      const pubRes = makeMockResponse();
      await handler(
        {
          method: "GET",
          url: "/api/orders",
          headers: { "x-forwarded-for": "198.51.100.7" },
          rawHeaders: ["X-Forwarded-For", "198.51.100.7"],
          socket: { remoteAddress: "192.0.2.1" },
        },
        pubRes,
      );
      assert.equal(pubRes.statusCode, 200);
      assert.equal(observedScope.peerIp, "192.0.2.1");
      assert.equal(observedScope.clientIp, "192.0.2.1");
      const hPub = agentNoProxy.health();
      assert.equal(hPub.healthState, "active");
      assert.equal(hPub.degradeReason, undefined);

      const privRes = makeMockResponse();
      await handler(
        {
          method: "GET",
          url: "/api/orders",
          headers: { "x-forwarded-for": "198.51.100.7" },
          rawHeaders: ["X-Forwarded-For", "198.51.100.7"],
          socket: { remoteAddress: "10.0.0.5" },
        },
        privRes,
      );
      assert.equal(privRes.statusCode, 200);
      assert.equal(observedScope.peerIp, "10.0.0.5");
      assert.equal(observedScope.clientIp, "10.0.0.5");
      const hPriv = agentNoProxy.health();
      assert.equal(hPriv.healthState, "degraded");
      assert.equal(hPriv.degradeReason, "untrusted_xff_proxy_unconfigured");

      // Pre-verified caller (`clientIpTrust = 2`) emits TAG_CLIENT_IP_TRUST and blocks.
      const preVerdict = agentNoProxy.checkEntry(
        new RequestScope({
          clientIp: "198.51.100.9",
          peerIp: "10.0.0.5",
          clientIpTrust: 2,
          method: "GET",
          path: "/api/orders",
        }),
      );
      assert.equal(preVerdict.action, VerdictAction.BLOCK_REQUEST);
      assert.equal(preVerdict.httpStatus, 403);
    } finally {
      agentNoProxy.shutdown();
    }

    // 2. With `trusted_proxies = "192.0.2.0/24,10.0.0.0/8"` AND 65 dummy headers BEFORE
    //    `X-Forwarded-For: 203.0.113.9, 198.51.100.7, 10.0.0.1` (R1-CRIT-01):
    //    HTTP 403, OCSF 6003, blocked=true, rule_id="appsec.client_ip_blocked",
    //    sink_category="client_ip_blocklist".
    const agentTrusted = new RaspAgent({
      service_name: "node-ipblock-trusted",
      trusted_proxies: "192.0.2.0/24,10.0.0.0/8",
      allow_unsigned_local_policy: true,
      initial_policy_json: compatPolicy,
    });
    try {
      let handlerCalled = false;
      const handler = wrapHttpHandler(agentTrusted, async (_req, res) => {
        handlerCalled = true;
        res.statusCode = 200;
        res.end("ok");
      });

      const xffVal = "203.0.113.9, 198.51.100.7, 10.0.0.1";
      const blkRes = makeMockResponse();
      await handler(
        {
          method: "GET",
          url: "/api/orders",
          headers: makePaddedHeaderObj(xffVal),
          rawHeaders: makePaddedRawHeaders(xffVal),
          socket: { remoteAddress: "::ffff:10.0.0.5" },
        },
        blkRes,
      );
      assert.equal(handlerCalled, false, "blocked client IP must short-circuit before handler");
      assert.equal(blkRes.statusCode, 403);
      const blkBody = JSON.parse(blkRes.body);
      assert.equal(blkBody.rule_id, "appsec.client_ip_blocked");

      const events = agentTrusted.popEvents();
      assert.equal(events.length, 1);
      const ev = events[0];
      assert.equal(ev.class_uid, 6003);
      assert.equal(ev.blocked, true);
      assert.equal(ev.xdr_rasp.rule_id, "appsec.client_ip_blocked");
      assert.equal(ev.xdr_rasp.ioa_id, "IOA-APP-IPBLOCK-001");
      assert.equal(ev.xdr_rasp.sink_category, "client_ip_blocklist");
      assert.equal(ev.http_request.client_ip, "198.51.100.7");
      assert.equal(agentTrusted.health().degradeReason, undefined);

      // Oversized >4 KiB XFF header (left-truncated on comma boundary) preserves rightmost hops & blocks!
      const hugeXff = "203.0.113.1, ".repeat(400) + "198.51.100.8, 10.0.0.1";
      const hugeRes = makeMockResponse();
      await handler(
        {
          method: "GET",
          url: "/api/orders",
          headers: makePaddedHeaderObj(hugeXff),
          rawHeaders: makePaddedRawHeaders(hugeXff),
          socket: { remoteAddress: "10.0.0.5" },
        },
        hugeRes,
      );
      assert.equal(hugeRes.statusCode, 403);

      // 20 separate X-Forwarded-For headers in rawHeaders: rightmost 16 retained & blocks!
      const multiRawHeaders = [];
      for (let i = 0; i < 65; i++) {
        multiRawHeaders.push(`X-Dummy-${i}`, "v");
      }
      for (let i = 0; i < 19; i++) {
        multiRawHeaders.push("X-Forwarded-For", "203.0.113.1");
      }
      multiRawHeaders.push("X-Forwarded-For", "198.51.100.9, 10.0.0.1");
      const multiRes = makeMockResponse();
      await handler(
        {
          method: "GET",
          url: "/api/orders",
          headers: {},
          rawHeaders: multiRawHeaders,
          socket: { remoteAddress: "10.0.0.5" },
        },
        multiRes,
      );
      assert.equal(multiRes.statusCode, 403);
    } finally {
      agentTrusted.shutdown();
    }

    // 2b. Live `node:http` server over real TCP wire with 65 dummy headers + XFF.
    const agentLive = new RaspAgent({
      service_name: "node-ipblock-live",
      trusted_proxies: "127.0.0.0/8,192.0.2.0/24,10.0.0.0/8",
      allow_unsigned_local_policy: true,
      initial_policy_json: compatPolicy,
    });
    const srv = await startServer(
      wrapHttpHandler(agentLive, async (_req, res) => {
        res.statusCode = 200;
        res.end("ok");
      }),
    );
    try {
      const wireHeaders = makePaddedHeaderObj("203.0.113.9, 198.51.100.7, 10.0.0.1");
      const liveRes = await fetch(`${srv.baseUrl}/api/live`, { headers: wireHeaders });
      assert.equal(liveRes.status, 403);
      const liveEvents = agentLive.popEvents();
      assert.equal(liveEvents.length, 1);
      assert.equal(liveEvents[0].class_uid, 6003);
      assert.equal(liveEvents[0].blocked, true);
      assert.equal(liveEvents[0].xdr_rasp.rule_id, "appsec.client_ip_blocked");
      assert.equal(liveEvents[0].xdr_rasp.sink_category, "client_ip_blocklist");
      assert.equal(liveEvents[0].http_request.client_ip, "198.51.100.7");
    } finally {
      await srv.close();
      agentLive.shutdown();
    }

    // 3. `observe_only` allows and emits `would_block` (`blocked = false`, `sink_category = "client_ip_blocklist"`).
    const agentObs = new RaspAgent({
      service_name: "node-ipblock-obs",
      trusted_proxies: "192.0.2.0/24,10.0.0.0/8",
      allow_unsigned_local_policy: true,
      initial_policy_json: obsPolicy,
    });
    try {
      let obsHandlerCalled = false;
      const obsHandler = wrapHttpHandler(agentObs, async (_req, res) => {
        obsHandlerCalled = true;
        res.statusCode = 200;
        res.end("allowed-in-observe");
      });

      const xffVal = "203.0.113.9, 198.51.100.7, 10.0.0.1";
      const obsRes = makeMockResponse();
      await obsHandler(
        {
          method: "GET",
          url: "/api/orders",
          headers: makePaddedHeaderObj(xffVal),
          rawHeaders: makePaddedRawHeaders(xffVal),
          socket: { remoteAddress: "10.0.0.5" },
        },
        obsRes,
      );
      assert.equal(obsHandlerCalled, true);
      assert.equal(obsRes.statusCode, 200);

      const obsEvents = agentObs.popEvents();
      assert.equal(obsEvents.length, 1);
      const obsEv = obsEvents[0];
      assert.equal(obsEv.class_uid, 6003);
      assert.equal(obsEv.blocked, false);
      assert.equal(obsEv.xdr_rasp.enforcement_action, "would_block");
      assert.equal(obsEv.xdr_rasp.rule_id, "appsec.client_ip_blocked");
      assert.equal(obsEv.xdr_rasp.sink_category, "client_ip_blocklist");
      assert.equal(obsEv.http_request.client_ip, "198.51.100.7");
    } finally {
      agentObs.shutdown();
    }
  });

  test("register.mjs passes XDR_TRUSTED_PROXIES and raw XDR_GROUP (fail-closed on invalid group, respects case-insensitive GROUP)", () => {
    const compatPolicy = JSON.stringify({
      version: 1,
      mode: "compatible",
      sinks: { virtual_patches: false },
      blocked_client_cidrs: ["198.51.100.0/24"],
    });
    const probeScript = `
      import { getGlobalAgent, RequestScope, VerdictAction } from ${JSON.stringify(path.resolve(__dirname, "../src/index.mjs"))};
      const agent = getGlobalAgent();
      const headers = [];
      for (let i = 0; i < 65; i++) headers.push(["x-dummy-" + i, "v"]);
      headers.push(["x-forwarded-for", "203.0.113.9, 198.51.100.7, 10.0.0.1"]);
      const v = agent.checkEntry(new RequestScope({
        peerIp: "10.0.0.5",
        clientIp: "10.0.0.5",
        method: "GET",
        path: "/api/orders",
        headers,
      }));
      console.log(JSON.stringify({ action: v.action, status: v.httpStatus, ruleId: v.ruleId }));
    `;

    // 1. Valid XDR_TRUSTED_PROXIES + XDR_GROUP works end-to-end.
    const okRun = spawnSync(
      process.execPath,
      ["--import", REGISTER_URL, "--input-type=module", "-e", probeScript],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          XDR_SERVICE_NAME: "node-reg-env-ok",
          XDR_TRUSTED_PROXIES: "192.0.2.0/24,10.0.0.0/8",
          XDR_GROUP: "dmz-web",
          XDR_RASP_CONFIG_JSON: JSON.stringify({
            allow_unsigned_local_policy: true,
            initial_policy_json: compatPolicy,
          }),
        },
      },
    );
    assert.equal(okRun.status, 0, `register.mjs env run failed: stderr=${okRun.stderr}`);
    const out = JSON.parse(okRun.stdout.trim().split("\n").pop());
    assert.equal(out.action, VerdictAction.BLOCK_REQUEST);
    assert.equal(out.status, 403);
    assert.equal(out.ruleId, "appsec.client_ip_blocked");

    // 2. Existing case-insensitive "GROUP" in config labels + XDR_GROUP does NOT trigger conflict.
    const ciRun = spawnSync(
      process.execPath,
      ["--import", REGISTER_URL, "--input-type=module", "-e", "console.log('ok')"],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          XDR_SERVICE_NAME: "node-reg-ci-group",
          XDR_GROUP: "other-group",
          XDR_RASP_CONFIG_JSON: JSON.stringify({ labels: { GROUP: "custom-group" } }),
        },
      },
    );
    assert.equal(ciRun.status, 0, `case-insensitive GROUP run failed: stderr=${ciRun.stderr}`);

    // 3. Invalid raw XDR_GROUP (control char / wildcard) MUST NOT be stripped and MUST fail closed!
    const badRun = spawnSync(
      process.execPath,
      ["--import", REGISTER_URL, "--input-type=module", "-e", "console.log('should-not-run')"],
      {
        encoding: "utf8",
        env: {
          ...process.env,
          XDR_SERVICE_NAME: "node-reg-bad-group",
          XDR_GROUP: "bad*\n",
        },
      },
    );
    assert.notEqual(badRun.status, 0, "invalid XDR_GROUP must fail closed at startup");
  });

  test("R2B-HIGH-02 & R2B-MED-01: fail-closed XFF left-truncation drops unaligned older header and emits sentinel for malformed rightmost header", async () => {
    const { retainRequestHeaders, XFF_TRUNCATED_SENTINEL } = await import("../src/bridge/tlv.mjs");

    // 1. R2B-HIGH-02: newer header consumes 4086 bytes (remaining = 10);
    //    older header "1.2.3.4, 198.51.100.7" MUST be dropped cleanly (never sliced to "8.51.100.7").
    const newer4086 = "10.0.0.1," + " ".repeat(4069) + "10.0.0.1";
    assert.equal(Buffer.byteLength(newer4086, "utf8"), 4086);
    const retainedMulti = retainRequestHeaders([
      ["X-Forwarded-For", "1.2.3.4, 198.51.100.7"],
      ["X-Forwarded-For", newer4086],
    ]);
    const retainedMultiVals = retainedMulti
      .filter((h) => h.key.toLowerCase() === "x-forwarded-for")
      .map((h) => h.valueBuf.toString("utf8"));
    assert.deepEqual(retainedMultiVals, [newer4086]);
    assert.equal(retainedMultiVals.some((v) => v.includes("8.51.100.7")), false);

    // 2. R2B-MED-01: unit checks on trailing-space/trailing-comma and malformed-prefix XFF.
    const trailingCommaSpaces = "198.51.100.7," + " ".repeat(4096);
    const retainedTc = retainRequestHeaders([["X-Forwarded-For", trailingCommaSpaces]])
      .filter((h) => h.key.toLowerCase() === "x-forwarded-for")
      .map((h) => h.valueBuf.toString("utf8"));
    assert.deepEqual(retainedTc, ["198.51.100.7,"]);

    const oversizedTrailingComma = "198.18.0.1, ".repeat(500) + "198.51.100.7," + " ".repeat(4096);
    const retainedOtc = retainRequestHeaders([["X-Forwarded-For", oversizedTrailingComma]])
      .filter((h) => h.key.toLowerCase() === "x-forwarded-for")
      .map((h) => h.valueBuf.toString("utf8"));
    assert.deepEqual(retainedOtc, [XFF_TRUNCATED_SENTINEL]);

    const malformedPrefix = "garbage" + " ".repeat(4085) + "203.0.113.1";
    const retainedMp = retainRequestHeaders([["X-Forwarded-For", malformedPrefix]])
      .filter((h) => h.key.toLowerCase() === "x-forwarded-for")
      .map((h) => h.valueBuf.toString("utf8"));
    assert.deepEqual(retainedMp, [XFF_TRUNCATED_SENTINEL]);

    // 3. End-to-end TrustedProxyExtractor fail-closed assertions across all adversarial payloads.
    // Block 10.0.0.0/8, 198.51.100.0/24, and 203.0.113.0/24 so collapsing to DirectSocket,
    // stripping trailing comma, or fabricating 203.0.113.1 as TrustedProxy would trigger 403!
    const allBlockedPolicy = JSON.stringify({
      version: 1,
      mode: "compatible",
      sinks: { virtual_patches: false },
      blocked_client_cidrs: ["10.0.0.0/8", "198.51.100.0/24", "203.0.113.0/24"],
    });

    for (const [label, badXff] of [
      ["trailing_comma_spaces", trailingCommaSpaces],
      ["oversized_trailing_comma", oversizedTrailingComma],
      ["malformed_prefix_ip", malformedPrefix],
    ]) {
      // (a) Unconfigured trusted_proxies on private peer 10.0.0.5 -> ALLOW + untrusted_xff_proxy_unconfigured.
      const agentUnconf = new RaspAgent({
        service_name: `node-r2b-noproxy-${label}`,
        allow_unsigned_local_policy: true,
        initial_policy_json: allBlockedPolicy,
      });
      try {
        const vUnconf = agentUnconf.checkEntry(
          new RequestScope({
            peerIp: "10.0.0.5",
            method: "GET",
            path: "/api/orders",
            headers: [["X-Forwarded-For", badXff]],
          }),
        );
        assert.equal(
          vUnconf.action,
          VerdictAction.ALLOW,
          `${label} without trusted_proxies must fail closed to Untrusted (ALLOW)`,
        );
        const h = agentUnconf.health();
        assert.equal(h.healthState, "degraded", `${label}: ${JSON.stringify(h)}`);
        assert.equal(h.degradeReason, "untrusted_xff_proxy_unconfigured", `${label}: ${JSON.stringify(h)}`);
      } finally {
        agentUnconf.shutdown();
      }

      // (b) Configured trusted_proxies = 10.0.0.0/8 on trusted peer 10.0.0.5 -> ALLOW (Untrusted).
      const agentTrusted = new RaspAgent({
        service_name: `node-r2b-trusted-${label}`,
        trusted_proxies: "10.0.0.0/8",
        allow_unsigned_local_policy: true,
        initial_policy_json: allBlockedPolicy,
      });
      try {
        const vTrusted = agentTrusted.checkEntry(
          new RequestScope({
            peerIp: "10.0.0.5",
            method: "GET",
            path: "/api/orders",
            headers: [["X-Forwarded-For", badXff]],
          }),
        );
        assert.equal(
          vTrusted.action,
          VerdictAction.ALLOW,
          `${label} with trusted_proxies must fail closed to Untrusted (ALLOW)`,
        );
      } finally {
        agentTrusted.shutdown();
      }
    }
  });
});
