# XDR Master (`master/`) — 100% Deterministic Multi-Tier Control, Watchdog & Regional Correlator

`master/` is Tier 3 of the XDR Monorepo: a single-binary, zero-middleware, **100% deterministic** control plane, cascading watchdog, regional cross-host/cross-plane correlator, and edge noise-folding aggregator. It contains **zero AI/LLM or probabilistic scoring**, holds **zero online signing private keys**, and depends strictly unidirectionally on Tier 1 `crates/*` (zero coupling to `planes/*`).

- `master/server/` (`xdr-master`): Multi-tier Master daemon & embeddable Rust library.
- `master/ctl/` (`xdr-ctl`): Offline Zero-Key signing, policy pre-flight verification, and multi-party M-of-N root-recovery CLI.

---

## 1. Four Physically Isolated Conduits & Trust Boundaries

`xdr-master` separates control, telemetry, forensic uploads, and operator administration onto distinct listeners and TLS trust anchors:

| Conduit | Endpoints | TLS / Auth Boundary | Key Safeguards |
| --- | --- | --- | --- |
| **Southbound Control** | gRPC `xdr.agent.v1.AgentService`<br>HTTP `POST /v1/xdr/{enroll,poll,receipts}` | Fleet mTLS (`probe_ca` + optional `master_peer_ca`); non-loopback fails closed without mTLS | HTTP/2 `64 KiB` stream / `128 KiB` connection windows; 10s TLS/header timeouts & isolated connection semaphore; persistent `cert_fp <-> agent_id` binding (`<data_dir>/fleet-bindings.json`, `0600`); untrusted leaf `labels["agent_id"]`/`labels["master_node_id"]` rejected; `403` / `PermissionDenied` on cross-probe spoofing. |
| **Southbound Data** | OTLP gRPC `LogsService/Export`<br>OTLP HTTP `POST /v1/logs` (protobuf & JSON, optional `gzip`) | Fleet mTLS (`probe_ca` + optional `master_peer_ca`); non-loopback fails closed without mTLS | `4 MiB` cap on BOTH raw wire body and streaming `flate2` decompression (constant-memory gzip-bomb defense); `15s` body & `10s` header timeouts; isolated connection semaphore; fail-closed `AnyValue` & JSON depth `<= 16`; two-phase atomic batch validation; dedicated per-`agent_id` normal & Critical/keepalive token buckets; **whole-batch atomic rejection** above `80%` queue occupancy (`rejected_log_records == batch_len`, `0` enqueued), reserving top `20%` exclusively for pure-`Critical`/watchdog batches. |
| **Out-of-Band Artifact Upload** | `PUT /v1/xdr/artifacts/upload/{token}`<br>(alias `PUT /v1/artifacts/{token}`) | **Server-only TLS (`with_no_client_auth`)**; non-loopback fails closed without TLS | 256-bit CSPRNG one-time tokens (`TTL <= 15m`) stored **only as `SHA-256(token)`**; atomic `Issued -> Consuming` flip before reading body (defeats concurrent double-PUT races -> `409`); requires exact `Content-Length` (`411` on any `Transfer-Encoding`, `413` on oversize); global disk quota (`507`); `0700`/`0600` UUID staging with cancel-safe RAII drop cleanup releasing quota + token and SHA-256 verification. |
| **Management Admin API** | `POST /v1/admin/{rollouts,commands,trust,artifacts/issue-token,fleet/verified-ip,lifecycle/*}`<br>`GET /v1/admin/{fleet,rollouts,incidents,watchdog,metrics,routes}` | Loopback default (`127.0.0.1`); auth required by default (non-loopback also requires TLS) | Fixed-length SHA-256 constant-time `>= 256-bit` Bearer token and/or cryptographically disjoint `admin_ca` (validated disjoint from BOTH `probe_ca` and `master_peer_ca` at startup); isolated connection semaphore & 10s header timeout. |

---

## 2. Zero-Key `xdr-ctl` + `xdr-master` Workflow & Staged Rollouts

1. **Zero-Key Invariant**: `xdr-master` loads only public keys (`TrustState` JSON, verified via `xdr-safepath` FD checks) and rejects any config or trust file containing private-key fields (including `xdr-ctl keygen` outputs such as `privkey_hex`, `secret_hex`, `seed_hex`, and PEM private keys; `MasterConfig` enforces `deny_unknown_fields`). All DSSE v1 envelopes (`OpenC2Command`, `PolicyBundle`, `TrustRotation`, `RootRecovery`) are signed offline by `xdr-ctl` and relayed byte-for-byte unchanged.
2. **Pre-Flight Verification**: Before queuing any rollout or command (including inline OpenC2 `policy_json`/`config_json` and sub-Master downstream relays), `xdr-master` performs full `ed25519-dalek` `verify_strict`, `payloadType` domain separation, `key_epoch` bounds, strict `PolicyBundlePayload.scope` validation (`"fleet"` or exact target `agent_id`), inner-vs-outer version consistency, `OpenC2CommandEnvelope::validate_safety()`, and Tier 1 compiler validation:
   - `lsm_policy` -> `xdr_lsm_policy::compiler::compile_with_protected_exes` (including standard `xdr-agent` paths)
   - `app_policy` -> `xdr_appsec_engine::CompiledAppPolicy::compile`
   - `network_policy` -> `xdr_netsec_engine::CompiledNetSecPolicy::compile`
3. **Forward-Monotonic Rollback & Baseline-Delta Circuit Breaker**:
   - Because probes enforce strictly monotonic policy versions, optional `rollback_bundle`s MUST satisfy `rollback_version > target_version` (non-monotonic rollbacks are rejected at submission).
   - Staged rings (`Canary -> Ring1 -> Ring2 -> Global`) capture pre-ring degraded baselines and trip `Halted` only when **newly** degraded/tampered/silent authenticated probes in the active ring satisfy **both** `new_degraded >= min_degraded_count` and `new_degraded_ratio >= max_degraded_ratio`.
   - `Halted` is atomically persisted (`tmp + sync_all + rename`) so restarts never auto-resume, and the forward-monotonic recovery bundle is dispatched exclusively to the affected ring.

---

## 3. Multi-Tier Cascade (`A -> B -> C -> D`) & Anti-SSRF Watchdog

Isolated network zones cascade as a loop-free tree (`Leaf A -> Zone Master B -> Regional Master C -> Root Master D`, max depth `16`), requiring firewall rules only between adjacent tiers:

- **Cryptographic Sub-Master Gating**: `PROBE_LAYER_MASTER (5)` registration requires either a certificate chained to `master_peer_ca` or an explicit `allowed_sub_masters` fingerprint pin. Ordinary leaf probe certificates attempting `PROBE_LAYER_MASTER`, route hijacking, or injecting `xdr.watchdog.*` are rejected (`403`/`PermissionDenied`), and cross-branch route hijack attempts emit `Critical` `xdr.watchdog.route_conflict`.
- **Zero-Event Dual-Conduit Keepalive (`XDR_KEEPALIVE_INTERVAL_SECS`)**: Default `1800s` (30 min, valid `1..=86400`, fail-closed on `0`/invalid, `±10%` deterministic jitter). Direct-child data keepalives (`xdr.keepalive = "true"`, `class_uid = 5001`) update `last_data_seen_ms` and are **consumed hop-locally** (never forwarded verbatim or written to Protected `xdr-spool`).
- **Hierarchical Dispatch & Durable Receipt Bubbling**: `D -> C -> B -> A` routes raw DSSE envelopes down `SubtreeRouteTable` (applying `TrustRotation` to each Master's own `TrustState` before forwarding new-epoch bundles); terminal receipts persist in `<data_dir>/cascade-receipts.json` and bubble `A -> B -> C -> D` reliably across restarts.
- **Trusted `LifecycleRegistry` vs. Untrusted `Health.stopping`**:
  - Only out-of-band Admin API `Decommissioned` or unexpired `Maintenance` suppresses missed-keepalive alerts (`NormalDecommission`).
  - Untrusted client-reported `Health.stopping` NEVER yields silent suppression: it grants only a short grace window (`30s` / `60s` shutdown) before mandatory `ActiveBackChecker` verification, emits `xdr.watchdog.link_break` if unreachable, keeps passive-witness surveillance active, and emits immediate `Critical` `xdr.watchdog.host_alive_after_graceful_stop` if the host remains alive or later resumes traffic.
- **Layer-Aware Anti-SSRF `ActiveBackChecker`**:
  - Probes ONLY immutable mTLS `peer_addr` (excluding shared NAT across distinct host identities) or operator-`verified_ip` (`POST /v1/admin/fleet/verified-ip`) — **never** untrusted `RegisterRequest.ip_addrs`.
  - Enforces `backcheck_allowed_cidrs` and hard-denies `0.0.0.0/8`, loopback (`127.0.0.0/8`, `::1`), link-local/IMDS (`169.254.0.0/16`, `100.100.100.200`, `168.63.129.16`, `fe80::/10`, `fd00:ec2::254`), unspecified/broadcast/multicast, container bridge gateways, and this Master's own local interface IPs (`if-addrs`); max 3 ports, zero payload bytes, `timeout <= 2s`, `1.2 <= grace_multiplier <= 10.0`, global `Semaphore(16)`.
  - Combines TCP results with passive cross-witness checks (`NdrFlowIndex` / `OutboundFlowIndex`) to catch tampered probes behind DROP-all host firewalls, separates `APPLICATION` app ports from host management ports (`22`/`3389`) so host-only reachability yields `AppProcessDownHostAlive` rather than false RASP tamper, and applies stratified sampling (`<= 32`) on mass disconnects (`xdr.watchdog.mass_disconnect`).
- **Exact `broken_edge`, Quorum Protection & 3-Phase Reconciliation**:
  - `xdr.watchdog.*` alerts bypass the hold buffer and 30-minute idle timer for immediate escalation with authenticated `observer_chain_to_root`, exact `broken_edge` (`A->B` / `B->C` / `C->D`), and `affected_subtree_probes`.
  - Severing a sub-Master marks descendants `BehindBrokenMaster`, shifting active rollouts over `> 25%` uncertain probes into `PausedAwaitingQuorum` (preventing false rollback). On reconnect, `Reconciling` compares the fresh subtree against the pre-disconnect snapshot and emits `xdr.watchdog.probe_vanished_after_reconnect` for any vanished probe.

---

## 4. Deterministic Cross-Host/Cross-Plane Correlation & 90%+ Edge Noise Folding

- **Per-Agent Quota Isolation**: `ProcessLineageIndex`, `OutboundFlowIndex` (8-slot candidate rings), `InboundAnchorIndex` (2h TTL for late `Spool` retroactive stitching), `NdrFlowIndex`, `TraceIndex`, and `RegionalHoldBuffer` enforce global + per-`agent_id` quotas, evicting over-quota producers first so one noisy host cannot evict victim context.
- **Anti-Poisoning Clock Calibration**: Absent `reportedUnixMs` (e.g., RASP) keeps `offset = 0`; active heartbeats use a 9-sample median clamped to `±15m`; future timestamps are clamped with `timestamp_anomaly` and open a widened exact-`community_id` fallback window (`300s`).
- **Post-NAT & Cross-Plane Stitching**: When `xdr.nat_community_id` / `nat_conn_tuple` exists, only the post-NAT wire key is indexed for cross-host stitching; shared `non_unique_ip` addresses never stitch cross-host; ambiguous `<= 1s` competing processes degrade to `LateralInferred`; NDR observations enrich stitched edges (`NdrWitnessedFlow`); RASP and host events link via `trace_id` (`AppRequestHandled`); 60m distinct-victim spray triggers milestone-deduplicated `xdr.master.lateral_spray`.
- **Bounded Causal Temporal Engine & Checksummed WAL**: O(1)-indexed evaluation over `SameProcess`, `DescendantOf(<=16)`, `SameLoginSession`, `ViaRemoteEdge`, and `ViaTraceId` with SHA-256 snapshot-hash idempotency and 2-segment rotating checksummed `CausalEdgeStore` WAL (`edges.wal.{0,1}`).
- **Edge FP Reduction & Northbound Priority Tiers**:
  - **Hard Non-Suppression Floor**: `Critical`, `5001`/`5020` snapshots, `2004`/`2005`, `enforcing`/`compatible` blocks, evasion/tamper alerts, `lateral_spray`, temporal hits, and `xdr.watchdog.*` are never suppressed.
  - **Cycle-Safe Promotion & Rollups**: Routine `Low` events wait in `RegionalHoldBuffer` (`15m` TTL). Alerts promote causal subgraphs (cycle-safe `visited` guard, `<= 16` hops, `<= 256` events with `promoted_truncated_count`); expired noise folds into compact OCSF `5020` rollups (`>= 90%` volume reduction).
  - **Northbound Export (`otlp-grpc` / `otlp-http` / `jsonl`)**: Protected events split pure-`Critical` batches into `xdr-spool`'s dedicated 15% Critical reserve under upstream outages, enforce a bounded `protected_mem` ceiling, and ack only on fail-closed `rejected_log_records == 0` (for both protobuf and JSON responses); Sheddable `5020` rollups (including cascaded sub-Master rollups) drop first during congestion without touching Protected spool space.

---

## 5. Configuration & Verification

Configure via JSON file (`XDR_MASTER_CONFIG=/etc/xdr/master.json`) or environment variables (`XDR_MASTER_NODE_ID`, `XDR_MASTER_DATA_DIR`, `XDR_MASTER_TRUST_STATE_PATH`, `XDR_MASTER_CONTROL_{GRPC,HTTP}_ADDR`, `XDR_MASTER_DATA_{GRPC,HTTP}_ADDR`, `XDR_MASTER_ARTIFACT_ADDR`, `XDR_MASTER_ADMIN_ADDR`, `XDR_MASTER_TLS_{CERT,KEY}`, `XDR_MASTER_{PROBE,PEER,ADMIN}_CA`, `XDR_MASTER_ADMIN_TOKEN`, `XDR_KEEPALIVE_INTERVAL_SECS`, `XDR_MASTER_BACKCHECK_CIDRS`).

```bash
cargo fmt -p xdr-master -- --check
cargo clippy -p xdr-master --all-targets -- -D warnings
cargo test -p xdr-master --all-targets
```
