# XDR Network Defense Plane (`planes/network`)

`planes/network/ndr-sensor` (`xdr-ndr-sensor`) is a **strictly passive, read-only Network Detection and Response (NDR) sensor** for the XDR monorepo. It operates off a SPAN/TAP mirror port or offline packet captures to provide independent wire-level intrusion detection, encrypted-traffic threat detection, passive asset discovery, and out-of-band forensic artifact retrieval with **zero runtime or code coupling** to `planes/host` or `planes/app`.

## 1. Pure Passive Read-Only Architecture

- **Zero inline interference**: `xdr-ndr-sensor` NEVER creates a TX ring, NEVER injects TCP RSTs, NEVER touches netfilter/nftables/XDP-TX/tc-egress, and does NOT perform inline DoS dropping.
- **Capture backends**:
  - **Linux live capture**: `AF_PACKET` (`SOCK_RAW`) `TPACKET_V3` `PACKET_RX_RING` `mmap` with `PACKET_QDISC_BYPASS`, hardware metadata propagation (`TP_STATUS_VLAN_VALID` / `TP_STATUS_CSUMNOTREADY`), `PACKET_FANOUT_HASH` / `PACKET_FANOUT_QM` strictly **without** `PACKET_FANOUT_FLAG_DEFRAG` (so IP fragments always reach `xdr-netsec-engine`'s `IpDefragPool`), and kernel drop visibility via `PACKET_STATISTICS`.
  - **Cross-platform offline capture**: Pure-Rust zero-C-dependency `.pcap` (LE/BE, microsecond `0xa1b2c3d4` & nanosecond `0xa1b23c4d`, Ethernet `1` / Raw IP `101` / Linux SLL `113` / SLL2 `276`) and `.pcapng` (`SHB`, `IDB` with `if_tsresol`/`if_tsoffset`, `EPB`, `SPB`, mixed-endian sections).
  - **Multi-worker symmetric inner-flow sharding**: Unwraps up to 3 tunnel layers (`802.1Q`, `QinQ`, `VXLAN`, `Geneve`, `GRE`/`ERSPAN`, `MPLS`, `PPPoE`, `IP-in-IP`) so both directions of plain or tunneled flows (and all fragments of a datagram) deterministically route to the same `NetSecWorker` shard.
- **Cross-plane correlation**: Emits canonical Corelight **`Community ID v1`** (`xdr-proto`, configurable via `XDR_COMMUNITY_ID_SEED`), enabling O(1) correlation with host `4001` (`community_id` / `xdr.nat_community_id`) and SIEM records without cross-plane IPC.
- **Recommended SPAN NIC tuning (Linux)**: Disable hardware coalescing offloads (`ethtool -K <iface> gro off lro off tso off gso off`) on the passive capture interface so wire-level TCP evasion segments arrive intact.

## 2. CLI & Environment Reference

### CLI Usage

```bash
# Deterministic offline replay of .pcap or .pcapng into OCSF JSONL
xdr-ndr-sensor replay --pcap capture.pcapng [--policy policy.json] [--out events.ocsf.jsonl] [--seed 0] [--data-dir /tmp/ndr]

# Live passive daemon mode (reads XDR_* environment variables)
xdr-ndr-sensor daemon --interface eth1 [--workers 4] [--data-dir /var/lib/xdr/ndr-sensor]

# Lab continuous replay daemon
xdr-ndr-sensor daemon --pcap-loop capture.pcap --data-dir /tmp/ndr

# Print version
xdr-ndr-sensor version
```

### Key Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `XDR_UPSTREAM_MODE` | `direct` | `direct` \| `master` |
| `XDR_CONTROL_MODE` | `grpc` | `grpc` \| `https-json` \| `static` |
| `XDR_DATA_SINK` | `otlp-grpc` (`jsonl` in `static` without endpoint) | `otlp-grpc` \| `otlp-http` \| `jsonl` |
| `XDR_SERVER` / `XDR_OTLP_ENDPOINT` / `XDR_CONTROL_ENDPOINT` | — | Upstream data/control endpoints (strict mTLS via `XDR_CA` / `XDR_CERT` / `XDR_KEY`) |
| `XDR_JSONL_PATH` | `<data_dir>/events.ocsf.jsonl` | OCSF JSONL output path or `-` / `stdout` |
| `XDR_KEEPALIVE_INTERVAL_SECS` | `1800` (`1..=86400`) | Idle keepalive period with `±10%` jitter; fails closed on `0` or invalid values |
| `XDR_COMMUNITY_ID_SEED` | `0` (`0..=65535`) | Corelight `Community ID v1` seed matching host/SIEM |
| `XDR_NDR_IFACE` | — | Linux SPAN/TAP interface for `AF_PACKET TPACKET_V3` |
| `XDR_NDR_WORKERS` | `1` (`1..=64`) | Capture worker count |
| `XDR_NDR_PROMISC` | `true` | Enable `PACKET_MR_PROMISC` on capture NIC |
| `XDR_NDR_FANOUT_GROUP` / `XDR_NDR_FANOUT_MODE` | `42` / `hash` | Multi-worker fanout group & mode (`hash` \| `qm`, never `DEFRAG`) |
| `XDR_NDR_DATA_DIR` | `/var/lib/xdr/ndr-sensor` | Root for `spool/`, `pcap-ring/`, `carved/`, `staging/`, `network-policy.dsse.json` |
| `XDR_NDR_PCAP_DIR` / `XDR_NDR_PCAP_MAX_BYTES` | `<data_dir>/pcap-ring` / `256 MiB` | Two-tier PCAP ring (85% rolling normal + 15% alert-pinned reserve) |
| `XDR_NDR_PCAP_PER_FLOW_MAX_BYTES` | `4 MiB` | Per-flow PCAP capture budget preventing elephant flows from flushing the ring |
| `XDR_NDR_EXTRACTED_DIR` / `XDR_NDR_EXTRACTED_MAX_BYTES` | `<data_dir>/carved` / `128 MiB` | SHA-256 deduplicated carved-file vault |
| `XDR_NDR_STATIC_POLICY_PATH` | — | Local policy file loaded in `static` control mode |

## 3. OCSF Event Mapping & Priority Tiers

All events carry `xdr.probe_layer = "network"` and flow/detection events carry canonical `xdr.community_id` + `connection_info.community_uid`:

| OCSF `class_uid` | Priority | Content |
| --- | --- | --- |
| `2004` | `Critical` (`Alerting`) / `Standard` (`ObserveOnly`) | Intrusion findings (DPI SQLi/RCE, HTTP smuggling, DNS tunneling, TCP/IP/tunnel evasion, TI hits, *Whisper* DFT/cross-flow beacon, *HyperVision* lateral scan); eligible for the 15% `Spool` reserve |
| `4001` | `Low` | Flow telemetry (`xdr_rtt_ms`, `shunted`, tunnel metadata, bytes/packets) |
| `4002` | `Low` | HTTP/1.x paired/timed-out transactions (`xdr_http_header_fp`) |
| `4003` | `Low` | DNS UDP/TCP transactions (query, answers, label entropy/length) |
| `4014` | `Low` | TLS 1.0–1.3 & QUIC v1/v2 Initial handshake telemetry (BSD `JA4`, SNI, neutral `xdr_tls_server_fp`) |
| `1001` | `Standard` | Stream-carved file notifications (`xdr.event_kind = "network_carved_file"`, `xdr.artifact_id = <sha256>`) |
| `5001` | `Standard` | Passive network asset inventory (`xdr.snapshot.kind = "passive_network_assets"`, zero NTLM Type-3 credentials) and idle keepalive (`xdr.keepalive = "true"`, `xdr.event_kind = "keepalive"`) |
| `5020` | `Standard` / `Critical` | Periodic sensor self-audit (including `AF_PACKET` kernel RX drops) and immediate `Critical` boot-time `xdr.policy.integrity_tampered` alert |

## 4. Zero-Trust Control Plane & Out-of-Band Forensics

- **DSSE v1 + TUF-lite (`ProbeLayer::Network = 3`)**: `APPLY_NETWORK_POLICY (22)` and fleet-scoped `network_policy` bundles are verified against pinned `TrustState` (`policy_signer`, `min_valid_key_epoch`, monotonic `policy_version`), hot-swapped lock-free via `ArcSwap`, and atomically persisted (`0600`) to `network-policy.dsse.json`.
- **Boot-time cold integrity verification**: On startup, `network-policy.dsse.json` is re-verified before remote registration. Any offline tampering preserves the file for forensics, falls back to built-in default rules (never going blind), flags `policyIntegrityTampered = true` in `Health`, and emits a `Critical` `5020` alert.
- **Forensic `FETCH_ARTIFACT`**:
  - `NETWORK_PCAP (5)`: Validates `artifact_id` against strict Corelight `Community ID v1` (`^1:[A-Za-z0-9+/]{27}=$`), pins matching ring blocks via refcount guards, slices matching packets into a UUIDv4 staging `.pcap`, and streams via fixed `Content-Length` presigned `PUT` (anti-SSRF IP/header checks, zero `3xx` redirect following, `<= 4` concurrent uploads, `expected_sha256` dedup short-circuit).
  - `NETWORK_EXTRACTED_FILE (6)`: Validates `artifact_id` against strict 64-char lowercase hex SHA-256 (`^[0-9a-f]{64}$`), opens via root-confined `xdr-safepath` (`O_NOFOLLOW`), and uploads out-of-band.
  - Host/app-only OpenC2 commands (`KILL_PROCESS`, `ISOLATE_HOST`, `EXEC`, `APPLY_POLICY`, `APPLY_APP_POLICY`, `SET_WORKLOAD_ISOLATION`, etc.) and host/app artifact kinds are rejected with `Status::Unsupported`.

## 5. License Purity

All Rust code in `crates/xdr-netsec-engine` and `planes/network/ndr-sensor` is an original clean-room **Apache-2.0** implementation with zero GPLv2, AGPL-3.0, or FoxIO License 1.1 dependencies. TLS/QUIC client fingerprinting implements only the **BSD-3-Clause `JA4`** specification; server metadata and RTT fields use neutral RFC-derived names (`xdr_tls_server_fp`, `xdr_http_header_fp`, `xdr_rtt_ms`).
