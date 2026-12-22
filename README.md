<div align="center">

# XDR

**An open-protocol, four-tier defense-in-depth security platform**  
Host eBPF/BPF-LSM · Multi-Language In-Process RASP · Wire-Protocol Gateway · Passive NDR · Deterministic Multi-Tier Master

[![Version](https://img.shields.io/github/v/tag/LordCasser/xdr?label=version&sort=semver&color=0969da)](https://github.com/LordCasser/xdr/tags)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-Edition%202024-orange.svg)](Cargo.toml)
[![Open Standards](https://img.shields.io/badge/standards-OTLP%20%7C%20OCSF%20%7C%20DSSE%20%7C%20OpenC2-2ea44f.svg)](docs/protocol.md)

**English** | [简体中文](README.zh-CN.md)

[Why XDR](#why-xdr) · [Architecture](#architecture) · [Protection Planes](#protection-planes) · [Quick Start](#quick-start) · [Deployment Modes](#deployment-modes) · [Security Model](#security-model) · [Build & Verify](#build--verify) · [Documentation](#documentation)

</div>

---

## Overview

**XDR** is an Apache-2.0 monorepo implementing an end-to-end Extended Detection and Response platform across **host kernel**, **application runtime**, **wire-protocol boundary**, **passive network**, and **multi-tier control & regional correlation**.

Every plane speaks open standards out of the box—**CNCF OTLP Logs v1** and **OCSF JSONL** on the data plane, and **CNCF DSSE v1 (Ed25519)**, **two-tier TUF-lite**, and **OASIS OpenC2** over strict **mTLS** on the control plane—so individual sensors can ship telemetry directly to your existing observability/SIEM stack or cascade through deterministic `xdr-master` aggregation nodes without changing the upstream schema.

## Why XDR

- **Zero Cross-Plane Runtime Coupling**: Host (`xdr-agent`), 4-language RASP (`rasp-{python,go,java,node}`), wire gateway (`xdr-gateway-guard`), and passive NDR (`xdr-ndr-sensor`) run independently without local socket relays or shared daemons. Cross-plane causality stitches naturally via W3C `traceparent`, Corelight `Community ID v1`, post-NAT `xdr.nat_community_id`, `process_guid`, and `session_uid`.
- **Zero-Trust Control Plane**: Every policy bundle, OpenC2 command, trust rotation, and release manifest is cryptographically sealed in a CNCF DSSE v1 Ed25519 envelope with domain separation, strict `PolicyScope` binding (`fleet`, `service:<name>`, `group:<name>`, or single `agent_id`), monotonic versioning, and offline M-of-N root recovery. Unsigned wrapper fields are never trusted.
- **100% Deterministic, Zero-Key Master**: `xdr-master` contains **zero AI/LLM or probabilistic scoring** and holds **zero online signing private keys**. It performs cryptographic pre-flight verification, staged canary/ring rollouts, isolated-zone cascading (`A -> B -> C -> D`) with anti-SSRF watchdog back-checks, cross-host causal stitching, and `>= 90%` edge noise folding—leaving global multi-day actor/campaign clustering to your SOC/SIEM.
- **Pure-Rust, Zero-C Core Stack**: Signing (`ed25519-dalek`), TLS (`rustls`), compression (`flate2/miniz_oxide`), and vendored `protoc` eliminate external OpenSSL/zlib runtime dependencies. Core protocol, AppSec, and NetSec libraries compile cleanly to `wasm32-unknown-unknown` and `linux-musl`.
- **Clean-Room License Purity**: All Rust and multi-language RASP code is Apache-2.0; Linux CO-RE BPF C programs are `Dual BSD/GPL`; TLS/QUIC client fingerprinting implements only the clean-room **BSD-3-Clause `JA4`** specification (zero GPLv2-only, AGPL-3.0, or FoxIO License 1.1 dependencies).

---

## Architecture

XDR enforces a **four-tier unidirectional dependency DAG** (`Tier 0 -> Tier 1 -> Tier 2 / Tier 3`). Tier 1 shared crates never depend on planes or Master; Tier 2 planes never depend on each other; Tier 3 Master depends only on Tier 1 libraries.

```mermaid
flowchart TB
    subgraph T0["Tier 0 · Cross-Language Wire Contracts (proto/)"]
        PROTO_DEF["CNCF OTLP Logs v1 · xdr.agent.v1 (DSSE / OpenC2 / 5 Probe Layers)"]
    end

    subgraph T1["Tier 1 · Shared Pure-Rust Core Crates (crates/, 7 libraries)"]
        XPROTO["xdr-proto<br/>OTLP/OCSF · DSSE · TUF-lite<br/>Community ID v1 · TrustedProxyExtractor"]
        XSPOOL["xdr-spool<br/>3-Tier Priority · 85%/15% Spool<br/>Idempotent Receipts · trust-state.json"]
        XSAFE["xdr-safepath<br/>Anti-TOCTOU · Anti-Symlink<br/>19 Pseudo-FS Deny · openat2"]
        XLSM["xdr-lsm-policy<br/>Anti-Lockout Compiler<br/>584B ABI · 1:1 Simulator"]
        XAPP["xdr-appsec-engine + xdr-appsec-ffi<br/>Lexers · Bytecode · DFA · IP Blocklist<br/>Binary TLV · C/JNI/N-API/Wasm · OTLP/DSSE"]
        XNET["xdr-netsec-engine<br/>Zero-Copy DPI · Defrag/TCP Reassembly<br/>BSD JA4 · QUIC · Whisper · HyperVision"]
    end

    subgraph T2["Tier 2 · Independent Defense Data Planes (planes/, zero cross-plane coupling)"]
        HOST["Host Plane (planes/host)<br/>xdr-agent · xdr-tray (IPC isolated)<br/>CO-RE BPF Telemetry (4.18+) & LSM (5.17+)"]
        APP["Application Plane (planes/app)<br/>In-Process RASP:<br/>Python · Go (Wasm) · Java (ASM/JNI) · Node (N-API)"]
        GW["Protocol Gateway Plane (planes/gateway)<br/>xdr-gateway-guard (Pure Rust)<br/>HTTP/1.1 · FastCGI · MySQL Wire Proxy"]
        NET["Network Plane (planes/network)<br/>xdr-ndr-sensor (Passive Read-Only)<br/>AF_PACKET TPACKET_V3 · .pcap/.pcapng"]
    end

    subgraph T3["Tier 3 · Deterministic Multi-Tier Control & Aggregation (master/, zero AI / zero private keys)"]
        MASTER["xdr-master<br/>4 Isolated Conduits · Staged Rollouts · Cross-Host Correlation<br/>A → B → C → D Cascade Watchdog · ≥90% Noise Folding"]
        CTL["xdr-ctl (Offline Air-Gapped CLI)<br/>Key Ceremony · 3-Plane Pre-Flight · DSSE Signing · M-of-N Root Recovery"]
    end

    SOC["Northbound SOC / SIEM / OpenTelemetry Collector<br/>(Identical OTLP / OCSF Schema in Direct & Master Modes)"]

    PROTO_DEF --> XPROTO
    XPROTO --> HOST & APP & GW & NET & MASTER & CTL
    XSPOOL --> HOST & APP & GW & NET & MASTER
    XSAFE --> HOST & NET & MASTER
    XLSM --> HOST & MASTER & CTL
    XAPP --> APP & GW & MASTER & CTL
    XNET --> NET & MASTER & CTL

    CTL -.->|"Offline Signed DSSE Envelopes"| MASTER
    HOST & APP & GW & NET -->|"mTLS OTLP / Control (or Direct)"| MASTER
    MASTER -->|"Promoted Alerts + Folded Rollups (OTLP / OCSF)"| SOC
```

For the complete crate-level dependency graph, threat model, and XDR ↔ Master ↔ SOC responsibility split, see [docs/architecture.md](docs/architecture.md).

---

## Protection Planes

| Plane / Tier | Components | Target Platforms & Runtimes | Core Capabilities | Guide |
| --- | --- | --- | --- | --- |
| **Host** (`planes/host`) | `xdr-agent`, `xdr-tray`, `xdr-host-status-ipc`, CO-RE BPF C | Linux (4.18+ telemetry / 5.17+ BPF-LSM), Windows, macOS (dev/sim) | Dual CO-RE BPF C programs (`Dual BSD/GPL`), stateful multi-hook LSM taint blocking, anti-self-lockout compiler & simulator, Conntrack NAT + `Community ID v1`, Windows `4624–4647` logon lineage, container `openat2` artifact fetch, atomic self-defense inode sync, privileged daemon / GUI tray IPC isolation | [planes/host/README.md](planes/host/README.md) |
| **Application** (`planes/app`) | `rasp-python`, `rasp-go`, `rasp-java`, `rasp-node` | Python 3.9–3.14+, Go (`CGO_ENABLED=0`), OpenJDK 17–23 (Loom-safe), Node.js 18–22+ (ESM & CJS) | Isomorphic 4-part in-process RASP (`context/` + `sinks_common/` + `detectors_vm/` + `bridge/`) over zero-JSON binary TLV (`XDRB`/`XDRV`). Multi-dialect SQLi, Shell/`argv[]`, Path/Zip-Slip, Post-DNS SSRF/IMDS, JVM `.class` & Pickle bytecode inspection, V8 prototype pollution guard, `RUNTIME_CLASS_DUMP` forensics | [planes/app/README.md](planes/app/README.md) |
| **Protocol Gateway** (`planes/gateway`) | `xdr-gateway-guard` | Linux, macOS, Windows (`#![forbid(unsafe_code)]`) | Out-of-process sidecar/boundary wire proxy for **HTTP/1.1** (anti-smuggling, hop-by-hop stripping, bounded `413` inspection), **FastCGI** (`FCGI_KEEP_CONN` multi-request inspection), and **MySQL/MariaDB** (handshake capability stripping, bounded packet reassembly, real `SqlDialect::MySql` lexing). Honest HTTP boundary (DFA virtual patches, `IpTrust`-gated `blocked_client_cidrs`, URI traversal—zero fabricated SQL/Shell templates) | [planes/gateway/guard](planes/gateway/guard) |
| **Network** (`planes/network`) | `xdr-ndr-sensor` | Linux live (`AF_PACKET TPACKET_V3`), Cross-platform offline (`.pcap` / `.pcapng`) | Strictly passive, read-only NDR (zero TX ring, zero inline drop). 3-layer tunnel unwrapping, anti-evasion IP defrag & TCP reassembly, SIMD Aho-Corasick + bounded DFA + Fuel bytecode, Port-as-Hint L7, stream file carving, BSD `JA4` + QUIC v1/v2 Initial + *Whisper*/*HyperVision* encrypted-traffic radar, 85%/15% alert-pinned `PcapRing` | [planes/network/README.md](planes/network/README.md) |
| **Master & Signing** (`master/`) | `xdr-master`, `xdr-ctl` | Linux, macOS, Windows (`#![forbid(unsafe_code)]`) | Four physically isolated conduits (Control, Data, Artifact Upload, Admin API), persistent mTLS `cert_fp <-> agent_id` binding, zero-key 3-plane pre-flight verification, forward-monotonic canary/ring rollouts, `A -> B -> C -> D` cascade watchdog & anti-SSRF `ActiveBackChecker`, cross-host causal stitching, `>= 90%` `RegionalHoldBuffer` noise folding, offline key ceremony & M-of-N `root-recover` | [master/README.md](master/README.md) |

### Four-Language In-Process RASP Matrix

| Module | Native Bridge | Integration Entrypoint | Documentation |
| --- | --- | --- | --- |
| `planes/app/rasp-python` | `ctypes` -> `libxdr_appsec_ffi` | WSGI/ASGI middleware, `protect_web_app`, PEP 578 audit hook | [README](planes/app/rasp-python/README.md) |
| `planes/app/rasp-go` | `CGO_ENABLED=0` + `wazero` Interpreter (`//go:embed` `.wasm`, zero `PROT_EXEC`) | `rasp.Engine` middleware/wrappers & `go build -toolexec=xdr-go-weaver` | [README](planes/app/rasp-go/README.md) |
| `planes/app/rasp-java` | Pure-Rust zero-header JNI + OW2 ASM 9.7.1 | `-javaagent:rasp-agent-0.1.4.jar` (auto-loads Bootstrap Spy) | [README](planes/app/rasp-java/README.md) |
| `planes/app/rasp-node` | Node-API v8 (`xdr_rasp.node`) | `node --import ./planes/app/rasp-node/src/register.mjs app.mjs` | [README](planes/app/rasp-node/README.md) |

---

## Quick Start

### Prerequisites

- **Rust toolchain** (Edition 2024; `protoc` is vendored automatically via `xdr-proto`, and no external OpenSSL or zlib C libraries are required).
- **Optional (by component)**:
  - Linux CO-RE BPF C compilation: LLVM `clang`
  - RASP suites: Python 3.9+, Go 1.24+, JDK 17+ & Maven, Node.js 18–22+
  - Wasm target (for Go RASP / pure engines): `rustup target add wasm32-unknown-unknown`

### 1. Clone & Build the Workspace

```bash
git clone https://github.com/LordCasser/xdr.git
cd xdr

# Build all 14 Rust workspace crates
cargo build --workspace

# Verify core CLI versions
cargo run -q -p xdr-agent -- version
cargo run -q -p xdr-ndr-sensor -- version
cargo run -q -p xdr-gateway-guard -- --version
```

### 2. Try Components Locally (Zero External Infrastructure)

**Offline Passive NDR Replay (`.pcap` / `.pcapng` -> OCSF JSONL)**

```bash
cargo run -p xdr-ndr-sensor -- replay \
  --pcap /path/to/capture.pcapng \
  --out /tmp/ndr-events.ocsf.jsonl \
  --data-dir /tmp/xdr-ndr
```

**Run the Wire-Protocol Gateway Guard (Static Mode -> OCSF JSONL)**

```bash
XDR_CONTROL_MODE=static \
XDR_DATA_SINK=jsonl \
XDR_JSONL_PATH=- \
cargo run -p xdr-gateway-guard -- \
  --mode http \
  --listen 127.0.0.1:8080 \
  --upstream 127.0.0.1:18080 \
  --service demo-api
```

**Offline Zero-Trust Key Ceremony & Policy Pre-Flight (`xdr-ctl`)**

```bash
mkdir -p /tmp/xdr-keys

# Generate offline Ed25519 role keypairs (0600 + create_new)
cargo run -q -p xdr-ctl -- keygen --role root    --out-priv /tmp/xdr-keys/root1.key --out-pub /tmp/xdr-keys/root1.pub
cargo run -q -p xdr-ctl -- keygen --role command --out-priv /tmp/xdr-keys/cmd.key   --out-pub /tmp/xdr-keys/cmd.pub
cargo run -q -p xdr-ctl -- keygen --role policy  --out-priv /tmp/xdr-keys/pol.key   --out-pub /tmp/xdr-keys/pol.pub
cargo run -q -p xdr-ctl -- keygen --role release --out-priv /tmp/xdr-keys/rel.key   --out-pub /tmp/xdr-keys/rel.pub

# Assemble a public-keys-only TrustState JSON for xdr-master and probes
cargo run -q -p xdr-ctl -- root-init \
  --threshold 1 \
  --root-pub /tmp/xdr-keys/root1.pub \
  --command-pub /tmp/xdr-keys/cmd.pub \
  --policy-pub /tmp/xdr-keys/pol.pub \
  --release-pub /tmp/xdr-keys/rel.pub \
  --out /tmp/xdr-keys/trust-state.json

# Pre-flight validate an LSM / AppSec / Network policy before signing
cargo run -q -p xdr-ctl -- policy-verify --kind lsm --input /path/to/lsm-policy.json
```

**Host Agent Enrollment Workflow**

```bash
# 1. Generate local 0600 private key + CSR on the endpoint (private key never leaves the host)
cargo run -p xdr-agent -- enroll-request /tmp/xdr-enroll

# 2. After signing the CSR with your CA, atomically install credentials and agent.env
cargo run -p xdr-agent -- enroll-apply /tmp/xdr-enroll
```

---

## Deployment Modes

Data export, control transport, and upstream topology are **orthogonally decoupled** across all planes via three shared environment variables:

| Axis | Environment Variable | Supported Values | Default |
| --- | --- | --- | --- |
| **Upstream Topology** | `XDR_UPSTREAM_MODE` | `direct` · `master` | `direct` |
| **Control Plane** | `XDR_CONTROL_MODE` | `grpc` · `https-json` · `static` | `grpc` |
| **Data Sink** | `XDR_DATA_SINK` | `otlp-grpc` · `otlp-http` · `jsonl` | `otlp-grpc` (`jsonl` in `static` without endpoint) |

### Key Shared Environment Variables

| Variable | Purpose |
| --- | --- |
| `XDR_SERVER` / `XDR_OTLP_ENDPOINT` / `XDR_CONTROL_ENDPOINT` | Upstream endpoints (`otlp-http` auto-appends `/v1/logs` only on empty/`/` paths) |
| `XDR_CA` / `XDR_CERT` / `XDR_KEY` | Strict all-or-nothing mTLS triad; partial config fails closed immediately |
| `XDR_ROOT_TRUST_JSON` / `XDR_ROOT_TRUST_PATH` | Optional M-of-N offline cold root anchor (`MAX_ROOT_PUBKEYS = 16`) |
| `XDR_HOSTNAME` | Single canonical sanitized hostname (`<= 253`B) shared by control registration and OTLP `host.name` |
| `XDR_GROUP` | Cryptographic policy scope group (`group:<name>`, `1..=128`B; excluded from OTLP workload promotion) |
| `XDR_TRUSTED_PROXIES` | Comma-separated trusted reverse-proxy CIDRs/IPs for right-to-left `X-Forwarded-For` stripping (`IpTrust`) |
| `XDR_KEEPALIVE_INTERVAL_SECS` | Zero-event dual-conduit keepalive period (`1..=86400`, default `1800`s with `±10%` jitter) |
| `XDR_COMMUNITY_ID_SEED` | Shared Corelight `Community ID v1` seed (`0..=65535`, default `0`) across Host, NDR, and SIEM |

Full protocol specification, OTLP/OCSF mappings, and plane-specific variables are documented in [docs/protocol.md](docs/protocol.md).

---

## Security Model

- **End-to-End Zero Trust**: Control actions never rely on transport authentication alone. All state-changing payloads use CNCF DSSE v1 (`ed25519-dalek` `verify_strict`) bound to pinned role keys in atomic `trust-state.json`, four isolated `payloadType` domains, target `agent_id` / `PolicyScope`, `min_valid_key_epoch`, and expiration windows.
- **Anti-XFF Spoofing & Graceful Degradation**: `TrustedProxyExtractor` peels `X-Forwarded-For` strictly **right-to-left** against `XDR_TRUSTED_PROXIES` and emits explicit `IpTrust` (`direct_socket` | `trusted_proxy` | `untrusted_claim`). `blocked_client_cidrs` refuses to block on unverified proxy headers.
- **Fail-Open Business Availability, Fail-Closed Security Boundaries**: AppSec and NDR engines enforce deterministic `Fuel` step budgets and `catch_unwind` FFI boundaries so single-request blocking never crashes host applications; cryptographic verification, policy parsing, mTLS configuration, and self-defense inode hooks fail closed.
- **Double-Gated Remote Execution**: Raw shell execution (`CommandKind::Exec` / OpenC2 `start/xdr_shell_command`) is disabled by default at both compile time (`--features arbitrary-exec`) and runtime (`allowRemoteExec` / `XDR_ALLOW_EXEC`).
- **Out-of-Band Forensics**: `FETCH_ARTIFACT` (host files, process memory/binaries, Linux container `openat2(RESOLVE_IN_ROOT)`, `RUNTIME_CLASS_DUMP`, `NETWORK_PCAP`, `NETWORK_EXTRACTED_FILE`) validates paths through `xdr-safepath` and streams fixed-length `PUT` uploads directly to presigned HTTPS storage—never carrying forensic payloads over the control channel.
- **Adversarial Review Discipline**: Every OpenSpec capability evolution passes dual-gate independent read-only adversarial reviews (Gate R1 pre-implementation design review + Gate R2 post-implementation code audit). Full remediation ledger: [docs/research/08-adversarial-reviews-and-remediations.md](docs/research/08-adversarial-reviews-and-remediations.md).

---

## Repository Layout

```text
.
├── Cargo.toml                     # Root virtual Cargo workspace (14 Rust crates, Edition 2024)
├── CHANGELOG.md                   # SemVer 2.0.0 release changelog
├── AGENTS.md                      # Four-tier architecture invariants & verification gates
├── proto/                         # Tier 0: CNCF OTLP Logs v1 + xdr.agent.v1 protobuf contracts
├── crates/                        # Tier 1: 7 shared pure-Rust core libraries
│   ├── xdr-proto/                 #   OTLP/OCSF, OpenC2, Community ID v1, DSSE/TUF-lite, TrustedProxyExtractor, mTLS
│   ├── xdr-spool/                 #   3-tier priority queues, 85%/15% disk spool, receipts, trust-state.json
│   ├── xdr-safepath/              #   Anti-TOCTOU/symlink/pseudo-FS/FUSE/Windows-UNC & container openat2
│   ├── xdr-lsm-policy/            #   Declarative LSM policy model, anti-lockout compiler, 584B ABI & simulator
│   ├── xdr-appsec-engine/         #   Pure-Rust lexers, JVM/Pickle bytecode inspectors, bounded DFA, IP blocklist
│   ├── xdr-appsec-ffi/            #   Binary TLV ("XDRB"/"XDRV"), C-ABI, JNI, N-API v8, Wasm, OTLP/DSSE runtime
│   └── xdr-netsec-engine/         #   Zero-copy DPI, defrag/reassembly, L7, carving, JA4, QUIC, Whisper/HyperVision
├── planes/                        # Tier 2: Independent defense data planes (zero runtime coupling)
│   ├── host/                      #   CO-RE BPF C (telemetry + LSM), xdr-agent, xdr-tray, status-ipc, uninstall
│   ├── app/                       #   In-process RASP: rasp-python, rasp-go, rasp-java, rasp-node
│   ├── gateway/                   #   Out-of-process wire proxy: guard/ (xdr-gateway-guard: HTTP/FastCGI/MySQL)
│   └── network/                   #   Passive read-only NDR: ndr-sensor/ (xdr-ndr-sensor)
├── master/                        # Tier 3: 100% deterministic, zero-AI/zero-key control & correlation
│   ├── ctl/                       #   xdr-ctl offline signing, key ceremony & policy pre-flight CLI
│   └── server/                    #   xdr-master multi-tier cascade, watchdog, correlator & noise folder
├── docs/                          # architecture.md, protocol.md, release.md, and research/
└── openspec/                      # 8 authoritative OpenSpec capability specifications (specs/)
```

---

## Build & Verify

### Standard Rust Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets
```

<details>
<summary><strong>Full Verification Matrix (Wasm, Isolated RASP Artifacts, CO-RE BPF C, Cross-Targets & OpenSpec)</strong></summary>

```bash
# 1. xdr-proto feature matrix & 4-way zero-C wasm32 checks
cargo check -p xdr-proto --no-default-features
cargo check -p xdr-proto --no-default-features --features client
cargo check -p xdr-proto --no-default-features --features server
cargo check -p xdr-proto --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-appsec-engine --target wasm32-unknown-unknown
cargo check -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown
cargo check -p xdr-netsec-engine --target wasm32-unknown-unknown

# 2. Isolated multi-language RASP native / N-API / Wasm builds
cargo build --release -p xdr-appsec-ffi
cargo build --release -p xdr-appsec-ffi --features node-napi --target-dir target/node-napi-build
cargo build --release -p xdr-appsec-ffi --no-default-features --target wasm32-unknown-unknown

# 3. Host agent arbitrary-exec feature gate
cargo clippy -p xdr-agent --all-targets --features arbitrary-exec -- -D warnings
cargo test -p xdr-agent --all-targets --features arbitrary-exec

# 4. Dual-architecture CO-RE BPF C zero-warning compilation (x86_64 & arm64, Dual BSD/GPL)
clang -target bpfel -D__TARGET_ARCH_x86   -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry_x86.bpf.o
clang -target bpfel -D__TARGET_ARCH_arm64 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/telemetry/xdr_telemetry.bpf.c -o /tmp/xdr_telemetry_arm64.bpf.o
clang -target bpfel -D__TARGET_ARCH_x86   -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm_x86.bpf.o
clang -target bpfel -D__TARGET_ARCH_arm64 -O2 -g -Wall -Wextra -Werror -I planes/host/bpf/include -c planes/host/bpf/lsm/xdr_lsm.bpf.c -o /tmp/xdr_lsm_arm64.bpf.o

# 5. Four-language RASP test suites
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s planes/app/rasp-python/tests
(cd planes/app/rasp-go && CGO_ENABLED=0 go test -count=1 ./... && go test -race -count=1 ./...)
(cd planes/app/rasp-java && mvn test)
node --test planes/app/rasp-node/test/*.test.mjs

# 6. Cross-platform checks (Windows MinGW & Linux musl) and OpenSpec validation
CC_x86_64_pc_windows_gnu=x86_64-w64-mingw32-gcc cargo clippy -p xdr-agent -p xdr-ndr-sensor -p xdr-gateway-guard --target x86_64-pc-windows-gnu -- -D warnings
cargo clippy -p xdr-safepath -p xdr-netsec-engine --target x86_64-unknown-linux-musl -- -D warnings
cargo clippy -p xdr-lsm-policy --features aya-pod --target x86_64-unknown-linux-musl -- -D warnings
openspec validate --all
```

</details>

---

## Documentation

| Document | Scope |
| --- | --- |
| [docs/architecture.md](docs/architecture.md) | Four-tier dependency DAG, cross-plane boundaries, and XDR ↔ Master ↔ SOC split |
| [docs/protocol.md](docs/protocol.md) | Wire protocols (OTLP/OCSF/gRPC/HTTPS-JSON), DSSE/TUF-lite verification, and full env var reference |
| [docs/release.md](docs/release.md) | Five-axis versioning model, SemVer rules, lockstep manifest checklist, and DSSE release pipeline |
| [docs/research/README.md](docs/research/README.md) | Deep-dive architecture research notes and [adversarial review ledger](docs/research/08-adversarial-reviews-and-remediations.md) |
| [openspec/specs/](openspec/specs) | 8 authoritative OpenSpec capability specifications (`spec.md` + `design.md`) |
| [CHANGELOG.md](CHANGELOG.md) | Versioned release history (`v0.1.0` – `v0.1.4`) |
| [AGENTS.md](AGENTS.md) | Contributor & coding-agent architectural guardrails and pre-commit gates |

---

## Versioning & Contributing

- **Versioning**: Follows [Semantic Versioning 2.0.0](https://semver.org/) with lockstep versioning across Rust, Python, Node.js, Java, and embedded Wasm artifacts ([docs/release.md](docs/release.md)). Published Git tags are strictly immutable.
- **Contributing**: Behavioral, protocol, or security-boundary changes follow the spec-first OpenSpec workflow (`propose -> Gate R1 review -> apply -> Gate R2 audit -> archive`). Please read [AGENTS.md](AGENTS.md) before opening a pull request.
- **Security**: Please report suspected security vulnerabilities responsibly via GitHub Security Advisories or private contact rather than public issues.

## License

- **Workspace & RASP Modules**: [Apache License 2.0](LICENSE)
- **Linux CO-RE BPF C Programs** (`planes/host/bpf/`): Dual-licensed under **BSD / GPL** (`Dual BSD/GPL`) as required by Linux kernel BPF helper licensing
- **TLS/QUIC Client Fingerprinting** (`crates/xdr-netsec-engine`): Clean-room implementation of the **BSD-3-Clause `JA4`** specification
