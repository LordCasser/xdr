## 1. OpenSpec 提案与 Gate R1 独立对抗审查

- [x] 1.1 起草 `proposal.md`、`design.md`、`tasks.md` 及四份规格增量（`gateway-wire-protection`、`control-and-delivery`、`kernel-lsm-policy`、`network-intrusion-detection`）
- [x] 1.2 通过 `openspec validate --all` 并派遣独立只读对抗审查子代理执行 Gate R1，合入全部有效修订（R1-CRIT-01/02、R1-HIGH-01..05、R1-MED-01..04、R1-LOW-01）

## 2. Wave 1 — Tier 1 共享契约底座重构

- [x] 2.1 `crates/xdr-proto`：新增 `resolve_effective_hostname` / `sanitize_hostname`（`XDR_HOSTNAME`）、`TrustedProxyExtractor` / `IpTrust`（`XDR_TRUSTED_PROXIES`）与 `ResourceMeta.extra_attributes`（含 `--no-default-features` 与 `wasm32` 验证及单元测试）
- [x] 2.2 `crates/xdr-spool` 与 `crates/xdr-appsec-ffi`：清零测试夹具代号；接入 `resolve_effective_hostname` 与 `RaspConfig.labels` -> `ResourceMeta.extra_attributes` / 注册标签透传；在 `feature = "transport"` 接入持久化 `xdr-spool::Receipts`、`<state_dir>/session.json` UUID 持久化、gRPC 回执重放与心跳节流、公开 `set_degraded_reason`/`clear_degraded_reason` 与 `record_gateway_event`、修复 `HttpsJsonControlState::poll()` 403/404 重注册及内联 PEM `https://` + 禁 `userinfo@` fail-closed 校验
- [x] 2.3 `crates/xdr-lsm-policy`：复用 `KernelClause` 偏移 34 新增 `parent_container_filter`（`parentInContainer`），实现编译器与 `PolicySimulator` 1:1 契约及回归测试
- [x] 2.4 `crates/xdr-netsec-engine`：移除硬编码测试端口、`observe_whisper` 对 `src_port` 豁免及一刀切 RFC1918/CGNAT 豁免；新增 `NetSecPolicy.beacon_exclude_endpoints` 精确 `(ip, port)` 排除与回归测试

## 3. Wave 2 — 主机、网络、网关新平面与 Master/文档重构

- [x] 3.1 `planes/host/**`：更新 `xdr_lsm.bpf.c`（显式 `parent_container_filter`、`args_contains_step` 紧上界、`lsm_bprm_committed_creds` 迁入 `bpf_loop`、`PATH_SETS` NUL 保障）；升级 `policy/mod.rs` ELF 调用图测试追踪 `R_BPF_64_64` `bpf_loop` 回调边；统一 `XDR_HOSTNAME` 消除注册/数据脑裂；清零测试夹具代号
- [x] 3.2 `planes/network/ndr-sensor/**`：重构 `SelfTrafficFilter` 仅过滤配置的精确 `(server_ip, server_port)` 二元组，移除硬编码端口与网桥 `/32` `hypervision_allowlist_cidrs` 注入，改为注入 `beacon_exclude_endpoints`；统一 `XDR_HOSTNAME`
- [x] 3.3 删除错置的 `planes/app/rasp-go/cmd/xdr-app-guard/`，新建 Tier 2 纯 Rust `#![forbid(unsafe_code)]` 能力面 `planes/gateway/guard/`（`xdr-gateway-guard`）并加入根 `Cargo.toml`（14 crates），实现复用 `xdr-appsec-ffi` 3×3 零信任运行时的 HTTP / FastCGI / MySQL 线协议防护及完整对抗回归测试
- [x] 3.4 `master/server/src/northbound.rs` 统一 `resolve_effective_hostname`；同步更新 `AGENTS.md`、`openspec/config.yaml`、`docs/architecture.md` 与 `docs/protocol.md`

## 4. Wave 3 — 隔离产物重建、Gate R2 独立审计、全仓 8 门禁与归档

- [x] 4.1 按隔离目录顺序重建 `libxdr_appsec_ffi.dylib`、`target/node-addon/xdr_rasp.node` 与 `planes/app/rasp-go/internal/wasmbridge/xdr_appsec_ffi.wasm`
- [x] 4.2 派遣全新独立只读对抗审查子代理执行 Gate R2 审计全部新增/修改代码与测试，修复全部有效 `CRITICAL`/`HIGH`/`MEDIUM` 发现并补充回归测试，将 Round 10 记入 `docs/research/08-adversarial-reviews-and-remediations.md`
- [x] 4.3 晋升规格至 `openspec/specs/`（8 能力面）并完成 OpenSpec 归档
- [x] 4.4 通过 `AGENTS.md` §3 全部 8 项全仓门禁（14 crates fmt/clippy/tests、4× `wasm32`、`arbitrary-exec`、双架构 BPF `-Werror` + 调用图测试、4 语言 RASP、MinGW/Linux-musl、`openspec validate --all` 与零代号/零归档反链扫描）
