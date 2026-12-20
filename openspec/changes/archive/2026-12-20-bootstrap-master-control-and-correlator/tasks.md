## 1. OpenSpec 提案与 Gate R1 独立对抗性补盲审查

- [x] 1.1 创建 `bootstrap-master-control-and-correlator` 提案四件套并更新 `docs/research/{05,06,README}.md`，通过 `openspec validate --all`。
- [x] 1.2 派遣独立只读 `adversarial-reviewer` 执行 Gate R1 补盲与对抗性设计审查（`R-L5-Spec`），合入全部有效修订并重跑 `openspec validate --all`。
- [x] 1.3 补充多级隔离网域 Master 级联拓扑与级联看门狗（`A -> B -> C -> D`、可配置 30 分钟零事件双通路保活、`ActiveBackChecker` 同域反查、分级处置与精确断链定位），派遣独立只读 `adversarial-reviewer` 执行增量 Gate R1 审查（`R-L5-Cascade-Spec`）并合入修订。

## 2. 离线零信任签发与策略预检工具（`master/ctl` / `xdr-ctl`）

- [x] 2.1 创建 `master/ctl`（`xdr-ctl`），实现 `keygen`（`0600` + `create_new`）、`root-init`、`policy-verify`（调用 `xdr-lsm-policy` [含标准 `xdr-agent` 路径保护]/`xdr-appsec-engine`/`xdr-netsec-engine`，需 Layer 4 `xdr-netsec-engine` 先行就绪）、`policy-sign`、`command-sign`（含 TTL `<= 24h` 与 `validate_safety`）、`trust-rotate` 与原始字节保留的多方联署 `root-recover --cosign`，并完成与 `xdr_proto::TrustState` 对接集成测试。

## 3. 确定性中间汇聚控制层（`master/server` / `xdr-master`）

- [x] 3.1 实现物理四隔离监听通路：南向控制（gRPC `AgentService` 64 KiB/128 KiB 窗口 + HTTPS-JSON `/v1/xdr/{enroll,poll,receipts}` + mTLS 证书指纹绑定 `agent_id`）、独立带外取件端（无客户端证书服务端 TLS + 256-bit `SHA-256(token)` 原子先消费后读体 + `Content-Length` 与全局配额）、独立运维 Admin API（默认 `127.0.0.1` + 独立认证/CA）及南向数据通路（OTLP gRPC/HTTP `/v1/logs`、`4 MiB` 防炸弹、每探针限流、整批原子拒收与 20% Critical 预留）。
- [x] 3.2 实现探针健康状态机与防投毒时钟校准器（`fleet.rs`，含 `::ffff:` 规范化、特殊/共享 `non_unique_ip`、单探针 IP 数封顶、缺失 `reportedUnixMs` 兼容及实时事件时间戳交叉核验）、Tier 1 编译器预检 + 公钥 `TrustState` 完整 `verify_strict` + 前向单调恢复包校验 + 基线差值健康熔断与原子持久化（`rollout.rs`），并在 `xdr-appsec-ffi/src/transport.rs` 补齐 `app_policy` 策略包直收以打通零私钥热推。
- [x] 3.3 实现每探针配额隔离的双向跨主机/跨面因果缝合器（`OutboundFlowIndex` 多候选环 + 后 NAT 键隔离 + `InboundAnchorIndex` 2h 迟到补缝 + 里程碑去重 `lateral_spray` + 轮转带校验 `CausalEdgeStore` WAL）、有界因果图约束时序引擎（`temporal.rs`）、多窗低优流行度误报消减 + 带环路/256 条封顶的 `RegionalHoldBuffer` 因果提权（`5001`/`5020`/`Critical` 硬直通）及北向分层 `xdr-spool` 导出器（`northbound.rs`），完成全链路对抗与性能测试。
- [x] 3.4 落地 `agent.proto` `PROBE_LAYER_MASTER = 5`、叶探针可配置 `XDR_KEEPALIVE_INTERVAL_SECS` 与 `master/server/src/cascade.rs`（密码学 Master 门控、防劫持 `SubtreeRouteTable`、逐跳消费双通路保活、反 SSRF 分层 `ActiveBackChecker` 与自报 `stopping` 防逃逸、`PausedAwaitingQuorum`、滞回冷却与重连三阶段对账），并通过 `A -> B -> C -> D` 四层全链路与对抗集成测试。

## 4. Gate R2 独立代码审查、归档与全仓多语言验证门禁

- [x] 4.1 派遣独立只读 `adversarial-reviewer` 执行 Gate R2 实现后代码与安全审查（`R-L5-Code`），修复全部实质性发现并补充回归测试。
- [x] 4.2 编写 `master/README.md` 与 `docs/research/08-adversarial-reviews-and-remediations.md`，更新 `AGENTS.md`（固化双门禁审查红线 #6）、`docs/architecture.md`、`README.md`，归档本变更并通过全仓全部验证门禁。
