## 1. OpenSpec 提案与 Gate R1 独立对抗审查

- [x] 1.1 起草 `proposal.md`、`design.md`、`tasks.md` 及三份规格增量（`master-control-and-correlation`、`app-runtime-protection`、`gateway-wire-protection`）
- [x] 1.2 通过 `openspec validate --all` 并完成 Gate R1 独立对抗审查，合入全部 8 项有效修订（R1-CRIT-01/02、R1-HIGH-01..03、R1-MED-01/02、R1-LOW-01）与需求 2 增量规格

## 2. 并行实现与对抗回归测试

- [x] 2.1 `master/server/src/conduits/data_otlp.rs` & `crates/xdr-proto/src/otlp.rs`：在 Tier 1 落地共享 60 键黑名单、Unicode 字符防护、4 项短别名规范化与三档优先级排序，实现单趟有界（`<= 256` 原始属性、`<= 10,000` 记录）工作负载标签提取、权威 `xdr.origin_service_name` 覆写/中继保真、含双 Map 开销的 `2 MiB` 批预算/`3 MiB` 单事件上限、OTLP 自动绑定安全标签填充及 `direct`↔`master` 同构导出，补全单跳/多跳/防伪冒/抗放大对抗测试
- [x] 2.2 `crates/xdr-appsec-ffi/src/runtime.rs` 与 `planes/gateway/guard/src/proxy_{http,fastcgi,mysql}.rs`：增量输出顶层 `"blocked"` 布尔值、`sink_category`（`"uri_path"`/`"virtual_patch"`/`"sql"`/`"workload_isolation"`/`"protocol_guard"`）与 OTel SemConv 属性（`http.request.method`/`url.path`/`client.address`），同步更新 `docs/protocol.md` 并补全单元与 E2E 测试

## 3. 产物重编、Gate R2 独立审计、规格晋升归档与提交

- [x] 3.1 按隔离顺序重编 `libxdr_appsec_ffi.dylib`、`target/node-addon/xdr_rasp.node` 与 `planes/app/rasp-go/internal/wasmbridge/xdr_appsec_ffi.wasm`
- [x] 3.2 派遣全新独立只读对抗审查子代理执行 Gate R2 审计并修复全部有效发现（`R2-HIGH-01..02`、`R2-MED-01..02`、`R2-LOW-01..02` 与 `R2-WL-MED-02`），将 Round 11 记入 `docs/research/08-adversarial-reviews-and-remediations.md`
- [x] 3.3 晋升三份规格至 `openspec/specs/` 并归档变更，通过全仓 8 项提交前验证门禁并提交至 `main`（保持 `v0.1.0` 不动）
