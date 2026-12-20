## 1. Proposal & Gate R1

- [x] 1.1 编写 `proposal.md`、`specs/endpoint-telemetry/spec.md` 与 `tasks.md`
- [x] 1.2 通过独立只读 `research` 子代理 Gate R1 审查并合入全部 8 项修订（含补齐 `design.md`）

## 2. Implementation

- [x] 2.1 更新 `Container`（保留 12 位 `uid`、新增 `full_id` 与 K8s CRI 字段及安全清洗）、`respond/common/container.rs` 前缀匹配与 `container.rs` 多格式 cgroup + 有界 `config.json` 读取（5s 缺失 TTL）
- [x] 2.2 更新 `fswatch.rs` 在文件事件填充 `container` 字段
- [x] 2.3 在 `crates/xdr-spool/src/priority.rs` 将 `raw_json.container` 中的 K8s/容器标准属性统一洗净提升至 `AgentEvent.attributes`
- [x] 2.4 更新 `planes/host/agent/src/collector/linux/{hosted.rs,inventory_linux.rs}`（按 `netns` 分组、`pause` 后置、有界 `/proc/<pid>/net/*` 读取、PID 复用校验与 `mnt_ns_ino` + `/usr/lib/os-release` 优先防逃逸读取）
- [x] 2.5 同步更新 `docs/protocol.md` 并在双目标运行 `cargo test -p xdr-spool -p xdr-agent`

## 3. Gate R2 & Archive

- [x] 3.1 通过独立只读 `research` 子代理 Gate R2 审查并修复全部有效问题
- [x] 3.2 同步 `openspec/specs/endpoint-telemetry/{spec,design}.md` 并归档变更，`openspec validate --all --strict` 全绿
