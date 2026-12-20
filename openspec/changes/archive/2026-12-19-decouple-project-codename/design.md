# 全仓中性 XDR 命名重构设计

## 1. 中性命名原则

- **去项目代号解耦**：环境变量、Rust Crate/二进制、Protobuf 包名、密码学签名域、Spool 魔数、内核 BPF 对象与 OS 系统资源名均采用与具体产品代号无关的中性命名 `xdr` / `XDR`，后续正式定名或品牌化无需侵入核心变量与协议契约。
- **不变量保持**：
  1. `Spool` 魔数 `b"XDRSPLV1"` 严格维持 8 字节定长（`&[u8; 8]`），保证 `HEADER_V1 = 41` 字节格式不变。
  2. `xdr-command-v1\0` 与 `xdr-agent-release-v1\0` 域前缀保持空字节 `\0` 终止符域隔离结构，并通过全零 32 字节种子的确定性 Ed25519 黄金向量单测锁死。
  3. 同步修复 `host/agent/src/policy/mod.rs` 采集受保护 TLS 证书路径时的环境变量名，统一为 `XDR_KEY` / `XDR_CERT` / `XDR_CA`。
  4. 历史归档目录 `openspec/changes/archive/` 保持只读不篡改；现存全部代码、`Cargo.lock`、规格与文档实现 `skyx` / `skynet` 零残留。
