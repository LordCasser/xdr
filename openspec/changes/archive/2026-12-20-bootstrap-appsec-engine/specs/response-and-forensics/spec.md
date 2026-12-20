## ADDED Requirements

### Requirement: 应用运行时内存类字节码与动态脚本快照带外取证（`RUNTIME_CLASS_DUMP`）

系统 SHALL 支持 `ArtifactSourceKind::ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP`（通过 `ArtifactRequest.artifact_id` 定位样本）的带外流式取证，由应用层统一运行时底座（`crates/xdr-appsec-ffi`）独立承担暂存与上传，不耦合主机守护进程：
1. 当语言 RASP 探针捕获无文件动态类字节码（如 JVM 动态 `Filter`/`Servlet`/`Controller` 内存马 `.class`）或动态脚本载荷时，运行时 MUST 计算原始 `SHA-256` 摘要按内容去重存入有界 LRU 暂存池（默认总容量上限 `64 MiB`、单样本上限 `4 MiB`，落盘模式强制 `0700`/`0600` 权限），并在高危 OCSF `6002` 事件属性中附带 `runtime_dump_id`；
2. 当控制面下发携带合法 DSSE 签名与目标 `artifact_id` 的 `FETCH_ARTIFACT`（`RUNTIME_CLASS_DUMP`）指令时，运行时 MUST 从暂存池读取该样本，严格遵守 `max_bytes`、`expected_sha256` 去重短路、防 CRLF 注入、禁止 `3xx` 重定向与精确 `Content-Length` 预签名 `PUT` 直传约束，并在 `ArtifactReceipt` 中回传原始 `SHA-256` 与字节计数；未知或已淘汰的 `artifact_id` MUST 返回明确未找到错误；
3. 主机守护进程收到 `RUNTIME_CLASS_DUMP` 请求时 MUST 明确返回 `Unsupported`。

#### Scenario: 捕获动态内存马字节码去重暂存并按 `artifact_id` 带外预签名直传

- **WHEN** JVM RASP 拦截一次无磁盘 `CodeSource` 动态内存马类加载并将 `.class` 字节码暂存获得 `runtime_dump_id`（重复提交相同字节码命中 SHA-256 去重），随后收到对应 `artifact_id` 的 `RUNTIME_CLASS_DUMP` 取件请求
- **THEN** 暂存池仅保留一份内容且总字节数受 `64 MiB` 硬上限约束；取件请求将原始 `.class` 字节码定长直传至预签名对象存储端点并在回执中返回精确原始 `SHA-256`；查询未知 `artifact_id` 时返回明确错误
