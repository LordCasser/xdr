## ADDED Requirements

### Requirement: 旁路网络流 PCAP 切片与流式还原文件的带外预签名取证（`NETWORK_PCAP` / `NETWORK_EXTRACTED_FILE`）

系统 SHALL 扩展 `FETCH_ARTIFACT` 支持两类网络侧带外取证源类别，并由 `planes/network/ndr-sensor` 独立承接（主机守护进程收到时 MUST 返回 `Unsupported`）：
1. **`ARTIFACT_SOURCE_KIND_NETWORK_PCAP`（`artifact_id = <community_id>`）**：`artifact_id` MUST 严格匹配 Corelight `Community ID v1` 格式（`^1:[A-Za-z0-9+/]{27}=$`）且**仅作内存索引查找键，绝不可拼入任何磁盘路径**（暂存文件须用随机 UUIDv4 命名）。`ndr-sensor` 在有界字节配额内轮转保存单调 64 位 `block_id` 的 `0600` 权限时间块 `.pcap` 文件（支持每流 PCAP 封顶与 **15% 高危告警块钉扎保留区**，通过读句柄/引用计数 `pin_count` 延迟删除防切片竞态）；收到已签名取件指令时，MUST 仅抽取匹配该 `community_id` 的已刷盘数据包拼装为合法独立 `.pcap` 流，遵循 `max_bytes`、`expected_sha256` 去重短路、防 CRLF 注入、禁 `3xx` 重定向与定长 `Content-Length` 预签名 `PUT` 约束带外上传；
2. **`ARTIFACT_SOURCE_KIND_NETWORK_EXTRACTED_FILE`（`artifact_id = <64 位小写十六进制 sha256>`）**：`artifact_id` MUST 严格匹配 `^[0-9a-f]{64}$`（拒绝 `/`、`\`、`..` 及控制字符）；`ndr-sensor` 将从 `HTTP`/`SMB2`/`FTP`/`TFTP` 流中提取的可疑文件按 `SHA-256` 去重暂存于有界 `0700`/`0600` 目录，并在取件时经 `xdr-safepath` 只读无符号链接打开后经同一安全预签名 `PUT` 通道带外上传并在 `ArtifactReceipt` 返回原始 `SHA-256` 与字节计数。

#### Scenario: 按含斜杠 `community_id` 切片提取单流 PCAP、按 SHA-256 提取还原文件并拒绝路径穿越与 `302` 重定向

- **WHEN** `ndr-sensor` 捕获包含标准 Base64 含 `/` 字符的攻击流 `community_id` 与流式还原 PE 文件后，先后收到针对该 `community_id` 的 `NETWORK_PCAP` 取件指令、针对 PE 哈希的 `NETWORK_EXTRACTED_FILE` 取件指令、包含 `../../trust-state.json` 的恶意 `artifact_id` 请求，以及指向返回 `302` 端点的请求
- **THEN** 合法 `NETWORK_PCAP`（含 `/`）与 `NETWORK_EXTRACTED_FILE` 均安全提取定长直传且原文 `SHA-256` 与回执一致；恶意路径穿越 `artifact_id` 在校验入口即被拒绝；遇到 `302` 重定向立即中止返回 `Failed`
