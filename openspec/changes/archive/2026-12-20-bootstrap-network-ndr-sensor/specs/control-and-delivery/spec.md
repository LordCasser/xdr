## ADDED Requirements

### Requirement: 经 CNCF DSSE v1 签名的网络检测策略单调热收敛与冷启动复验（`APPLY_NETWORK_POLICY`）

系统 SHALL 支持通过封装于 CNCF DSSE v1 信封（`application/vnd.xdr.policy-bundle.v1+json` 且 `policy_kind="network_policy"`，或 `application/vnd.xdr.openc2-command.v1+json` 承载的 `update/xdr_network_policy` / `set/xdr_network_policy`）的 `CommandKind::APPLY_NETWORK_POLICY`（兼容 `grpc` 与 `https-json` `HttpPollResponse.network_policy_bundle_dsse`）在线向 `planes/network/ndr-sensor` 下发网络检测规则与威胁情报策略包：
1. 传感器 MUST 校验 DSSE Ed25519 签名、`min_valid_key_epoch <= key_epoch <= signer.key_epoch` 与单调递增的策略版本（要求 `bundle.policy_version == netsec_policy.policy_version > applied_version`，拒绝未签名、篡改或回滚旧版本；当已委派独立 `policy_signer` 时强制要求 `bundle_dsse`）；
2. 校验通过后 MUST 经 `ArcSwap` 无锁热切换生效，并将原始 `policy-bundle` DSSE 信封以 `0600` 权限原子持久化为 `network-policy.dsse.json`，在冷启动外连前强制复验该文件（遭离线篡改时保留原文件供取证、拒绝加载被篡改策略、在 `Health` 中上报 `policyIntegrityTampered=true` 并回退内置默认检测规则避免失明）；
3. 主机守护进程收到 `APPLY_NETWORK_POLICY` 时 MUST 明确返回 `Unsupported`。

#### Scenario: 网络策略经 DSSE 验签热更新、拒绝回滚并在磁盘篡改时冷启动告警并保持基线检测

- **WHEN** `ndr-sensor` 收到合法签名的 `network_policy_version=3` DSSE 策略包后又收到重放的 `version=2` 策略包；随后停机篡改本地 `network-policy.dsse.json` 并重启
- **THEN** 版本 `3` 无锁热生效，版本 `2` 被单调门禁拒绝；重启复验识别出文件篡改后保留篡改现场、拒绝加载被篡改策略、在 `Health` 快照上报 `policyIntegrityTampered=true` 并以内置默认规则继续监测
