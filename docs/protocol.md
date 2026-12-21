# XDR 开放线级协议与零信任 DSSE/TUF-lite 规范

本文档与 `proto/opentelemetry/proto/{common,resource,logs,collector/logs}/v1/*.proto`、`proto/xdr/agent/v1/agent.proto`（`package xdr.agent.v1`）以及纯 Rust 共享底座 `crates/xdr-proto` 共同构成 XDR 端侧各防护面（主机层 `planes/host`、应用层 `planes/app`、协议网关层 `planes/gateway`、网络层 `planes/network` 及后续云原生层 `planes/cloud`）与外部可观测平台 / 开放控制面 / `master/` 多级控制汇聚节点之间的唯一权威协议契约。

## 1. 数据面与控制面正交解耦、传输安全与环境变量参考

XDR 将**数据面遥测出口（`XDR_DATA_SINK`）**、**控制面接入协议（`XDR_CONTROL_MODE`）**与**上行部署拓扑（`XDR_UPSTREAM_MODE`）**彻底正交解耦，支持“标准 OTLP 直连现有可观测平台 + 静态/极简 HTTPS-JSON/长连接 gRPC 任选控制面”的渐进式集成：

- **mTLS 双向认证**：生产部署通过 `xdr-agent enroll-request <dir>` 在端侧本地生成私钥（`0600` / Windows ACL 收紧）与 CSR JSON，私钥永不离机；控制面签发主机绑定证书后经 `xdr-agent enroll-apply <dir>` 原子落盘为 `agent.env`、独立版本化凭据目录与可选 `root-trust.json`。
- **纯 Rust 统一 TLS 栈**：gRPC（`crates/xdr-proto/src/tls.rs`）与纯 Rust HTTP/1.1 TLS 客户端（`crates/xdr-proto/src/http_client.rs`）共享同一套严格 `XDR_CA` / `XDR_CERT` / `XDR_KEY` 三件套门控——全配齐则强制双向认证 TLS 且禁止降级至明文 `http://`，全为空仅允许本机明文 `http://` 调试且禁止访问 `https://`，残缺配置（只配 1 或 2 项）或 URL 含 `userinfo@` 均立即 fail-closed 报错拒绝。
- **准入应答扩展字段**：`enroll-apply` 应答 JSON 除 `server` / `ca` / `cert` 外，支持可选字段 `upstream_mode`、`control_mode`、`data_sink`、`otlp_endpoint`、`control_endpoint`、`root_trust`；所有字段先经严格校验通过后再原子写盘，任何非法值均报错且绝不覆盖已有 `agent.env` 或身份凭据。

### 1.1 全仓共享环境变量（跨防护面与 Master 共用）

| 环境变量 | 允许值 / 格式 | 默认值与行为 |
| --- | --- | --- |
| `XDR_SERVER` | URL（如 `https://master.local:8443`） | 通用上游默认地址；`XDR_OTLP_ENDPOINT` / `XDR_CONTROL_ENDPOINT` 未设置时回退此值 |
| `XDR_UPSTREAM_MODE` | `direct` \| `master` | 默认 `direct`；非法值启动即 fail-closed 退出 |
| `XDR_CONTROL_MODE` | `grpc` \| `https-json` \| `static` | 默认 `grpc`；非法值启动即 fail-closed 退出 |
| `XDR_DATA_SINK` | `otlp-grpc` \| `otlp-http` \| `jsonl` | 端侧在 `static` 且未配 OTLP/SERVER 地址时默认 `jsonl`，其余默认 `otlp-grpc`；Master 北向默认 `jsonl`；非法值启动即 fail-closed 退出 |
| `XDR_OTLP_ENDPOINT` | `http(s)://host:port[/custom/path]` | 独立数据面 OTLP 地址（未设置时回退 `XDR_SERVER`）；由 `xdr_proto::normalize_otlp_http_url` 仅在路径为 `""` 或 `"/"` 时自动补齐 `"/v1/logs"` |
| `XDR_CONTROL_ENDPOINT` | `http(s)://host:port` | 独立控制面地址（未设置时回退 `XDR_SERVER`）；`https-json` 模式必填 |
| `XDR_JSONL_PATH` | 文件路径 或 `-` / `stdout` | `jsonl` 出口目标；未设置时默认 `<state_dir>/events.ocsf.jsonl`（`0600` + `O_NOFOLLOW` + `sync_data()`） |
| `XDR_CA` / `XDR_CERT` / `XDR_KEY` | PEM 文件路径 | 严格三件套全有或全无门控；同时纳入主机内核 `PROTECTED_INODES` |
| `XDR_ARTIFACT_CA` | PEM 文件路径 | 带外取证对象存储 HTTPS 专用 CA 根证书路径；未设置或为空白时回退 `XDR_CA` |
| `XDR_ALLOW_INSECURE_ARTIFACT_HTTP` | `1`（NDR 亦接受 `true`/`TRUE`） | 默认关闭（生产强制 `https://`）；仅本地调试时允许向明文 `http://` 预签名地址上传取证样本 |
| `XDR_ROOT_TRUST_JSON` | `RootTrust` JSON 字符串 | 可选静态预置 $M$-of-$N$ 离线冷恢复根锚（`MAX_ROOT_PUBKEYS = 16`；与本机同版本冲突时 fail-closed，绝不降级已演进更高版本） |
| `XDR_ROOT_TRUST_PATH` | `RootTrust` JSON 文件路径 | 当 `XDR_ROOT_TRUST_JSON` 未设置时读取，并纳入主机内核 `PROTECTED_INODES` |
| `XDR_STATE_DIR` | 目录路径 | 本地 Spool、回执簿、`trust-state.json` 与取件暂存目录根（Linux 默认 `/var/lib/xdr/agent`，Windows 默认 `%ProgramData%\XDR\state`；并纳入 `xdr-safepath` 默认受保护目录） |
| `XDR_SPOOL_MAX_BYTES` | 整数（字节） | 本地磁盘 Spool 配额上限（默认 `268435456`，即 `256 MiB`） |
| `XDR_KEEPALIVE_INTERVAL_SECS` | `1..=86400`（秒） | 级联看门狗零事件定时双通路保活周期（默认 `1800` = 30 分钟，含 `±10%` 抖动）；非法或 `0` 值 fail-closed；无业务事件时仍按周期发送控制心跳与数据面 `xdr.keepalive=true` 保活事件 |
| `XDR_COMMUNITY_ID_SEED` | `0..=65535` | 跨防护面 Corelight `Community ID v1` 一致哈希种子（默认 `0`；非法值启动 fail-closed） |
| `XDR_HOSTNAME` | 有效主机名字符串（清洗后 `<= 253`B） | 全仓唯一解析源 `xdr_proto::resolve_effective_hostname` / `sanitize_hostname`（剥离全部 ASCII 控制字符、修剪首尾空白并按 UTF-8 字符边界截断至 `<= 253` 字节 `MAX_HOSTNAME_BYTES`，为空时回退清洗后的系统 `gethostname()`，仍为空回退 `"localhost"`）；由主机、网络、应用/RASP、协议网关与 Master 五类组件在控制面注册 `hostname` 与数据面 OTLP `Resource.attributes["host.name"]` 统一调用，彻底消除控制面与数据面身份分裂 |
| `XDR_GROUP` | 有效分组名（`1..=128`B UTF-8） | 全仓唯一解析源 `crates/xdr-proto`（`GROUP_ENV = "XDR_GROUP"`、`DEFAULT_GROUP = "default"`、`MAX_SCOPE_TARGET_BYTES = 128`、`parse_scope_target_name`、`parse_group_name`、`group_from_env`）：未设置或为空串 `""` 返回 `None`（调用方回落至 `"default"`）；任意非空非法值（首尾空白、超 `128`B、保留字 `"fleet"`、通配符 `*`、分隔符 `:`、ASCII/Unicode 空白、控制/零宽/BiDi 字符或非 UTF-8）启动即 fail-closed 拒收；显式配置值仅写入控制面注册 `labels["group"]` 与本机 `PolicyScopeContext.group`，并大小写不敏感地排除出 OTLP `Resource.attributes` 工作负载提升集合 |
| `XDR_TRUSTED_PROXIES` | 逗号分隔 IPv4/IPv6 CIDR 或单 IP | 反 `X-Forwarded-For` 投毒信任链，由 Tier 1 纯 Rust `xdr_proto::TrustedProxyExtractor::parse` / `from_env`（支持 `--no-default-features` 与 `wasm32`）fail-closed 解析：自动将 IPv4 映射 IPv6（`::ffff:a.b.c.d`）解包归一化为 IPv4，空/未设置表示零可信代理，畸形 IP、非法前缀、空项或 `%zone` ID 均启动拒绝；遵循 RFC 9110 §5.3 跨多条 `X-Forwarded-For` 头从右向左剥离（支持 `ipv4` / `ipv4:port` / `ipv6` / `[ipv6]` / `[ipv6]:port`，拒绝 `%zone` 与空片段，最多扫描 `MAX_XFF_HOPS = 64` 跳，中途遇畸形项 fail-closed 回退至上一已核实跳数），输出 `IpTrust`（`direct_socket` \| `trusted_proxy` \| `untrusted_claim`），并在告警与 OTLP 属性中透传 `xdr.ext.ip_trust` 与清洗截断至 `<= 256`B（`MAX_XFF_CLAIM_BYTES`）的审计展示字段 `xdr.ext.untrusted_xff_claim` |

### 1.2 主机防护面专属环境变量（`planes/host`）

| 环境变量 | 允许值 / 格式 | 默认值与行为 |
| --- | --- | --- |
| `XDR_STATIC_CONFIG_PATH` | `Config` JSON 文件路径 | 仅 `static` 控制模式使用；存在时经 `Config::parse_strict` 严格校验 |
| `XDR_STATIC_POLICY_PATH` | `LsmPolicy` 或 DSSE 策略文件路径 | 仅 `static` 控制模式冷启动恢复使用（NDR 未设置 `XDR_NDR_STATIC_POLICY_PATH` 时亦回退此值） |
| `XDR_ALLOW_EXEC` | `true` \| `1` | 仅在编译期启用 `--features arbitrary-exec` 构建后生效，与远端已签名 `Config.allowRemoteExec` 并列作为本机运行期开关 |
| `XDR_COMMAND_ID`（运行期内部注入） | 命令 ID 字符串 | 由受控 `EXEC` 执行器注入子进程环境，供采集器标记命令溯源上下文（非外部配置项） |
| `XDR_RELEASE_PUBKEY`（编译期） | 64 位小写十六进制 Ed25519 公钥 | 编译期默认离线发布公钥；当 `TrustState.release_signer` 已委派时由动态角色优先覆盖（两者皆空时 fail-closed 拒绝自动升级） |
| `BPF_CLANG`（构建期） | 可执行文件路径 | 编译双组 CO-RE C 内核引擎时指定的 LLVM `clang` 路径（默认 `clang`） |

### 1.3 应用防护面多语言 RASP 环境变量（`crates/xdr-appsec-ffi` & `planes/app/rasp-*`）

| 环境变量 | 适用语言 / 模块 | 默认值与行为 |
| --- | --- | --- |
| `XDR_RASP_CONFIG_JSON` | Java（`RaspPremain`）/ Node（`register.mjs`） | 完整 `RaspConfig` JSON 配置字符串（含 `agent_id`、`service_name`、`control_mode`、`data_sink`、`otlp_endpoint`、`tls_*_pem`、`trusted_proxies`、`allow_unsigned_local_policy`、`keepalive_interval_secs` 等） |
| `XDR_RASP_LIB_PATH` | Python（`native.py`）/ Java（`NativeBridge.java`） | 显式指定 `libxdr_appsec_ffi.{so,dylib,dll}` 动态库路径（Java 另支持 `-Dxdr.rasp.lib=...` 与 `-Dxdr.rasp.spy.jar=...` JVM 系统属性） |
| `XDR_RASP_NODE_ADDON` | Node（`native.mjs`） | 显式指定预编译 Node-API v8 插件 `xdr_rasp.node` 路径（未设置时默认探测 `target/node-addon/xdr_rasp.node`） |
| `XDR_RASP_ADDON_OUT` | Node 构建脚本（`build-addon.mjs`） | 构建隔离 Node-API 插件时的自定义输出文件路径 |
| `XDR_RASP_ENABLED` / `XDR_RASP_AUTO_INIT` | Node（`register.mjs`） | 设为 `0` / `false` / `off` / `no` 可关闭零代码启动时的自动初始化（默认开启） |
| `XDR_RASP_DUMP_DIR` | Node（`register.mjs`） | 映射至 `RaspConfig.dump_dir`（`RUNTIME_CLASS_DUMP` 本地 64 MiB 去重 LRU 暂存目录） |
| `XDR_AGENT_ID` / `XDR_SERVICE_NAME` / `XDR_SERVICE_VERSION` / `XDR_HOSTNAME` / `XDR_STATIC_POLICY_DSSE_PATH` | Node（`register.mjs`） | 当 `XDR_RASP_CONFIG_JSON` 未显式指定对应字段时自动回退填充（其中 `XDR_HOSTNAME` 统一经 1.1 节 `xdr_proto::resolve_effective_hostname` 清洗截断；同时继承 1.1 节共享的 `XDR_UPSTREAM_MODE` / `XDR_CONTROL_MODE` / `XDR_CONTROL_ENDPOINT` / `XDR_DATA_SINK` / `XDR_OTLP_ENDPOINT` / `XDR_JSONL_PATH` / `XDR_STATE_DIR` / `XDR_GROUP` / `XDR_TRUSTED_PROXIES`）；`RaspConfig.labels` 先于 64 标签截断校验大小写不敏感的 `"group"`（拒绝大小写冲突并预留 1 槽）仅透传至控制面注册 `labels`，其余非保留标签同步透传至 OTLP `ResourceMeta.extra_attributes`（自动规范映射 K8s/工作负载标准键并排除 `"group"`） |
| `XDR_WEAVER_VERBOSE` | Go（`cmd/xdr-go-weaver`） | 设为 `1` 时打印 `-toolexec` 编译期 AST 织入调试日志 |

### 1.4 协议网关防护面环境变量与有界门控（`planes/gateway/guard`）

`xdr-gateway-guard` 直接复用 `crates/xdr-appsec-ffi` 与 `crates/xdr-proto` 共享 3×3 零信任控制/数据底座，完整继承 1.1 节全部共享变量（`XDR_UPSTREAM_MODE`、`XDR_CONTROL_MODE`、`XDR_DATA_SINK`、`XDR_CONTROL_ENDPOINT`、`XDR_OTLP_ENDPOINT`、`XDR_JSONL_PATH`、`XDR_CA`/`XDR_CERT`/`XDR_KEY`、`XDR_ROOT_TRUST_{JSON,PATH}`、`XDR_STATE_DIR` [Linux 默认 `/var/lib/xdr/gateway`、Windows 默认 `%ProgramData%\XDR\gateway`]、`XDR_KEEPALIVE_INTERVAL_SECS`、`XDR_HOSTNAME`、`XDR_GROUP`、`XDR_TRUSTED_PROXIES`），所有默认配置/状态路径均使用品牌中性路径（`/etc/xdr/...`、`/var/lib/xdr/...`），并按运行模式规范化上报 `runtime_kind` 为 `gateway-http`、`gateway-fastcgi` 或 `gateway-mysql`：

| 环境变量 / 有界门控参数 | 允许值 / 格式 | 默认值与行为 |
| --- | --- | --- |
| `XDR_GUARD_MODE`（CLI `--mode`） | `http` \| `fastcgi` \| `mysql`（别名 `mariadb`） | 网关代理协议模式（默认 `http`，对应注册 `runtime_kind` 分别规范为 `gateway-http` / `gateway-fastcgi` / `gateway-mysql`）；非法值启动 fail-closed |
| `XDR_LISTEN_ADDR`（CLI `--listen`） | `ip:port` 或 `:port` | 协议网关入站监听地址（默认 `0.0.0.0:8080`；`:port` 自动补齐为 `0.0.0.0:port`） |
| `XDR_UPSTREAM_ADDR`（CLI `--upstream`） | `host:port` 或 `http://host[:port]` | 协议网关转发的后端应用或数据库地址（默认 `127.0.0.1:18080`；当前同 Pod 明文 Sidecar 形态下拒绝 `https://`） |
| `XDR_GATEWAY_MAX_CONNS`（CLI `--max-conns`） | 正整数 | 全局并发连接信号量上限（默认 `1024`，防止慢速连接耗尽文件描述符与内存） |
| `XDR_GATEWAY_MAX_INSPECT_BODY_BYTES`（CLI `--max-inspect-body-bytes`） | 正整数（字节） | HTTP/FastCGI 按线级分块增量统计的请求体检测上限（默认 `262144` = `256 KiB`，防 chunked 绕过；`multipart/form-data` 上限 `128` 分段，FastCGI `FCGI_PARAMS` 拼接上限 `64 KiB`）；`compatible`/`enforcing` 超限返回 `413` 并记 `OCSF 6003` 审计事件，`observe_only` 仅缓存首 `256 KiB` 评估后以恒定内存流式转发 |
| `XDR_GATEWAY_MAX_INSPECT_PACKET_BYTES`（CLI `--max-inspect-packet-bytes`） | 正整数（字节） | MySQL 多包（`0xffffff`）命令有界重组检测上限（默认 `4194304` = `4 MiB`）；阻断模式超限返回 `#1153` `ERR_Packet`、记审计事件并关闭连接防流失步，`observe_only` 记审计事件后流式转发 |
| `XDR_GATEWAY_IO_TIMEOUT_SECS`（CLI `--io-timeout-secs`） | 正整数（秒） | HTTP/FastCGI/MySQL 读写与上游连接有界超时门控（默认 `30` 秒，防止慢速头/慢速体占满连接槽位） |
| `XDR_APP_POLICY_PATH` / `XDR_POLICY_MODE` | 策略路径 / `observe_only` \| `compatible` \| `enforcing` | 本地静态应用策略 DSSE 路径（未设置回退 `XDR_STATIC_POLICY_PATH`）；`XDR_POLICY_MODE` 可选指定初始防护模式（非法值 fail-closed） |
| `XDR_SERVICE_NAME` / `XDR_SERVICE_VERSION` / `XDR_WORKLOAD_NAME` / `XDR_K8S_NAMESPACE` / `XDR_K8S_POD_NAME` / `XDR_K8S_POD_UID` | 字符串（CLI `--service` / `--workload` / `--namespace` / `--pod` / `--pod-uid` / `--state-dir`） | 服务（默认 `xdr-gateway`）与 Kubernetes 工作负载归因标签，自动写入 `RaspConfig.labels` 并在控制面注册与 OTLP `ResourceMeta.extra_attributes` 中规范化透传（受保留键保护与体积限额约束） |

### 1.5 网络防护面旁路 NDR 环境变量（`planes/network/ndr-sensor`）

| 环境变量 | 允许值 / 格式 | 默认值与行为 |
| --- | --- | --- |
| `XDR_NDR_IFACE` | 网络接口名（如 `eth1` / `ens5`） | Linux `AF_PACKET TPACKET_V3` 只读抓包绑定的 SPAN/TAP 接口 |
| `XDR_NDR_WORKERS` | `1..=64` | 单 RX 环内层对称分流 Worker 数量（默认 `1`；超界 fail-closed） |
| `XDR_NDR_PROMISC` | `1`/`true`/`yes` \| `0`/`false`/`no` | 是否开启 `PACKET_MR_PROMISC` 混杂模式（默认 `true`；非法值 fail-closed） |
| `XDR_NDR_FANOUT_GROUP` | `0..=65535` | Linux `AF_PACKET` Fanout 组编号（默认 `42`） |
| `XDR_NDR_FANOUT_MODE` | `hash` \| `qm`（别名 `queue_mapping` / `rss`） | Fanout 算法选择（默认 `hash`；严禁开启 `PACKET_FANOUT_FLAG_DEFRAG`） |
| `XDR_NDR_DATA_DIR` | 目录路径 | NDR 传感器状态根目录；未设置回退 `XDR_STATE_DIR`，再回退系统默认目录 |
| `XDR_NDR_PCAP_DIR` | 目录路径 | 两级 `PcapRing` 原始帧环形缓冲目录（默认 `<data_dir>/pcap-ring`） |
| `XDR_NDR_PCAP_MAX_BYTES` | 整数（字节） | `PcapRing` 总磁盘预算上限（默认 `268435456` = `256 MiB`，含 85% 常规 / 15% 告警钉扎保护区） |
| `XDR_NDR_PCAP_PER_FLOW_MAX_BYTES` | 整数（字节） | 单流 PCAP 捕获预算上限（默认 `4194304` = `4 MiB`，防止大象流冲刷环形缓冲） |
| `XDR_NDR_EXTRACTED_DIR` | 目录路径 | `CarvedVault` 流式提取文件存储目录（默认 `<data_dir>/carved`） |
| `XDR_NDR_EXTRACTED_MAX_BYTES` | 整数（字节） | `CarvedVault` 磁盘配额上限（默认 `134217728` = `128 MiB`） |
| `XDR_NDR_STATIC_POLICY_PATH` | 策略文件路径 | `static` 控制模式本地静态网络策略路径（未设置回退 `XDR_STATIC_POLICY_PATH`） |

### 1.6 多级确定性控制汇聚面 Master 环境变量（`master/server`）

| 环境变量 | 允许值 / 格式 | 默认值与行为 |
| --- | --- | --- |
| `XDR_MASTER_CONFIG` | `MasterConfig` JSON 文件路径 | 若设置则从 JSON 加载全量配置（启用 `deny_unknown_fields` 与零私钥字段扫描）；若同时设置了 `XDR_KEEPALIVE_INTERVAL_SECS` 则覆盖保活周期 |
| `XDR_MASTER_NODE_ID` | 非空节点标识符 | 本级 Master 节点 ID（未设置时回退 1.1 节 `xdr_proto::resolve_effective_hostname(None)`；禁止含空白、控制字符、`,` 或 `>`） |
| `XDR_MASTER_DATA_DIR` | 目录路径 | Master 持久化状态目录（默认 `/var/lib/xdr/master`，保存 `fleet-bindings.json`、WAL、取件暂存与北向 Spool） |
| `XDR_MASTER_TRUST_STATE_PATH` | `TrustState` JSON 文件路径 | 只含公钥的 `TrustState` 文件路径（零私钥预检与 DSSE 验签锚点） |
| `XDR_MASTER_CONTROL_GRPC_ADDR` | `ip:port` | 南向控制面 gRPC 监听地址（默认 `127.0.0.1:8443`） |
| `XDR_MASTER_CONTROL_HTTP_ADDR` | `ip:port` | 南向控制面 HTTPS-JSON 监听地址（默认 `127.0.0.1:8444`） |
| `XDR_MASTER_DATA_GRPC_ADDR` | `ip:port` | 南向数据面 OTLP gRPC 监听地址（默认 `127.0.0.1:4317`） |
| `XDR_MASTER_DATA_HTTP_ADDR` | `ip:port` | 南向数据面 OTLP HTTP `/v1/logs` 监听地址（默认 `127.0.0.1:4318`） |
| `XDR_MASTER_ARTIFACT_ADDR` | `ip:port` | 独立带外取件上传监听地址（默认 `127.0.0.1:8445`；服务端仅 TLS、无客户端证书） |
| `XDR_MASTER_ADMIN_ADDR` | `ip:port` | 独立运维 Admin API 监听地址（默认 `127.0.0.1:8446`） |
| `XDR_MASTER_TLS_CERT` / `XDR_MASTER_TLS_KEY` | PEM 文件路径 | Master 服务端 TLS 证书与私钥（必须成对配置；非回环监听强制要求） |
| `XDR_MASTER_PROBE_CA` | PEM 文件路径 | 南向端侧探针 mTLS 客户端认证 CA 证书 |
| `XDR_MASTER_PEER_CA` | PEM 文件路径 | 下级子 Master（`PROBE_LAYER_MASTER = 5`）独立 mTLS 客户端认证 CA 证书（须与 `PROBE_CA`/`ADMIN_CA` 互异） |
| `XDR_MASTER_ADMIN_CA` | PEM 文件路径 | Admin API 独立 mTLS 客户端认证 CA 证书（须与 `PROBE_CA`/`PEER_CA` 互异） |
| `XDR_MASTER_ADMIN_TOKEN` | 非空令牌字符串 | Admin API Bearer 鉴权令牌（固定长度 SHA-256 常时间比对；未配 `XDR_MASTER_ADMIN_CA` 时必填） |
| `XDR_MASTER_BACKCHECK_CIDRS` | 逗号分隔 CIDR 列表 | `ActiveBackChecker` 同域反查允许网段白名单（防 SSRF，硬排除回环/链路本地/`0.0.0.0/8`/IMDS 含 `168.63.129.16`/网桥/自身接口 IP） |

> 注：Master 北向导出同样复用 1.1 节共享变量 `XDR_DATA_SINK`（默认 `jsonl`）、`XDR_OTLP_ENDPOINT`、`XDR_JSONL_PATH`、`XDR_KEEPALIVE_INTERVAL_SECS` 与 `XDR_COMMUNITY_ID_SEED`。

## 2. 开放数据面协议（CNCF OTLP Logs v1 + OCSF JSONL）

所有主机遥测、内核 `BPF-LSM` 阻断事件与资产状态快照在本地 Spool 统一存储为规范 `AgentEvent`，由可插拔 `DataExporter`（`planes/host/agent/src/runtime/delivery.rs`）按每批 64 条分段映射导出至以下三大标准出口之一：

1. **`otlp-grpc`**：标准 `opentelemetry.proto.collector.logs.v1.LogsService/Export`（直接对接 OpenTelemetry Collector、Vector、ClickHouse、Master OTLP 接收端）。
2. **`otlp-http`**：标准 `POST <endpoint>`（`Content-Type: application/x-protobuf` 或应用侧 OTLP JSON，载荷为 `ExportLogsServiceRequest`）。全仓统一复用 `crates/xdr-proto` 的 `normalize_otlp_http_url`——仅当配置地址路径为空（`""`）或 `"/"` 时自动补齐 `"/v1/logs"`；若配置了自定义网关路径（如 `/ingest/otlp`）、查询串（如 `?tenant=prod`）或片段，原样无损保留。
3. **`jsonl`**：逐行输出单行标准 OCSF JSONL（不含嵌入换行），支持输出到 `stdout`（`XDR_JSONL_PATH=-` 或 `stdout`）或 `0600` 权限普通文件（强制 `O_NOFOLLOW` 拒绝符号链接，写入后强制 `flush()` + `sync_data()`）。

### 2.1 `AgentEvent` -> OTLP Logs v1 字段映射

- **`Resource.attributes`**：`service.name`（`"xdr-agent"` / `"xdr-ndr-sensor"` / `"xdr-master"` / RASP 或协议网关服务名）、`service.version`、`host.name`（由全仓唯一 `xdr_proto::resolve_effective_hostname` 生成，与控制面注册 `hostname` 严格一致）、`host.id`（`agent_id`）、`os.type`、`host.arch`、`xdr.agent.id`、`xdr.upstream.mode`（`direct` / `master`）、**`xdr.probe_layer`**（`"host"` / `"application"` / `"network"` / `"cloud"` / `"master"`，由 `ResourceMeta.probe_layer` 显式写入，为空时按批内事件 `xdr.probe_layer` 或 `service.name` 规范推断），以及经 **`ResourceMeta.extra_attributes`**（`xdr_proto::sanitize_extra_attributes`）清洗后的非核心工作负载扩展属性：
  - 清洗与限额：移除全部 ASCII 控制字符、修剪首尾空白、跳过空键、按键去重（保留首次出现值）、上限 **`MAX_EXTRA_RESOURCE_ATTRS = 64`** 项、单键 `<= 128` 字节（`MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES`）、单值 `<= 512` 字节（`MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES`，UTF-8 字符边界截断）；
  - 核心保留身份键保护（`RESERVED_RESOURCE_ATTRS`）：严禁覆盖或重复追加 `xdr.agent.id`、`xdr.agent_id`、`host.id`、`host.name`、`os.type`、`host.arch`、`xdr.probe_layer`、`service.name`、`service.version`、`xdr.upstream.mode`；
  - K8s / 工作负载标签透传：`xdr-appsec-ffi` 在 `sanitize_labels` 阶段先丢弃清洗后为空的值，并在 `labels_to_resource_extra_attrs` 大小写不敏感剔除控制面运营分组键 `"group"` 后，按大小写不敏感方式优先解析 4 组规范键与短别名（`k8s.namespace.name` / `namespace`、`k8s.pod.name` / `pod_name`、`k8s.pod.uid` / `pod_uid`、`workload_name` / `workload`，确保空白规范键绝不遮蔽非空短别名），并按同规格透传其余非空非保留标签至 `ResourceMeta.extra_attributes`；
  - 在 `XDR_CONTROL_MODE=static` + `XDR_UPSTREAM_MODE=master`（或首次注册前首批 OTLP 上报）场景下，`xdr-master` 数据通路凭合法探针 CA mTLS 证书与 `Resource.attributes["xdr.probe_layer"]` 自动完成非 `MASTER` 叶探针的 `(agent_id <-> cert_fp, probe_layer)` 首次绑定（严禁 `MASTER` 层级通过数据通路自绑定）。
- **`InstrumentationScope`**：`name = "xdr.telemetry"`、`version = <agent_version>`。
- **`LogRecord` 核心字段**：
  - `time_unix_nano` / `observed_time_unix_nano`：`AgentEvent.ts_unix_ns`
  - `severity_number` / `severity_text`：`Critical` -> `ERROR`（17）、`Standard` -> `INFO`（9）、`Low` -> `DEBUG`（5）
  - `trace_id`（16 字节）/ `span_id`（8 字节）：由 `AgentEvent.trace_id`（32 位十六进制）与 `span_id`（16 位十六进制）解码写入；畸形值安全置空不破坏记录
  - `event_name`：`ocsf.<class_uid>`
  - `body`：完整归一化 OCSF JSON 字符串
- **`LogRecord.attributes`**（支持跨主机、跨防护面与多级 Master 级联因果缝合）：
  - `ocsf.class_uid`、`ocsf.activity_id`（Int）
  - `xdr.priority`（`"critical"` / `"standard"` / `"low"`）
  - `xdr.username`、`xdr.process_guid`、`xdr.parent_process_guid`、`xdr.conn_tuple`、`xdr.nat_conn_tuple`、`xdr.community_id`（由 `AgentEvent.community_id` 映射的 Corelight Community ID v1）、`xdr.session_uid`、`xdr.cgroup_id`（Int）、`xdr.target_path`、`xdr.dropped_events`（Int）
  - 确定性键序透传 `AgentEvent.attributes`（禁止覆盖保留规范键；含主机 SNAT 后出口关联坐标 `xdr.nat_community_id`、边缘代理源 IP 信任等级 **`xdr.ext.ip_trust`** [`direct_socket` | `trusted_proxy` | `untrusted_claim`] 与仅作审计展示的 **`xdr.ext.untrusted_xff_claim`** [`<= 256` 字节]、多级 Master 级联中继时保留原始叶探针身份的 **`xdr.origin_agent_id`**、**`xdr.origin_hostname`** 与 **`xdr.origin_service_name`**、内核 LSM 的 `lsm_hook`、`rule_id`、`ioa_id`、`enforcement_action`、`protection_mode`、`policy_version`、Linux 容器/Kubernetes 归属标准语义键 **`container.id`** / **`container.runtime`** / **`container_uid`** / **`k8s.namespace.name`** / **`k8s.pod.name`** / **`k8s.pod.uid`** / **`k8s.container.name`** / **`container.image.name`**（由 `raw_json.container` 清洗并截断至 `<= 256` 字节后自动提升），以及资产快照的 `xdr.snapshot.*`）。在 `event_to_ocsf_jsonl` 导出与上级 Master 消费时，优先采用 `xdr.origin_agent_id` / `xdr.origin_hostname` 写入 `device.uid` / `device.hostname` 与 `xdr.agent_id`，防止叶探针主机名被中继 Master 覆盖。
- **`xdr-master` 南向工作负载 `Resource.attributes` 北向受控提升与多级级联保真**：
  - **权威源服务名（`xdr.origin_service_name`）与多级中继清洗/计费**：对直连叶探针与子 Master 自发事件（`!sender_is_submaster || origin_agent_id == resource_agent_id`），先无条件清除入站 `LogRecord.attributes` 中任何大小写变体的自报 `xdr.origin_service_name`，再从 `Resource.attributes["service.name"]`（首个清洗后非空的 `StringValue`）或回退至已注册/同批自动绑定的 `app_name` 提取并清洗截断至 `<= 128` 字节（非 `MASTER` 层级拒绝 `"xdr-master"`），权威写入 `AgentEvent.attributes["xdr.origin_service_name"]`；对多级子 Master 中继子树记录（`sender_is_submaster && origin_agent_id != resource_agent_id`），绝不用中间 Master 的 `Resource` 覆盖下级工作负载标签或服务名，对透传的 `xdr.origin_service_name` 与 `xdr.origin_hostname` 执行控制字符剥离、修剪与有界截断（`xdr.origin_service_name` 清洗为空或非 `MASTER` 层级为 `"xdr-master"` 时移除，否则写回并计入 `batch_promoted_attr_bytes`），同时对中继记录中的其余属性复用 Tier 1 统一清洗规则剥离控制字符、剔除非法内嵌的 `RESERVED_RESOURCE_ATTRS`（保留规范 `xdr.origin_*`/`xdr.cascade.*`/`xdr.probe_layer` 等可信控制键）并按非 `xdr.*` 扩展工作负载属性计入全批 `2 MiB` 预算门控，防止失陷边缘子 Master 借中继绕过清洗或放大限制。
  - **Tier 1 统一工作负载清洗、60 键黑名单与三档优先级定型器（`crates/xdr-proto/src/otlp.rs` 唯一权威实现）**：工作负载键清洗器（含 Unicode 控制/空白/零宽字符键门控）、60 键 `WORKLOAD_PROMOTION_DENYLIST`、4 组前缀禁用（`xdr.*`/`ocsf.*`/`telemetry.sdk.*`/`rasp.*`）、4 组 K8s 短别名规范化及三档优先级定型器（`<= 16` 项、`<= 2,048` 字节）统一下沉至 Tier 1 `crates/xdr-proto/src/otlp.rs`，在 `direct`（OTLP 与 JSONL，含默认空字符串 `upstream_mode`）与 `xdr-master` 北向提升及子 Master 中继加固路径上共享 100% 一致的判定逻辑：
    - 仅提取确定性标量 `AnyValue`（`StringValue` / `IntValue` / `BoolValue` / 有限 `DoubleValue`；跳过 `NaN`/`±inf`/`Array`/`Kvlist`/`Bytes`/`None`），空值在去重与短别名映射前即丢弃；
    - 键剥离控制字符、修剪并按 UTF-8 字符边界截断至 `<= 64` 字节后再修剪，拒绝空键或含任意 Unicode 控制字符、空白字符或零宽字符的键，并大小写不敏感剔除全部 `RESERVED_RESOURCE_ATTRS`、`xdr.*`/`ocsf.*`/`telemetry.sdk.*`/`rasp.*` 前缀及 60 键 `WORKLOAD_PROMOTION_DENYLIST`（覆盖下游过滤器/关联器/运维敏感键：`lsm_blocked`、`lsm_action`、`lsm_mode`、`lsm_hook`、`policy_integrity_tampered`、`policyintegritytampered`、`policy_version`、`app_protection_mode`、`protection_mode`、`enforcement_action`、`rule_id`、`action`、`mode`、`severity_id`、`activity_name`、`ioa_id`、`detail`、`suppressed_count`、`sink_category`、`app.protocol`、`direction`、`status_id`、`trace_id`、`span_id`、`runtime_kind`、`agent_id`、`master_node_id`、`zone_scope`、`group`、`keepalive_interval_secs`、`backcheck_port`、`app_port`；单事件请求与取证键：`http.request.method`、`url.path`、`client.address`、`http.method`、`http.path`、`http.route`、`http_method`、`http_route`、`http_status`、`client.ip`、`client_ip`、`request_id`、`category`、`evidence`、`runtime_dump_id`、`db.system`；无前缀规范事件坐标键：`community_id`、`process_guid`、`parent_process_guid`、`username`、`conn_tuple`、`nat_conn_tuple`、`session_uid`、`cgroup_id`、`target_path`、`dropped_events`、`event_kind`、`rollup`）；
    - 对 `namespace` / `pod_name` / `pod_uid` / `workload` 执行短别名规范化（单源内规范键优先于短别名，跨源合并时新鲜 `Resource.attributes` 优先于已注册/同批自动绑定回退 `ProbeRecord.labels`），合并后按三档确定性优先级排序——**Tier 0**（固定顺序 `k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`workload_name`，其余 `k8s.*`/`workload.*` 按字典序）→ **Tier 1**（`service.namespace`、`service.instance.id`、`deployment.*`、`container.*`、`cloud.*`、`app.*`）→ **Tier 2**（其余合法业务标签），在 `keepalive`/`watchdog`/`probe_layer`/`action`/`mode`/`rule_id` 解析之后不覆盖既有同名 `LogRecord.attributes` 键的前提下提升至 `AgentEvent.attributes`。静态/预注册 OTLP 自动绑定仅将通过上述过滤的合法工作负载标签写入 `FleetRegistry`（彻底阻断借首次 OTLP 上报注入运维键）。
  - **抗放大与防毒丸硬上限（含 `parse_otlp_json` 前置门控）**：Protobuf 与 OTLP/JSON（`parse_otlp_json` 解码阶段即前置拦截）统一强制单 `ResourceLogs` 原始 `Resource.attributes` 上限 **`256`** 项、单 OTLP 请求记录总数上限 **`10,000`** 条；单记录提升标签上限 **`16`** 项且累计键值 **`<= 2,048`** 字节（单键 `<= 64`B、单值 `<= 256`B）、全批提升累计计费上限 **`2 MiB`**（每新增一项含 `xdr.origin_service_name` 及中继非 `xdr.*` 扩展属性均叠加 `128`B 双 Map 开销）、单条编码后 `AgentEvent` 上限 **`3 MiB`**（为 `xdr-spool` 4 MiB 帧上限留足 `1 MiB` 裕量）；任一超限均在解析/Pass 1 阶段原子返回 HTTP `413` / gRPC `ResourceExhausted` 并递增 `otlp_batches_rejected_oversized`（零 Pass 2 状态提交）。
- **Tier 1 `direct`/`master` 北向 OTLP/JSONL 工作负载归因 100% 同构（`crates/xdr-proto/src/otlp.rs`）**：
  - `event_to_ocsf_jsonl(meta, ev)` 对非保活（非 `xdr.keepalive=true` / `xdr.event_kind=keepalive`）且非 Master 来源（`probe_layer != "master"`）的记录，在不覆盖既有 `ev.attributes`（大小写不敏感查重）与保留规范/资源键的前提下，自动复用上述 Tier 1 统一工作负载清洗、60 键黑名单、4 前缀禁用、Unicode 键门控、4 别名规范化与三档优先级定型器（`<= 16` 项、`<= 2,048` 字节）合入非空工作负载属性，并写入经 `<= 128` 字节清洗的非 Master `xdr.origin_service_name`（拒绝 `"xdr-master"`）至 `xdr.attributes`；
  - `event_to_log_record(meta, ev)` 在 `meta.upstream_mode` 为 `"direct"` 或默认空字符串 `""`（且非 Master 非保活记录）时同步复用同一 Tier 1 定型器合入上述属性至 `LogRecord.attributes`，保障 `direct + otlp`、`direct + jsonl` 与 `master` 北向导出在记录级工作负载属性上 100% 同构；`upstream_mode == "master"` 的叶探针发往 `xdr-master` 的南向 OTLP 保持精简不重复冗余，由 `xdr-master` 单次受控提升；Master 北向导出完整保留中继叶探针的 `xdr.origin_service_name` 与工作负载标签，绝不注入 `"xdr-master"`。
- **应用层 RASP 与协议网关标准安全事件 Schema 对齐（`crates/xdr-appsec-ffi` + `planes/gateway/guard`）**：
  - **顶层布尔 `"blocked"`**：RASP 安全事件（`maybe_enqueue_event`）、协议网关事件（`record_gateway_event`，阻断动作集合覆盖 `"block"` / `"blocked"` / `"block_request"` / `"circuit_isolated"` / `"deny"`）与策略完整性篡改告警（`push_integrity_tamper_event`，固定 `"blocked": false`、`"status": "audited"`）均在 `raw_json` 顶层输出布尔字段 `"blocked"`（与既有 `"status": "blocked"|"audited"` 共存），与主机内核引擎布尔阻断语义保持全平面一致。
  - **统一 `sink_category` 分类语义**：同步写入 `LogRecord.attributes["sink_category"]` 与 `raw_json.xdr_rasp.sink_category` / `raw_json.xdr_gateway.sink_category`（及 `raw_json.xdr_gateway.attributes["sink_category"]`）。RASP 按实际 Sink 输出 `sql`、`command_exec`、`file_access`、`ssrf_connect`、`jvm_class_load`、`python_pickle`、`deserialization`、`http_entry`、`client_ip_blocklist` 等；协议网关显式输出 **`uri_path`**（HTTP/FastCGI URI 遍历校验）、**`virtual_patch`**（HTTP/FastCGI `OCSF 6003` 线性 DFA 虚拟补丁）、**`client_ip_blocklist`**（HTTP/FastCGI `OCSF 6003` 可信源 IP/CIDR 阻断）、**`sql`**（MySQL/MariaDB `OCSF 6002` 真实 SQL 词法检测）、**`workload_isolation`**（DSSE 熔断隔离）与 **`protocol_guard`**（协议走私/超限/帧畸形/禁位/`COM_MULTI`/燃料预算）；`record_gateway_event` 缺省或为空时按 `circuit_isolated -> "workload_isolation"`、`6002 -> "sql"`、`6003 -> "virtual_patch"`、其余 -> `"protocol_guard"` 确定性回退。
  - **增量 OTel Semantic Conventions 属性（零破坏性兼容）**：在完整保留既有 `http_method` / `http.method` / `http_route` / `http.route` / `http.path` / `client_ip` / `client.ip` 的同时，增量输出经控制字符剥离与 `<= 512` 字节有界截断的 **`http.request.method`**（仅 HTTP 与已解析 HTTP 方法的 FastCGI 事件；先清洗再校验，严禁对 MySQL 或含控制字节填充的 `"MYSQL"` / `"FASTCGI"` 哨兵及未解析/畸形 `FCGI_PARAMS` 超限错误输出）、**`url.path`**（先剥离 `?query` 与 `#fragment` 防凭据泄漏，再剥离控制字符并截断至 `<= 512` 字节，MySQL 为规范命令路径如 `/mysql/query`）与 **`client.address`**；`record_gateway_event` 在清洗全部 `extra_attrs` 后自动执行缺省/空值回填并同步镜像至 `raw_json.xdr_gateway.attributes`。
- **Corelight Community ID v1 跨防护面流关联坐标**：
  - `crates/xdr-proto` 提供纯 Rust 零外部依赖的 `community_id_v1` / `community_id_v1_icmp` / `community_id_v1_ip`（遵循 Corelight Community ID v1 规范，`seed = 0` 默认，输出 `"1:" + Base64(SHA-1)`，方向对称，兼容 Zeek / Suricata / SIEM）。
  - 主机防护面 `4001` 网络活动在源 IP 已指定时自动计算 `AgentEvent.community_id`（`TCP=6` / `UDP=17`）并同步写入 OCSF `connection_info.community_uid`；存在 SNAT 翻译（`nat_src`）时额外计算 SNAT 后五元组的 Community ID 写入 `nat_src_endpoint.community_uid` 与 `AgentEvent.attributes["xdr.nat_community_id"]`（OTLP 侧透传为 `xdr.nat_community_id`），用于与网络防护面所见外网五元组精确缝合。
  - OTLP 导出器在 `AgentEvent.community_id` 非空时同时输出 `LogRecord.attributes["xdr.community_id"]`；OCSF JSONL 导出器同步写入 `xdr.community_id`，并在原始事件存在 `connection_info` JSON 对象且缺失 `community_uid` 时自动回填 `connection_info.community_uid`。

### 2.2 资产状态快照统一事件契约（SSH 公钥盘点）

Linux 主机 SSH 授权公钥盘点不再使用私有 RPC，而是封装为标准 OCSF Inventory Info 事件（`class_uid = 5001`、`activity_id = 2`、`priority = STANDARD`）经 `EventSink` 与当前配置的 `DataSink` 统一输出：

- 固定快照替换边界属性：
  - `xdr.snapshot.kind = "ssh_authorized_keys"`
  - `xdr.snapshot.id = "<agent_id>-sshkeys-<seq>"`
  - `xdr.snapshot.index = "0"`
  - `xdr.snapshot.total = "1"`
- `raw_json` 仅包含 `activity_id`、`observed_at_ms`、`authorized_keys_command`、`authorized_keys_command_user` 及 `keys`（每项仅含 `account`、`path`、`key_type`、`fingerprint`、`comment`、`options`），**绝不包含任何公钥原文**。
- 当快照因超过 4096 条或 3 MiB 体积预算被截断时，端侧 MUST 暂缓上报该残缺快照，防止下游将尾部正常公钥误判为已删除。
- Linux 宿主机周期 `class_uid = 5001` 资产清单同时携带 `device.containers[]`（全局上限 `256`）：优先代表同网络命名空间内的非 `pause` 业务容器输出 `runtime`、`uid`、`id`、`name`、`k8s_namespace`、`pod_name`、`pod_uid`、`container_name`、`container_image`、`addrs[]`、防符号链接逃逸读取的容器 `os_pretty_name`（`<= 128` 字符）以及去重后的 Pod 网络命名空间 `listeners[]`（每 Pod 上限 `64` 条 `{proto, addr, port}`）。

### 2.3 三级优先级反压、85%/15% 本地 Spool 与 OTLP 精确销账门控

- **内存双通道**：`Critical` 独立通道（容量 `8192`）与常规通道（容量 `16384`，剩余槽位 `< 25%` 即 `4096` 时提前丢弃 `Low` 事件保护 `Standard`）；持久化协程通过 `biased` 优先排空 `Critical`。
- **磁盘 Spool（`XDRSPLV1`）**：文件布局 `MAGIC "XDRSPLV1" (8) || codec (1: 0=none, 1=gzip) || sha256(plaintext) (32) || body`；非 `Critical` 批次仅允许使用 `85%` 字节配额与 `7000` 批上限，保留最后 **`15%` 磁盘配额与 `1192` 批槽位**专供 `Critical` 告警与内核阻断证据。
- **OTLP 零静默丢失销账门控**：
  - `otlp-grpc` 与 `otlp-http` 全仓统一复用 `crates/xdr-proto` 的 `verify_otlp_http_export_response`（及 gRPC `ExportLogsServiceResponse` 校验）：仅在收到成功响应（HTTP `200..300`）且响应体为空/空白，或合法 Protobuf `partial_success.rejected_log_records == 0` / 合法 JSON `partialSuccess.rejectedLogRecords`（兼容蛇形 `partial_success.rejected_log_records`，支持整数或字符串编码）为 `0` 时，才向 `Spool` 确认删除该批次；任何传输错误、非 2xx、畸形响应体解码失败或 `rejected_log_records != 0` 一律 fail-closed 报错并完整保留本地 Spool 批次待后续重试。
  - `jsonl` 出口在完成写入、`flush()` 与文件 `sync_data()` 后才向 `Spool` 销账。

## 3. CNCF DSSE v1 统一签名与双层 TUF-lite 零信任引擎

所有控制指令、持久化配置/策略包、发布升级清单与信任轮换载荷均采用标准 **CNCF DSSE v1**（纯 Rust `ed25519-dalek` `verify_strict`，无 `ring`/C 依赖，支持 `--no-default-features` 编译至 `wasm32-unknown-unknown`）：

- **PAE 预认证编码**：
  ```text
  PAE(payloadType, payload) = "DSSEv1 " || len(payloadType) || " " || payloadType || " " || len(payload) || " " || payload
  ```
- **字节保真与跨传输无损流转**：同一份签名在 JSON `DsseDoc`（`{"payloadType","payload","signatures":[{"keyid","sig"}]}`）、gRPC `pb::DsseEnvelope` 与磁盘 `lsm-policy.dsse.json` 间严格逐字节往返转换，绝不重排 JSON 或重新签名。

### 3.1 四大 `payloadType` 严格密码学域隔离

| `payloadType` | 校验角色公钥 | 防重放与撤销边界 |
| --- | --- | --- |
| `application/vnd.xdr.openc2-command.v1+json` | `command_signer` | 必须绑定单机 `target_agent_id`、本机时钟 `> 0`、`issued_unix > 0`、`issued_unix <= now + 300s`、`0 <= expires_unix - issued_unix <= 24h`、`now <= expires_unix <= now + 24h`、`min_valid_key_epoch <= key_epoch <= command_signer.key_epoch` |
| `application/vnd.xdr.policy-bundle.v1+json` | `policy_signer`（未单独委派时平滑继承 `command_signer`） | 无短 TTL（离线数月重启仍可本地复验）；经 `parse_policy_scope` 与 `TrustState::verify_policy_bundle_with_context` 按本地 `PolicyScopeContext { agent_id, service_name, group }` 端到端校验密码学 `PolicyBundlePayload.scope`（四类合法形态：`"fleet"`、`"<agent_id>"` / `"agent:<agent_id>"`、`"service:<service_name>"` [仅允许 `policy_kind == "app_policy"`]、`"group:<group_name>"`；未注册冷启动 `agent_id` 传 `""` 而非 `"fleet"`；对未知 `<prefix>:`、保留目标值 `"fleet"`、通配符 `*`、额外 `:`、首尾空白、超 `128`B 及 ASCII/Unicode 空白/控制/BiDi/零宽字符一律 fail-closed 拒收，绝不静默降级为裸 `agent_id`）、`policy_kind`（`"lsm_policy"` / `"agent_config"` / `"app_policy"` / `"network_policy"`，对应常量 `POLICY_KIND_LSM` / `POLICY_KIND_AGENT_CONFIG` / `POLICY_KIND_APP` / `POLICY_KIND_NETWORK`）、各自独立单调 `policy_version` 与 `min_valid_key_epoch <= key_epoch <= signer.key_epoch` |
| `application/vnd.xdr.release-manifest.v1+json` | `release_signer`（未委派时回退编译期 `XDR_RELEASE_PUBKEY`；两者均未配置时 fail-closed 拒绝升级） | 强制验签绝不跳过；绑定规范平台名（如 `linux-amd64`）、版本号、64 位小写十六进制 `sha256`；固定动态 `release_signer` 时必填 `key_epoch` 且满足 `min_valid_key_epoch <= key_epoch <= release_signer.key_epoch` |
| `application/vnd.xdr.trust-rotation.v1+json` | `online_rotate` 用旧+新双签；`root_recover` 用 $M$-of-$N$ `RootTrust` 门限验签（更换 `next_root` 时须同时满足新根集合门限联署） | `TrustRotationPayload.scope` 严格维持仅接受 `"fleet"` 或精确裸 `agent_id`（绝不开放 `service:` / `group:`）；校验本机时钟与 `issued_unix`/`expires_unix` 时间窗；先验既有受信任密钥再解析新密钥集合；`online_rotate` 最大 TTL `24h`，`root_recover` 最大 TTL `7d` |

### 3.2 双层 TUF-lite 状态机（`trust-state.json`）与失陷恢复

双层信任状态原子持久化于 `<spool_dir>/trust-state.json`（`0600` 权限、防符号链接、纳入内核 `PROTECTED_INODES`；损坏或为符号链接时启动 fail-closed，绝不静默清空重开 TOFU）：

1. **纯 TOFU 首次钉扎**：仅在本机既无 `RootTrust` 又无已固定 `command_signer` 时，才允许在首次接入钉扎在 `key_epoch = 1, min_valid_key_epoch = 1`；此后绝不因未签名注册字段覆盖已有公钥。
2. **在线双签轮换（`mode = "online_rotate"`）**：必须同时通过当前固定私钥背书签名 + 待启用 `next_pubkey` 持有证明（PoP）签名，且 `next_key_epoch > current.key_epoch`、`current.min_valid_key_epoch <= next_min_valid_key_epoch <= next_key_epoch`。
3. **离线冷根失陷恢复（`mode = "root_recover"`）**：当预置了离线 `RootTrust`（单调 `version >= 1`、门限 `1 <= threshold <= N` 与 `N <= MAX_ROOT_PUBKEYS (16)` 把互异非弱 Ed25519 根公钥；编译期强制断言 `2 * MAX_ROOT_PUBKEYS <= MAX_DSSE_SIGNATURES (32)`，确保更换完全不交叠的新根集合时双门限联署永不触发 DSSE 签名上限锁死）时，即便在线私钥泄露并被攻击者顶死至 `key_epoch = u64::MAX`，防守方只需集齐至少 `threshold` 把不同根公钥签发 `next_root_version > root.version` 的 `root_recover` DSSE 信封，即可无条件吊销泄露角色密钥并重置 `key_epoch` 与 `min_valid_key_epoch`（同一根公钥重复签名仅计 1 次）。
4. **持久化策略冷启动复验**：在线通过验签的 LSM 策略包原样落盘为 `lsm-policy.dsse.json`（`0600` 并纳入 `PROTECTED_INODES`）。当本机存在有效策略公钥时，冷启动 `restore_on_boot` 强制复验原始 DSSE 签名与 `min_valid_key_epoch`；若磁盘文件遭离线篡改、被替换为无签名明文或出自已被撤销的旧纪元，端侧拒绝装入内核并在健康快照中置 `policyIntegrityTampered = true`、`protectionMode = "unavailable"`。

## 4. OASIS OpenC2 安全扩展指令与回执字典

`application/vnd.xdr.openc2-command.v1+json` 载荷结构（其中 `command_id` MUST 满足 Tier 1 唯一规范小写非零 UUID 格式 `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`——严格 36 字节 ASCII、小写 `[0-9a-f]`、拒绝全零 Nil UUID、大写 UUID、无连字符或自定义前缀如 `cmd-*`；`target_agent_id` 保持非空安全标识符以兼容多级子 Master `master_node_id` 及纯内存 RASP，但所有启用持久化 `xdr-spool::Receipts` 的叶探针在 `Register`/`enroll`/静态会话阶段同样强制要求 `agent_id` 为规范小写非零 UUID）：

```json
{
  "command_id": "550e8400-e29b-41d4-a716-446655440000",
  "target_agent_id": "11111111-2222-4333-8444-555555555555",
  "issued_unix": 1760000000,
  "expires_unix": 1760003600,
  "key_epoch": 1,
  "action": "stop",
  "target": {
    "process": {
      "pid": 4242,
      "xdr_process_guid": "proc-guid-4242"
    }
  }
}
```

### 4.1 动作/目标映射与防事故安全门控

| `action` | `target` 变体（JSON 键） | 内部动作 | 端侧硬前置门控 |
| --- | --- | --- | --- |
| `stop` | `process { pid, xdr_process_guid }` | `KILL_PROCESS` | 必须 `pid > 0` 且 `xdr_process_guid` 非空（防 PID 复用误杀） |
| `contain` / `allow` | `device { xdr_allow_endpoints }` | `ISOLATE_HOST` / `UNISOLATE_HOST` | `contain` 必须提供非空 `xdr_allow_endpoints`（防锁死控制信道） |
| `start` | `xdr_shell_command { cmd, timeout_ms }` | `EXEC` | 编译期 `arbitrary-exec` + 运行期 `allowRemoteExec` 双重默认封禁 |
| `deny` / `allow` | `xdr_network { target }` | `BLOCK_NETWORK` / `UNBLOCK_NETWORK` | `target` 非空 |
| `contain` / `restore` | `file { path }` | `QUARANTINE_FILE` / `RESTORE_FILE` | `path` 非空；经 `xdr-safepath` 校验 |
| `deny` / `allow` | `user_account { account }` | `DISABLE_ACCOUNT` / `ENABLE_ACCOUNT` | `account` 非空 |
| `contain` / `allow` | `xdr_container { container_id }` | `ISOLATE_CONTAINER` / `UNISOLATE_CONTAINER` | `container_id` 非空 |
| `deny` / `allow` | `xdr_execution { target }` | `BLOCK_EXECUTION` / `UNBLOCK_EXECUTION` | `target` 非空；Linux 未编入 `execblock` 特性时返回 `unsupported`，在非 IMA 内核上经只读 `bpf_ima_file_hash` 探测失败安全返回 `failed` 且绝不修改内核 `ENABLED[0]` 开关也不影响常态 `LsmPolicy` |
| `delete` | `xdr_agent { target }` | `UNINSTALL_AGENT` | 受控卸载 |
| `copy` | `xdr_artifact { source_kind, ... }` | `FETCH_ARTIFACT` | 按源类别核验 `path`（`file_path`）/ `pid + process_guid`（`process_executable`）/ `container_id + path`（`container_file`）/ `artifact_id`（`runtime_class_dump`，对应 `ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP = 4`；`network_pcap`，对应 `ARTIFACT_SOURCE_KIND_NETWORK_PCAP = 5`；`network_extracted_file`，对应 `ARTIFACT_SOURCE_KIND_NETWORK_EXTRACTED_FILE = 6`）；文件字节带外直传，主机守护进程对 `runtime_class_dump`、`network_pcap` 与 `network_extracted_file` 均返回 `Unsupported` |
| `update` / `set` | `xdr_config { config_json, config_version, bundle_dsse? }` | `APPLY_CONFIG` | 单调版本号（内联要求 `config_version > 0`）；若已委派独立 `policy_signer` 则强制附带 `bundle_dsse` |
| `update` / `set` | `xdr_policy { policy_json, policy_version, bundle_dsse? }` | `APPLY_POLICY` | 单调版本号（内联要求 `policy_version > 0`）+ 防自锁编译；若已委派独立 `policy_signer` 则强制附带 `bundle_dsse`；携带 `bundle_dsse` 时原样持久化 `lsm-policy.dsse.json` |
| `update` | `xdr_trust { rotation_dsse }` | `ROTATE_TRUST` | 必须携带合法 `trust-rotation` DSSE 信封 |
| `update` / `set` | `xdr_app_policy { policy_json, policy_version, bundle_dsse? }` | `APPLY_APP_POLICY = 20` | 必须提供 `bundle_dsse`（`policy_kind = "app_policy"`）或非空 `policy_json` 且 `policy_version > 0`（委派 `policy_signer` 时强制 `bundle_dsse`）；独立单调 `app_policy_version` 版本轴，主机守护进程返回 `Unsupported` |
| `contain` / `allow` / `set` | `xdr_workload { isolated }` | `SET_WORKLOAD_ISOLATION = 21` | `contain` 映射 `workload_isolated = true`（开启 HTTP 503 入口熔断）、`allow` 映射 `false`（恢复放行）、`set` 透传 `isolated`；主机守护进程返回 `Unsupported` |
| `update` / `set` | `xdr_network_policy { policy_json, policy_version, bundle_dsse? }` | `APPLY_NETWORK_POLICY = 22` | 必须提供 `bundle_dsse`（`policy_kind = "network_policy"`，对应 `POLICY_KIND_NETWORK`）或非空 `policy_json` 且 `policy_version > 0`（委派 `policy_signer` 时强制 `bundle_dsse`）；独立单调 `network_policy_version` 版本轴，主机守护进程返回 `Unsupported` |

### 4.2 认证失败与安全门控失败的严格区分

- **`AuthenticationFailed`**（签名错误、公钥未固定、非本机 `target_agent_id`、非规范小写非零 UUID `command_id`、时钟异常、过期/TTL 超 24h、密钥纪元低于 `min_valid_key_epoch` 或高于当前 `key_epoch`）：仅写本机审计日志，**绝不落盘也绝不向控制面回传任何回执**。
- **`SafetyRejected`**（已通过完整密码学、规范 UUID `command_id` 与防重放认证，但缺失防复用/防自锁参数或违背独立 `policy_signer` 角色分离）：不执行任何系统动作，直接登记防回拨回执簿并返回 `Failed`（HTTP `status_code = 500`）回执；若因满盘或 IO 异常导致持久化预留或终态写盘失败，仅输出含 `command_id` 与 `agent_id` 的本机诊断日志，绝不向控制流发送未持久化回执。
- **二阶段防重放回执**：执行前先将 `(agent_id, command_id, expires_unix)` 原子写入回执占位与防时钟回拨 `seen` 表（预留失败时拒绝执行并记录含 `command_id` 与 `agent_id` 的本机诊断日志，严禁静默吞错或误判为重复执行跳过）；执行后持续重传直至收到控制面明确确认（gRPC `CommandResultAck` 或 HTTPS-JSON `acked_command_ids` / `rejected_command_ids`），确认后删除回执文件但保留 `seen` 记录。

## 5. 三模开放控制面接入契约

### 5.1 `grpc` 控制面（`xdr.agent.v1.AgentService`）

| RPC 方法 | 模式 | 职责 |
| --- | --- | --- |
| `Register` | Unary | 上报主机/应用/网络/云/级联 Master 五层级身份元数据（可选 `probe_layer: ProbeLayer` [`HOST=1` / `APPLICATION=2` / `NETWORK=3` / `CLOUD=4` / `MASTER=5`]、`runtime_kind` [如 RASP `python`/`golang`/`jvm`/`nodejs` 与协议网关 `gateway-http`/`gateway-fastcgi`/`gateway-mysql`]、`runtime_version`、`app_name`、`labels`）与自身 `binary_sha256`；返回固定 `agent_id`、可选首次纯 TOFU `command_signer`、经 DSSE 签名的 `trust_rotation_dsse` / `config_bundle_dsse` / `policy_bundle_dsse` / `release_manifest_dsse` / `app_policy_bundle_dsse` / `network_policy_bundle_dsse` 与只读提示字段 `workload_isolated`；Master 分环灰度中 `POLICY_KIND_AGENT_CONFIG` 仅匹配 `HOST`/`CLOUD`/`UNSPECIFIED` 层级 |
| `ReportHealth` | Unary | 周期性及优雅停机前上报完整健康与信任态势 JSON 快照 |
| `Commands` | Bidirectional Streaming | 首帧由探针发送仅含 `agent_id` 的认领帧；下行流推送标准 `DsseEnvelope`（支持 `openc2-command`、`policy-bundle` 与顶层 `trust-rotation`），探针实时回传 `CommandResult`（含应用层 `applied_app_policy_version`、`app_protection_mode`、`workload_isolated` 与网络层 `applied_network_policy_version`、`network_capture_backend`） |
| `ReportCommandResult` | Unary | 独立持久化回执二阶段补传确认 |
| `DownloadAgent` | Server Streaming | 经已认证通道分块流式下载新版安装包，配合 `release-manifest` DSSE 签名、SHA-256 与 10 秒 `version` 自检完成原子升级 |

### 5.2 `https-json` 零 `.proto` 极简 REST 控制面

任意语言（Python / Go / Node.js / Rust）只需实现以下 3 个 JSON 接口即可对接全功能控制面（共享与 `otlp-http` 相同的 mTLS 三件套校验）：

| 端点 | 请求 DTO | 响应 DTO 与语义 |
| --- | --- | --- |
| `POST /v1/xdr/enroll` | `HttpEnrollRequest`（主机名、OS/架构、IP、`agent_version`、`binary_sha256`，以及可选分层字段 `probe_layer`、`runtime_kind`、`runtime_version`、`app_name`、`labels`） | `HttpEnrollResponse`（`agent_id`、可选首次纯 TOFU `command_signer_hex`、可选六大 DSSE JSON 信封含 `app_policy_bundle_dsse` 与 `network_policy_bundle_dsse`、只读提示字段 `workload_isolated` 与 `poll_interval_secs`）；极简控制面返回 `404`/`405` 且本机已有缓存 `agent_id` 时可直接进入轮询 |
| `POST /v1/xdr/poll` | `HttpPollRequest`（`agent_id`、`config_version`、`policy_version`、`signer_key_epoch`、`root_trust_version`、`health` JSON 快照，以及可选 `app_policy_version`、`network_policy_version`） | `HttpPollResponse`（`commands: DsseDoc[]`、可选 `trust_rotation_dsse` / `config_bundle_dsse` / `policy_bundle_dsse` / `release_manifest_dsse` / `app_policy_bundle_dsse` / `network_policy_bundle_dsse`、只读提示字段 `workload_isolated` 与 `next_poll_secs`） |
| `POST /v1/xdr/receipts` | `HttpReceiptsRequest`（`agent_id`、`receipts: OpenC2Receipt[]`，每条回执含可选 `applied_app_policy_version`、`app_protection_mode`、`workload_isolated`、`applied_network_policy_version`、`network_capture_backend`） | `HttpReceiptsResponse`（`acked_command_ids` 驱动本地销账、`rejected_command_ids` 移入隔离区，未列出的回执保留重试） |

> **零信任语义约束（`workload_isolated` 只读提示）**：`RegisterResponse.workload_isolated`、`HttpEnrollResponse.workload_isolated` 与 `HttpPollResponse.workload_isolated` 属于外层未签名字段，**仅作态势展示/只读参考提示，严禁驱动探针侧隔离状态变更**；所有工作负载入口熔断开启、解除以及断线重连后的隔离状态恢复，均必须由控制面下发（或重推留存的）经 DSSE 签名的 `SET_WORKLOAD_ISOLATION` OpenC2 指令信封闭环驱动。

在 `https-json` 模式下，收到合法 `release_manifest_dsse` 后，探针使用同一 mTLS `HttpClient` 以有界 `GET`（上限 256 MiB）从 `manifest.download_url` 拉取安装包，校验 SHA-256 与 10 秒 `version` 自检后原子替换并退出码 `75`。

### 5.3 `static` 免控制面纯本地模式

当 `XDR_CONTROL_MODE=static` 时，探针不建立任何远程控制连接：
- 生成或复用持久化于 Spool `session` 的稳定 UUID `agent_id`；
- 按需从 `XDR_STATIC_CONFIG_PATH` 加载并严格校验采集配置、从 `XDR_STATIC_POLICY_PATH`（或持久化 `lsm-policy.dsse.json`）恢复本地内核 LSM 策略（若预置了公钥仍强制 DSSE 复验）；
- 数据面独立向 `otlp-grpc`、`otlp-http` 或 `jsonl` 稳定输出全部 OCSF 遥测与资产快照。

### 5.4 健康与信任态势快照关键字段

`Health` 快照（供 `ReportHealth`、`HttpPollRequest.health` 及本机状态诊断使用）固定包含：
- `upstreamMode`（`direct` / `master`）、`controlMode`（`grpc` / `https-json` / `static`）、`dataSink`（`otlp-grpc` / `otlp-http` / `jsonl`）
- `signerKeyEpoch`、`rootTrustVersion`
- `appliedConfigVersion`、`coexistenceMode`（`unified_single_probe` / `modular_selective`）
- `appliedPolicyVersion`、`protectionMode`（`disabled` / `observe_only` / `compatible` / `enforcing` / `unavailable`）、`configuredProtectionMode`、`activeLsmRules`、`lsmKernelAttached`、`imaExecBlockAvailable`（`bool`，主机只读能力探测位：非 Linux 与未启用 `--features execblock` 构建固定为 `false`；Linux `execblock` 构建先执行 `/sys/kernel/security/lsm` 含 `bpf` 与 `/sys/kernel/security/ima` 存在性零副作用预检，常驻 LSM 引擎已加载时复用 `PROBE` map，否则仅临时挂载单探测程序 `probe_hash` 探测 `/proc/self/exe` 后立即卸载释放，绝不在 `ProtectionMode::Disabled` 宿主机常驻挂载 22 个内核钩子，亦绝不修改 `ENABLED[0]`）、`hostIsolated`（`bool`，主机网络隔离确认态势：经单调代次防 ABA 与单飞异步刷新缓存维护，瞬时探测超时或未知态保留既有已知值，不在 `snapshot_json()` 或 `https_json_poll_once()` 中同步阻塞）、`policyIntegrityTampered`、`lsmDegradeReason`
- 应用/协议网关运行时额外上报 `workloadIsolated`（`bool`，进程内工作负载入口隔离确认态势）、`healthState`（正常 `"healthy"` / 降级 `"degraded"`）与 `degradeReason`（如未配置 `XDR_TRUSTED_PROXIES` 遭遇内网反代 `X-Forwarded-For` 时触发 `L0` 降级上报）
- `queueBytes`、`queueBatches`、`queueLimitBytes`、`droppedEvents`、`droppedByPriority`、`writeBlocked`、`capabilities`、`receipts`、`stopping`

### 5.5 `xdr-master` 管理通路（Admin Conduit）与多级级联路由契约

`xdr-master` 独立管理通路（默认 `127.0.0.1:8446`，强制受 `XDR_MASTER_ADMIN_CA` 与/或 `XDR_MASTER_ADMIN_TOKEN` 鉴权保护；非回环监听强制 TLS + 鉴权）在既有 `/v1/admin/{rollouts,commands,trust,artifacts/issue-token,fleet/verified-ip,lifecycle/*,fleet,incidents,watchdog,metrics,routes}` 端点基础上，提供 OpenC2 回执只读查询、分作用域策略清理与多级子树路由传播契约：

| 端点 | 请求约束 | 响应与语义 |
| --- | --- | --- |
| `GET /v1/admin/fleet` & `GET /v1/admin/routes` | 只读管理鉴权查询（返回直连探针 `ProbeRecord[]` 与多级下游路由 `SubtreeRouteEntry[]`） | 增量暴露向后兼容（`#[serde(default)]`）的探针确认隔离态势字段 `isolated`、`workload_isolated`、`host_isolated` 与 `isolation_reported`：经统一按层规范化逻辑严格按已认证 `probe_layer` 门控（`!isolation_reported` 恒规整为全 `false`；仅 `APPLICATION` 驱动 `workload_isolated`、仅 `HOST` 驱动 `host_isolated`、`MASTER`/`NETWORK`/`CLOUD`/`UNSPECIFIED` 严格 fail-closed 恒为 `false`，且始终满足 `isolated == (workload_isolated || host_isolated)`；同 `agent_id` 重注册切换 `probe_layer` 时清零既有隔离态与指令派发时间戳）。仅由探针 `Health` 显式携带的严格 JSON 布尔 `workloadIsolated`/`hostIsolated`（拒绝非布尔值及跨层伪报，绝不置位 `isolation_reported`）或经认证验收的 `Succeeded` 非重复 OpenC2 终态回执（覆盖 `(Contain\|Allow, Device)` 与 `(Contain\|Allow\|Set, XdrWorkload)`，`Failed`/`Unsupported` 绝不置位，重复终态回执幂等不覆写，按指令派发时间戳防迟到旧回执回滚新态）更新，绝不将未执行的下发指令误报为已隔离；控制面重启后新注册探针在收到首条权威心跳或成功回执前保持 `isolation_reported = false` 以便区分“待对账”与“已确认未隔离” |
| `GET /v1/admin/commands/{command_id}` | 严格单段非空路径（`/v1/admin/commands/` 或含多余 `/` 段返回 `404`；`GET /v1/admin/commands/query` 返回 `405 Method Not Allowed` 且携带 `Allow: POST`）；路径参数须通过 `xdr_proto::validate_command_id` 校验为规范小写非零 UUID（非法返回 `400`） | 未找到或已超出留存上限被淘汰返回 `404`；克隆前估计与有界流式 JSON 写入双层拦截超 `16 MiB` 响应返回 `413`；命中返回 `200 OK` 及与 `POST /v1/admin/commands` 同构的完整 `DispatchedCommand` JSON（含 `terminal_receipt` 及 `FETCH_ARTIFACT` 回执字段 `sha256` / `raw_bytes` / `uploaded_bytes` / `deduplicated`） |
| `POST /v1/admin/commands/query` | 请求体上限 `<= 64 KiB`（超限返回 `413 Payload Too Large`）；JSON `{ "command_ids": [...] }` 要求长度 `1..=256` 且全部为规范小写非零 UUID（违反任一项返回 `400`） | 查询前去重，持 `rollout` 锁克隆前按保守字节下界早停、释锁后经 `16 MiB` 有界写入器序列化（超限直接返回 `413 Payload Too Large`），返回 `200 OK` 与确定性有序 `{ "commands": { "<uuid>": <DispatchedCommand>, ... }, "missing_command_ids": [...] }` |
| `POST /v1/admin/policy-scopes/clear` | 请求体上限 `<= 64 KiB`（超限返回 `413`）；JSON `{ "scope": "<scope>", "policy_kind"?: "<policy_kind>" }`；禁止清除全局 `"fleet"`（返回 `400`）；目标作用域存在 `InProgress` / `PausedAwaitingQuorum` 或**未被更高版本取代的 `Halted` 回滚灰度**时返回 `409 Conflict` | 清理持久化分作用域槽位并记录持久化单调墓碑 `cleared_scopes[canonical_scope][policy_kind] = cleared_max_version`（上限 `4,096`，返回 `200 OK` `{ "cleared", "scope", "removed_count", "cleared_version" }`），同时经内部父子级联控制信封 `application/vnd.xdr.master-scope-clear.v1+json`（携带可选 `cleared_max_version`）向下级直连子 Master 传播清理；已应用更高版本策略的存量探针须由更高前向版本策略包接管 |

- **持久化作用域隔离、单调清理墓碑与版本单调优先解析**：`PersistedRolloutStore` 将分作用域持久化策略拆分存储为嵌套字符串键映射 `latest_bundles`（全局 `"fleet"`）、`group_bundles`（上限 `1,024`，仅由显式签名 `scope = "group:<name>"` 灰度完成写入；提交阶段拒绝无 `ring_targets` 的 `scope = "fleet"` 搭配 `target_group != "*"`，并强制校验每项 `ring_targets` 标识）、`service_bundles`（上限 `1,024`）与 `agent_bundles`（上限 `4,096`，统一以规范裸 `agent_id` 为键），单探针或子集灰度完成绝不覆盖全局 `latest_bundles`。向探针构造期望策略包时，在活跃/未取代熔断回滚内存覆写之后，对命中的全部持久化槽位按**最高 `policy_version` 优先、同版本最窄作用域（`agent > service > group > fleet`）决胜**解析；被 `clear_policy_scope` 清理的局部槽位会持久化记录单调版本墓碑 `cleared_scopes`（新发布严格更高版本 `new_version > cleared_max_version` 时自动解除）。
- **多级级联信任边界、子树路由归因与离线子 Master 追平**：
  - `SubtreeNodeSummary` 与 `SubtreeRouteEntry` 增量携带经 fail-closed 校验（`<= 128`B；非法字符/通配符/保留字直接回落为 `""` 或 `"default"`，绝不剥离字符拼出另一分组/服务名）的可选 `app_name` 与 `group` 字段，以及经统一按层规范化清洗的 `isolated`、`workload_isolated`、`host_isolated`、`isolation_reported` 字段（阻断恶意子 Master 跨层/禁层或未报伪造，变更即触发 `subtree_dirty_notify`，并在直连与传递双循环跨 3+ 级无损透传），支撑上级 Master 按 `service:<name>` 与 `group:<name>` 跨级选环与跨级隔离态精确对账；
  - 内部父子级联控制信封 `application/vnd.xdr.master-ring-dispatch.v1+json` 与 `application/vnd.xdr.master-scope-clear.v1+json` 仅在经 **Master-Peer mTLS** 强认证的父子 Master 长连接内流转：`master-ring-dispatch` 仍强制复验内层 DSSE 策略包签名且按版本单调门控拒绝将低版本覆盖写到更高版本期望策略之上；`master-scope-clear` 携带单调版本号 `cleared_max_version`（仅清理本地版本 `<= cleared_max_version` 的槽位，既防止父子间失序清理误删新策略，也在子 Master 离线/重启重连注册时**先于活跃策略包重放**持久化 `cleared_scopes` 墓碑，确保离线期间被清理的局部策略被可靠收回）。
- **Zero-Key 威胁情报边界**：`xdr-master` 永不持有任何签名私钥，亦不内置外部 TIP Pull 连接器或外部 API 凭据；外部威胁情报拉取、三平面策略编译（`NetSecPolicy.threat_intel` / `LsmPolicy.networkSets` / `AppSecPolicy.blocked_client_cidrs`）与标准 `PAYLOAD_TYPE_POLICY_BUNDLE` DSSE 签名统一归属上游 SOC `Fleet` 或离线 `xdr-ctl`。

## 6. 带外按需取件（`FETCH_ARTIFACT`）、内置 CO-RE `BPF-LSM` ABI 与网络策略精确端点排除

- **带外流式取件与 `Content-Encoding: gzip` 原文 `SHA-256` 契约**：
  - 文件字节绝不进入控制流，一律经 `xdr-safepath`（`openat2` / 防符号链接与 19 类伪文件系统/FUSE 魔数 + 打开后句柄级身份复核：Linux `/proc/self/fd/<fd>`、Unix `(dev, ino)`、Windows `FileIndex` 对照 `protected_dirs` 与自身二进制，阻断硬链接与容器绑定挂载逃逸）、`process_identity::open_verified_exe`、应用层运行时 `RUNTIME_CLASS_DUMP` 暂存池（`ARTIFACT_SOURCE_KIND_RUNTIME_CLASS_DUMP = 4`）或网络层 `NETWORK_PCAP`（`ARTIFACT_SOURCE_KIND_NETWORK_PCAP = 5`）/ `NETWORK_EXTRACTED_FILE`（`ARTIFACT_SOURCE_KIND_NETWORK_EXTRACTED_FILE = 6`）暂存池校验后，经定长流式直传预签名对象存储 `PUT`。
  - 全端侧上传器（`xdr-agent`、`xdr-appsec-ffi`、`xdr-ndr-sensor`）强制 `https://`（仅在显式配置 `XDR_ALLOW_INSECURE_ARTIFACT_HTTP=1` 调试时允许明文 `http://`）、单次 DNS 解析并校验目标 IP 阻断 SSRF/DNS 重绑定、严禁跟随 `3xx` 重定向、严禁覆盖 `Host` / `Content-Length` / `Transfer-Encoding` / `Expect` / `Authorization` / `Cookie` 头，命中 `expected_sha256` 时零带宽去重短路。
  - **`Content-Encoding: gzip` 原文哈希一致性**：无论 `compress_gzip` 为 `false` 还是 `true`，端侧 `ArtifactReceipt.sha256`（以及 `expected_sha256` 校验基准）**始终为未压缩原文载荷的 `SHA-256`**；当 `compress_gzip = true` 时，上传请求固定携带 `Content-Encoding: gzip`，接收端（如 `xdr-master` `artifact_http.rs`）识别该头后执行有界流式 `flate2` 解压（上限 `<= max_bytes`，防解压炸弹返回 `413`）并对解压后的原文字节核验 `SHA-256`。
  - 主机守护进程收到 `RUNTIME_CLASS_DUMP`、`NETWORK_PCAP` 或 `NETWORK_EXTRACTED_FILE` 时明确返回 `Unsupported`，与 `planes/app` 及 `planes/network` 零运行期耦合。

- **CO-RE `BPF-LSM` 零空窗双槽引擎（`planes/host/bpf/lsm/xdr_lsm.bpf.c`，`Dual BSD/GPL`）**：
  - 要求 Linux **5.17+**（启用 `CONFIG_BPF_LSM` 与可睡眠 `BPF_MAP_TYPE_TASK_STORAGE`；`< 5.17` 或未开启 `bpf` LSM 时如实降级上报 `protectionMode = "unavailable"`，绝不虚报生效）；采用 `CLAUSES_A/B` / `SPANS_A/B` / `NET_SETS_A/B`（`LPM_TRIE`）/ `PATH_SETS_A/B`（预分配 `HASH`）双槽原子翻转，`NET_SETS_A/B` 严格隔离于非睡眠 `SEC("lsm/socket_*")` 调用图，Linux 6.2+ 可睡眠挂点通过弱符号 `bpf_rcu_read_lock`/`bpf_rcu_read_unlock` 短暂保护 `task->group_leader` 访问，全挂点（含 `lsm_bprm_committed_creds` 阶段二 `required_action_flags = ACT_STRICT_ZERO_TOCTOU`）均采用 `bpf_loop` 有界回调。
  - **`KernelClause.parent_container_filter`（JSON `parentInContainer` / `parent_in_container`，零 ABI 漂移）**：复用扁平定长 `KernelClause`（固定 **`584` 字节**、8 字节对齐，C/Rust 1:1 编译期断言锁死）偏移 **`34`** 的既有填充字节（偏移 `35` 保留 `_pad0: u8`），取值遵循 `FILTER_ANY = 0` / `FILTER_REQUIRE_TRUE = 1` / `FILTER_REQUIRE_FALSE = 2`（存量策略缺省为 `0` 100% 向后兼容）。内核在 `lsm/task_alloc` 派生瞬间将父进程容器命名空间状态快照存入子任务 `TASK_PARENT_BIN` 防止双 `fork` 父进程退出逃逸（启用 `parentInContainer` 时要求 `task_alloc` 挂点已挂载，否则上报降级），与 `crates/xdr-lsm-policy` 编译器和 `PolicySimulator` 保持 1:1 对称求值，且绝不因 `parentInContainer` 放宽宿主机防自锁门禁。
  - `enforcing` 模式下内核自保护同时守护 `agent_tgid`、`PROTECTED_BPF_{PROGS,MAPS,LINKS}` 与 `PROTECTED_INODES`（容量 `1024`，严格按内核 `super_block.s_dev` 编码，涵盖主程序、配置、`lsm-policy.dsse.json`、`trust-state.json`、`isolation.nft`、`netblock.nft`、`receipts/seen` [上限 `256`]、`root-trust.json` 与 mTLS 凭据）；`lsm_inode_unlink` 与 `lsm_inode_rename`（均按必需挂点装载）在 `agent_tgid` 发起原子文件替换或删除时同步接力新 inode 并清理非目录且 `__i_nlink <= 1` 的旧 inode（含 `-E2BIG` 腾槽重试），配合用户态文件锁消除跨进程 inode 复用误伤与并发陈旧项重入。
  - **已实现的全部 BPF-LSM 挂点清单**（另配合可选非睡眠 `tracepoint/syscalls/sys_enter_execve{,at}` 桥接双阶 `matchArgs` 256B 参数窗口）：

| BPF Section 挂点 | 程序入口 | 类型 | 核心职责 |
| --- | --- | --- | --- |
| `SEC("lsm.s/file_ioctl")` | `probe_hash` | 可睡眠 | 内核 IMA 文件内容摘要探测 |
| `SEC("lsm/task_alloc")` | `lsm_task_alloc` | 非睡眠 | `TASK_STATE` / `TASK_PARENT_BIN` 进程树血缘与 `followChildren` 染色继承 |
| `SEC("lsm.s/bprm_check_security")` | `lsm_bprm_check` | 可睡眠 | IMA 应急摘要阻断 + `process_exec` 声明式匹配与放行后身份提交 |
| `SEC("lsm.s/bprm_committed_creds")` | `lsm_bprm_committed_creds` | 可睡眠 | 双阶零 TOCTOU `matchArgs` `SIGKILL` 执行点 |
| `SEC("lsm.s/file_open")` | `lsm_file_open` | 可睡眠 | `file_open` 路径/访问掩码/`PATH_SETS` 检查与 `PROTECTED_INODES` 防篡改 |
| `SEC("lsm/inode_unlink")` | `lsm_inode_unlink` | 非睡眠 | `file_unlink`（16 层 `d_parent` 路径重建）与 `PROTECTED_INODES` 源/父目录防删除 |
| `SEC("lsm/inode_rename")` | `lsm_inode_rename` | 非睡眠 | `file_rename`（16 层 `d_parent` 路径重建）与 `old`/`new` 源目标及父目录四端自保护 |
| `SEC("lsm/socket_connect")` | `lsm_socket_connect` | 非睡眠 | `socket_connect` 外连微隔离（独占 `NET_SETS` `LPM_TRIE` 与 `::ffff:0:0/96` 解包） |
| `SEC("lsm/socket_bind")` | `lsm_socket_bind` | 非睡眠 | `socket_bind` 监听绑定微隔离（含 `NET_SETS` `LPM_TRIE`） |
| `SEC("lsm/socket_sendmsg")` | `lsm_socket_sendmsg` | 非睡眠 | `socket_sendmsg` 无连接 UDP/QUIC 发包微隔离（含 `NET_SETS` `LPM_TRIE`） |
| `SEC("lsm/file_mprotect")` | `lsm_file_mprotect` | 非睡眠 | `memory_exec` `W -> X` 匿名/内存页可执行权限跃迁拦截 |
| `SEC("lsm/mmap_file")` | `lsm_mmap_file` | 非睡眠 | `memory_exec` 同步 `PROT_WRITE \| PROT_EXEC`（RWX）内存映射拦截 |
| `SEC("lsm/task_fix_setuid")` | `lsm_task_fix_setuid` | 非睡眠 | `cred_escalate` 异常凭据跃迁拦截（覆盖 `euid`/`suid`/`fsuid`） |
| `SEC("lsm/ptrace_access_check")` | `lsm_ptrace_check` | 非睡眠 | `ptrace` 调试注入检测与 `agent_tgid` 防调试自保护 |
| `SEC("lsm/task_kill")` | `lsm_task_kill` | 非睡眠 | `agent_tgid` 防强杀自保护（精准放行 PID 1 与自身线程） |
| `SEC("lsm/bpf")` | `lsm_bpf_protect` / `_3` / `_4` | 非睡眠 | 按 BTF 参数个数（`<6.9` 3 参 / `6.9+` 4 参）动态挂载，保护 `PROTECTED_BPF_{PROGS,MAPS,LINKS}` |
| `SEC("lsm/bpf_map")` | `lsm_bpf_map_protect` | 非睡眠 | 拦截非授权进程以写模式打开 `PROTECTED_BPF_MAPS` |
| `SEC("lsm/sb_mount")` | `lsm_sb_mount` | 非睡眠 | 拦截传统 `mount(2)` 挂载遮蔽 `PROTECTED_INODES` 目录 |
| `SEC("lsm/move_mount")` | `lsm_move_mount` | 非睡眠 | 拦截现代 `move_mount(2)` API 挂载遮蔽 `PROTECTED_INODES` 目录 |
| `SEC("lsm.s/kernel_read_file")` | `lsm_kernel_read_file` | 可睡眠 | `kernel_module_load` 检查点（仅过滤 `READING_MODULE == 2`，`previous = ctx[3]`） |

- **网络入侵检测精确端点排除契约（`NetSecPolicy.beacon_exclude_endpoints`）**：
  - 声明式字段 `NetSecPolicy.beacon_exclude_endpoints: Vec<String>`（上限 **`MAX_BEACON_EXCLUDE_ENDPOINTS = 1024`**）用于仅静默明确指定的控制面或运维端点，严禁在 Tier 1 `crates/xdr-netsec-engine` 硬编码业务/控制面端口（如 `:8443`、`:6443`、`:8102`、`:4317`、`:4318`、`:8444..8446`）或一刀切豁免 RFC1918 / CGNAT / ULA 内网东西向加密信标；
  - 严格 fail-closed 校验：每项必须解析为合法 `SocketAddr`（IPv4 `a.b.c.d:port` 或 IPv6 `[addr]:port`）且 **`port > 0`**，解析时自动将 IPv4 映射 IPv6（`[::ffff:a.b.c.d]:port`）归一化为 IPv4 `(IpAddr, u16)`；
  - 双向一致性匹配：在 *Whisper* 单流频域评分（`observe_whisper`）与跨流信标追踪器（`CrossFlowBeaconTracker`，含 TCP `Tls`/`Ssh` 与 UDP `Quic` 单流闩锁）中统一按会话规范化服务端端点 `(server_ip, server_port)` 精确匹配，既静默已排除端点的 S2C 回包又阻断客户端伪造源端口逃逸；
  - 端侧传感器 `planes/network/ndr-sensor` 的 `SelfTrafficFilter`（仅匹配非隧道 `frame.tunnel.outer_src.is_none()` 直连流量）与 `PolicyManager`（先校验远端策略再安全去重合并本地精确端点）严格收敛至实际配置的 `control_endpoint` 与 `otlp_endpoint` 精确 `(server_ip, server_port)` 二元组，绝不将网桥 `/32` 自动塞入全局 `hypervision_allowlist_cidrs`。

## 7. 应用层与协议网关可信客户端源 IP 阻断（`blocked_client_cidrs`）与二进制 TLV 扩展

- **`AppSecPolicy.blocked_client_cidrs` 编译与查找契约（`crates/xdr-appsec-engine`）**：
  - 声明式字段 `AppSecPolicy.blocked_client_cidrs: Vec<String>` 上限为 **`4,096`**（`MAX_BLOCKED_CLIENT_CIDRS = 4096`），支持 IPv4/IPv6 CIDR 与单 IP，并对 IPv4 映射 IPv6（`::ffff:a.b.c.d`）执行双向 IPv4 归一化；
  - 编译期严格 fail-closed：拒绝超上限、空项、空白字符、IPv6 `%zone` ID、非法前缀，以及任何等价覆盖全网空间的通配条目——包括 `0.0.0.0/0`（含拆分覆盖如 `0.0.0.0/1` + `128.0.0.0/1`）、`::/0`、`::ffff:0.0.0.0/96` 与前缀 `< 96` 的 `::ffff:*`；
  - 编译产物将 IPv4/IPv6 条目去重并预合并为有序非重叠区间表，运行期以 **`O(log N)` 二分查找**评估（固定有界燃料 `<= 16`，免疫规则规模引发的 Fuel 耗尽 DoS）。
- **紧凑二进制 TLV（`WIRE_VERSION = 1`）向后兼容扩展**：
  - 在既有 `"XDRB"` / `"XDRV"` `WIRE_VERSION = 1` 帧格式基础上追加两个可选请求上下文标签（不破坏存量编解码器）：
    - **`TAG_PEER_IP (0x0C)`**：UTF-8 编码的真实 Socket 对端 IP；
    - **`TAG_CLIENT_IP_TRUST (0x0D)`**：1 字节无符号枚举（`0 = untrusted`、`1 = direct_socket`、`2 = trusted_proxy`；非法字节值在解码阶段报错拒收）。
  - `RequestContext.client_ip_trust` 缺省为 `ClientIpTrust::Untrusted`（`RequestContext::is_present()` 同时纳入 `peer_ip`）。
- **严格 `DirectSocket | TrustedProxy` 门控与标准 `OCSF 6003` 事件**：
  - `Engine::check_client_ip`（由 `Engine::check_entry` 优先执行，且独立于 `sinks.virtual_patches` 开关；在 `xdr-gateway-guard` HTTP/1.1 与 FastCGI 模式中位于隔离检查之后、**读取 256 KiB 请求体及发送 `100 Continue` 之前**前置判定，明确不适用于 MySQL 模式）仅当 `client_ip_trust` 为 `DirectSocket` 或 `TrustedProxy` 时评估 `blocked_client_cidrs`，对 `Untrusted` 一律跳过，杜绝伪造 `X-Forwarded-For` 诱导自封禁 DoS；
  - 命中后按规范 `client_ip` 作为豁免目标（支持 `ExemptionRule` 按 `route_prefix` / `target_prefix` 与 `detector_modes` 治理）执行统一裁决：`compatible`/`enforcing` 返回 HTTP `403`，`observe_only` 放行并标记 `would_block`；统一产出 **`OCSF 6003`** 告警/审计事件，固定携带顶层布尔 `raw_json.blocked`、**`rule_id = "appsec.client_ip_blocked"`**、**`ioa_id = "IOA-APP-IPBLOCK-001"`** 与 **`sink_category = "client_ip_blocklist"`**，并以命中规范 `client_ip` 作为突发折叠去重键（防随机 URL 扫描驱逐去重环，也防不同被封 IP 互相折叠）。
- **四语言 RASP 代理信任链统一收口与 `X-Forwarded-For` 优先保留**：
  - `planes/app/rasp-{python,node,go,java}` 全面移除对原始 `X-Forwarded-For` / `X-Real-Ip` 首跳的盲信，改为向共享 `RaspRuntime` 上报真实 Socket `peer_ip`（`TAG_PEER_IP`）与原始请求头；
  - 全部四语言绑定在通用 64 头上限与 Java 通用头截断之外，对 `x-forwarded-for` 实施独立优先保留（上限 **`<= 16` 条 / `<= 4 KiB`**，超限时截断左侧伪造前缀、保留**最右侧**真实反代跳），防攻击者通过头填充驱逐真实代理链绕过阻断；
  - `RaspRuntime::eval_tlv` 在所有携带 `RequestContext` 的操作码（`CheckEntry` / `EvalLexicalSink` / `ReportVmDetection`）统一经 Tier 1 `TrustedProxyExtractor`（读取 `RaspConfig.trusted_proxies` 或 `XDR_TRUSTED_PROXIES`）权威覆写 `client_ip` 与 `client_ip_trust`，仅在未配置可信反代却收到内网/回环代理携带 XFF（`IpTrust::UntrustedClaim`）时触发 `L0` 降级上报 `degradeReason = "untrusted_xff_proxy_unconfigured"`。
