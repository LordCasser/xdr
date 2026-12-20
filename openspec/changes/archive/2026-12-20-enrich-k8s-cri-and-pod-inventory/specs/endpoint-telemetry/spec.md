## MODIFIED Requirements

### Requirement: 跨主机与跨防护面因果坐标及标准 OCSF 资产快照统一上报

系统 SHALL 在统一事件模型与数据面出口属性中支持记录跨主机与跨防护面因果缝合坐标（`nat_conn_tuple`、`trace_id`、`span_id`、`session_uid`、`cgroup_id`），并将主机 SSH 授权公钥盘点等资产状态快照统一封装为 OCSF Inventory（`class_uid = 5001`）事件经标准数据面出口上报，同时附带 `xdr.snapshot.kind`、`xdr.snapshot.id`、`xdr.snapshot.index` 与 `xdr.snapshot.total` 替换边界属性；对因超限而被截断的残缺快照 MUST 暂缓上报，防止下游误将尾部正常公钥标记为已删除。在 Linux Kubernetes/containerd 环境下，当宿主机 `xdr-agent` 通过受控进程 `/proc/<pid>/cgroup` 识别到容器运行时且可只读访问本地运行时任务配置时，系统 SHALL 有界提取对应的命名空间、Pod 名称、Pod UID、容器名称与镜像引用注入容器事件模型与 `AgentEvent` 出口属性（`k8s.namespace.name`、`k8s.pod.name`、`k8s.pod.uid`、`k8s.container.name`、`container.image.name`、`container.id`、`container.runtime`），并在周期 OCSF `5001` 资产快照的 `device.containers` 清单中优先以非基础设施容器代表所属 Pod 网络命名空间输出其实际监听端口及容器根内防符号链接穿越读取的发行版信息；无法确认容器发行版时 MUST 省略而非以宿主机发行版代填，且所有元数据读取均 MUST 保持非阻塞、有界大小且读失败时不编造名称。

#### Scenario: Linux SSH 公钥盘点快照经标准 OCSF 事件流输出且不含公钥原文

- **WHEN** Linux 主机完成一次未截断的 SSH 授权公钥扫描并产出盘点快照
- **THEN** 系统将其封装为 `class_uid = 5001` 且携带 `xdr.snapshot.kind = "ssh_authorized_keys"` 的标准事件经 `EventSink` 与当前配置的 `DataSink`（`otlp-grpc` / `otlp-http` / `jsonl`）输出，仅包含 SHA-256 指纹与元数据而不含任何公钥原文

#### Scenario: Linux K3s/containerd 容器进程与 OCSF 5001 资产快照携带精确 Pod 归属与隔离监听

- **WHEN** 宿主机 `xdr-agent` 采集到 K3s/containerd 业务容器内进程、文件或网络事件，或在周期资产扫描中枚举出具有独立网络命名空间的业务 Pod
- **THEN** 事件载荷的 `container` 对象与 `AgentEvent.attributes` 均携带提取到的 Kubernetes 命名空间、Pod 名、Pod UID、容器名与镜像引用，且周期 OCSF `5001` 资产清单优先代表业务容器而非 `pause` 容器上报其 Pod 网络命名空间内真实的 TCP/UDP 监听端口及防穿越读取的容器发行版
- **AND** 若运行时任务配置不存在、超出字节上限，或容器内不存在合法 `os-release` 文件，系统平滑降级省略对应可选字段，绝不以宿主机操作系统信息或臆测名称填充容器记录
