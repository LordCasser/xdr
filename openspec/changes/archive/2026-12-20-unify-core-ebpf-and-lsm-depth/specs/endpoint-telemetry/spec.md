## ADDED Requirements

### Requirement: 免硬编码偏移的正交 CO-RE C 内核遥测与保序环形缓冲汇聚

系统在启用 Linux 内核级 `eBPF` 遥测采集时，MUST 通过零外部头文件依赖的 CO-RE C 程序（基于 `__attribute__((preserve_access_index))` BTF 字段重定位）采集进程启停、命令行、标准输入输出重定向与 TCP/UDP 网络遥测，SHALL NOT 依赖 Rust nightly、`bpf-linker` 或硬编码内核结构体字节偏移。H1 内核遥测编译单元 MUST 与 H2 `BPF-LSM` 阻断编译单元物理解耦，保证在未开启 `BPF-LSM` 或不支持 `TASK_STORAGE` 的 Linux 4.18/5.4+ BTF 内核上仍可独立挂载运行，并将全部遥测写入全局保序 `BPF_MAP_TYPE_RINGBUF`（内置每任务令牌桶限流防超级生产者饿死缓冲区）。

#### Scenario: 异构内核编译配置下 UDP、IPv6 与容器入站连接精确归属

- **WHEN** 探针运行于启用了不同网络内核配置的 Linux BTF 发行版内核上，容器内服务通过 `accept` 接收外部入站 TCP 连接或向双栈/IPv6 目标发送 UDP 数据报
- **THEN** 内核探针通过 CO-RE BTF 重定位提取准确源/目的地址与端口，并通过 `kretprobe/inet_csk_accept` 直接在服务端工作进程上下文捕获精确 `pid` 与 `cgroup_id`，经保序环形缓冲有序上送用户态

### Requirement: 全平台进程感知两级网络采样、宿主机 Conntrack SNAT 还原与跨 OS 会话烙印

系统 SHALL 在跨主机横向移动证据采集上消除端侧断链盲区：
1. **全平台进程感知网络采样与环形回溯**：`ConnSampler` MUST 按发起进程身份（优先 `process_guid`，缺失回退 `pid`）与目标 `(dst_ip, dport)` 维度独立采样（SHALL NOT 跨进程压制不同发起者的横向连接），对高危横向控制端口（如 `22`、`135`、`445`、`2375`、`3389`、`5985`、`5986`、`6443`）在采样窗口内 MUST 保真前多个不同临时源端口 `sport`，同时在内存维护固定容量的 `RecentConnRing` 记录近期原始五元组；
2. **宿主机容器 NAT 透明还原**：Linux 侧 SHALL 通过纯 Rust 订阅标准 `NETLINK_NETFILTER` Conntrack 报文捕获带 `IPS_NAT_MASK` 的 SNAT/DNAT 映射，在容器出站 `4001` 事件上同时携带原始 `conn_tuple` 与宿主机出口 `nat_conn_tuple`；
3. **跨 OS 入口会话烙印对称**：Windows 侧 SHALL 将 Security `4624`（`LogonType` 3/9/10）的 `TargetLogonId`（64 位 LUID）与来源地址端口桥接至新进程访问令牌的 `AuthenticationId`，为 SMB/WMI/WinRM/RDP 子进程树打上 `login_session` 与 `AgentEvent.session_uid`；Linux 侧对免登录网络服务在 `accept` 后短窗口内派生子进程的场景 MUST 附带 `trigger_peer` 触发对端锚点。

#### Scenario: 跳板机良性进程连接目标 22 端口后 60 秒内攻击进程再连同一目标不被采样压掉

- **WHEN** 同一宿主机上进程 A 刚向 `10.66.1.198:22` 建立连接，10 秒后不同 `process_guid` 的进程 B 向同一 `10.66.1.198:22` 发起横向连接（或同一进程 B 使用多个不同临时 `sport` 发起连续连接）
- **THEN** 进程 B 的出站 `4001` 事件与不同临时 `sport` 均被如实上报，且 `RecentConnRing` 记录对应五元组与 `process_guid`

#### Scenario: Windows 4624 远程登录后同会话拉起的子进程自动携带 login_session 与 session_uid

- **WHEN** Windows 采集到 `LogonType=3` 或 `10` 且来源为 `10.66.1.170:51234`、`TargetLogonId=0x14a8b2` 的 `4624` 成功登录，随后令牌 `AuthenticationId=0x14a8b2` 的进程启动
- **THEN** 该进程启动事件顶层 `session_uid` 与 `raw_json.login_session` 准确包含 `10.66.1.170:51234`、登录账号与认证方式
