## MODIFIED Requirements

### Requirement: 防 PID 复用进程终止与防自锁网络隔离

系统在执行 `KILL_PROCESS` 时 MUST 同时核验目标 `pid`、`process_guid` 与操作系统进程创建时间匹配（Linux 优先经 `pidfd_open` + `pidfd_send_signal` 锁定进程实例）后才发送终止信号，缺 `process_guid` 或创建时间不匹配时 MUST 拒绝误杀。执行 `ISOLATE_HOST` 时 MUST 强制要求非空且语法合法的控制端放行地址列表（`allow_endpoints`），在独立防火墙表/子层（Linux `nftables` `xdr_isolation`、Windows `WFP`）中放行回环、已建立连接、必要 IPv6 NDP 及控制面通信地址后丢弃其余流量，并通过 `O_NOFOLLOW` + 唯一 `create_new` 临时文件原子持久化隔离状态（Linux `isolation.nft` 与 `netblock.nft` 同步纳入内核 `PROTECTED_INODES` 自保护清单并在 `ISOLATE_HOST`/`UNISOLATE_HOST`/`BLOCK_NETWORK`/`UNBLOCK_NETWORK` 后刷新）以跨主机重启保持；主机 `Health` 快照 MUST 以非阻塞方式增量暴露真实内核/防火墙隔离布尔位 `hostIsolated`（启动恢复隔离后与每次执行 `ISOLATE_HOST`/`UNISOLATE_HOST` 后于终态回执落盘/回传前递增单调代次立即刷新，在控制面心跳/轮询外层循环以有界单飞 `spawn_blocking` 异步周期核对，遭遇过时代次结果一律丢弃防 ABA 覆盖，遭遇瞬时未知/超时状态时保留上次已知隔离态绝不误报为未隔离，且绝不在同步快照构造中阻塞异步运行时）；执行 `ISOLATE_CONTAINER` 时 MUST 仅进入具备独立网络命名空间的业务容器实施隔离，对与宿主机共享网络命名空间的容器 MUST 拒绝执行以防误封宿主机。

#### Scenario: 缺少放行地址或进程身份已易主时拒绝危险处置

- **WHEN** 控制面下发 `allow_endpoints` 为空的 `ISOLATE_HOST` 指令，或下发目标 PID 已退出并被新进程复用的 `KILL_PROCESS` 指令
- **THEN** 两类指令均被端侧安全闸门直接拒绝并返回明确失败原因，主机网络与无辜新进程不受影响

#### Scenario: 主机隔离状态经 `Health.hostIsolated` 非阻塞防 ABA 如实上报且 `isolation.nft`/`netblock.nft` 纳入自保护

- **WHEN** 主机探针在启动恢复隔离、执行 `ISOLATE_HOST`/`UNISOLATE_HOST` 与 `BLOCK_NETWORK`/`UNBLOCK_NETWORK`、并发周期探测返回过时代次或瞬时 `Unknown` 错误时生成 `Health` 快照并收集 `PROTECTED_INODES` 清单
- **THEN** `Health` JSON 准确包含布尔字段 `hostIsolated`（不被过时代次探测或瞬时 `Unknown` 误覆写为 `false`，且不阻塞 Tokio 异步线程），`isolation.nft` 与 `netblock.nft` 均通过安全临时文件原子落盘、纳入自保护路径清单并在解除删除后同步清理
