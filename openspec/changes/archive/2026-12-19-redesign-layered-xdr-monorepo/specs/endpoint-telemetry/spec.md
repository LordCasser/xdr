## ADDED Requirements

### Requirement: 特权守护进程与非特权桌面状态托盘的最小暴露只读 IPC 隔离

主机层特权守护进程（`xdr-agent`）MUST 与运行在普通用户桌面会话中的状态托盘（`xdr-tray`）物理拆分为独立二进制包，特权守护进程 SHALL NOT 链接任何桌面图形界面或桌面会话总线库。双方 MUST 通过最小暴露只读本机 IPC 端点（Unix Domain Socket `/run/xdr-agent.sock` 或 Windows Named Pipe `\\.\pipe\xdr-agent`）通信：服务端在连接建立后 MUST 仅输出单行只读状态 JSON（仅包含版本、最近成功联系控制面时间戳、采集健康总态与主机隔离布尔态，SHALL NOT 暴露告警明细、策略规则或凭据）并立即关闭连接，且 MUST NOT 解析对端输入的任何字节；消费端在反序列化状态 JSON 时 MUST 容忍未来版本新增的未知字段。

#### Scenario: 托盘读取只读状态摘要且兼容未来新增字段

- **WHEN** 非特权桌面托盘或 `xdr-agent status` 连接本机只读状态端点，或收到包含未来新增扩展字段的状态 JSON
- **THEN** 服务端返回单行只读状态摘要并在最紧迫状态优先（未运行 / 主机隔离 > 失联 > 采集降级 > 正常）原则下展示给本机用户
- **AND** 消费端正常解析忽略未知扩展字段且不依赖特权守护进程内任何 GUI 运行时库
