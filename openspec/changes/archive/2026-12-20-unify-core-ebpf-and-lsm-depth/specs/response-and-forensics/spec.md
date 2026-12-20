## ADDED Requirements

### Requirement: 容器命名空间根内文件的防逃逸安全取件（`CONTAINER_FILE`）

系统 SHALL 支持 `ArtifactSourceKind::CONTAINER_FILE` 带外流式取件，并在 `xdr-safepath` 中通过 `open_in_container_root` 执行严格容器边界核验：
1. 拒绝控制字符、`..` 路径段与非绝对容器路径；
2. Linux 侧 MUST 先经 `pidfd_open` 锁定目标容器代表进程，核验 `/proc/<pid>/ns/mnt` 与宿主机初始挂载命名空间不同（禁止借容器取件绕过宿主机限制）且与期望命名空间一致，以 `O_PATH | O_DIRECTORY` 打开 `/proc/<pid>/root` 后立即用 `pidfd_send_signal(0)` 复核进程存活未回收，再通过 `openat2(RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS)` 打开目标文件；
3. 打开后仍 MUST 执行常规文件（`S_ISREG`）与伪文件系统魔数（`fstatfs`）黑名单校验，随后复用带外哈希去重与预签名定长 `PUT` 上传链路。

#### Scenario: 容器取件拒绝宿主机命名空间伪冒、路径穿越与容器内符号链接逃逸

- **WHEN** 传入包含 `..` 的容器路径、指向宿主机自身 PID 的请求，或容器根内指向 `/etc/shadow` 的符号链接
- **THEN** `open_in_container_root` 立即拒绝打开并返回明确错误，不泄露任何宿主机文件或伪文件系统内容
