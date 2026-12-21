# XDR Monorepo 版本管理与发布规范

本文档定义本仓库的**版本模型、SemVer 递增准则、全仓多语言锁步版本清单、发布门禁流水线与离线 DSSE 升级分发铁律**。任何版本发布与打标 MUST 严格遵循本规范。

---

## 1. 五轴版本正交解耦（严禁混用）

本仓库涵盖跨语言协议契约、14 个 Rust Workspace Crate、四语言进程内 RASP、CO-RE BPF 内核引擎与多级确定性 Master 节点。为防止二进制发布升级与线协议/内核 ABI/策略状态互相牵绊，全仓严格区分以下 **5 条正交版本轴**：

| 版本轴 | 命名与位置 | 变更触发条件 | 是否随发版递增 |
| --- | --- | --- | --- |
| **1. Monorepo 发布版本** | `MAJOR.MINOR.PATCH`；Git 附注标签 `vMAJOR.MINOR.PATCH` | 面向部署与交付的统一锁步版本 | **是**（全仓锁步同版） |
| **2. 线级协议包版本** | `proto/xdr/agent/v1`、OTLP `v1` | 仅当发生不兼容线格式变更（删除/重用字段号、改变类型或破坏语义）时升 `v2`；纯增量可选字段保持 `v1` | 否 |
| **3. 二进制 FFI / 内核 ABI 版本** | `xdr-appsec-ffi` TLV `WireVersion = 1` / `xdr_rasp_abi_version() = 1`；`xdr-lsm-policy` `KernelClause`（固定 `584`B） | 仅当破坏二进制帧头或 C/Rust `#[repr(C)]` 内存偏移/尺寸时递增 | 否 |
| **4. 四平面运行期策略版本** | `config_version`、`policy_version`（LSM）、`app_policy_version`、`network_policy_version` | 由运维/控制面经 DSSE 策略包单调递增，与二进制版本完全正交 | 否 |
| **5. 双层 TUF-lite 信任纪元** | 在线 `key_epoch`（`min_valid_key_epoch..=key_epoch`）与离线冷根 `root_version` | 仅在执行 `online_rotate` 或 `root_recover` 密钥轮换仪式时单调递增 | 否 |

---

## 2. SemVer 版本号递增判定准则

发布版本遵循 **Semantic Versioning 2.0.0** 并与 Rust Cargo `0.y.z` 兼容性语义严格对齐：

### 2.1 `0.y.z` 演进期（`MAJOR == 0`，当前阶段）
- **递增 `MINOR`（`0.(y+1).0`）**：
  - 新增独立防护面或核心能力模块（例如新增 `planes/cloud/` 或 `OpenTIVec` 访客身份底座）；
  - 对公开 CLI 参数、环境变量、配置文件、Rust 公开 API、默认安全策略语义或线级契约做出**不兼容调整**。
- **递增 `PATCH`（`0.y.(z+1)`）**：
  - **100% 向后兼容**的增量特性、OTLP/OCSF 事件属性扩充、检测规则与算法增强、缺陷修复、性能优化及安全对抗加固（保持 Cargo `^0.y` 依赖契约平滑兼容）。

### 2.2 `1.0.0+` 正式 GA 期（`MAJOR >= 1`）
- **递增 `MAJOR`（`(X+1).0.0`）**：任何向后不兼容的协议、配置、CLI、公开 API 或默认行为变更；
- **递增 `MINOR`（`X.(Y+1).0`）**：向后兼容的新防护面、新检测能力或协议增量扩展；
- **递增 `PATCH`（`X.Y.(Z+1)`）**：向后兼容的缺陷修复、误报收敛、安全加固与文档修订。

### 2.3 预发布版本标识
- 候选发布统一使用 `-rc.N`（如 `v0.2.0-rc.1`）；
- **正式发布 Tag（`vX.Y.Z`）中全仓任意清单严禁残留 `-SNAPSHOT`、`-dev` 或 `-alpha` 后缀**。

---

## 3. 全仓锁步版本清单（Single Lockstep Manifest Checklist）

每次发布 `vX.Y.Z` 时，以下 **7 处源码版本声明 + 1 份嵌入式多语言产物** MUST 同步更新为精确的 `X.Y.Z`（缺一不可）：

1. **Rust Workspace 根清单**：`Cargo.toml` 的 `[workspace.package] version = "X.Y.Z"`（全部 14 个成员 Crate 通过 `version.workspace = true` 自动继承并编译进 `CARGO_PKG_VERSION`、`version` 子命令、OTLP `service.version` 与 `agent_version`），以及随之自动更新的 `Cargo.lock`；
2. **Python RASP 元数据**：`planes/app/rasp-python/pyproject.toml`（`version = "X.Y.Z"`）；
3. **Python RASP 运行时常量**：`planes/app/rasp-python/xdr_rasp/__init__.py`（`__version__ = "X.Y.Z"`）；
4. **Node.js RASP 清单**：`planes/app/rasp-node/package.json`（`"version": "X.Y.Z"`）；
5. **Java RASP Maven 父/子 POM（3 处）**：
   - `planes/app/rasp-java/pom.xml`（`<version>X.Y.Z</version>`）；
   - `planes/app/rasp-java/rasp-agent/pom.xml`（`<parent><version>X.Y.Z</version></parent>`）；
   - `planes/app/rasp-java/rasp-bootstrap-spy/pom.xml`（`<parent><version>X.Y.Z</version></parent>`）；
   - 同步更新 `planes/app/rasp-java/README.md` 中的 `-javaagent` 示例 JAR 文件名版本；
6. **多语言隔离产物重编**：因 `crates/xdr-appsec-ffi` 将 `env!("CARGO_PKG_VERSION")` 作为默认 `service_version`，版本变更后 MUST 按隔离目录顺序重建：
   - `target/release/libxdr_appsec_ffi.dylib`（或 Linux `.so` / Windows `.dll`，不入库）；
   - `target/node-addon/xdr_rasp.node`（`--target-dir target/node-napi-build`，不入库）；
   - `planes/app/rasp-go/internal/wasmbridge/xdr_appsec_ffi.wasm`（**须随发版提交入库**）。

---

## 4. 标准发布流水线、门禁与不可变 Tag 铁律

执行任意正式版本发布（`vX.Y.Z`）时，MUST 严格按以下顺序完成全部 6 步：

1. **OpenSpec 变更清零检查**：
   - 确认 `openspec/changes/` 下除 `archive/` 外无未归档草案；
   - 本版本纳入的全部规格演进均已通过 **Gate R1（设计审查）+ Gate R2（实现审计）** 并晋升至 `openspec/specs/`。
2. **全仓锁步改版与产物重编**：
   - 同步更新第 3 节全部 7 处版本清单，刷新 `Cargo.lock`，并按隔离目录顺序重编 `.dylib` / `.node` / `.wasm`。
3. **更新变更日志（`CHANGELOG.md`）**：
   - 在根目录 `CHANGELOG.md` 新增 `[X.Y.Z] - YYYY-MM-DD` 章节，按 `Added` / `Changed` / `Fixed` / `Security` 分组记录全部面向用户与运维的可观察变化（严禁包含历史临时代号或反向引用历史归档路径）。
4. **全仓 8 项门禁与 `version` 子命令自检**：
   - 完整通过 `AGENTS.md` §3 全部 **8 项提交前验证门禁**（14 crates fmt/clippy/tests、`xdr-proto` 特性矩阵 + 4 路 `wasm32` + `node-napi`、`arbitrary-exec`、双架构 BPF C `-Werror` + ELF 调用图门禁、四语言 RASP、Windows MinGW / Linux-musl、`openspec validate --all`、零历史代号与零归档反链扫描）；
   - 验证核心二进制 `version` 子命令在 10 秒限时内准确输出 `X.Y.Z`（对齐 `planes/host/agent/src/runtime/upgrade.rs` 自升级自检契约）：
     ```bash
     cargo run -q -p xdr-agent -- version
     cargo run -q -p xdr-ndr-sensor -- version
     cargo run -q -p xdr-gateway-guard -- --version
     ```
5. **中性发布提交与不可变附注 Tag**：
   - 以品牌中性规范信息提交版本变更：
     ```bash
     git commit -m "chore(release): vX.Y.Z"
     ```
   - 创建附注标签（Annotated Tag，禁止轻量标签）：
     ```bash
     git tag -a vX.Y.Z -m "XDR Monorepo vX.Y.Z"
     ```
   - **Tag 严格不可变铁律**：一经创建的发布标签（如 `v0.1.0`、`v0.1.1`）**严禁使用 `git tag -f` 覆盖、删除或迁移**；若发版后发现缺陷，一律按第 2 节规则递增发布下一个补丁版本（如 `v0.1.2`）。
   - 仅当维护者显式指令时才执行 `git push` 与推送 Tag。
6. **生产二进制分发与在线自升级 DSSE 签名闭环**：
   - 所有生产分发二进制与探针在线自升级包 MUST 通过离线 `xdr-ctl` 生成 `application/vnd.xdr.release-manifest.v1+json` CNCF DSSE v1 签名清单，严格绑定目标平台（如 `linux-amd64` / `linux-arm64`）、精确版本号 `X.Y.Z`、64 位小写十六进制 SHA-256 摘要以及满足 `min_valid_key_epoch <= key_epoch <= release_signer.key_epoch` 的发布签名纪元；
   - 端侧升级执行器 MUST 先完成 fail-closed DSSE 验签与 SHA-256 核验，再执行 10 秒 `version` 自检与 `.prev` 原子替换。
