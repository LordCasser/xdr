//! 采集与运行策略配置。
//!
//! 支持两条生效路径：
//! 1. 启动与重连注册（`RegisterResponse.config_json`）：调用 `Config::parse`，空串或损坏 JSON 安全回退内置默认，绝不让 Agent 启动变瞎；
//! 2. 在线热配置（`CommandKind::APPLY_CONFIG`）：调用 `Config::parse_strict`，语法非法或版本号倒退直接报错拒绝切换，维持当前健康配置不断流。
//!
//! 单探针统一架构：XDR 已内置 CO-RE `BPF-LSM` 实时阻断与策略引擎，彻底淘汰同机双 eBPF 探针伴生部署；
//! `collectProcess` / `collectNetwork` 保留作为模块化采集裁剪开关（全开为 `unified_single_probe`，按主机角色裁剪进程采集时为 `modular_selective`）。

use serde::{Deserialize, Serialize};

/// 允许递归监控的目录深度硬上限，防止异常深层目录撑爆句柄或路径长度
pub const MAX_RECURSIVE_DEPTH_CAP: u8 = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct Config {
    /// 单调递增的期望配置版本号（Desired-State 版本对账用）
    pub config_version: u64,
    /// 进程启停遥测采集开关（默认开启；特殊高吞吐节点可按需模块化裁剪，不影响内核 BPF-LSM 阻断策略运行）
    pub collect_process: bool,
    /// 覆盖内置的敏感目录清单；为空表示用默认
    pub file_watch_dirs: Vec<String>,
    /// 敏感文件目录是否递归监控子目录（Linux inotify / Windows ReadDirectoryChangesW 共用）
    pub file_watch_recursive: bool,
    /// 递归监控的最大目录深度（默认 4，范围 1..=16）
    pub file_watch_max_depth: u8,
    pub collect_files: bool,
    pub collect_auth: bool,
    /// Windows Sysmon 8/10/25，需预装 Sysmon 并明确开启；缺省关闭
    pub collect_sysmon: bool,
    pub collect_persist: bool,
    pub collect_network: bool,
    /// 资产清单：监听端口与属主进程、云环境、Linux 软件包与 SSH 授权公钥指纹
    pub collect_inventory: bool,
    /// 周期行为折叠：同一父进程反复执行同一条命令时改为按窗口汇总
    pub collapse_periodic: bool,
    /// 平凡进程退出抑制：成功退出且存活不到两秒的进程不再单独上报退出
    pub suppress_trivial_exit: bool,
    /// 任意远程 Shell/PowerShell 命令执行运行期门控（默认关闭；须配合编译期 arbitrary-exec 特性）
    pub allow_remote_exec: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            config_version: 0,
            collect_process: true,
            file_watch_dirs: Vec::new(),
            file_watch_recursive: true,
            file_watch_max_depth: 4,
            collect_files: true,
            collect_auth: true,
            collect_sysmon: false,
            collect_persist: true,
            collect_network: true,
            collect_inventory: true,
            collapse_periodic: true,
            suppress_trivial_exit: true,
            allow_remote_exec: false,
        }
    }
}

impl Config {
    fn normalized(mut self) -> Self {
        self.file_watch_max_depth = self.file_watch_max_depth.clamp(1, MAX_RECURSIVE_DEPTH_CAP);
        self
    }

    /// 启动/注册回退解析：空串或非法内容一律回退默认，保证采集不因坏初始配置失明。
    pub fn parse(json: &str) -> Self {
        if json.trim().is_empty() {
            return Self::default();
        }
        match serde_json::from_str::<Self>(json) {
            Ok(cfg) => cfg.normalized(),
            Err(e) => {
                eprintln!("采集配置无法解析（{e}），使用内置默认");
                Self::default()
            }
        }
    }

    /// 在线热配置（`APPLY_CONFIG`）严格解析：拒绝非法 JSON，并注入指令携带的期望版本号。
    pub fn parse_strict(json: &str, version: u64) -> Result<Self, String> {
        let trimmed = json.trim();
        let mut cfg = if trimmed.is_empty() {
            Self::default()
        } else {
            serde_json::from_str::<Self>(trimmed)
                .map_err(|e| format!("热配置 JSON 语法无效：{e}"))?
        };
        if version > 0 {
            cfg.config_version = version;
        }
        Ok(cfg.normalized())
    }

    /// 当前单探针运行画像：全量遥测与内核阻断合一为 `unified_single_probe`，按需裁剪进程遥测时为 `modular_selective`。
    pub fn coexistence_mode(&self) -> &'static str {
        if self.collect_process {
            "unified_single_probe"
        } else {
            "modular_selective"
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_is_default_with_safe_posture() {
        let c = Config::parse("");
        assert!(c.collect_process && c.collect_files && c.collect_auth && c.collect_persist);
        assert!(!c.allow_remote_exec, "远程任意命令默认必须关闭");
        assert!(c.file_watch_recursive);
        assert_eq!(c.file_watch_max_depth, 4);
        assert_eq!(c.coexistence_mode(), "unified_single_probe");
        assert!(c.file_watch_dirs.is_empty());
    }

    #[test]
    fn partial_config_and_modular_selective_mode() {
        let c = Config::parse(r#"{"collectProcess": false, "collectNetwork": false}"#);
        assert!(!c.collect_process);
        assert!(!c.collect_network);
        assert!(c.collect_files && c.collect_inventory);
        assert_eq!(c.coexistence_mode(), "modular_selective");
    }

    #[test]
    fn parse_strict_validates_json_and_clamps_depth() {
        assert!(Config::parse_strict("{broken", 2).is_err());
        let c = Config::parse_strict(r#"{"fileWatchMaxDepth": 99, "allowRemoteExec": true}"#, 7)
            .unwrap();
        assert_eq!(c.config_version, 7);
        assert_eq!(c.file_watch_max_depth, MAX_RECURSIVE_DEPTH_CAP);
        assert!(c.allow_remote_exec);
    }

    #[test]
    fn broken_json_falls_back_to_default_on_startup() {
        let c = Config::parse("{not json");
        assert!(c.collect_files && c.collect_process);
        assert!(!c.allow_remote_exec);
    }

    #[test]
    fn sysmon_requires_explicit_opt_in() {
        assert!(!Config::parse("").collect_sysmon);
        assert!(Config::parse(r#"{"collectSysmon":true}"#).collect_sysmon);
    }
}
