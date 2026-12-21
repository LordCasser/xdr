#![forbid(unsafe_code)]
//! Tier 2 pure-Rust out-of-process wire-protocol gateway protection plane (`xdr-gateway-guard`).
//!
//! Supports HTTP/1.1 (`--mode http`), FastCGI (`--mode fastcgi`), and MySQL/MariaDB
//! (`--mode mysql`) while reusing the shared Tier 1 zero-trust control/data plane
//! (`xdr-proto` + `xdr-appsec-engine` + `xdr-appsec-ffi`).

pub mod config;
pub mod proxy_fastcgi;
pub mod proxy_http;
pub mod proxy_mysql;
pub mod trace;
pub mod uri_guard;

use std::sync::Arc;

use tokio::sync::watch;
use xdr_appsec_ffi::RaspRuntime;

use crate::config::{GuardConfig, GuardMode};

/// Runs the configured protocol gateway proxy until `shutdown_rx` becomes `true`.
pub async fn run_gateway(
    cfg: Arc<GuardConfig>,
    runtime: Arc<RaspRuntime>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    match cfg.mode {
        GuardMode::Http => proxy_http::run_http_proxy(cfg, runtime, shutdown_rx).await,
        GuardMode::FastCgi => proxy_fastcgi::run_fastcgi_proxy(cfg, runtime, shutdown_rx).await,
        GuardMode::MySql => proxy_mysql::run_mysql_proxy(cfg, runtime, shutdown_rx).await,
    }
}
