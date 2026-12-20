#![forbid(unsafe_code)]
//! Thin daemon binary entrypoint for `xdr-master`.

use xdr_master::MasterNode;
use xdr_master::config::MasterConfig;

#[tokio::main]
async fn main() {
    let config = match MasterConfig::from_env() {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("xdr-master startup configuration error (fail-closed): {err}");
            std::process::exit(2);
        }
    };

    let node_id = config.master_node_id.clone();
    let running = match MasterNode::start(config).await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("xdr-master failed to start: {err}");
            std::process::exit(1);
        }
    };

    eprintln!(
        "xdr-master ({node_id}) listening: control_grpc={} control_http={} data_grpc={} data_http={} artifact={} admin={}",
        running.addrs.control_grpc,
        running.addrs.control_http,
        running.addrs.data_otlp_grpc,
        running.addrs.data_otlp_http,
        running.addrs.artifact_upload,
        running.addrs.admin_api,
    );

    wait_for_shutdown_signal().await;
    eprintln!("xdr-master ({node_id}) shutting down...");
    running.shutdown().await;
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).expect("register SIGTERM");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
