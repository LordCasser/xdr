#![forbid(unsafe_code)]
//! `xdr-gateway-guard` CLI entrypoint for the Tier 2 out-of-process wire-protocol gateway plane.

use std::process::ExitCode;
use std::sync::Arc;

use tokio::sync::watch;
use xdr_gateway_guard::config::GuardConfig;
use xdr_gateway_guard::run_gateway;

fn print_usage() {
    eprintln!(
        "xdr-gateway-guard {}\n\
         Pure-Rust out-of-process wire-protocol gateway protection plane (Apache-2.0)\n\n\
         USAGE:\n\
           xdr-gateway-guard [--mode http|fastcgi|mysql] [--listen <addr>] [--upstream <addr>]\n\
                             [--service <name>] [--namespace <ns>] [--pod <pod>] [--pod-uid <uid>]\n\
                             [--workload <name>] [--state-dir <dir>] [--max-conns <n>]\n\
                             [--max-inspect-body-bytes <n>] [--max-inspect-packet-bytes <n>]\n\
                             [--io-timeout-secs <n>]\n\
           xdr-gateway-guard version\n",
        env!("CARGO_PKG_VERSION")
    );
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args
        .first()
        .is_some_and(|a| a == "-h" || a == "--help" || a == "help")
    {
        print_usage();
        return ExitCode::SUCCESS;
    }
    if args
        .first()
        .is_some_and(|a| a == "version" || a == "--version" || a == "-V")
    {
        println!("xdr-gateway-guard {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    match run_cli(&args).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("xdr-gateway-guard error: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_cli(args: &[String]) -> Result<(), String> {
    let cfg = Arc::new(GuardConfig::from_env_and_args(args)?);
    let runtime = cfg.build_runtime()?;
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    let signal_tx = shutdown_tx.clone();
    tokio::spawn(async move {
        wait_shutdown_signal().await;
        let _ = signal_tx.send(true);
    });

    eprintln!(
        "xdr-gateway-guard starting mode={} listen={} upstream={} service={} control={} sink={}",
        cfg.mode.as_str(),
        cfg.listen_addr,
        cfg.upstream_addr,
        cfg.service_name,
        cfg.control_mode.as_str(),
        cfg.data_sink.as_str()
    );

    let res = run_gateway(cfg, Arc::clone(&runtime), shutdown_rx).await;
    runtime.shutdown();
    res
}

async fn wait_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        match sigterm.as_mut() {
            Some(term) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => {}
                    _ = term.recv() => {}
                }
            }
            None => {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
