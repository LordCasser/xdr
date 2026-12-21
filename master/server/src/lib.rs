#![forbid(unsafe_code)]
//! 100% deterministic multi-tier XDR Master server library (`xdr-master`).
//!
//! Zero AI / LLM / probabilistic scoring. Zero coupling to `planes/*`.
//! Strictly four physically isolated network conduits, Zero-Key public-only `TrustState`,
//! multi-tier cascade (`A -> B -> C -> D`) with anti-SSRF layer-aware active back-checking,
//! per-agent quota-isolated cross-host/cross-plane correlation, bounded causal temporal detection,
//! and 90%+ edge noise folding backed by durable `xdr-spool`.

pub mod cascade;
pub mod conduits;
pub mod config;
pub mod correlator;
pub mod edge_wal;
pub mod filter_pipeline;
pub mod fleet;
pub mod northbound;
pub mod rollout;
pub mod state;
pub mod temporal;

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;

use crate::conduits::tls_util::ConduitAcceptor;
use crate::config::MasterConfig;
use crate::state::MasterState;

/// Actual bound socket addresses for all isolated conduits (useful when binding `:0` in tests).
#[derive(Clone, Copy, Debug)]
pub struct BoundAddrs {
    pub control_grpc: SocketAddr,
    pub control_http: SocketAddr,
    pub data_otlp_grpc: SocketAddr,
    pub data_otlp_http: SocketAddr,
    pub artifact_upload: SocketAddr,
    pub admin_api: SocketAddr,
}

/// Handle to a live running `xdr-master` node (all four conduits + background tasks).
pub struct RunningMaster {
    pub state: Arc<MasterState>,
    pub addrs: BoundAddrs,
    shutdown_tx: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
}

impl RunningMaster {
    /// Signals graceful shutdown to all listeners and background workers, releases durable
    /// `xdr-spool` locks deterministically, and waits for task cleanup.
    pub async fn shutdown(mut self) {
        let _ = self.shutdown_tx.send(true);
        for h in self.tasks.drain(..) {
            h.abort();
            let _ = h.await;
        }
        self.state.northbound.close().await;
    }
}

impl Drop for RunningMaster {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        for h in &self.tasks {
            h.abort();
        }
    }
}

/// Top-level launcher for an `xdr-master` server instance.
pub struct MasterNode;

impl MasterNode {
    /// Validates configuration (fail-closed!), opens persistent stores, binds all isolated
    /// listeners, and starts all conduit servers and background loops.
    pub async fn start(config: MasterConfig) -> Result<RunningMaster, String> {
        let state = MasterState::open(config)?;
        let cfg = &state.config;

        // Build physically separated TLS acceptors for the four conduits
        let (fleet_grpc_acc, fleet_http_acc, artifact_acc, admin_acc) = if let Some(id) =
            &cfg.server_tls
        {
            let fg = ConduitAcceptor::fleet_mtls(
                id,
                cfg.probe_ca_pem.as_ref(),
                cfg.master_peer_ca_pem.as_ref(),
                vec![b"h2".to_vec()],
            )?;
            let fh = ConduitAcceptor::fleet_mtls(
                id,
                cfg.probe_ca_pem.as_ref(),
                cfg.master_peer_ca_pem.as_ref(),
                vec![b"http/1.1".to_vec()],
            )?;
            // Artifact upload conduit strictly uses Server-TLS with NO client auth!
            let art = ConduitAcceptor::server_tls_no_client_auth(id, vec![b"http/1.1".to_vec()])?;
            let adm = ConduitAcceptor::admin_tls(
                id,
                cfg.admin_ca_pem.as_ref(),
                vec![b"http/1.1".to_vec()],
            )?;
            (fg, fh, art, adm)
        } else {
            (
                ConduitAcceptor::plaintext(),
                ConduitAcceptor::plaintext(),
                ConduitAcceptor::plaintext(),
                ConduitAcceptor::plaintext(),
            )
        };

        // Bind all 6 listeners
        let l_ctl_grpc = TcpListener::bind(cfg.control_grpc_addr)
            .await
            .map_err(|e| {
                format!(
                    "failed to bind control_grpc_addr {}: {e}",
                    cfg.control_grpc_addr
                )
            })?;
        let l_ctl_http = TcpListener::bind(cfg.control_http_addr)
            .await
            .map_err(|e| {
                format!(
                    "failed to bind control_http_addr {}: {e}",
                    cfg.control_http_addr
                )
            })?;
        let l_data_grpc = TcpListener::bind(cfg.data_otlp_grpc_addr)
            .await
            .map_err(|e| {
                format!(
                    "failed to bind data_otlp_grpc_addr {}: {e}",
                    cfg.data_otlp_grpc_addr
                )
            })?;
        let l_data_http = TcpListener::bind(cfg.data_otlp_http_addr)
            .await
            .map_err(|e| {
                format!(
                    "failed to bind data_otlp_http_addr {}: {e}",
                    cfg.data_otlp_http_addr
                )
            })?;
        let l_artifact = TcpListener::bind(cfg.artifact_upload_addr)
            .await
            .map_err(|e| {
                format!(
                    "failed to bind artifact_upload_addr {}: {e}",
                    cfg.artifact_upload_addr
                )
            })?;
        let l_admin = TcpListener::bind(cfg.admin_api_addr)
            .await
            .map_err(|e| format!("failed to bind admin_api_addr {}: {e}", cfg.admin_api_addr))?;

        let addrs = BoundAddrs {
            control_grpc: l_ctl_grpc.local_addr().map_err(|e| e.to_string())?,
            control_http: l_ctl_http.local_addr().map_err(|e| e.to_string())?,
            data_otlp_grpc: l_data_grpc.local_addr().map_err(|e| e.to_string())?,
            data_otlp_http: l_data_http.local_addr().map_err(|e| e.to_string())?,
            artifact_upload: l_artifact.local_addr().map_err(|e| e.to_string())?,
            admin_api: l_admin.local_addr().map_err(|e| e.to_string())?,
        };

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let mut tasks = Vec::with_capacity(10);

        // 1. Southbound Control gRPC & HTTP
        tasks.push(tokio::spawn(conduits::control_grpc::serve_control_grpc(
            l_ctl_grpc,
            fleet_grpc_acc.clone(),
            state.clone(),
            shutdown_rx.clone(),
        )));
        tasks.push(tokio::spawn(conduits::control_http::serve_control_http(
            l_ctl_http,
            fleet_http_acc.clone(),
            state.clone(),
            shutdown_rx.clone(),
        )));

        // 2. Southbound Data OTLP gRPC & HTTP
        tasks.push(tokio::spawn(conduits::data_otlp::serve_data_otlp_grpc(
            l_data_grpc,
            fleet_grpc_acc,
            state.clone(),
            shutdown_rx.clone(),
        )));
        tasks.push(tokio::spawn(conduits::data_otlp::serve_data_otlp_http(
            l_data_http,
            fleet_http_acc,
            state.clone(),
            shutdown_rx.clone(),
        )));

        // 3. Dedicated Out-of-Band Artifact Upload Conduit
        tasks.push(tokio::spawn(
            conduits::artifact_http::serve_artifact_listener(
                l_artifact,
                artifact_acc,
                state.artifacts.clone(),
                shutdown_rx.clone(),
            ),
        ));

        // 4. Dedicated Management Admin API Conduit
        tasks.push(tokio::spawn(conduits::admin_http::serve_admin_http(
            l_admin,
            admin_acc,
            state.clone(),
            shutdown_rx.clone(),
        )));

        // Background processing workers
        tasks.push(tokio::spawn(
            state.clone().run_ingest_worker(shutdown_rx.clone()),
        ));
        tasks.push(tokio::spawn(
            state.northbound.clone().run_background(shutdown_rx.clone()),
        ));
        tasks.push(tokio::spawn(
            state.clone().run_watchdog_loop(shutdown_rx.clone()),
        ));
        if state.config.upstream_parent.is_some() {
            tasks.push(tokio::spawn(
                state.clone().run_upstream_submaster_loop(shutdown_rx),
            ));
        } else {
            tasks.push(tokio::spawn(
                state
                    .clone()
                    .run_northbound_data_keepalive_loop(shutdown_rx),
            ));
        }

        Ok(RunningMaster {
            state,
            addrs,
            shutdown_tx,
            tasks,
        })
    }
}
