//! Southbound Control gRPC conduit (`xdr.agent.v1.AgentService`) with tightened HTTP/2 flow
//! control (`64 KiB` stream / `128 KiB` connection windows) and strict mTLS `cert_fp <-> agent_id`
//! identity binding.

use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};
use xdr_proto::openc2::OpenC2Receipt;
use xdr_proto::pb;
use xdr_proto::pb::agent_service_server::{AgentService, AgentServiceServer};

use crate::conduits::tls_util::{ConduitAcceptor, PeerIdentity, PeerStream};
use crate::fleet::RegistrationInput;
use crate::state::MasterState;

/// Per-conduit connection cap for Southbound Control gRPC (independent from Data/Artifact/Admin).
const MAX_CONTROL_GRPC_CONNS: usize = 2_048;

/// HTTP/2 per-stream flow control window (64 KiB).
pub const CONTROL_HTTP2_STREAM_WINDOW: u32 = 64 * 1024;
/// HTTP/2 per-connection flow control window (128 KiB).
pub const CONTROL_HTTP2_CONN_WINDOW: u32 = 128 * 1024;

#[derive(Clone)]
pub struct ControlGrpcService {
    state: Arc<MasterState>,
}

impl ControlGrpcService {
    pub fn new(state: Arc<MasterState>) -> Self {
        Self { state }
    }
}

fn peer_from_request<T>(req: &Request<T>) -> PeerIdentity {
    req.extensions()
        .get::<PeerIdentity>()
        .cloned()
        .unwrap_or_else(|| {
            let addr = req
                .remote_addr()
                .unwrap_or_else(|| "127.0.0.1:0".parse().unwrap());
            PeerIdentity::plaintext(addr)
        })
}

#[tonic::async_trait]
impl AgentService for ControlGrpcService {
    async fn register(
        &self,
        request: Request<pb::RegisterRequest>,
    ) -> Result<Response<pb::RegisterResponse>, Status> {
        let peer = peer_from_request(&request);
        let req = request.into_inner();
        let input = RegistrationInput {
            requested_agent_id: None,
            hostname: req.hostname,
            os: req.os,
            ip_addrs: req.ip_addrs,
            agent_version: req.agent_version,
            arch: req.arch,
            probe_layer: req.probe_layer,
            runtime_kind: req.runtime_kind,
            app_name: req.app_name,
            labels: req.labels.into_iter().collect(),
        };
        let bundle = self
            .state
            .handle_register(&peer, input)
            .map_err(|e| e.into_tonic())?;

        Ok(Response::new(pb::RegisterResponse {
            agent_id: bundle.agent_id,
            trust_rotation_dsse: bundle
                .trust_rotation_dsse
                .as_ref()
                .and_then(|d| d.to_pb().ok()),
            config_bundle_dsse: bundle
                .config_bundle_dsse
                .as_ref()
                .and_then(|d| d.to_pb().ok()),
            policy_bundle_dsse: bundle
                .policy_bundle_dsse
                .as_ref()
                .and_then(|d| d.to_pb().ok()),
            app_policy_bundle_dsse: bundle
                .app_policy_bundle_dsse
                .as_ref()
                .and_then(|d| d.to_pb().ok()),
            network_policy_bundle_dsse: bundle
                .network_policy_bundle_dsse
                .as_ref()
                .and_then(|d| d.to_pb().ok()),
            workload_isolated: bundle.workload_isolated,
            ..Default::default()
        }))
    }

    async fn report_health(
        &self,
        request: Request<pb::HealthRequest>,
    ) -> Result<Response<pb::HealthAck>, Status> {
        let peer = peer_from_request(&request);
        let req = request.into_inner();
        let health_val = if req.health_json.trim().is_empty() {
            None
        } else {
            serde_json::from_str::<serde_json::Value>(&req.health_json).ok()
        };
        self.state
            .handle_health_or_poll(&peer, &req.agent_id, health_val.as_ref(), false)
            .await
            .map_err(|e| e.into_tonic())?;
        Ok(Response::new(pb::HealthAck {}))
    }

    type CommandsStream =
        Pin<Box<dyn Stream<Item = Result<pb::DsseEnvelope, Status>> + Send + 'static>>;

    async fn commands(
        &self,
        request: Request<Streaming<pb::CommandResult>>,
    ) -> Result<Response<Self::CommandsStream>, Status> {
        let peer = peer_from_request(&request);
        let mut inbound = request.into_inner();

        // First message on the bidirectional stream claims the direct child's agent_id
        let first = tokio::time::timeout(Duration::from_secs(10), inbound.next())
            .await
            .map_err(|_| {
                Status::deadline_exceeded("Commands stream missing initial identity handshake")
            })?
            .ok_or_else(|| Status::invalid_argument("Commands stream closed before handshake"))?
            .map_err(|e| Status::internal(format!("Commands stream read error: {e}")))?;

        let claimed_id = first.agent_id.trim().to_string();
        if claimed_id.is_empty() {
            return Err(Status::invalid_argument(
                "Commands stream handshake missing agent_id",
            ));
        }

        // Strict mTLS cert_fp <-> agent_id check BEFORE attaching live command stream!
        {
            let fleet = self.state.fleet.lock().unwrap();
            if let Err(e) = fleet.verify_direct_peer_binding(&peer, &claimed_id) {
                self.state
                    .metrics
                    .control_auth_failures
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(Status::permission_denied(e));
            }
            if fleet.get(&claimed_id).is_none() {
                return Err(Status::permission_denied(format!(
                    "agent_id {claimed_id:?} is not registered"
                )));
            }
        }

        // Process first message as receipt too if it unexpectedly carried a command_id
        if !first.command_id.is_empty() {
            let _ = self.state.handle_receipt(
                &peer,
                Some(&claimed_id),
                OpenC2Receipt::from_pb_result(&first),
            );
        }

        let (tx, mut rx) = mpsc::channel::<pb::DsseEnvelope>(128);
        let stream_id = self
            .state
            .attach_command_stream(&claimed_id, tx)
            .map_err(Status::internal)?;

        let (out_tx, out_rx) = mpsc::channel::<Result<pb::DsseEnvelope, Status>>(128);
        let state_reader = self.state.clone();
        let id_reader = claimed_id.clone();
        let peer_reader = peer.clone();

        // Forward queued envelopes into gRPC outbound stream
        tokio::spawn(async move {
            while let Some(env) = rx.recv().await {
                if out_tx.send(Ok(env)).await.is_err() {
                    break;
                }
            }
        });

        // Read terminal CommandResults arriving on the bidirectional stream
        tokio::spawn(async move {
            while let Some(Ok(msg)) = inbound.next().await {
                if !msg.command_id.is_empty() {
                    let _ = state_reader.handle_receipt(
                        &peer_reader,
                        Some(&id_reader),
                        OpenC2Receipt::from_pb_result(&msg),
                    );
                }
            }
            state_reader.detach_command_stream(&id_reader, stream_id);
        });

        Ok(Response::new(Box::pin(ReceiverStream::new(out_rx))))
    }

    async fn report_command_result(
        &self,
        request: Request<pb::CommandResult>,
    ) -> Result<Response<pb::CommandResultAck>, Status> {
        let peer = peer_from_request(&request);
        let sender_hint = request
            .metadata()
            .get("x-xdr-sender-id")
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string);
        let res = request.into_inner();
        let cmd_id = res.command_id.clone();
        let receipt = OpenC2Receipt::from_pb_result(&res);
        let accepted = self
            .state
            .handle_receipt(&peer, sender_hint.as_deref(), receipt)
            .map_err(|e| e.into_tonic())?;
        if !accepted {
            return Err(Status::not_found(format!("unknown command_id {cmd_id:?}")));
        }
        Ok(Response::new(pb::CommandResultAck { command_id: cmd_id }))
    }

    type DownloadAgentStream =
        Pin<Box<dyn Stream<Item = Result<pb::AgentChunk, Status>> + Send + 'static>>;

    async fn download_agent(
        &self,
        _request: Request<pb::DownloadRequest>,
    ) -> Result<Response<Self::DownloadAgentStream>, Status> {
        Err(Status::unimplemented(
            "binary downloads use out-of-band release-manifest download_url",
        ))
    }
}

/// Serves the Southbound Control gRPC listener over `PeerStream` with tuned HTTP/2 windows.
pub async fn serve_control_grpc(
    listener: TcpListener,
    acceptor: ConduitAcceptor,
    state: Arc<MasterState>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) {
    let conn_sem = Arc::new(Semaphore::new(MAX_CONTROL_GRPC_CONNS));
    let (conn_tx, conn_rx) = mpsc::channel::<Result<PeerStream, std::io::Error>>(128);
    let mut accept_shutdown = shutdown.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                res = listener.accept() => {
                    let Ok((tcp, remote_addr)) = res else {
                        break;
                    };
                    let Ok(permit) = conn_sem.clone().try_acquire_owned() else {
                        drop(tcp);
                        continue;
                    };
                    let acceptor = acceptor.clone();
                    let tx = conn_tx.clone();
                    tokio::spawn(async move {
                        if let Ok(stream) = acceptor.accept(tcp, remote_addr).await {
                            let _ = tx.send(Ok(stream.with_permit(permit))).await;
                        }
                    });
                }
                res = accept_shutdown.changed() => {
                    if res.is_err() || *accept_shutdown.borrow() {
                        break;
                    }
                }
            }
        }
    });

    let svc = AgentServiceServer::new(ControlGrpcService::new(state))
        .max_decoding_message_size(8 * 1024 * 1024);

    let _ = tonic::transport::Server::builder()
        .initial_stream_window_size(CONTROL_HTTP2_STREAM_WINDOW)
        .initial_connection_window_size(CONTROL_HTTP2_CONN_WINDOW)
        .tcp_keepalive(Some(Duration::from_secs(60)))
        .http2_keepalive_interval(Some(Duration::from_secs(60)))
        .http2_keepalive_timeout(Some(Duration::from_secs(20)))
        .add_service(svc)
        .serve_with_incoming_shutdown(ReceiverStream::new(conn_rx), async move {
            while !*shutdown.borrow() {
                if shutdown.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
}
