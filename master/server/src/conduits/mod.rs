//! Four physically isolated network conduits for `xdr-master`:
//! 1. Southbound Control (`control_grpc.rs` + `control_http.rs`, Fleet mTLS)
//! 2. Southbound Data (`data_otlp.rs`, OTLP gRPC + HTTP `/v1/logs`, 4 MiB bomb defense, 80%/20% atomic batch)
//! 3. Dedicated Out-of-Band Artifact Upload (`artifact_http.rs`, Server-TLS `with_no_client_auth`)
//! 4. Dedicated Management Admin API (`admin_http.rs`, loopback default + constant-time Bearer / disjoint Admin CA)

pub mod admin_http;
pub mod artifact_http;
pub mod control_grpc;
pub mod control_http;
pub mod data_otlp;
pub mod tls_util;
