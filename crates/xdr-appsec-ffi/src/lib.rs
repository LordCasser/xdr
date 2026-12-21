//! Unified cross-language RASP runtime & dual-target ABI (`native` C-ABI/JNI/Node-API + `wasm32`).
//!
//! Compiles into three build products from a single codebase:
//! 1. Native shared library (`libxdr_appsec_ffi.{dylib,so,dll}`): flat C-ABI (`ctypes`),
//!    zero-header JNI (`io.xdr.rasp.bridge.NativeBridge`), standalone OTLP/JSONL/HTTPS-JSON/gRPC
//!    transport, and `RUNTIME_CLASS_DUMP` store & presigned `PUT` uploader.
//! 2. Standalone Wasm module (`--no-default-features --target wasm32-unknown-unknown`): zero
//!    `tokio`/`ring`/`libc`, including in-Wasm Ed25519 DSSE signature verification and linear-memory
//!    exports for Go `wazero`.
//! 3. Opt-in raw Node-API v8 addon (`--features node-napi`): `napi_register_module_v1` exports.

pub mod abi;
pub mod dump_store;
pub mod runtime;
#[cfg(feature = "transport")]
pub mod transport;

pub use abi::{MAX_FFI_FRAME_BYTES, RASP_ABI_VERSION, RaspHandle};
pub use dump_store::{DumpEntry, DumpStore, MAX_DUMP_TOTAL_BYTES, MAX_SINGLE_DUMP_BYTES};
pub use runtime::{
    GatewaySecurityEvent, MAX_DEDUP_KEYS, MAX_OUTBOX_EVENTS, RaspConfig, RaspDataSink, RaspRuntime,
};
