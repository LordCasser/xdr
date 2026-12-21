//! XDR 跨层开放协议（CNCF OTLP Logs v1 + OASIS OpenC2）、纯 Rust 零 C 的 CNCF DSSE v1 与双层
//! TUF-lite 信任引擎、三模连接拓扑与严格 mTLS gRPC/HTTP 传输底座。
//!
//! 启用 `--no-default-features` 时零 `ring`/零 `tokio`/零 `tonic`，可直接编译至
//! `wasm32-unknown-unknown` 供网关 Wasm 插件及其他轻量运行时复用。

// 生成代码不归我们管，新版 clippy 对 tonic 的 async_trait 展开报 double_must_use
#[allow(clippy::double_must_use)]
pub mod pb {
    include!(concat!(env!("OUT_DIR"), "/xdr.agent.v1.rs"));

    /// 标准 CNCF OpenTelemetry OTLP v1 线级定义。
    #[allow(clippy::double_must_use)]
    pub mod otel {
        pub mod common {
            pub mod v1 {
                include!(concat!(
                    env!("OUT_DIR"),
                    "/opentelemetry.proto.common.v1.rs"
                ));
            }
        }
        pub mod resource {
            pub mod v1 {
                include!(concat!(
                    env!("OUT_DIR"),
                    "/opentelemetry.proto.resource.v1.rs"
                ));
            }
        }
        pub mod logs {
            pub mod v1 {
                include!(concat!(env!("OUT_DIR"), "/opentelemetry.proto.logs.v1.rs"));
            }
        }
        pub mod collector {
            pub mod logs {
                #[allow(clippy::double_must_use)]
                pub mod v1 {
                    include!(concat!(
                        env!("OUT_DIR"),
                        "/opentelemetry.proto.collector.logs.v1.rs"
                    ));
                }
            }
        }
    }
}

pub mod community_id;
pub mod dsse;
#[cfg(feature = "client")]
pub mod http_client;
pub mod openc2;
pub mod otlp;
#[cfg(feature = "tls")]
pub mod tls;
pub mod topology;
pub mod trust;

pub use community_id::{community_id_v1, community_id_v1_icmp, community_id_v1_ip};
pub use dsse::{
    DsseDoc, DsseSigDoc, MAX_DSSE_PAYLOAD_BYTES, MAX_DSSE_SIGNATURES, PAYLOAD_TYPE_OPENC2_COMMAND,
    PAYLOAD_TYPE_POLICY_BUNDLE, PAYLOAD_TYPE_RELEASE_MANIFEST, PAYLOAD_TYPE_TRUST_ROTATION,
};
pub use openc2::{
    HttpEnrollRequest, HttpEnrollResponse, HttpPollRequest, HttpPollResponse, HttpReceiptsRequest,
    HttpReceiptsResponse, OpenC2Action, OpenC2ArtifactReceipt, OpenC2ArtifactSourceKind,
    OpenC2ArtifactSpec, OpenC2CommandEnvelope, OpenC2Receipt, OpenC2ReceiptStatus, OpenC2Target,
    is_canonical_non_nil_uuid, validate_command_id,
};
pub use otlp::{
    CanonicalWorkloadMap, MAX_EXTRA_RESOURCE_ATTR_KEY_BYTES, MAX_EXTRA_RESOURCE_ATTR_VAL_BYTES,
    MAX_EXTRA_RESOURCE_ATTRS, MAX_ORIGIN_SERVICE_NAME_BYTES, MAX_PROMOTED_WORKLOAD_ATTRS,
    MAX_PROMOTED_WORKLOAD_BYTES_PER_RECORD, MAX_PROMOTED_WORKLOAD_KEY_BYTES,
    MAX_PROMOTED_WORKLOAD_VAL_BYTES, RESERVED_RESOURCE_ATTRS, ResourceMeta,
    WORKLOAD_PROMOTION_DENYLIST, event_to_ocsf_jsonl, events_to_otlp_request,
    finalize_promoted_workload_attrs, insert_canonical_workload_attr, is_denylisted_workload_key,
    is_forbidden_key_char, sanitize_and_canonicalize_workload_key, sanitize_bounded_workload_str,
    sanitize_extra_attributes, sanitize_workload_text, strip_control_chars,
    verify_otlp_http_export_response,
};
#[cfg(not(target_arch = "wasm32"))]
pub use topology::group_from_env;
pub use topology::{
    CA_ENV, CERT_ENV, COMMUNITY_ID_SEED_ENV, CONTROL_ENDPOINT_ENV, CONTROL_MODE_ENV,
    ClientIpResult, ControlMode, DATA_SINK_ENV, DEFAULT_GROUP, DEFAULT_KEEPALIVE_INTERVAL_SECS,
    DataSinkKind, GROUP_ENV, HOSTNAME_ENV, IpTrust, JSONL_PATH_ENV, KEEPALIVE_INTERVAL_SECS_ENV,
    KEY_ENV, MAX_HOSTNAME_BYTES, MAX_SCOPE_TARGET_BYTES, MAX_XFF_CLAIM_BYTES, MAX_XFF_HOPS,
    OTLP_ENDPOINT_ENV, ROOT_TRUST_JSON_ENV, ROOT_TRUST_PATH_ENV, SERVER_ENV,
    STATIC_CONFIG_PATH_ENV, STATIC_POLICY_PATH_ENV, TRUSTED_PROXIES_ENV, TrustedProxyExtractor,
    UPSTREAM_MODE_ENV, UpstreamMode, community_id_seed_from_env, keepalive_interval_secs_from_env,
    normalize_otlp_http_url, parse_group_name, parse_keepalive_interval_secs,
    parse_scope_target_name, resolve_effective_hostname, sanitize_hostname, sanitize_xff_claim,
};
pub use trust::{
    MAX_CLOCK_SKEW_SECS, MAX_ROOT_PUBKEYS, MAX_ROOT_RECOVERY_TTL_SECS, MAX_TTL_SECS,
    OpenCommandError, OpenedOpenC2, POLICY_KIND_AGENT_CONFIG, POLICY_KIND_APP, POLICY_KIND_LSM,
    POLICY_KIND_NETWORK, PolicyBundlePayload, PolicyScope, PolicyScopeContext,
    ReleaseManifestPayload, RoleKey, RoleKeyUpdate, RootTrust, TrustRole, TrustRotationMode,
    TrustRotationPayload, TrustRotationSummary, TrustState, parse_policy_scope,
};
