use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 优先尊重外部显式传入的 PROTOC；未指定时使用当前构建机架构对应的内置 protoc
    if std::env::var_os("PROTOC").is_none() {
        // SAFETY: build script 单线程执行，此时无其他线程并发读取环境变量
        unsafe { std::env::set_var("PROTOC", protoc_bin::protoc_bin_path()) };
    }

    let proto_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let agent_proto = proto_dir.join("xdr/agent/v1/agent.proto");
    let otel_common = proto_dir.join("opentelemetry/proto/common/v1/common.proto");
    let otel_resource = proto_dir.join("opentelemetry/proto/resource/v1/resource.proto");
    let otel_logs = proto_dir.join("opentelemetry/proto/logs/v1/logs.proto");
    let otel_logs_service =
        proto_dir.join("opentelemetry/proto/collector/logs/v1/logs_service.proto");

    for path in [
        &agent_proto,
        &otel_common,
        &otel_resource,
        &otel_logs,
        &otel_logs_service,
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    let build_client = std::env::var_os("CARGO_FEATURE_CLIENT").is_some();
    let build_server = std::env::var_os("CARGO_FEATURE_SERVER").is_some();

    tonic_prost_build::configure()
        .build_client(build_client)
        .build_server(build_server)
        .build_transport(build_client || build_server)
        .compile_protos(&[&agent_proto, &otel_logs_service], &[&proto_dir])?;

    Ok(())
}
