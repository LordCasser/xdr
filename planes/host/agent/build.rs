fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 离线发布公钥在编译时按需嵌入（见 src/runtime/upgrade.rs）
    println!("cargo:rerun-if-env-changed=XDR_RELEASE_PUBKEY");
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    let bpf_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bpf");
    println!(
        "cargo:rerun-if-changed={}",
        bpf_dir.join("include/xdr_bpf_common.h").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        bpf_dir.join("telemetry/xdr_telemetry.bpf.c").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        bpf_dir.join("lsm/xdr_lsm.bpf.c").display()
    );
    build_lsm()?;
    build_ebpf()
}

/// 统一调用支持 BPF target 的 LLVM clang 编译 freestanding CO-RE C 内核对象。
#[cfg(any(feature = "ebpf", feature = "lsm"))]
fn compile_bpf_c(src_rel: &str, out_name: &str) -> Result<(), Box<dyn std::error::Error>> {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return Ok(());
    }
    let bpf_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../bpf");
    let include_dir = bpf_dir.join("include");
    let src = bpf_dir.join(src_rel);
    let clang = std::env::var("BPF_CLANG").unwrap_or_else(|_| "clang".into());
    let target = match std::env::var("CARGO_CFG_TARGET_ENDIAN")?.as_str() {
        "little" => "bpfel",
        "big" => "bpfeb",
        other => return Err(format!("未知目标字节序：{other}").into()),
    };
    let arch_macro = match std::env::var("CARGO_CFG_TARGET_ARCH")?.as_str() {
        "aarch64" => "-D__TARGET_ARCH_arm64",
        _ => "-D__TARGET_ARCH_x86",
    };
    let output = std::path::PathBuf::from(std::env::var("OUT_DIR")?).join(out_name);
    let status = std::process::Command::new(&clang)
        .args(["-target", target, arch_macro])
        .arg("-I")
        .arg(&include_dir)
        .args(["-O2", "-g", "-Wall", "-Wextra", "-Werror", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&output)
        .status()?;
    if !status.success() {
        return Err(format!(
            "CO-RE BPF 对象 {out_name} 构建失败（clang={clang}），需要支持 BPF target 的 LLVM clang"
        )
        .into());
    }
    Ok(())
}

/// H1 Group T：CO-RE C eBPF 遥测对象（Linux 4.18/5.4+ BTF 基线，无需 nightly 工具链）。
#[cfg(feature = "ebpf")]
fn build_ebpf() -> Result<(), Box<dyn std::error::Error>> {
    compile_bpf_c("telemetry/xdr_telemetry.bpf.c", "xdr_telemetry.bpf.o")
}

#[cfg(not(feature = "ebpf"))]
fn build_ebpf() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}

/// H2 Group L：CO-RE C BPF-LSM 声明式策略、进程自保护与 IMA 内容阻断内核对象。
#[cfg(feature = "lsm")]
fn build_lsm() -> Result<(), Box<dyn std::error::Error>> {
    compile_bpf_c("lsm/xdr_lsm.bpf.c", "xdr_lsm.bpf.o")
}

#[cfg(not(feature = "lsm"))]
fn build_lsm() -> Result<(), Box<dyn std::error::Error>> {
    Ok(())
}
