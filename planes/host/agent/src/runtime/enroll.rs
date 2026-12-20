//! 在线接入：私钥在本机生成、永不离开主机，server 只拿 CSR 签发主机绑定证书。
//!
//! 安装脚本负责 HTTP，agent 负责密码学与文件：
//!   xdr-agent enroll-request <目录>  生成私钥，向 stdout 输出接入请求 JSON
//!   xdr-agent enroll-apply <目录>    从 stdin 读 server 应答，写证书与 agent.env
//! 主机名与 agent 注册时用的是同一个来源，签出来的证书必然对得上。

use std::io::Read;
use std::path::Path;

use rcgen::{CertificateParams, DistinguishedName, DnType, KeyPair};
use serde::Deserialize;

pub fn hostname() -> String {
    gethostname::gethostname().to_string_lossy().into_owned()
}

/// 生成私钥（0600）与 CSR，返回接入请求 JSON。
pub fn request(dir: &Path) -> Result<String, Box<dyn std::error::Error>> {
    std::fs::create_dir_all(dir)?;
    let host = hostname();
    let key = KeyPair::generate()?;
    let mut params = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, format!("host:{host}"));
    params.distinguished_name = dn;
    let csr = params.serialize_request(&key)?.pem()?;
    write_private(
        &dir.join("agent.key.pending"),
        key.serialize_pem().as_bytes(),
    )?;
    Ok(serde_json::json!({ "hostname": host, "os": std::env::consts::OS, "csr": csr }).to_string())
}

#[derive(Deserialize)]
struct Grant {
    #[serde(default)]
    server: String,
    #[serde(default)]
    upstream_mode: Option<String>,
    #[serde(default)]
    control_mode: Option<String>,
    #[serde(default)]
    data_sink: Option<String>,
    #[serde(default)]
    otlp_endpoint: Option<String>,
    #[serde(default)]
    control_endpoint: Option<String>,
    #[serde(default)]
    root_trust: Option<serde_json::Value>,
    #[serde(default)]
    ca: String,
    #[serde(default)]
    cert: String,
}

fn validate_endpoint(label: &str, raw: &str) -> Result<String, Box<dyn std::error::Error>> {
    if raw.contains(['\n', '\r']) {
        return Err(format!("接入应答包含非法的 {label} 地址").into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(format!("接入应答 {label} 地址不能为空").into());
    }
    Ok(trimmed.to_string())
}

fn parse_root_trust(
    value: &serde_json::Value,
) -> Result<xdr_proto::RootTrust, Box<dyn std::error::Error>> {
    let rt: xdr_proto::RootTrust = match value {
        serde_json::Value::String(s) => serde_json::from_str(s)?,
        other => serde_json::from_value(other.clone())?,
    };
    rt.validate()?;
    Ok(rt)
}

/// 写入 server 签发的证书与连接配置。server 未启用 mTLS 时应答里没有证书，只写地址。
pub fn apply(dir: &Path, mut input: impl Read) -> Result<(), Box<dyn std::error::Error>> {
    let mut body = String::new();
    input.read_to_string(&mut body)?;
    let grant: Grant = serde_json::from_str(&body).map_err(|e| format!("接入应答无法解析：{e}"))?;

    let upstream_mode = grant
        .upstream_mode
        .as_deref()
        .map(xdr_proto::UpstreamMode::parse)
        .transpose()?;
    let control_mode = grant
        .control_mode
        .as_deref()
        .map(xdr_proto::ControlMode::parse)
        .transpose()?;
    let data_sink = grant
        .data_sink
        .as_deref()
        .map(xdr_proto::DataSinkKind::parse)
        .transpose()?;
    let otlp_endpoint = grant
        .otlp_endpoint
        .as_deref()
        .map(|s| validate_endpoint("otlp_endpoint", s))
        .transpose()?;
    let control_endpoint = grant
        .control_endpoint
        .as_deref()
        .map(|s| validate_endpoint("control_endpoint", s))
        .transpose()?;
    let root_trust = grant
        .root_trust
        .as_ref()
        .map(parse_root_trust)
        .transpose()?;

    if grant.server.contains(['\n', '\r']) {
        return Err("接入应答缺少有效的 server 地址".into());
    }
    let server = grant.server.trim();
    if server.is_empty()
        && control_mode != Some(xdr_proto::ControlMode::Static)
        && control_endpoint.is_none()
        && otlp_endpoint.is_none()
    {
        return Err("接入应答缺少有效的 server 地址".into());
    }

    let mut env = String::new();
    if !server.is_empty() {
        env += &format!("XDR_SERVER={server}\n");
    }
    if let Some(mode) = upstream_mode {
        env += &format!("XDR_UPSTREAM_MODE={}\n", mode.as_str());
    }
    if let Some(mode) = control_mode {
        env += &format!("XDR_CONTROL_MODE={}\n", mode.as_str());
    }
    if let Some(sink) = data_sink {
        env += &format!("XDR_DATA_SINK={}\n", sink.as_str());
    }
    if let Some(ep) = otlp_endpoint {
        env += &format!("XDR_OTLP_ENDPOINT={ep}\n");
    }
    if let Some(ep) = control_endpoint {
        env += &format!("XDR_CONTROL_ENDPOINT={ep}\n");
    }

    // 所有校验先完成后再触碰磁盘，确保非法应答绝不损坏旧配置或旧凭据
    let certified_key_pem = if !grant.cert.is_empty() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
        let key_pem = std::fs::read(dir.join("agent.key.pending"))?;
        let key = PrivateKeyDer::from_pem_slice(&key_pem)?;
        let certs =
            CertificateDer::pem_slice_iter(grant.cert.as_bytes()).collect::<Result<Vec<_>, _>>()?;
        let provider = rustls::crypto::ring::default_provider();
        let certified = rustls::sign::CertifiedKey::from_der(certs, key, &provider)?;
        certified.keys_match()?;
        if CertificateDer::pem_slice_iter(grant.ca.as_bytes())
            .collect::<Result<Vec<_>, _>>()?
            .is_empty()
        {
            return Err("接入应答缺少 CA 证书".into());
        }
        Some(key_pem)
    } else {
        None
    };

    if let Some(rt) = root_trust {
        let rt_bytes = serde_json::to_vec_pretty(&rt)?;
        let rt_new = dir.join("root-trust.json.new");
        let rt_path = dir.join("root-trust.json");
        write_private(&rt_new, &rt_bytes)?;
        std::fs::rename(&rt_new, &rt_path)?;
        env += &format!("XDR_ROOT_TRUST_PATH={}\n", rt_path.display());
    }

    if let Some(key_pem) = certified_key_pem {
        // 每次签发独立保存，只有配置原子替换后才启用；旧身份始终可回滚。
        let identity = dir.join(format!("identity-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&identity)?;
        let (ca, cert, key) = (
            identity.join("ca.crt"),
            identity.join("agent.crt"),
            identity.join("agent.key"),
        );
        write_private(&key, &key_pem)?;
        std::fs::write(&ca, &grant.ca)?;
        std::fs::write(&cert, &grant.cert)?;
        env += &format!(
            "XDR_CA={}\nXDR_CERT={}\nXDR_KEY={}\n",
            ca.display(),
            cert.display(),
            key.display()
        );
    }
    write_private(&dir.join("agent.env.new"), env.as_bytes())?;
    std::fs::rename(dir.join("agent.env.new"), dir.join("agent.env"))?;
    let _ = std::fs::remove_file(dir.join("agent.key.pending"));
    Ok(())
}

#[cfg(unix)]
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)
}

/// Windows 上目录 ACL 由安装脚本收紧到 SYSTEM 与管理员
#[cfg(not(unix))]
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    std::fs::write(path, data)
}

/// 默认配置文件位置：systemd 已经用 EnvironmentFile 读它，Windows 计划任务没有这种机制，由 agent 自己读。
pub fn default_env_file() -> std::path::PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| r"C:\ProgramData".into());
        Path::new(&base).join("XDR").join("agent.env")
    }
    #[cfg(not(windows))]
    {
        "/etc/xdr/agent.env".into()
    }
}

/// 读 KEY=VALUE 配置文件，进程环境里已有的变量优先。文件不存在不是错误。
pub fn load_env_file(path: &Path) {
    let Ok(text) = std::fs::read_to_string(path) else {
        return;
    };
    for (key, value) in parse_env(&text) {
        if std::env::var_os(key).is_none() {
            // SAFETY: 在 main 起任何线程之前调用
            unsafe { std::env::set_var(key, value) };
        }
    }
}

fn parse_env(text: &str) -> impl Iterator<Item = (&str, &str)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim(), v.trim()))
        .filter(|(k, _)| k.starts_with("XDR_"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_then_apply_writes_config() {
        let dir = std::env::temp_dir().join(format!("xdr-enroll-{}", std::process::id()));
        let req: serde_json::Value = serde_json::from_str(&request(&dir).unwrap()).unwrap();
        assert_eq!(req["hostname"], hostname());
        assert!(req["csr"].as_str().unwrap().contains("CERTIFICATE REQUEST"));
        assert!(dir.join("agent.key.pending").exists());
        // 被拒绝、无效应答或证书与私钥不匹配都不能损坏已安装身份。
        std::fs::write(dir.join("agent.key"), "old-key").unwrap();
        std::fs::write(dir.join("agent.env"), "old-config").unwrap();
        assert!(
            apply(
                &dir,
                br#"{"server":"https://host:8081","ca":"bad","cert":"bad"}"#.as_slice()
            )
            .is_err()
        );
        request(&dir).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.key")).unwrap(),
            "old-key"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.env")).unwrap(),
            "old-config"
        );
        let key =
            KeyPair::from_pem(&std::fs::read_to_string(dir.join("agent.key.pending")).unwrap())
                .unwrap();
        let cert = CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .self_signed(&key)
            .unwrap()
            .pem();
        let grant =
            serde_json::json!({"server":"https://host:8081", "ca":cert, "cert":cert}).to_string();
        apply(&dir, grant.as_bytes()).unwrap();
        let env = std::fs::read_to_string(dir.join("agent.env")).unwrap();
        assert!(env.contains("identity-"));
        assert!(!dir.join("agent.key.pending").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.key")).unwrap(),
            "old-key"
        );

        // 明文部署：只写地址
        apply(&dir, r#"{"server":"http://10.0.0.1:8081"}"#.as_bytes()).unwrap();
        let env = std::fs::read_to_string(dir.join("agent.env")).unwrap();
        assert_eq!(env, "XDR_SERVER=http://10.0.0.1:8081\n");

        // 指定 master 汇聚模式与 direct 模式；非法模式必须拒绝且不覆盖旧配置
        apply(
            &dir,
            r#"{"server":"https://master.local:8081","upstream_mode":"master"}"#.as_bytes(),
        )
        .unwrap();
        let env = std::fs::read_to_string(dir.join("agent.env")).unwrap();
        assert_eq!(
            env,
            "XDR_SERVER=https://master.local:8081\nXDR_UPSTREAM_MODE=master\n"
        );
        assert!(
            apply(
                &dir,
                r#"{"server":"https://master.local:8081","upstream_mode":"invalid"}"#.as_bytes(),
            )
            .is_err(),
            "非法 upstream_mode 必须拒绝"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.env")).unwrap(),
            "XDR_SERVER=https://master.local:8081\nXDR_UPSTREAM_MODE=master\n",
            "非法应答不得覆盖原有 agent.env"
        );
        apply(
            &dir,
            r#"{"server":"https://direct.local:8081","upstream_mode":"direct"}"#.as_bytes(),
        )
        .unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("agent.env")).unwrap(),
            "XDR_SERVER=https://direct.local:8081\nXDR_UPSTREAM_MODE=direct\n"
        );

        assert!(
            apply(&dir, "未授权".as_bytes()).is_err(),
            "非 JSON 应答应报错"
        );
        assert!(
            apply(&dir, r#"{"server":"x\nXDR_KEY=/tmp/evil"}"#.as_bytes()).is_err(),
            "地址里带换行不能注入配置"
        );

        // 开放协议扩展字段：control_mode / data_sink / otlp_endpoint / control_endpoint / root_trust
        let r1 = xdr_proto::dsse::SigningKey::from_bytes(&[1u8; 32])
            .verifying_key()
            .to_bytes();
        let r2 = xdr_proto::dsse::SigningKey::from_bytes(&[2u8; 32])
            .verifying_key()
            .to_bytes();
        let open_grant = serde_json::json!({
            "server": "https://master.local:8443",
            "upstream_mode": "master",
            "control_mode": "https-json",
            "data_sink": "otlp-http",
            "otlp_endpoint": "https://otel.local:4318",
            "control_endpoint": "https://ctrl.local:8443",
            "root_trust": {
                "version": 1,
                "threshold": 2,
                "root_pubkeys": [
                    xdr_proto::dsse::encode_hex(&r1),
                    xdr_proto::dsse::encode_hex(&r2)
                ]
            }
        })
        .to_string();
        apply(&dir, open_grant.as_bytes()).unwrap();
        let env_open = std::fs::read_to_string(dir.join("agent.env")).unwrap();
        assert!(env_open.contains("XDR_CONTROL_MODE=https-json\n"));
        assert!(env_open.contains("XDR_DATA_SINK=otlp-http\n"));
        assert!(env_open.contains("XDR_OTLP_ENDPOINT=https://otel.local:4318\n"));
        assert!(env_open.contains("XDR_CONTROL_ENDPOINT=https://ctrl.local:8443\n"));
        assert!(env_open.contains("XDR_ROOT_TRUST_PATH="));
        assert!(dir.join("root-trust.json").is_file());

        // 非法 control_mode / data_sink / root_trust 必须原子拒绝且不修改既有 agent.env
        for bad in [
            r#"{"server":"https://x","control_mode":"ws"}"#,
            r#"{"server":"https://x","data_sink":"kafka"}"#,
            r#"{"server":"https://x","otlp_endpoint":"http://a\nXDR_KEY=/tmp/evil"}"#,
            r#"{"server":"https://x","root_trust":{"version":0,"threshold":1,"root_pubkeys":[]}}"#,
        ] {
            assert!(apply(&dir, bad.as_bytes()).is_err(), "应拒绝 {bad}");
            assert_eq!(
                std::fs::read_to_string(dir.join("agent.env")).unwrap(),
                env_open,
                "非法应答不得覆盖原有 agent.env"
            );
        }

        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn parses_env_file() {
        let text = "# 注释\nXDR_SERVER = https://x:8081\n\nPATH=/evil\nXDR_CA=/etc/xdr/ca.crt\n";
        let got: Vec<_> = parse_env(text).collect();
        assert_eq!(
            got,
            vec![
                ("XDR_SERVER", "https://x:8081"),
                ("XDR_CA", "/etc/xdr/ca.crt")
            ]
        );
    }
}
