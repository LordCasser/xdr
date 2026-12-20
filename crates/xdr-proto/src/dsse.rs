//! 标准 CNCF DSSE v1（Dead Simple Signing Envelope）纯 Rust Ed25519 实现。
//!
//! 关键安全不变量：
//! 1. **PAE 预认证编码**：严格遵循 `"DSSEv1 " || len(type) || " " || type || " " || len(payload) || " " || payload`，
//!    消除 `payloadType` 跨类型混淆与拼接歧义；
//! 2. **无损字节保真**：JSON `DsseDoc` 与 Protobuf `pb::DsseEnvelope` 间严格按原始 `payload` / `sig` 字节往返转换，
//!    绝不重排 JSON 字段或重新签名，确保同一份签名可在 gRPC、HTTPS-JSON 与磁盘持久化间无损流通；
//! 3. **零 C/汇编依赖**：底层使用纯 Rust `ed25519-dalek`（`verify_strict` 防可延展与小阶点签名），
//!    可直接编译至 `wasm32-unknown-unknown`；
//! 4. **门限验签按不同公钥计数**：同一公钥重复提交多份签名只计 1 次。

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use ed25519_dalek::{Signature, Signer};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::pb;

pub use ed25519_dalek::{SigningKey, VerifyingKey};

/// 单个 DSSE 信封允许携带的最大签名条目数（防签名数组 CPU DoS）
pub const MAX_DSSE_SIGNATURES: usize = 32;
/// 单个 DSSE 信封允许携带的最大原始载荷字节数（8 MiB）
pub const MAX_DSSE_PAYLOAD_BYTES: usize = 8 * 1024 * 1024;
/// `MAX_DSSE_PAYLOAD_BYTES` 经 Base64 编码后的最大长度上限（含填充）
const MAX_DSSE_PAYLOAD_B64_LEN: usize = MAX_DSSE_PAYLOAD_BYTES.div_ceil(3) * 4;
/// 单条 Base64 签名字符串解码前硬上限（64 字节签名编码仅 86..=88 字节）
const MAX_DSSE_SIG_B64_LEN: usize = 256;

/// 远程 OpenC2 响应指令载荷类型（必须绑定单机 `target_agent_id`、`expires_unix`、`key_epoch`）
pub const PAYLOAD_TYPE_OPENC2_COMMAND: &str = "application/vnd.xdr.openc2-command.v1+json";
/// 持久化配置与内核策略包载荷类型（无短 TTL，靠单调版本号与 `min_valid_key_epoch` 防回滚）
pub const PAYLOAD_TYPE_POLICY_BUNDLE: &str = "application/vnd.xdr.policy-bundle.v1+json";
/// 离线发布升级清单载荷类型（绑定平台、版本与 SHA-256）
pub const PAYLOAD_TYPE_RELEASE_MANIFEST: &str = "application/vnd.xdr.release-manifest.v1+json";
/// 双层 TUF-lite 在线轮换与离线冷根恢复载荷类型
pub const PAYLOAD_TYPE_TRUST_ROTATION: &str = "application/vnd.xdr.trust-rotation.v1+json";

/// JSON 形态的单条 DSSE 签名项（用于 HTTPS-JSON 与本地磁盘 `lsm-policy.dsse.json`）
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DsseSigDoc {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub keyid: String,
    /// Base64 编码的 64 字节 Ed25519 原始签名
    pub sig: String,
}

/// JSON 形态的标准 CNCF DSSE v1 签名信封
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DsseDoc {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Base64 编码的原始载荷字节（验签与落盘均保持字节逐位不变）
    pub payload: String,
    #[serde(default)]
    pub signatures: Vec<DsseSigDoc>,
}

impl DsseDoc {
    /// 将 JSON `DsseDoc` 无损解码为 Protobuf `pb::DsseEnvelope`。
    pub fn to_pb(&self) -> Result<pb::DsseEnvelope, String> {
        if self.signatures.len() > MAX_DSSE_SIGNATURES {
            return Err(format!(
                "DSSE 签名条目数 {} 超过上限 {MAX_DSSE_SIGNATURES}",
                self.signatures.len()
            ));
        }
        if self.payload.trim().len() > MAX_DSSE_PAYLOAD_B64_LEN {
            return Err(format!(
                "DSSE payload 编码长度超过上限（解码上限 {MAX_DSSE_PAYLOAD_BYTES} 字节）"
            ));
        }
        let payload = decode_dsse_base64(&self.payload)
            .map_err(|e| format!("DSSE payload Base64 解码失败：{e}"))?;
        if payload.len() > MAX_DSSE_PAYLOAD_BYTES {
            return Err(format!(
                "DSSE payload 大小 {} 字节超过上限 {MAX_DSSE_PAYLOAD_BYTES} 字节",
                payload.len()
            ));
        }
        let mut signatures = Vec::with_capacity(self.signatures.len());
        for s in &self.signatures {
            if s.sig.trim().len() > MAX_DSSE_SIG_B64_LEN {
                return Err("DSSE signature 编码长度超过上限".into());
            }
            let sig = decode_dsse_base64(&s.sig)
                .map_err(|e| format!("DSSE signature Base64 解码失败：{e}"))?;
            signatures.push(pb::DsseSignature {
                keyid: s.keyid.clone(),
                sig,
            });
        }
        Ok(pb::DsseEnvelope {
            payload_type: self.payload_type.clone(),
            payload,
            signatures,
        })
    }

    /// 将 Protobuf `pb::DsseEnvelope` 无损编码为标准 Base64 JSON `DsseDoc`。
    pub fn from_pb(env: &pb::DsseEnvelope) -> Self {
        Self {
            payload_type: env.payload_type.clone(),
            payload: STANDARD.encode(&env.payload),
            signatures: env
                .signatures
                .iter()
                .map(|s| DsseSigDoc {
                    keyid: s.keyid.clone(),
                    sig: STANDARD.encode(&s.sig),
                })
                .collect(),
        }
    }

    pub fn to_json_string(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| format!("DSSE JSON 序列化失败：{e}"))
    }

    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        serde_json::from_str(raw).map_err(|e| format!("DSSE JSON 解析失败：{e}"))
    }
}

/// 严格按标准 DSSE v1 规范解码 Base64（接受标准与 URL-safe 字母表，拒绝非法字符）。
fn decode_dsse_base64(input: &str) -> Result<Vec<u8>, base64::DecodeError> {
    let trimmed = input.trim();
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .or_else(|_| URL_SAFE.decode(trimmed))
        .or_else(|_| URL_SAFE_NO_PAD.decode(trimmed))
}

/// 标准 CNCF DSSE v1 预认证编码（Pre-Authentication Encoding）：
/// `"DSSEv1 " || len(payload_type) || " " || payload_type || " " || len(payload) || " " || payload`
pub fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let type_bytes = payload_type.as_bytes();
    let prefix = format!("DSSEv1 {} ", type_bytes.len());
    let middle = format!(" {} ", payload.len());
    let mut out =
        Vec::with_capacity(prefix.len() + type_bytes.len() + middle.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(type_bytes);
    out.extend_from_slice(middle.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// 确定性公钥标识：公钥 32 字节原始值的 SHA-256 小写十六进制摘要（仅作非认证检索提示，验签不依赖此字段）。
pub fn key_id(pubkey: &[u8; 32]) -> String {
    encode_hex(&Sha256::digest(pubkey))
}

/// 使用 Ed25519 私钥构造并签发一份标准 DSSE v1 信封。
pub fn sign(
    payload_type: impl Into<String>,
    payload: impl Into<Vec<u8>>,
    key: &SigningKey,
) -> pb::DsseEnvelope {
    let mut env = pb::DsseEnvelope {
        payload_type: payload_type.into(),
        payload: payload.into(),
        signatures: Vec::with_capacity(1),
    };
    add_signature(&mut env, key);
    env
}

/// 向已有 DSSE 信封追加一把 Ed25519 签名（用于在线双签轮换与 M-of-N 离线根恢复联署）。
pub fn add_signature(env: &mut pb::DsseEnvelope, key: &SigningKey) {
    let pre_auth = pae(&env.payload_type, &env.payload);
    let sig = key.sign(&pre_auth);
    let pk = key.verifying_key().to_bytes();
    env.signatures.push(pb::DsseSignature {
        keyid: key_id(&pk),
        sig: sig.to_bytes().to_vec(),
    });
}

/// 校验 32 字节 Ed25519 公钥的曲线合法性，并拒绝小阶/弱公钥（`vk.is_weak()`）。
pub fn validate_verifying_key(pubkey: &[u8; 32]) -> Result<VerifyingKey, String> {
    let vk = VerifyingKey::from_bytes(pubkey).map_err(|_| "无效的 Ed25519 公钥".to_string())?;
    if vk.is_weak() {
        return Err("拒绝弱/小阶 Ed25519 公钥".into());
    }
    Ok(vk)
}

fn check_envelope_bounds(env: &pb::DsseEnvelope) -> Result<(), String> {
    if env.payload_type.is_empty() {
        return Err("DSSE 信封缺少 payloadType".into());
    }
    if env.payload.len() > MAX_DSSE_PAYLOAD_BYTES {
        return Err(format!(
            "DSSE payload 大小 {} 字节超过上限 {MAX_DSSE_PAYLOAD_BYTES} 字节",
            env.payload.len()
        ));
    }
    if env.signatures.is_empty() {
        return Err("DSSE 信封不包含任何签名".into());
    }
    if env.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(format!(
            "DSSE 签名条目数 {} 超过上限 {MAX_DSSE_SIGNATURES}",
            env.signatures.len()
        ));
    }
    Ok(())
}

/// 使用指定 32 字节 Ed25519 公钥对 DSSE 信封执行严格密码学验签（`verify_strict`）。
pub fn verify_by_key(env: &pb::DsseEnvelope, pubkey: &[u8; 32]) -> Result<(), String> {
    check_envelope_bounds(env)?;
    let vk = validate_verifying_key(pubkey)?;
    let pre_auth = pae(&env.payload_type, &env.payload);
    if matches_any_signature(&vk, &pre_auth, &env.signatures) {
        Ok(())
    } else {
        Err("DSSE Ed25519 签名校验失败".into())
    }
}

/// M-of-N 门限验签：统计集合中至少多少把**互不相同**的受信任公钥在 `env.signatures` 中提供了合法签名。
/// 同一把公钥重复提交多份签名仅计 1 次。
pub fn verify_threshold(
    env: &pb::DsseEnvelope,
    pubkeys: &[[u8; 32]],
    threshold: usize,
) -> Result<usize, String> {
    if threshold == 0 {
        return Err("DSSE 门限必须大于 0".into());
    }
    check_envelope_bounds(env)?;

    let unique_keys: BTreeSet<[u8; 32]> = pubkeys.iter().copied().collect();
    if unique_keys.len() < threshold {
        return Err(format!(
            "受信任不同公钥数（{}）小于门限要求（{threshold}）",
            unique_keys.len()
        ));
    }

    let pre_auth = pae(&env.payload_type, &env.payload);
    let mut matched = 0usize;
    for pk in unique_keys {
        let Ok(vk) = validate_verifying_key(&pk) else {
            continue;
        };
        if matches_any_signature(&vk, &pre_auth, &env.signatures) {
            matched += 1;
        }
    }

    if matched >= threshold {
        Ok(matched)
    } else {
        Err(format!(
            "DSSE 门限验签未满足：需要至少 {threshold} 把不同合法签名，实际通过 {matched} 把"
        ))
    }
}

fn matches_any_signature(
    vk: &VerifyingKey,
    pre_auth: &[u8],
    signatures: &[pb::DsseSignature],
) -> bool {
    for entry in signatures {
        let Ok(sig_bytes): Result<[u8; 64], _> = entry.sig.as_slice().try_into() else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_bytes);
        if vk.verify_strict(pre_auth, &sig).is_ok() {
            return true;
        }
    }
    false
}

/// 将任意字节序列编码为小写十六进制字符串。
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// 将十六进制字符串（忽略首尾空白）解码为原始字节；长度非偶数或含非十六进制字符时返回 `None`。
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        let byte = u8::from_str_radix(s.get(i..i + 2)?, 16).ok()?;
        out.push(byte);
    }
    Some(out)
}

/// 将 64 字符十六进制字符串解码为合法的 32 字节 Ed25519 公钥（拒绝弱/小阶公钥）。
pub fn decode_pubkey32(s: &str) -> Result<[u8; 32], String> {
    let raw = decode_hex(s).ok_or_else(|| format!("无效的十六进制公钥：{s:?}"))?;
    let bytes: [u8; 32] = raw
        .try_into()
        .map_err(|_| "Ed25519 公钥长度必须为 32 字节（64 位十六进制）".to_string())?;
    validate_verifying_key(&bytes)?;
    Ok(bytes)
}

/// 校验字符串是否为严格的 64 位小写十六进制 SHA-256 摘要。
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    #[test]
    fn pae_matches_cncf_dsse_v1_reference_vector() {
        let encoded = pae("http://example.com/HelloWorld", b"hello world");
        assert_eq!(
            encoded,
            b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
        );
    }

    #[test]
    fn sign_verify_and_lossless_json_pb_round_trip() {
        let sk = key(7);
        let pk = sk.verifying_key().to_bytes();
        // 故意保留非规范空格与键序，验证 JSON <-> Protobuf 往返完全不触动原始载荷字节
        let raw_payload = b"{\n  \"z\": 1,   \"a\" : \"hello\" \n}".to_vec();
        let env = sign(PAYLOAD_TYPE_OPENC2_COMMAND, raw_payload.clone(), &sk);
        assert!(verify_by_key(&env, &pk).is_ok());

        let doc = DsseDoc::from_pb(&env);
        let json = doc.to_json_string().unwrap();
        let parsed = DsseDoc::from_json_str(&json).unwrap();
        let round_tripped = parsed.to_pb().unwrap();
        assert_eq!(round_tripped, env);
        assert_eq!(round_tripped.payload, raw_payload);
        assert!(verify_by_key(&round_tripped, &pk).is_ok());
    }

    #[test]
    fn rejects_tampered_payload_or_payload_type_or_wrong_key() {
        let sk1 = key(1);
        let sk2 = key(2);
        let pk1 = sk1.verifying_key().to_bytes();
        let pk2 = sk2.verifying_key().to_bytes();

        let env = sign(PAYLOAD_TYPE_POLICY_BUNDLE, b"{\"v\":1}".to_vec(), &sk1);
        assert!(verify_by_key(&env, &pk1).is_ok());
        assert!(verify_by_key(&env, &pk2).is_err());

        let mut tampered_payload = env.clone();
        tampered_payload.payload[0] ^= 1;
        assert!(verify_by_key(&tampered_payload, &pk1).is_err());

        let mut swapped_type = env.clone();
        swapped_type.payload_type = PAYLOAD_TYPE_OPENC2_COMMAND.into();
        assert!(verify_by_key(&swapped_type, &pk1).is_err());
    }

    #[test]
    fn threshold_counts_only_distinct_trusted_keys() {
        let sk1 = key(11);
        let sk2 = key(22);
        let sk3 = key(33);
        let attacker = key(99);
        let roots = [
            sk1.verifying_key().to_bytes(),
            sk2.verifying_key().to_bytes(),
            sk3.verifying_key().to_bytes(),
        ];

        // 同一把根钥匙重复签名两次，不能满足 2-of-3 门限
        let mut dup_env = sign(PAYLOAD_TYPE_TRUST_ROTATION, b"recover".to_vec(), &sk1);
        add_signature(&mut dup_env, &sk1);
        add_signature(&mut dup_env, &attacker);
        assert!(verify_threshold(&dup_env, &roots, 2).is_err());
        assert_eq!(verify_threshold(&dup_env, &roots, 1).unwrap(), 1);

        // 加上第二把不同根钥匙后通过 2-of-3
        add_signature(&mut dup_env, &sk3);
        assert_eq!(verify_threshold(&dup_env, &roots, 2).unwrap(), 2);
        assert!(verify_threshold(&dup_env, &roots, 3).is_err());

        // 即使调用方误传重复公钥列表，也不会被一把钥匙刷满门限
        let duplicated_list = [roots[0], roots[0], roots[0]];
        assert!(verify_threshold(&dup_env, &duplicated_list, 2).is_err());
    }

    #[test]
    fn hex_and_sha256_helpers() {
        let sk = key(42);
        let pk = sk.verifying_key().to_bytes();
        let hex = encode_hex(&pk);
        assert_eq!(hex.len(), 64);
        assert_eq!(decode_pubkey32(&hex).unwrap(), pk);
        assert!(decode_pubkey32("zz").is_err());
        assert!(decode_pubkey32("abcd").is_err());

        assert!(is_valid_sha256_hex(&"a".repeat(64)));
        assert!(!is_valid_sha256_hex(&"A".repeat(64)));
        assert!(!is_valid_sha256_hex(&"a".repeat(63)));
    }

    #[test]
    fn rejects_excessive_signatures_and_oversized_payloads() {
        let sk = key(19);
        let pk = sk.verifying_key().to_bytes();

        // 超过 MAX_DSSE_SIGNATURES（33 条签名）在 to_pb / verify_by_key / verify_threshold 均拒绝
        let mut env = sign(PAYLOAD_TYPE_OPENC2_COMMAND, b"{}".to_vec(), &sk);
        for _ in 1..=MAX_DSSE_SIGNATURES {
            env.signatures.push(pb::DsseSignature {
                keyid: "pad".into(),
                sig: vec![0u8; 64],
            });
        }
        assert_eq!(env.signatures.len(), MAX_DSSE_SIGNATURES + 1);
        assert!(verify_by_key(&env, &pk).is_err());
        assert!(verify_threshold(&env, &[pk], 1).is_err());
        let doc = DsseDoc::from_pb(&env);
        assert!(doc.to_pb().is_err());

        // 超过 MAX_DSSE_PAYLOAD_BYTES（8 MiB + 1）在 to_pb / verify_by_key / verify_threshold 均拒绝
        let huge_payload = vec![b'x'; MAX_DSSE_PAYLOAD_BYTES + 1];
        let huge_env = pb::DsseEnvelope {
            payload_type: PAYLOAD_TYPE_POLICY_BUNDLE.into(),
            payload: huge_payload,
            signatures: vec![pb::DsseSignature {
                keyid: key_id(&pk),
                sig: vec![0u8; 64],
            }],
        };
        assert!(verify_by_key(&huge_env, &pk).is_err());
        assert!(verify_threshold(&huge_env, &[pk], 1).is_err());
        let huge_doc = DsseDoc::from_pb(&huge_env);
        assert!(huge_doc.to_pb().is_err());
    }

    #[test]
    fn rejects_weak_ed25519_keys_and_malleable_signatures() {
        // 常见小阶/弱点：单位元 (0, 1)、全零 (order 4) 与 -1 mod p (order 2)
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let all_zero = [0u8; 32];
        let mut order2 = [0xffu8; 32];
        order2[0] = 0xec;
        order2[31] = 0x7f;

        let dummy_env = pb::DsseEnvelope {
            payload_type: PAYLOAD_TYPE_OPENC2_COMMAND.into(),
            payload: b"{}".to_vec(),
            signatures: vec![pb::DsseSignature {
                keyid: "weak".into(),
                sig: vec![0u8; 64],
            }],
        };
        for weak in [identity, all_zero, order2] {
            assert!(
                validate_verifying_key(&weak).is_err(),
                "弱公钥必须被拒绝：{weak:?}"
            );
            assert!(decode_pubkey32(&encode_hex(&weak)).is_err());
            assert!(verify_by_key(&dummy_env, &weak).is_err());
            assert!(verify_threshold(&dummy_env, &[weak], 1).is_err());
        }

        // 可延展签名（在合法签名的 S 标量上加群阶 L，使 S >= L）必须被 verify_strict 拒绝
        let sk = key(77);
        let pk = sk.verifying_key().to_bytes();
        let env = sign(
            PAYLOAD_TYPE_OPENC2_COMMAND,
            b"{\"cmd\":\"ok\"}".to_vec(),
            &sk,
        );
        assert!(verify_by_key(&env, &pk).is_ok());

        // Ed25519 主子群阶 L = 2^252 + 27742317777372353535851937790883648493（小端序）
        const L_LE: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x10,
        ];
        let mut malleable_env = env.clone();
        let sig = &mut malleable_env.signatures[0].sig;
        let mut carry = 0u16;
        for i in 0..32 {
            let sum = u16::from(sig[32 + i]) + u16::from(L_LE[i]) + carry;
            sig[32 + i] = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        assert!(
            verify_by_key(&malleable_env, &pk).is_err(),
            "S + L 非规范可延展签名必须被 verify_strict 拒绝"
        );
    }
}
