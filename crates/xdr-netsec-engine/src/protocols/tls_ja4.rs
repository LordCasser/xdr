//! Clean-room TLS 1.0–1.3 and QUIC `ClientHello` / `ServerHello` parser with
//! BSD-3-Clause `JA4` fingerprinting and neutral `xdr_tls_server_fp` metadata.
//!
//! Attribution: The `JA4` TLS/QUIC client fingerprint format follows the
//! open-source FoxIO `JA4` specification licensed under the BSD-3-Clause
//! License (Copyright (c) 2023, FoxIO, LLC). All code in this module is an
//! original clean-room Rust implementation. Server metadata (`xdr_tls_server_fp`)
//! uses strictly neutral RFC-derived formatting and excludes all FoxIO License
//! 1.1 algorithms (`JA4S`, `JA4H`, `JA4L`, `JA4X`, `JA4SSH`).

use std::net::IpAddr;

use sha2::{Digest, Sha256};

use crate::carver::hex_lower;
use crate::frame::read_u16_be;

/// RFC 8446 §4.1.3 SHA-256("HelloRetryRequest") magic `ServerHello.random` sentinel.
///
/// A TLS 1.3 `ServerHello` carrying this exact 32-byte random is a `HelloRetryRequest`
/// and MUST NOT be treated as a completed `ServerHello` (`R-L4-C05`).
pub const TLS13_HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Maximum reassembled TLS `0x16` Handshake stream bytes accepted across split records.
const MAX_TLS_HANDSHAKE_STREAM: usize = 18_432;

/// Parsed TLS / QUIC ClientHello metadata including BSD-3-Clause `JA4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsClientHelloInfo {
    pub ja4: String,
    pub sni: Option<String>,
    pub alpn: Option<String>,
    pub negotiated_max_version: u16,
}

/// Parsed TLS ServerHello neutral metadata (`xdr_tls_server_fp`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsServerHelloInfo {
    /// Neutral server fingerprint `tls{ver}_{cipher:04x}_{alpn}`.
    pub xdr_tls_server_fp: String,
    pub version: u16,
    pub cipher_suite: u16,
    pub alpn: Option<String>,
}

/// Parsed TLS handshake outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsHandshakeInfo {
    ClientHello(TlsClientHelloInfo),
    ServerHello(TlsServerHelloInfo),
}

/// Returns `true` for RFC 8701 TLS GREASE values (`0x?a?a`).
#[inline]
#[must_use]
pub fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0xff))
}

/// Returns `true` if `cipher` is a NULL (unencrypted / cleartext) TLS cipher suite.
///
/// Used by the *Retina* shunting eligibility gate (`R-L4-06`) so unencrypted
/// TLS-NULL streams are NEVER shunted past DPI.
#[inline]
#[must_use]
pub fn is_null_cipher(cipher: u16) -> bool {
    matches!(
        cipher,
        0x0000 // TLS_NULL_WITH_NULL_NULL
            | 0x0001 // TLS_RSA_WITH_NULL_MD5
            | 0x0002 // TLS_RSA_WITH_NULL_SHA
            | 0x002c // TLS_PSK_WITH_NULL_SHA
            | 0x002d // TLS_DHE_PSK_WITH_NULL_SHA
            | 0x002e // TLS_RSA_PSK_WITH_NULL_SHA
            | 0x003b // TLS_RSA_WITH_NULL_SHA256
            | 0x00b0 // TLS_PSK_WITH_NULL_SHA256
            | 0x00b1 // TLS_PSK_WITH_NULL_SHA384
            | 0x00b4 // TLS_DHE_PSK_WITH_NULL_SHA256
            | 0x00b5 // TLS_DHE_PSK_WITH_NULL_SHA384
            | 0x00b8 // TLS_RSA_PSK_WITH_NULL_SHA256
            | 0x00b9 // TLS_RSA_PSK_WITH_NULL_SHA384
            | 0xc001 // TLS_ECDH_ECDSA_WITH_NULL_SHA
            | 0xc006 // TLS_ECDHE_ECDSA_WITH_NULL_SHA
            | 0xc00b // TLS_ECDH_RSA_WITH_NULL_SHA
            | 0xc010 // TLS_ECDHE_RSA_WITH_NULL_SHA
            | 0xc015 // TLS_ECDH_anon_WITH_NULL_SHA
            | 0xc039 // TLS_ECDHE_PSK_WITH_NULL_SHA
            | 0xc03a // TLS_ECDHE_PSK_WITH_NULL_SHA256
            | 0xc03b // TLS_ECDHE_PSK_WITH_NULL_SHA384
            | 0xc0b4 // TLS_SHA256_SHA256 (RFC 9150 integrity-only NULL cipher)
            | 0xc0b5 // TLS_SHA384_SHA384 (RFC 9150 integrity-only NULL cipher)
    )
}

/// Scans TLS record framing in `chunk` (up to 16 records) and returns `true`
/// if a TLS `ApplicationData` (`0x17`) record is present.
#[must_use]
pub fn contains_tls_application_data(chunk: &[u8]) -> bool {
    let mut pos = 0usize;
    let mut records = 0usize;
    while pos + 5 <= chunk.len() && records < 16 {
        records += 1;
        let rec_type = chunk.get(pos).copied().unwrap_or(0);
        let major = chunk.get(pos + 1).copied().unwrap_or(0);
        let minor = chunk.get(pos + 2).copied().unwrap_or(0);
        let Some(rec_len) = read_u16_be(chunk, pos + 3).map(usize::from) else {
            break;
        };
        if major != 0x03 || minor > 0x04 || !matches!(rec_type, 0x14..=0x17) {
            break;
        }
        if rec_type == 0x17 && rec_len > 0 {
            return true;
        }
        let Some(next) = pos.checked_add(5).and_then(|p| p.checked_add(rec_len)) else {
            break;
        };
        pos = next;
    }
    false
}

/// Errors returned while decoding TLS records or handshake messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsParseError {
    InvalidRecord,
    Truncated,
    UnsupportedHandshake,
}

/// Parses one or more consecutive TLS `0x16` Handshake records carrying a
/// `ClientHello` or `ServerHello`, reassembling split multi-record `0x16`
/// payloads (`R-L4-C08`) and ignoring TLS 1.3 `HelloRetryRequest` (`R-L4-C05`).
///
/// Returns `Ok(None)` if more `0x16` record bytes are needed (or only a
/// `HelloRetryRequest` has arrived so far), `Ok(Some(_))` on successful parse,
/// or `Err(TlsParseError)` if the record framing or handshake message is invalid.
pub fn parse_tls_record_handshake(
    record: &[u8],
) -> Result<Option<TlsHandshakeInfo>, TlsParseError> {
    if record.len() < 5 {
        return Ok(None);
    }

    let mut pos = 0usize;
    let mut hs_stream: Vec<u8> = Vec::new();
    let mut saw_any_record = false;
    let mut stopped_on_non_handshake = false;

    while pos < record.len() {
        if record.len() - pos < 5 {
            break;
        }
        let rec_type = *record.get(pos).ok_or(TlsParseError::Truncated)?;
        let major = *record.get(pos + 1).ok_or(TlsParseError::Truncated)?;
        let minor = *record.get(pos + 2).ok_or(TlsParseError::Truncated)?;
        let rec_len = usize::from(read_u16_be(record, pos + 3).ok_or(TlsParseError::Truncated)?);

        if major != 0x03 || minor > 0x04 {
            if !saw_any_record {
                return Err(TlsParseError::InvalidRecord);
            }
            stopped_on_non_handshake = true;
            break;
        }
        if rec_len == 0 || rec_len > 16_384 + 2_048 {
            return Err(TlsParseError::InvalidRecord);
        }

        let Some(rec_end) = pos.checked_add(5).and_then(|p| p.checked_add(rec_len)) else {
            return Err(TlsParseError::Truncated);
        };

        match rec_type {
            0x16 => {
                // Handshake record: wait for full record before appending its payload.
                if record.len() < rec_end {
                    break;
                }
                saw_any_record = true;
                let frag = record
                    .get(pos + 5..rec_end)
                    .ok_or(TlsParseError::Truncated)?;
                let avail = MAX_TLS_HANDSHAKE_STREAM.saturating_sub(hs_stream.len());
                let take = avail.min(frag.len());
                if let Some(slice) = frag.get(..take) {
                    hs_stream.extend_from_slice(slice);
                }
                pos = rec_end;
            }
            0x14 => {
                // RFC 8446 §5 ChangeCipherSpec (middlebox compatibility between HRR and ServerHello):
                // MUST be a single 0x01 byte.
                if record.len() < rec_end {
                    break;
                }
                if rec_len != 1 || record.get(pos + 5) != Some(&0x01) {
                    if !saw_any_record {
                        return Err(TlsParseError::InvalidRecord);
                    }
                    stopped_on_non_handshake = true;
                    break;
                }
                saw_any_record = true;
                pos = rec_end;
            }
            _ => {
                if !saw_any_record {
                    return Err(TlsParseError::InvalidRecord);
                }
                stopped_on_non_handshake = true;
                break;
            }
        }
    }

    // Walk complete handshake messages inside the reassembled `0x16` payload stream.
    let mut hs_pos = 0usize;
    while hs_pos < hs_stream.len() {
        let rem = hs_stream.get(hs_pos..).unwrap_or(&[]);
        if rem.len() < 4 {
            return if stopped_on_non_handshake {
                Err(TlsParseError::InvalidRecord)
            } else {
                Ok(None)
            };
        }
        let hs_type = rem.first().copied().unwrap_or(0);
        let hs_len = (usize::from(rem.get(1).copied().unwrap_or(0)) << 16)
            | (usize::from(rem.get(2).copied().unwrap_or(0)) << 8)
            | usize::from(rem.get(3).copied().unwrap_or(0));
        if hs_len > MAX_TLS_HANDSHAKE_STREAM {
            return Err(TlsParseError::InvalidRecord);
        }
        let Some(msg_len) = 4usize.checked_add(hs_len) else {
            return Err(TlsParseError::Truncated);
        };
        if rem.len() < msg_len {
            // Split across subsequent `0x16` records — wait unless a non-handshake record
            // already blocked further handshake scanning (`REV-L04`).
            return if stopped_on_non_handshake {
                Err(TlsParseError::InvalidRecord)
            } else {
                Ok(None)
            };
        }
        let msg = rem.get(..msg_len).ok_or(TlsParseError::Truncated)?;
        match hs_type {
            0x01 => return parse_tls_handshake_message(msg, false).map(Some),
            0x02 => {
                if is_hello_retry_request_body(msg.get(4..).unwrap_or(&[])) {
                    // R-L4-C05: Ignore TLS 1.3 HelloRetryRequest; keep waiting for real ServerHello.
                    hs_pos = hs_pos.saturating_add(msg_len);
                    continue;
                }
                return parse_tls_handshake_message(msg, false).map(Some);
            }
            _ => return Err(TlsParseError::UnsupportedHandshake),
        }
    }

    // REV-L04: If an HRR (or empty handshake prefix) was followed by a non-handshake
    // record without a real ClientHello/ServerHello, fail immediately so callers mark
    // handshake parsing done and release heap buffers instead of stalling.
    if stopped_on_non_handshake {
        return Err(TlsParseError::InvalidRecord);
    }

    Ok(None)
}

#[inline]
fn is_hello_retry_request_body(body: &[u8]) -> bool {
    body.get(2..34) == Some(TLS13_HELLO_RETRY_REQUEST_RANDOM.as_slice())
}

/// Parses a raw TLS Handshake message (`0x01` ClientHello or `0x02` ServerHello)
/// without a 5-byte TLS record header (used directly for QUIC `CRYPTO` frames).
pub fn parse_tls_handshake_message(
    hs: &[u8],
    is_quic: bool,
) -> Result<TlsHandshakeInfo, TlsParseError> {
    if hs.len() < 4 {
        return Err(TlsParseError::Truncated);
    }
    let hs_type = *hs.first().ok_or(TlsParseError::Truncated)?;
    let hs_len = (usize::from(*hs.get(1).ok_or(TlsParseError::Truncated)?) << 16)
        | (usize::from(*hs.get(2).ok_or(TlsParseError::Truncated)?) << 8)
        | usize::from(*hs.get(3).ok_or(TlsParseError::Truncated)?);
    let body_end = 4usize.checked_add(hs_len).ok_or(TlsParseError::Truncated)?;
    let body = hs.get(4..body_end).ok_or(TlsParseError::Truncated)?;

    match hs_type {
        0x01 => parse_client_hello_body(body, is_quic).map(TlsHandshakeInfo::ClientHello),
        0x02 => {
            if is_hello_retry_request_body(body) {
                return Err(TlsParseError::UnsupportedHandshake);
            }
            parse_server_hello_body(body).map(TlsHandshakeInfo::ServerHello)
        }
        _ => Err(TlsParseError::UnsupportedHandshake),
    }
}

fn parse_client_hello_body(
    body: &[u8],
    is_quic: bool,
) -> Result<TlsClientHelloInfo, TlsParseError> {
    // Legacy version (2) + Random (32) + SessionID len (1)
    if body.len() < 35 {
        return Err(TlsParseError::Truncated);
    }
    let legacy_version = read_u16_be(body, 0).ok_or(TlsParseError::Truncated)?;
    let mut pos = 34usize;

    // Session ID
    let sid_len = usize::from(*body.get(pos).ok_or(TlsParseError::Truncated)?);
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(sid_len))
        .ok_or(TlsParseError::Truncated)?;

    // Cipher suites
    let cs_len = usize::from(read_u16_be(body, pos).ok_or(TlsParseError::Truncated)?);
    pos = pos.checked_add(2).ok_or(TlsParseError::Truncated)?;
    if !cs_len.is_multiple_of(2) {
        return Err(TlsParseError::InvalidRecord);
    }
    let cs_end = pos.checked_add(cs_len).ok_or(TlsParseError::Truncated)?;
    let cs_bytes = body.get(pos..cs_end).ok_or(TlsParseError::Truncated)?;
    let mut ciphers = Vec::with_capacity(cs_len / 2);
    for &[b0, b1] in cs_bytes.as_chunks::<2>().0 {
        let code = u16::from_be_bytes([b0, b1]);
        if !is_grease(code) {
            ciphers.push(code);
        }
    }
    pos = cs_end;

    // Compression methods
    let comp_len = usize::from(*body.get(pos).ok_or(TlsParseError::Truncated)?);
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(comp_len))
        .ok_or(TlsParseError::Truncated)?;

    // Extensions (optional in minimal TLS 1.0)
    let mut sni: Option<String> = None;
    let mut alpn_first: Option<Vec<u8>> = None;
    let mut supported_max_ver: Option<u16> = None;
    let mut all_non_grease_ext_count: usize = 0;
    let mut hash_exts: Vec<u16> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();

    if pos < body.len() {
        let exts_len = usize::from(read_u16_be(body, pos).ok_or(TlsParseError::Truncated)?);
        pos = pos.checked_add(2).ok_or(TlsParseError::Truncated)?;
        let exts_end = pos.checked_add(exts_len).ok_or(TlsParseError::Truncated)?;
        let mut ext_slice = body.get(pos..exts_end).ok_or(TlsParseError::Truncated)?;

        while ext_slice.len() >= 4 {
            let ext_type = read_u16_be(ext_slice, 0).ok_or(TlsParseError::Truncated)?;
            let ext_len = usize::from(read_u16_be(ext_slice, 2).ok_or(TlsParseError::Truncated)?);
            let data_end = 4usize
                .checked_add(ext_len)
                .ok_or(TlsParseError::Truncated)?;
            let ext_data = ext_slice.get(4..data_end).ok_or(TlsParseError::Truncated)?;
            ext_slice = ext_slice.get(data_end..).ok_or(TlsParseError::Truncated)?;

            if is_grease(ext_type) {
                continue;
            }
            all_non_grease_ext_count = all_non_grease_ext_count.saturating_add(1);

            match ext_type {
                0x0000 => {
                    // SNI extension (excluded from Part C hash, included in Part A count)
                    if let Some(host) = parse_sni_extension(ext_data) {
                        sni = Some(host);
                    }
                }
                0x0010 => {
                    // ALPN extension (excluded from Part C hash, included in Part A count)
                    if let Some(first_proto) = parse_alpn_first(ext_data) {
                        alpn_first = Some(first_proto);
                    }
                }
                0x000d => {
                    // signature_algorithms (extension ID included in Part C AND algorithms appended in original order)
                    hash_exts.push(ext_type);
                    parse_sig_algs(ext_data, &mut sig_algs);
                }
                0x002b => {
                    // supported_versions
                    hash_exts.push(ext_type);
                    if let Some(max_v) = parse_supported_versions_client(ext_data) {
                        supported_max_ver = Some(max_v);
                    }
                }
                _ => {
                    hash_exts.push(ext_type);
                }
            }
        }
    }

    let effective_ver = supported_max_ver.unwrap_or(legacy_version);
    let ja4 = compute_ja4(
        is_quic,
        effective_ver,
        sni.as_deref(),
        &ciphers,
        all_non_grease_ext_count,
        &hash_exts,
        &sig_algs,
        alpn_first.as_deref(),
    );

    let alpn = alpn_first.map(|b| String::from_utf8_lossy(&b).into_owned());

    Ok(TlsClientHelloInfo {
        ja4,
        sni,
        alpn,
        negotiated_max_version: effective_ver,
    })
}

fn parse_server_hello_body(body: &[u8]) -> Result<TlsServerHelloInfo, TlsParseError> {
    if body.len() < 38 {
        return Err(TlsParseError::Truncated);
    }
    let legacy_version = read_u16_be(body, 0).ok_or(TlsParseError::Truncated)?;
    let mut pos = 34usize;

    let sid_len = usize::from(*body.get(pos).ok_or(TlsParseError::Truncated)?);
    pos = pos
        .checked_add(1)
        .and_then(|p| p.checked_add(sid_len))
        .ok_or(TlsParseError::Truncated)?;

    let cipher_suite = read_u16_be(body, pos).ok_or(TlsParseError::Truncated)?;
    pos = pos.checked_add(3).ok_or(TlsParseError::Truncated)?; // 2 bytes cipher + 1 byte compression method

    let mut supported_ver: Option<u16> = None;
    let mut alpn: Option<String> = None;

    if pos + 2 <= body.len() {
        let exts_len = usize::from(read_u16_be(body, pos).ok_or(TlsParseError::Truncated)?);
        pos = pos.checked_add(2).ok_or(TlsParseError::Truncated)?;
        if let Some(exts_end) = pos.checked_add(exts_len)
            && let Some(mut ext_slice) = body.get(pos..exts_end)
        {
            while ext_slice.len() >= 4 {
                let ext_type = read_u16_be(ext_slice, 0).ok_or(TlsParseError::Truncated)?;
                let ext_len =
                    usize::from(read_u16_be(ext_slice, 2).ok_or(TlsParseError::Truncated)?);
                let data_end = 4usize
                    .checked_add(ext_len)
                    .ok_or(TlsParseError::Truncated)?;
                let ext_data = ext_slice.get(4..data_end).ok_or(TlsParseError::Truncated)?;
                ext_slice = ext_slice.get(data_end..).ok_or(TlsParseError::Truncated)?;

                match ext_type {
                    0x002b if ext_data.len() == 2 => {
                        supported_ver = read_u16_be(ext_data, 0);
                    }
                    0x0010 => {
                        if let Some(proto) = parse_alpn_first(ext_data) {
                            alpn = Some(String::from_utf8_lossy(&proto).into_owned());
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let version = supported_ver.unwrap_or(legacy_version);
    let ver_str = tls_version_code(version);
    let alpn_label = alpn.as_deref().unwrap_or("none");
    let xdr_tls_server_fp = format!("tls{ver_str}_{cipher_suite:04x}_{alpn_label}");

    Ok(TlsServerHelloInfo {
        xdr_tls_server_fp,
        version,
        cipher_suite,
        alpn,
    })
}

/// Computes the BSD-3-Clause `JA4` fingerprint string (`PartA_PartB_PartC`).
#[allow(clippy::too_many_arguments)]
fn compute_ja4(
    is_quic: bool,
    effective_ver: u16,
    sni: Option<&str>,
    ciphers: &[u16],
    all_non_grease_ext_count: usize,
    hash_exts: &[u16],
    sig_algs: &[u16],
    alpn_first: Option<&[u8]>,
) -> String {
    let proto = if is_quic { 'q' } else { 't' };
    let ver = tls_version_code(effective_ver);
    let sni_char = match sni {
        Some(host) if !host.is_empty() && host.parse::<IpAddr>().is_err() => 'd',
        _ => 'i',
    };
    let cipher_cnt = ciphers.len().min(99);
    let ext_cnt = all_non_grease_ext_count.min(99);
    let alpn_pair = format_ja4_alpn(alpn_first);

    let part_a = format!("{proto}{ver}{sni_char}{cipher_cnt:02}{ext_cnt:02}{alpn_pair}");

    // Part B: SHA-256 prefix (12 hex) of numerically sorted lowercase 4-hex cipher suites.
    let part_b = if ciphers.is_empty() {
        "000000000000".to_string()
    } else {
        let mut sorted_ciphers = ciphers.to_vec();
        sorted_ciphers.sort_unstable();
        let joined = join_u16_hex(&sorted_ciphers);
        sha256_prefix12(joined.as_bytes())
    };

    // Part C: SHA-256 prefix (12 hex) of sorted extensions (excluding 0x0000 & 0x0010)
    // optionally followed by '_' and original-order signature_algorithms.
    let part_c = if hash_exts.is_empty() && sig_algs.is_empty() {
        "000000000000".to_string()
    } else {
        let mut sorted_exts = hash_exts.to_vec();
        sorted_exts.sort_unstable();
        let exts_csv = join_u16_hex(&sorted_exts);
        let input = if sig_algs.is_empty() {
            exts_csv
        } else {
            let sig_csv = join_u16_hex(sig_algs);
            format!("{exts_csv}_{sig_csv}")
        };
        sha256_prefix12(input.as_bytes())
    };

    format!("{part_a}_{part_b}_{part_c}")
}

fn tls_version_code(ver: u16) -> &'static str {
    match ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        0x0300 => "s3",
        0x0002 => "s2",
        0xfeff => "d1",
        0xfefd => "d2",
        0xfefc => "d3",
        _ => "00",
    }
}

fn format_ja4_alpn(alpn_first: Option<&[u8]>) -> String {
    let Some(bytes) = alpn_first else {
        return "00".to_string();
    };
    let (Some(&first), Some(&last)) = (bytes.first(), bytes.last()) else {
        return "00".to_string();
    };
    if first.is_ascii_alphanumeric() && last.is_ascii_alphanumeric() {
        format!("{}{}", first as char, last as char)
    } else {
        format!("{:x}{:x}", first >> 4, last & 0x0f)
    }
}

fn join_u16_hex(values: &[u16]) -> String {
    let mut s = String::with_capacity(values.len().saturating_mul(5));
    for (i, &v) in values.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{v:04x}");
    }
    s
}

fn sha256_prefix12(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let full = hex_lower(&digest);
    full.get(..12).unwrap_or("000000000000").to_string()
}

fn parse_sni_extension(data: &[u8]) -> Option<String> {
    if data.len() < 5 {
        return None;
    }
    let list_len = usize::from(read_u16_be(data, 0)?);
    let list = data.get(2..2usize.checked_add(list_len)?)?;
    let mut pos = 0usize;
    while pos + 3 <= list.len() {
        let name_type = *list.get(pos)?;
        let name_len = usize::from(read_u16_be(list, pos + 1)?);
        let name_end = pos.checked_add(3)?.checked_add(name_len)?;
        let name_bytes = list.get(pos + 3..name_end)?;
        if name_type == 0 {
            return Some(String::from_utf8_lossy(name_bytes).to_ascii_lowercase());
        }
        pos = name_end;
    }
    None
}

fn parse_alpn_first(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 3 {
        return None;
    }
    let list_len = usize::from(read_u16_be(data, 0)?);
    let list = data.get(2..2usize.checked_add(list_len)?)?;
    let first_len = usize::from(*list.first()?);
    if first_len == 0 {
        return None;
    }
    list.get(1..1usize.checked_add(first_len)?)
        .map(|s| s.to_vec())
}

fn parse_supported_versions_client(data: &[u8]) -> Option<u16> {
    let list_len = usize::from(*data.first()?);
    if list_len < 2 || !list_len.is_multiple_of(2) {
        return None;
    }
    let list = data.get(1..1usize.checked_add(list_len)?)?;
    let mut best: Option<u16> = None;
    for &[b0, b1] in list.as_chunks::<2>().0 {
        let v = u16::from_be_bytes([b0, b1]);
        if is_grease(v) {
            continue;
        }
        if matches!(v, 0x0300..=0x0304) {
            best = Some(best.map_or(v, |b| b.max(v)));
        }
    }
    best
}

fn parse_sig_algs(data: &[u8], out: &mut Vec<u16>) {
    let Some(list_len) = read_u16_be(data, 0).map(usize::from) else {
        return;
    };
    if !list_len.is_multiple_of(2) {
        return;
    }
    let Some(list) = data.get(2..2usize.saturating_add(list_len)) else {
        return;
    };
    for &[b0, b1] in list.as_chunks::<2>().0 {
        let alg = u16::from_be_bytes([b0, b1]);
        if !is_grease(alg) {
            out.push(alg);
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn build_test_client_hello_handshake(
        sni: &str,
        alpn: &str,
        ciphers: &[u16],
        exts: &[(u16, Vec<u8>)],
    ) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy TLS 1.2
        body.extend_from_slice(&[0x11u8; 32]); // random
        body.push(0); // session id len

        let cs_len = (ciphers.len() * 2) as u16;
        body.extend_from_slice(&cs_len.to_be_bytes());
        for &c in ciphers {
            body.extend_from_slice(&c.to_be_bytes());
        }
        body.push(1); // compression methods len
        body.push(0); // null

        let mut ext_buf = Vec::new();
        // Append provided extensions in exact caller order.
        for (ext_id, payload) in exts {
            ext_buf.extend_from_slice(&ext_id.to_be_bytes());
            ext_buf.extend_from_slice(&(payload.len() as u16).to_be_bytes());
            ext_buf.extend_from_slice(payload);
        }
        if !sni.is_empty() && !exts.iter().any(|(id, _)| *id == 0x0000) {
            let mut sni_data = Vec::new();
            let list_len = (3 + sni.len()) as u16;
            sni_data.extend_from_slice(&list_len.to_be_bytes());
            sni_data.push(0);
            sni_data.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            sni_data.extend_from_slice(sni.as_bytes());
            ext_buf.extend_from_slice(&0x0000u16.to_be_bytes());
            ext_buf.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
            ext_buf.extend_from_slice(&sni_data);
        }
        if !alpn.is_empty() && !exts.iter().any(|(id, _)| *id == 0x0010) {
            let mut alpn_data = Vec::new();
            let list_len = (1 + alpn.len()) as u16;
            alpn_data.extend_from_slice(&list_len.to_be_bytes());
            alpn_data.push(alpn.len() as u8);
            alpn_data.extend_from_slice(alpn.as_bytes());
            ext_buf.extend_from_slice(&0x0010u16.to_be_bytes());
            ext_buf.extend_from_slice(&(alpn_data.len() as u16).to_be_bytes());
            ext_buf.extend_from_slice(&alpn_data);
        }

        body.extend_from_slice(&(ext_buf.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext_buf);

        let mut hs = Vec::with_capacity(4 + body.len());
        hs.push(0x01); // ClientHello
        let len = body.len();
        hs.push(((len >> 16) & 0xff) as u8);
        hs.push(((len >> 8) & 0xff) as u8);
        hs.push((len & 0xff) as u8);
        hs.extend_from_slice(&body);
        hs
    }

    fn wrap_tls_record(hs: &[u8]) -> Vec<u8> {
        let mut rec = Vec::with_capacity(5 + hs.len());
        rec.push(0x16);
        rec.extend_from_slice(&0x0301u16.to_be_bytes());
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(hs);
        rec
    }

    #[test]
    fn ja4_strips_grease_and_is_invariant_to_extension_permutation() {
        let sup_ver = vec![4, 0x2a, 0x2a, 0x03, 0x04]; // GREASE + TLS 1.3
        let sig_algs = vec![0x00, 0x04, 0x04, 0x03, 0x08, 0x04];
        let key_share = vec![0x00, 0x00];

        let hs1 = build_test_client_hello_handshake(
            "api.example.com",
            "h2",
            &[0x0a0a, 0x1301, 0x1302, 0x1303, 0xfafa],
            &[
                (0x1a1a, vec![]), // GREASE ext
                (0x002b, sup_ver.clone()),
                (0x000d, sig_algs.clone()),
                (0x0033, key_share.clone()),
            ],
        );
        // Permuted extension order + different GREASE values + reversed ciphers!
        let hs2 = build_test_client_hello_handshake(
            "api.example.com",
            "h2",
            &[0x1303, 0x1301, 0x1302],
            &[
                (0x0033, key_share),
                (0x000d, sig_algs),
                (0x002b, vec![2, 0x03, 0x04]),
                (0x8a8a, vec![0x00]),
            ],
        );

        let info1 = match parse_tls_record_handshake(&wrap_tls_record(&hs1)).expect("rec1") {
            Some(TlsHandshakeInfo::ClientHello(c)) => c,
            other => panic!("expected ClientHello, got {other:?}"),
        };
        let info2 = match parse_tls_record_handshake(&wrap_tls_record(&hs2)).expect("rec2") {
            Some(TlsHandshakeInfo::ClientHello(c)) => c,
            other => panic!("expected ClientHello, got {other:?}"),
        };

        assert_eq!(info1.sni.as_deref(), Some("api.example.com"));
        assert_eq!(info1.ja4, info2.ja4);
        assert!(info1.ja4.starts_with("t13d0305h2_"), "got {}", info1.ja4);
    }

    #[test]
    fn server_hello_emits_neutral_xdr_tls_server_fp() {
        let mut body = Vec::new();
        body.extend_from_slice(&0x0303u16.to_be_bytes());
        body.extend_from_slice(&[0x22u8; 32]);
        body.push(0); // sid
        body.extend_from_slice(&0x1301u16.to_be_bytes()); // TLS_AES_128_GCM_SHA256
        body.push(0); // compression
        // Extensions: supported_versions = 0x0304, ALPN = h2
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x002bu16.to_be_bytes());
        exts.extend_from_slice(&2u16.to_be_bytes());
        exts.extend_from_slice(&0x0304u16.to_be_bytes());
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&5u16.to_be_bytes());
        exts.extend_from_slice(&3u16.to_be_bytes());
        exts.push(2);
        exts.extend_from_slice(b"h2");
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = vec![0x02, 0, 0, body.len() as u8];
        hs.extend_from_slice(&body);
        let parsed = parse_tls_record_handshake(&wrap_tls_record(&hs)).expect("server hello");
        match parsed {
            Some(TlsHandshakeInfo::ServerHello(sh)) => {
                assert_eq!(sh.xdr_tls_server_fp, "tls13_1301_h2");
            }
            other => panic!("expected ServerHello, got {other:?}"),
        }

        // R-L4-C05: RFC 9150 TLS 1.3 NULL ciphers (0xc0b4, 0xc0b5) flagged as NULL ciphers.
        assert!(is_null_cipher(0xc0b4));
        assert!(is_null_cipher(0xc0b5));
        assert!(!is_null_cipher(0x1301));

        // R-L4-C05: TLS 1.3 HelloRetryRequest (magic random) MUST NOT be mistaken for ServerHello.
        let mut hrr_body = body.clone();
        hrr_body[2..34].copy_from_slice(&TLS13_HELLO_RETRY_REQUEST_RANDOM);
        let mut hrr_hs = vec![0x02, 0, 0, hrr_body.len() as u8];
        hrr_hs.extend_from_slice(&hrr_body);
        let hrr_rec = wrap_tls_record(&hrr_hs);
        assert_eq!(
            parse_tls_record_handshake(&hrr_rec).expect("HRR ignored cleanly"),
            None
        );
        // Followed by CCS (0x14) and real ServerHello -> parses real ServerHello!
        let mut hrr_then_sh = hrr_rec.clone();
        hrr_then_sh.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        hrr_then_sh.extend_from_slice(&wrap_tls_record(&hs));
        // Trailing AppData (0x17) after valid ServerHello still returns ServerHello!
        hrr_then_sh.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 1, 2, 3, 4]);
        match parse_tls_record_handshake(&hrr_then_sh).expect("real SH after HRR") {
            Some(TlsHandshakeInfo::ServerHello(sh)) => {
                assert_eq!(sh.cipher_suite, 0x1301);
            }
            other => panic!("expected ServerHello after HRR, got {other:?}"),
        }

        // REV-L04: HRR followed directly by a non-handshake record (0x17 AppData, 0x15 Alert,
        // or malformed 0x14 CCS) MUST return Err(InvalidRecord) instead of Ok(None).
        let mut hrr_then_appdata = hrr_rec.clone();
        hrr_then_appdata.extend_from_slice(&[0x17, 0x03, 0x03, 0x00, 0x04, 0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            parse_tls_record_handshake(&hrr_then_appdata),
            Err(TlsParseError::InvalidRecord)
        );
        let mut hrr_then_alert = hrr_rec.clone();
        hrr_then_alert.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
        assert_eq!(
            parse_tls_record_handshake(&hrr_then_alert),
            Err(TlsParseError::InvalidRecord)
        );
        let mut hrr_then_bad_ccs = hrr_rec;
        hrr_then_bad_ccs.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x02, 0x01, 0x02]);
        assert_eq!(
            parse_tls_record_handshake(&hrr_then_bad_ccs),
            Err(TlsParseError::InvalidRecord)
        );

        // R-L4-C08: Multi-record 0x16 split ClientHello (32B + remainder) reassembles cleanly!
        let full_ch = build_test_client_hello_handshake(
            "split.evil.example",
            "h2",
            &[0x1301, 0x1302],
            &[(0x002b, vec![2, 0x03, 0x04])],
        );
        let expected = match parse_tls_record_handshake(&wrap_tls_record(&full_ch)).expect("full") {
            Some(TlsHandshakeInfo::ClientHello(c)) => c,
            other => panic!("expected ClientHello, got {other:?}"),
        };
        let rec1 = wrap_tls_record(&full_ch[..32]);
        let rec2 = wrap_tls_record(&full_ch[32..]);
        assert_eq!(
            parse_tls_record_handshake(&rec1).expect("partial record 1"),
            None
        );
        let mut combined = rec1;
        combined.extend_from_slice(&rec2);
        let reassembled = match parse_tls_record_handshake(&combined).expect("split records") {
            Some(TlsHandshakeInfo::ClientHello(c)) => c,
            other => panic!("expected ClientHello across 2 records, got {other:?}"),
        };
        assert_eq!(reassembled.sni.as_deref(), Some("split.evil.example"));
        assert_eq!(reassembled.ja4, expected.ja4);
    }
}
