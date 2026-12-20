//! Self-contained `#![forbid(unsafe_code)]` pure-Rust RFC 9001 (QUIC v1) and
//! RFC 9369 (QUIC v2) Initial packet unprotection and decryption engine:
//! - FIPS-197 AES-128 block cipher
//! - NIST SP 800-38D GHASH & AES-128-GCM
//! - RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256 (`HKDF-Expand-Label`)
//! - QUIC Initial header protection removal, payload decryption, `CRYPTO`
//!   frame reassembly, and TLS 1.3 `ClientHello` BSD `JA4` extraction.

use std::collections::{BTreeMap, HashMap, VecDeque};

use sha2::{Digest, Sha256};

use crate::frame::read_u32_be;
use crate::protocols::tls_ja4::{
    TlsClientHelloInfo, TlsHandshakeInfo, parse_tls_handshake_message,
};

/// Maximum concurrent QUIC DCID `CRYPTO` reassembly states tracked per worker.
const MAX_QUIC_CRYPTO_STATES: usize = 2_048;
/// Idle TTL for partial per-DCID QUIC `CRYPTO` reassembly buffers (`15s`).
const QUIC_CRYPTO_TTL_NS: u64 = 15_000_000_000;
/// Maximum coalesced QUIC packets traversed within a single UDP datagram.
const MAX_COALESCED_QUIC_PACKETS: usize = 8;

/// RFC 9000 / RFC 9001 QUIC v1 version constant.
pub const QUIC_V1_VERSION: u32 = 0x0000_0001;
/// RFC 9369 QUIC v2 version constant.
pub const QUIC_V2_VERSION: u32 = 0x6b33_43cf;

/// RFC 9001 Section 5.2 QUIC v1 Initial salt.
pub const QUIC_V1_INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// RFC 9369 Section 3.3.1 QUIC v2 Initial salt.
pub const QUIC_V2_INITIAL_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

/// Maximum reassembled `CRYPTO` frame bytes accepted from a single QUIC Initial packet.
const MAX_CRYPTO_BUFFER: usize = 16_384;

/// Derived QUIC Initial packet protection keys for one endpoint direction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialKeys {
    pub initial_secret: [u8; 32],
    pub direction_secret: [u8; 32],
    pub key: [u8; 16],
    pub iv: [u8; 12],
    pub hp: [u8; 16],
}

/// Decrypted QUIC Initial packet metadata and inner TLS 1.3 `ClientHello`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicInitialInfo {
    pub version: u32,
    pub dcid: Vec<u8>,
    pub packet_number: u64,
    pub client_hello: TlsClientHelloInfo,
}

/// Errors encountered while decoding or decrypting a QUIC Initial packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicError {
    Truncated,
    NotInitialPacket,
    UnsupportedVersion(u32),
    InvalidVarint,
    AuthTagMismatch,
    NoClientHello,
}

/// Derives RFC 9001 (v1) or RFC 9369 (v2) Initial keys from `dcid`.
pub fn derive_initial_keys(
    version: u32,
    dcid: &[u8],
    is_client: bool,
) -> Result<QuicInitialKeys, QuicError> {
    let (salt, key_label, iv_label, hp_label): (&[u8], &[u8], &[u8], &[u8]) = match version {
        QUIC_V1_VERSION => (&QUIC_V1_INITIAL_SALT, b"quic key", b"quic iv", b"quic hp"),
        QUIC_V2_VERSION => (
            &QUIC_V2_INITIAL_SALT,
            b"quicv2 key",
            b"quicv2 iv",
            b"quicv2 hp",
        ),
        other => return Err(QuicError::UnsupportedVersion(other)),
    };

    let initial_secret = hkdf_extract(salt, dcid);
    let dir_label: &[u8] = if is_client {
        b"client in"
    } else {
        b"server in"
    };
    let dir_vec = hkdf_expand_label(&initial_secret, dir_label, b"", 32);
    let mut direction_secret = [0u8; 32];
    direction_secret.copy_from_slice(&dir_vec);

    let key_vec = hkdf_expand_label(&direction_secret, key_label, b"", 16);
    let iv_vec = hkdf_expand_label(&direction_secret, iv_label, b"", 12);
    let hp_vec = hkdf_expand_label(&direction_secret, hp_label, b"", 16);

    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp = [0u8; 16];
    key.copy_from_slice(&key_vec);
    iv.copy_from_slice(&iv_vec);
    hp.copy_from_slice(&hp_vec);

    Ok(QuicInitialKeys {
        initial_secret,
        direction_secret,
        key,
        iv,
        hp,
    })
}

/// Unprotects and decrypts a client QUIC v1/v2 Initial packet (including coalesced
/// QUIC packets in a single UDP datagram), reassembles inner `CRYPTO` (`0x06`)
/// frames, and parses the TLS 1.3 `ClientHello` for BSD `JA4`.
pub fn parse_quic_client_initial(pkt: &[u8]) -> Result<QuicInitialInfo, QuicError> {
    let mut assembler = QuicCryptoAssembler::new();
    assembler
        .ingest_datagram(pkt, 0)?
        .ok_or(QuicError::NoClientHello)
}

#[derive(Debug)]
struct QuicDcidCryptoState {
    last_seen_ns: u64,
    touch_gen: u64,
    frags: BTreeMap<usize, Vec<u8>>,
    total_stored: usize,
    completed: bool,
}

/// Bounded per-DCID `CRYPTO` stream reassembler (`<= 16 KiB` per DCID) with
/// coalesced QUIC packet walking across one or more UDP datagrams (`R-L4-08`)
/// and O(1) amortized generation-tagged LRU eviction (`R-L4-C11`).
#[derive(Debug, Default)]
pub struct QuicCryptoAssembler {
    states: HashMap<Vec<u8>, QuicDcidCryptoState>,
    lru: VecDeque<(Vec<u8>, u64)>,
    next_gen: u64,
}

impl QuicCryptoAssembler {
    #[must_use]
    pub fn new() -> Self {
        Self {
            states: HashMap::new(),
            lru: VecDeque::new(),
            next_gen: 1,
        }
    }

    pub fn expire(&mut self, now_ns: u64) {
        self.states
            .retain(|_, st| now_ns.saturating_sub(st.last_seen_ns) <= QUIC_CRYPTO_TTL_NS);
    }

    fn push_lru(&mut self, dcid: Vec<u8>, epoch: u64) {
        self.lru.push_back((dcid, epoch));
        if self.lru.len() > MAX_QUIC_CRYPTO_STATES * 4 {
            self.lru
                .retain(|(k, g)| self.states.get(k).is_some_and(|st| st.touch_gen == *g));
        }
    }

    fn evict_one_lru(&mut self) {
        while let Some((k, g)) = self.lru.pop_front() {
            if self.states.get(&k).is_some_and(|st| st.touch_gen == g) {
                self.states.remove(&k);
                return;
            }
        }
        if let Some(any_key) = self.states.keys().next().cloned() {
            self.states.remove(&any_key);
        }
    }

    /// Walks coalesced QUIC Long Header packets in `datagram`, decrypts all
    /// Client Initial packets, merges their `CRYPTO` frames per `DCID` (capped
    /// at `16 KiB`), and emits [`QuicInitialInfo`] once the TLS 1.3 `ClientHello`
    /// is complete.
    pub fn ingest_datagram(
        &mut self,
        datagram: &[u8],
        ts_ns: u64,
    ) -> Result<Option<QuicInitialInfo>, QuicError> {
        let mut pos = 0usize;
        let mut pkts_walked = 0usize;
        let mut last_err: Option<QuicError> = None;

        while pos < datagram.len() && pkts_walked < MAX_COALESCED_QUIC_PACKETS {
            pkts_walked += 1;
            let slice = datagram.get(pos..).unwrap_or(&[]);
            if slice.len() < 7 {
                break;
            }
            let first = slice.first().copied().unwrap_or(0);
            if (first & 0xc0) != 0xc0 {
                break;
            }

            let Some(pkt_len) = long_header_packet_total_len(slice) else {
                break;
            };
            let Some(one_pkt) = slice.get(..pkt_len) else {
                break;
            };
            pos = pos.saturating_add(pkt_len);

            match decrypt_quic_initial_payload(one_pkt, true) {
                Ok((version, dcid, pn, plaintext)) => {
                    let crypto_pieces = extract_crypto_pieces(&plaintext);
                    if crypto_pieces.is_empty() {
                        continue;
                    }
                    if !self.states.contains_key(&dcid)
                        && self.states.len() >= MAX_QUIC_CRYPTO_STATES
                    {
                        self.evict_one_lru();
                    }

                    let epoch = self.next_gen;
                    self.next_gen = self.next_gen.wrapping_add(1);
                    self.push_lru(dcid.clone(), epoch);

                    let st =
                        self.states
                            .entry(dcid.clone())
                            .or_insert_with(|| QuicDcidCryptoState {
                                last_seen_ns: ts_ns,
                                touch_gen: epoch,
                                frags: BTreeMap::new(),
                                total_stored: 0,
                                completed: false,
                            });
                    st.last_seen_ns = ts_ns;
                    st.touch_gen = epoch;
                    if st.completed {
                        continue;
                    }
                    for (off, data) in crypto_pieces {
                        if !st.frags.contains_key(&off)
                            && st.total_stored.saturating_add(data.len()) <= MAX_CRYPTO_BUFFER
                        {
                            st.total_stored = st.total_stored.saturating_add(data.len());
                            st.frags.insert(off, data);
                        }
                    }

                    if let Some(stream) = assemble_contiguous_crypto(&st.frags)
                        && let Ok(TlsHandshakeInfo::ClientHello(client_hello)) =
                            parse_tls_handshake_message(&stream, true)
                    {
                        st.completed = true;
                        st.frags.clear();
                        return Ok(Some(QuicInitialInfo {
                            version,
                            dcid,
                            packet_number: pn,
                            client_hello,
                        }));
                    }
                }
                Err(e) => {
                    last_err = Some(e);
                }
            }
        }

        if let Some(err) = last_err
            && pkts_walked == 1
        {
            return Err(err);
        }
        Ok(None)
    }
}

/// Validates that a server-originated (`ServerToClient`) UDP datagram is a
/// legitimate QUIC Long Header (`Initial` / `Handshake` matching `expected_version`
/// with valid RFC 9000 CID/varint framing) or QUIC Short Header (`(b0 & 0xc0) == 0x40`
/// with at least 18 bytes for header + PN + 16B AEAD tag) (`R-L4-C05`).
#[must_use]
pub fn is_valid_quic_server_packet(datagram: &[u8], expected_version: Option<u32>) -> bool {
    let Some(&first) = datagram.first() else {
        return false;
    };

    // QUIC Long Header: header form bit = 1, fixed bit = 1 (`0xc0`).
    if (first & 0xc0) == 0xc0 {
        if datagram.len() < 18 {
            return false;
        }
        let Some(version) = read_u32_be(datagram, 1) else {
            return false;
        };
        if let Some(exp) = expected_version
            && version != exp
        {
            return false;
        }
        let pkt_type = (first & 0x30) >> 4;
        let is_initial_or_handshake = match version {
            QUIC_V1_VERSION => matches!(pkt_type, 0 | 2),
            QUIC_V2_VERSION => matches!(pkt_type, 1 | 3),
            _ => false,
        };
        if !is_initial_or_handshake {
            return false;
        }
        let dcid_len = usize::from(datagram.get(5).copied().unwrap_or(255));
        if dcid_len > 20 {
            return false;
        }
        let scid_len = usize::from(datagram.get(6 + dcid_len).copied().unwrap_or(255));
        if scid_len > 20 {
            return false;
        }
        return long_header_packet_total_len(datagram).is_some();
    }

    // QUIC Short Header (1-RTT): header form bit = 0, fixed bit = 1 (`(b0 & 0xc0) == 0x40`).
    // Minimum valid 1-RTT packet is 1B header + >=1B PN + 16B AEAD tag = 18B.
    (first & 0xc0) == 0x40 && datagram.len() >= 18
}

fn long_header_packet_total_len(pkt: &[u8]) -> Option<usize> {
    if pkt.len() < 7 {
        return None;
    }
    let first = *pkt.first()?;
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let version = read_u32_be(pkt, 1)?;
    let pkt_type = (first & 0x30) >> 4;
    let is_initial = (version == QUIC_V1_VERSION && pkt_type == 0)
        || (version == QUIC_V2_VERSION && pkt_type == 1);
    let is_retry = (version == QUIC_V1_VERSION && pkt_type == 3)
        || (version == QUIC_V2_VERSION && pkt_type == 0);
    if is_retry {
        return Some(pkt.len());
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(*pkt.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(dcid_len)?;
    let scid_len = usize::from(*pkt.get(pos)?);
    pos = pos.checked_add(1)?.checked_add(scid_len)?;

    if is_initial {
        let (tok_len, n1) = decode_quic_varint(pkt.get(pos..)?).ok()?;
        let tok_usize = usize::try_from(tok_len).ok()?;
        pos = pos.checked_add(n1)?.checked_add(tok_usize)?;
    }

    let (payload_len, n2) = decode_quic_varint(pkt.get(pos..)?).ok()?;
    let pl_usize = usize::try_from(payload_len).ok()?;
    let end = pos.checked_add(n2)?.checked_add(pl_usize)?;
    if end <= pkt.len() { Some(end) } else { None }
}

/// Removes header protection and AES-128-GCM decrypts a QUIC v1/v2 Initial packet.
pub fn decrypt_quic_initial_payload(
    pkt: &[u8],
    is_client: bool,
) -> Result<(u32, Vec<u8>, u64, Vec<u8>), QuicError> {
    if pkt.len() < 18 {
        return Err(QuicError::Truncated);
    }
    let first = *pkt.first().ok_or(QuicError::Truncated)?;
    if (first & 0xc0) != 0xc0 {
        return Err(QuicError::NotInitialPacket);
    }

    let version = read_u32_be(pkt, 1).ok_or(QuicError::Truncated)?;
    let pkt_type = (first & 0x30) >> 4;
    let valid_initial = (version == QUIC_V1_VERSION && pkt_type == 0)
        || (version == QUIC_V2_VERSION && pkt_type == 1);
    if !valid_initial {
        return Err(QuicError::NotInitialPacket);
    }

    let mut pos = 5usize;
    let dcid_len = usize::from(*pkt.get(pos).ok_or(QuicError::Truncated)?);
    pos += 1;
    let dcid_end = pos.checked_add(dcid_len).ok_or(QuicError::Truncated)?;
    let dcid = pkt.get(pos..dcid_end).ok_or(QuicError::Truncated)?;
    pos = dcid_end;

    let scid_len = usize::from(*pkt.get(pos).ok_or(QuicError::Truncated)?);
    pos += 1;
    pos = pos.checked_add(scid_len).ok_or(QuicError::Truncated)?;
    if pos > pkt.len() {
        return Err(QuicError::Truncated);
    }

    let (token_len, n1) = decode_quic_varint(pkt.get(pos..).ok_or(QuicError::Truncated)?)?;
    pos = pos
        .checked_add(n1)
        .and_then(|p| p.checked_add(usize::try_from(token_len).ok()?))
        .ok_or(QuicError::Truncated)?;
    if pos > pkt.len() {
        return Err(QuicError::Truncated);
    }

    let (payload_len_u64, n2) = decode_quic_varint(pkt.get(pos..).ok_or(QuicError::Truncated)?)?;
    pos = pos.checked_add(n2).ok_or(QuicError::Truncated)?;
    let payload_len = usize::try_from(payload_len_u64).map_err(|_| QuicError::Truncated)?;
    let pn_offset = pos;
    let pkt_end = pn_offset
        .checked_add(payload_len)
        .ok_or(QuicError::Truncated)?;
    if pkt_end > pkt.len() || payload_len < 20 {
        return Err(QuicError::Truncated);
    }

    // Header protection sample starts 4 bytes after pn_offset (16 bytes long).
    let sample_start = pn_offset.checked_add(4).ok_or(QuicError::Truncated)?;
    let sample_end = sample_start.checked_add(16).ok_or(QuicError::Truncated)?;
    let sample_slice = pkt
        .get(sample_start..sample_end)
        .ok_or(QuicError::Truncated)?;
    let mut sample = [0u8; 16];
    sample.copy_from_slice(sample_slice);

    let keys = derive_initial_keys(version, dcid, is_client)?;
    let mask = aes128_encrypt_block(&keys.hp, &sample);

    // Long header unmasks lower 4 bits of byte 0.
    let unprotected_first = first ^ (mask[0] & 0x0f);
    let pn_len = usize::from(unprotected_first & 0x03) + 1;
    let ct_start = pn_offset.checked_add(pn_len).ok_or(QuicError::Truncated)?;
    if ct_start + 16 > pkt_end {
        return Err(QuicError::Truncated);
    }

    let mut pn_bytes = [0u8; 4];
    let mut pn = 0u64;
    for i in 0..pn_len {
        let protected_b = *pkt.get(pn_offset + i).ok_or(QuicError::Truncated)?;
        let clear_b = protected_b ^ mask[1 + i];
        pn_bytes[i] = clear_b;
        pn = (pn << 8) | u64::from(clear_b);
    }

    // Build unprotected AAD header [0..ct_start).
    let mut aad = pkt.get(..ct_start).ok_or(QuicError::Truncated)?.to_vec();
    if let Some(b0) = aad.first_mut() {
        *b0 = unprotected_first;
    }
    if let Some(pn_slot) = aad.get_mut(pn_offset..ct_start) {
        pn_slot.copy_from_slice(&pn_bytes[..pn_len]);
    }

    let nonce = make_quic_nonce(&keys.iv, pn);
    let ct_and_tag = pkt.get(ct_start..pkt_end).ok_or(QuicError::Truncated)?;
    let plaintext = aes128_gcm_decrypt(&keys.key, &nonce, &aad, ct_and_tag)
        .ok_or(QuicError::AuthTagMismatch)?;

    Ok((version, dcid.to_vec(), pn, plaintext))
}

fn make_quic_nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_be = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_be[i];
    }
    nonce
}

fn extract_crypto_pieces(plaintext: &[u8]) -> Vec<(usize, Vec<u8>)> {
    let mut pos = 0usize;
    let mut pieces = Vec::new();
    let mut total_stored = 0usize;

    while pos < plaintext.len() {
        let Some(&ftype) = plaintext.get(pos) else {
            break;
        };
        pos += 1;
        match ftype {
            0x00 | 0x01 => {}
            0x06 => {
                let Ok((off_u64, n1)) = decode_quic_varint(plaintext.get(pos..).unwrap_or(&[]))
                else {
                    break;
                };
                pos = pos.saturating_add(n1);
                let Ok((len_u64, n2)) = decode_quic_varint(plaintext.get(pos..).unwrap_or(&[]))
                else {
                    break;
                };
                pos = pos.saturating_add(n2);
                let (Ok(off), Ok(len)) = (usize::try_from(off_u64), usize::try_from(len_u64))
                else {
                    break;
                };
                let Some(end) = pos.checked_add(len) else {
                    break;
                };
                let Some(data) = plaintext.get(pos..end) else {
                    break;
                };
                pos = end;

                if total_stored.saturating_add(data.len()) <= MAX_CRYPTO_BUFFER {
                    total_stored = total_stored.saturating_add(data.len());
                    pieces.push((off, data.to_vec()));
                }
            }
            0x02 | 0x03 => {
                let mut ok = true;
                let mut range_cnt = 0u64;
                for idx in 0..4 {
                    if let Ok((v, n)) = decode_quic_varint(plaintext.get(pos..).unwrap_or(&[])) {
                        if idx == 2 {
                            range_cnt = v;
                        }
                        pos = pos.saturating_add(n);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    break;
                }
                for _ in 0..range_cnt.min(64) {
                    let Ok((_, na)) = decode_quic_varint(plaintext.get(pos..).unwrap_or(&[]))
                    else {
                        ok = false;
                        break;
                    };
                    pos = pos.saturating_add(na);
                    let Ok((_, nb)) = decode_quic_varint(plaintext.get(pos..).unwrap_or(&[]))
                    else {
                        ok = false;
                        break;
                    };
                    pos = pos.saturating_add(nb);
                }
                if !ok {
                    break;
                }
                if ftype == 0x03 {
                    for _ in 0..3 {
                        let Ok((_, ne)) = decode_quic_varint(plaintext.get(pos..).unwrap_or(&[]))
                        else {
                            break;
                        };
                        pos = pos.saturating_add(ne);
                    }
                }
            }
            _ => break,
        }
    }

    pieces
}

fn assemble_contiguous_crypto(frags: &BTreeMap<usize, Vec<u8>>) -> Option<Vec<u8>> {
    if frags.is_empty() {
        return None;
    }
    let mut assembled = Vec::new();
    let mut cursor = 0usize;
    for (&off, data) in frags {
        if off > cursor {
            break;
        }
        let skip = cursor.saturating_sub(off);
        if let Some(rem) = data.get(skip..) {
            assembled.extend_from_slice(rem);
            cursor = cursor.saturating_add(rem.len());
        }
    }
    if assembled.is_empty() {
        None
    } else {
        Some(assembled)
    }
}

/// Decodes a QUIC variable-length integer (RFC 9000 Section 16).
pub fn decode_quic_varint(buf: &[u8]) -> Result<(u64, usize), QuicError> {
    let first = *buf.first().ok_or(QuicError::Truncated)?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(QuicError::Truncated);
    }
    let mut val = u64::from(first & 0x3f);
    for i in 1..len {
        let b = *buf.get(i).ok_or(QuicError::Truncated)?;
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

// ============================================================================
// Pure-Rust RFC 2104 HMAC-SHA256 & RFC 5869 HKDF-SHA256 + TLS 1.3 Expand-Label
// ============================================================================

pub(crate) fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

pub(crate) fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    hmac_sha256(salt, ikm)
}

pub(crate) fn hkdf_expand(prk: &[u8; 32], info: &[u8], out_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(out_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha256(prk, &msg);
        let take = (out_len - out.len()).min(32);
        out.extend_from_slice(&t[..take]);
        prev.clear();
        prev.extend_from_slice(&t);
        counter = counter.wrapping_add(1);
    }
    out
}

pub(crate) fn hkdf_expand_label(
    secret: &[u8; 32],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let full_label_len = 6usize.saturating_add(label.len());
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(secret, &info, out_len)
}

// ============================================================================
// Pure-Rust FIPS-197 AES-128 & NIST SP 800-38D AES-128-GCM
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const AES_RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

fn aes128_expand_key(key: &[u8; 16]) -> [[u8; 16]; 11] {
    let mut rk = [[0u8; 16]; 11];
    rk[0] = *key;
    for round in 1..=10 {
        let prev = rk[round - 1];
        let mut cur = [0u8; 16];
        // RotWord + SubWord + Rcon on last word of prev.
        let t0 = AES_SBOX[usize::from(prev[13])] ^ AES_RCON[round - 1];
        let t1 = AES_SBOX[usize::from(prev[14])];
        let t2 = AES_SBOX[usize::from(prev[15])];
        let t3 = AES_SBOX[usize::from(prev[12])];

        cur[0] = prev[0] ^ t0;
        cur[1] = prev[1] ^ t1;
        cur[2] = prev[2] ^ t2;
        cur[3] = prev[3] ^ t3;
        for i in 4..16 {
            cur[i] = prev[i] ^ cur[i - 4];
        }
        rk[round] = cur;
    }
    rk
}

#[inline]
fn xtime(b: u8) -> u8 {
    let hi = b & 0x80;
    let shifted = b << 1;
    if hi != 0 { shifted ^ 0x1b } else { shifted }
}

/// Pure-Rust FIPS-197 AES-128 single-block encryption.
pub(crate) fn aes128_encrypt_block(key: &[u8; 16], block: &[u8; 16]) -> [u8; 16] {
    let rk = aes128_expand_key(key);
    let mut s = *block;

    for i in 0..16 {
        s[i] ^= rk[0][i];
    }

    for (round, round_key) in rk.iter().enumerate().skip(1) {
        // SubBytes
        for b in &mut s {
            *b = AES_SBOX[usize::from(*b)];
        }

        // ShiftRows (column-major AES state)
        let t = [
            s[0], s[5], s[10], s[15], s[4], s[9], s[14], s[3], s[8], s[13], s[2], s[7], s[12],
            s[1], s[6], s[11],
        ];
        s = t;

        // MixColumns (rounds 1..=9)
        if round < 10 {
            for col in 0..4 {
                let i = col * 4;
                let a0 = s[i];
                let a1 = s[i + 1];
                let a2 = s[i + 2];
                let a3 = s[i + 3];
                let xor_all = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= xor_all ^ xtime(a0 ^ a1);
                s[i + 1] ^= xor_all ^ xtime(a1 ^ a2);
                s[i + 2] ^= xor_all ^ xtime(a2 ^ a3);
                s[i + 3] ^= xor_all ^ xtime(a3 ^ a0);
            }
        }

        // AddRoundKey
        for (dst, &rk_byte) in s.iter_mut().zip(round_key.iter()) {
            *dst ^= rk_byte;
        }
    }

    s
}

fn ghash_mul(x: u128, y: u128) -> u128 {
    const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= R;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let mut y = 0u128;

    for chunk in aad.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }

    for chunk in ciphertext.chunks(16) {
        let mut blk = [0u8; 16];
        blk[..chunk.len()].copy_from_slice(chunk);
        y = ghash_mul(y ^ u128::from_be_bytes(blk), h);
    }

    let mut len_blk = [0u8; 16];
    let aad_bits = (aad.len() as u64).wrapping_mul(8);
    let ct_bits = (ciphertext.len() as u64).wrapping_mul(8);
    len_blk[..8].copy_from_slice(&aad_bits.to_be_bytes());
    len_blk[8..].copy_from_slice(&ct_bits.to_be_bytes());
    y = ghash_mul(y ^ u128::from_be_bytes(len_blk), h);

    y.to_be_bytes()
}

fn gctr(key: &[u8; 16], icb: [u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut ctr = icb;
    for chunk in input.chunks(16) {
        let ks = aes128_encrypt_block(key, &ctr);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ ks[i]);
        }
        let next_word = u32::from_be_bytes([ctr[12], ctr[13], ctr[14], ctr[15]]).wrapping_add(1);
        ctr[12..16].copy_from_slice(&next_word.to_be_bytes());
    }
    out
}

/// Pure-Rust NIST SP 800-38D AES-128-GCM authenticated decryption.
pub(crate) fn aes128_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext_with_tag: &[u8],
) -> Option<Vec<u8>> {
    if ciphertext_with_tag.len() < 16 {
        return None;
    }
    let split = ciphertext_with_tag.len() - 16;
    let ciphertext = ciphertext_with_tag.get(..split)?;
    let recv_tag = ciphertext_with_tag.get(split..)?;

    let h = u128::from_be_bytes(aes128_encrypt_block(key, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(h, aad, ciphertext);
    let ej0 = aes128_encrypt_block(key, &j0);
    let mut diff = 0u8;
    for i in 0..16 {
        let expected = s[i] ^ ej0[i];
        diff |= expected ^ recv_tag.get(i).copied().unwrap_or(0);
    }
    if diff != 0 {
        return None;
    }

    let mut icb = j0;
    icb[15] = 2;
    Some(gctr(key, icb, ciphertext))
}

/// Pure-Rust NIST SP 800-38D AES-128-GCM authenticated encryption (used in tests
/// and QUIC round-trip verification).
#[cfg(test)]
pub(crate) fn aes128_gcm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let h = u128::from_be_bytes(aes128_encrypt_block(key, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut icb = j0;
    icb[15] = 2;

    let ciphertext = gctr(key, icb, plaintext);
    let s = ghash(h, aad, &ciphertext);
    let ej0 = aes128_encrypt_block(key, &j0);

    let mut out = ciphertext;
    for i in 0..16 {
        out.push(s[i] ^ ej0[i]);
    }
    out
}

#[cfg(test)]
pub(crate) fn build_protected_quic_initial_packet_with_opts(
    version: u32,
    dcid: &[u8],
    token: &[u8],
    pn: u32,
    crypto_offset: u64,
    crypto_payload: &[u8],
) -> Vec<u8> {
    let keys = derive_initial_keys(version, dcid, true).expect("derive keys");

    let mut plaintext = Vec::new();
    plaintext.push(0x06); // CRYPTO
    encode_quic_varint(crypto_offset, &mut plaintext);
    encode_quic_varint(crypto_payload.len() as u64, &mut plaintext);
    plaintext.extend_from_slice(crypto_payload);
    while plaintext.len() < 32 {
        plaintext.push(0x00);
    }

    let pn_len = 4usize;
    let total_payload_len = pn_len + plaintext.len() + 16;

    let first_clear: u8 = if version == QUIC_V2_VERSION {
        0xd3
    } else {
        0xc3
    };
    let mut header = Vec::new();
    header.push(first_clear);
    header.extend_from_slice(&version.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0); // SCID len
    encode_quic_varint(token.len() as u64, &mut header);
    header.extend_from_slice(token);
    encode_quic_varint(total_payload_len as u64, &mut header);
    let pn_offset = header.len();
    header.extend_from_slice(&pn.to_be_bytes());

    let nonce = make_quic_nonce(&keys.iv, u64::from(pn));
    let ct_and_tag = aes128_gcm_encrypt(&keys.key, &nonce, &header, &plaintext);

    let mut pkt = header;
    pkt.extend_from_slice(&ct_and_tag);

    let mut sample = [0u8; 16];
    sample.copy_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
    let mask = aes128_encrypt_block(&keys.hp, &sample);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        pkt[pn_offset + i] ^= mask[1 + i];
    }
    pkt
}

#[cfg(test)]
pub(crate) fn build_protected_quic_initial_packet(
    version: u32,
    dcid: &[u8],
    pn: u32,
    crypto_payload: &[u8],
) -> Vec<u8> {
    build_protected_quic_initial_packet_with_opts(version, dcid, b"", pn, 0, crypto_payload)
}

#[cfg(test)]
fn encode_quic_varint(val: u64, out: &mut Vec<u8>) {
    if val < 64 {
        out.push(val as u8);
    } else if val < 16_384 {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carver::hex_lower;
    use crate::protocols::tls_ja4::tests::build_test_client_hello_handshake;

    #[test]
    fn fips197_aes128_and_nist_aes128_gcm_vectors() {
        // FIPS-197 Appendix B
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let pt = [
            0x32, 0x43, 0xf6, 0xa8, 0x88, 0x5a, 0x30, 0x8d, 0x31, 0x31, 0x98, 0xa2, 0xe0, 0x37,
            0x07, 0x34,
        ];
        let ct = aes128_encrypt_block(&key, &pt);
        assert_eq!(hex_lower(&ct), "3925841d02dc09fbdc118597196a0b32");

        // NIST SP 800-38D Test Case 2 (all-zero key/nonce/16B plaintext)
        let z_key = [0u8; 16];
        let z_nonce = [0u8; 12];
        let z_pt = [0u8; 16];
        let out = aes128_gcm_encrypt(&z_key, &z_nonce, b"", &z_pt);
        assert_eq!(
            hex_lower(&out),
            "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf"
        );
        let dec = aes128_gcm_decrypt(&z_key, &z_nonce, b"", &out).expect("gcm decrypt");
        assert_eq!(dec, z_pt);
    }

    #[test]
    fn rfc9001_appendix_a1_key_derivation_and_initial_decryption() {
        // Official RFC 9001 Appendix A.1 DCID
        let dcid: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];
        let client_keys =
            derive_initial_keys(QUIC_V1_VERSION, &dcid, true).expect("RFC 9001 client keys");
        assert_eq!(
            hex_lower(&client_keys.initial_secret),
            "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44"
        );
        assert_eq!(
            hex_lower(&client_keys.direction_secret),
            "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea"
        );
        assert_eq!(
            hex_lower(&client_keys.key),
            "1f369613dd76d5467730efcbe3b1a22d"
        );
        assert_eq!(hex_lower(&client_keys.iv), "fa044b2f42a3fd3b46fb255c");
        assert_eq!(
            hex_lower(&client_keys.hp),
            "9f50449e04a0e810283a1e9933adedd2"
        );

        // Also verify RFC 9001 Appendix A.1 Server Initial keys.
        let server_keys =
            derive_initial_keys(QUIC_V1_VERSION, &dcid, false).expect("RFC 9001 server keys");
        assert_eq!(
            hex_lower(&server_keys.direction_secret),
            "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b"
        );
        assert_eq!(
            hex_lower(&server_keys.key),
            "cf3a5331653c364c88f0f379b6067e37"
        );
        assert_eq!(hex_lower(&server_keys.iv), "0ac1493ca1905853b0bba03e");
        assert_eq!(
            hex_lower(&server_keys.hp),
            "c206b8d9b9f0f37644430b490eeaa314"
        );

        // Build and decrypt a QUIC v1 Initial packet using RFC 9001 A.1 DCID carrying a TLS 1.3 ClientHello.
        let ch = build_test_client_hello_handshake(
            "quic.example.com",
            "h3",
            &[0x1301, 0x1302, 0x1303],
            &[
                (0x002b, vec![2, 0x03, 0x04]),
                (0x000d, vec![0x00, 0x04, 0x04, 0x03, 0x08, 0x04]),
            ],
        );
        let pkt_v1 = build_protected_quic_initial_packet(QUIC_V1_VERSION, &dcid, 2, &ch);
        let parsed_v1 = parse_quic_client_initial(&pkt_v1).expect("decrypt QUIC v1 Initial");
        assert_eq!(parsed_v1.version, QUIC_V1_VERSION);
        assert_eq!(parsed_v1.packet_number, 2);
        assert_eq!(
            parsed_v1.client_hello.sni.as_deref(),
            Some("quic.example.com")
        );
        assert!(
            parsed_v1.client_hello.ja4.starts_with("q13d0304h3_"),
            "unexpected QUIC JA4: {}",
            parsed_v1.client_hello.ja4
        );

        // Also verify RFC 9369 QUIC v2 Initial packet decryption with non-zero Token!
        let pkt_v2 = build_protected_quic_initial_packet_with_opts(
            QUIC_V2_VERSION,
            &dcid,
            b"RETRY_TOKEN_1234",
            7,
            0,
            &ch,
        );
        let parsed_v2 =
            parse_quic_client_initial(&pkt_v2).expect("decrypt QUIC v2 Initial + token");
        assert_eq!(parsed_v2.version, QUIC_V2_VERSION);
        assert_eq!(parsed_v2.packet_number, 7);
        assert_eq!(parsed_v2.client_hello.ja4, parsed_v1.client_hello.ja4);

        // R-L4-08: Split ClientHello across 2 coalesced Initial packets!
        let split = ch.len() / 2;
        let frag1 = build_protected_quic_initial_packet_with_opts(
            QUIC_V1_VERSION,
            &dcid,
            b"TOK",
            10,
            0,
            &ch[..split],
        );
        let frag2 = build_protected_quic_initial_packet_with_opts(
            QUIC_V1_VERSION,
            &dcid,
            b"TOK",
            11,
            split as u64,
            &ch[split..],
        );
        let mut coalesced = Vec::new();
        coalesced.extend_from_slice(&frag1);
        coalesced.extend_from_slice(&frag2);
        let mut asm = QuicCryptoAssembler::new();
        let reassembled = asm
            .ingest_datagram(&coalesced, 5_000)
            .expect("coalesced QUIC Initial")
            .expect("reassembled ClientHello");
        assert_eq!(reassembled.client_hello.ja4, parsed_v1.client_hello.ja4);
    }
}
