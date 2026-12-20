//! Pure-Rust zero-C-dependency reader and writer for classic `.pcap` (LE/BE,
//! microsecond `0xa1b2c3d4` & nanosecond `0xa1b23c4d` magic) and `.pcapng`
//! (`SHB`, `IDB` with `if_tsresol`/`if_tsoffset`, `EPB`, `SPB`, mixed endianness).
//!
//! Strictly read-only passive framing; all untrusted wire lengths are validated
//! and bounded before allocation.

use std::fs::File;
use std::io::{self, BufReader, Read, Write};
use std::path::Path;

use xdr_netsec_engine::{LinkType, PacketMeta};

use super::{CapturedPacket, PacketPoll, PacketSource};

const PCAP_MAGIC_US_BE: [u8; 4] = [0xa1, 0xb2, 0xc3, 0xd4];
const PCAP_MAGIC_US_LE: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
const PCAP_MAGIC_NS_BE: [u8; 4] = [0xa1, 0xb2, 0x3c, 0x4d];
const PCAP_MAGIC_NS_LE: [u8; 4] = [0x4d, 0x3c, 0xb2, 0xa1];

const PCAPNG_BLOCK_SHB: u32 = 0x0a0d_0d0a;
const PCAPNG_BLOCK_IDB: u32 = 0x0000_0001;
const PCAPNG_BLOCK_SPB: u32 = 0x0000_0003;
const PCAPNG_BLOCK_EPB: u32 = 0x0000_0006;

const PCAPNG_BYTE_ORDER_MAGIC_BE: [u8; 4] = [0x1a, 0x2b, 0x3c, 0x4d];
const PCAPNG_BYTE_ORDER_MAGIC_LE: [u8; 4] = [0x4d, 0x3c, 0x2b, 0x1a];

const PCAPNG_OPT_ENDOFOPT: u16 = 0;
const PCAPNG_OPT_IF_TSRESOL: u16 = 9;
const PCAPNG_OPT_IF_TSOFFSET: u16 = 14;

/// Maximum captured packet payload size accepted by the reader (`1 MiB`).
pub const MAX_PACKET_BYTES: usize = 1024 * 1024;
/// Maximum single `.pcapng` block total length accepted (`16 MiB`).
const MAX_PCAPNG_BLOCK_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn u16(self, bytes: &[u8]) -> Option<u16> {
        let arr: [u8; 2] = bytes.get(..2)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(arr),
            Self::Big => u16::from_be_bytes(arr),
        })
    }

    fn u32(self, bytes: &[u8]) -> Option<u32> {
        let arr: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        })
    }

    fn i64(self, bytes: &[u8]) -> Option<i64> {
        let arr: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
        Some(match self {
            Self::Little => i64::from_le_bytes(arr),
            Self::Big => i64::from_be_bytes(arr),
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct InterfaceDesc {
    link_type: Option<LinkType>,
    snaplen: u32,
    ts_resol: u8,
    ts_offset_secs: i64,
}

impl InterfaceDesc {
    fn convert_ts_ns(self, raw_ts: u64) -> u64 {
        let base_ns: u128 = if (self.ts_resol & 0x80) == 0 {
            let exp = u32::from(self.ts_resol & 0x7f);
            if exp <= 9 {
                let scale = 10u128.pow(9 - exp);
                u128::from(raw_ts).saturating_mul(scale)
            } else {
                let div = 10u128.pow((exp - 9).min(38));
                u128::from(raw_ts) / div.max(1)
            }
        } else {
            let shift = u32::from(self.ts_resol & 0x7f).min(127);
            u128::from(raw_ts).saturating_mul(1_000_000_000u128) >> shift
        };

        let offset_ns: i128 = i128::from(self.ts_offset_secs).saturating_mul(1_000_000_000);
        let adjusted = i128::try_from(base_ns)
            .unwrap_or(i128::MAX)
            .saturating_add(offset_ns);
        if adjusted <= 0 {
            0
        } else {
            u64::try_from(adjusted).unwrap_or(u64::MAX)
        }
    }
}

enum ReaderKind {
    Classic {
        endian: Endian,
        nanosecond: bool,
        link_type: LinkType,
    },
    PcapNg {
        endian: Endian,
        interfaces: Vec<InterfaceDesc>,
        pending_first_shb: Option<Vec<u8>>,
    },
}

/// Streaming pure-Rust `.pcap` / `.pcapng` packet reader implementing [`PacketSource`].
pub struct PcapReader<R: Read + Send> {
    reader: R,
    kind: ReaderKind,
}

impl PcapReader<BufReader<File>> {
    /// Opens a `.pcap` or `.pcapng` file from disk.
    pub fn open_path(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        Self::new(BufReader::new(file))
    }
}

impl<R: Read + Send> PcapReader<R> {
    /// Detects classic `.pcap` vs `.pcapng` from the leading magic bytes and
    /// initializes a bounded streaming reader.
    pub fn new(mut reader: R) -> io::Result<Self> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;

        if magic == PCAP_MAGIC_US_LE
            || magic == PCAP_MAGIC_US_BE
            || magic == PCAP_MAGIC_NS_LE
            || magic == PCAP_MAGIC_NS_BE
        {
            let (endian, nanosecond) = match magic {
                PCAP_MAGIC_US_LE => (Endian::Little, false),
                PCAP_MAGIC_US_BE => (Endian::Big, false),
                PCAP_MAGIC_NS_LE => (Endian::Little, true),
                PCAP_MAGIC_NS_BE => (Endian::Big, true),
                _ => unreachable!(),
            };
            let mut rest = [0u8; 20];
            reader.read_exact(&mut rest)?;
            let network = endian
                .u32(&rest[16..20])
                .ok_or_else(|| invalid("truncated pcap global header"))?;
            let link_type = LinkType::from_dlt(network).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported pcap link type DLT={network}"),
                )
            })?;
            return Ok(Self {
                reader,
                kind: ReaderKind::Classic {
                    endian,
                    nanosecond,
                    link_type,
                },
            });
        }

        if magic == PCAPNG_BLOCK_SHB.to_be_bytes() {
            // Read the first SHB block completely so we can determine section endianness.
            let mut shb_head = [0u8; 8];
            reader.read_exact(&mut shb_head)?;
            let endian = if shb_head[4..8] == PCAPNG_BYTE_ORDER_MAGIC_LE {
                Endian::Little
            } else if shb_head[4..8] == PCAPNG_BYTE_ORDER_MAGIC_BE {
                Endian::Big
            } else {
                return Err(invalid("invalid pcapng SHB byte-order magic"));
            };
            let total_len = endian
                .u32(&shb_head[0..4])
                .ok_or_else(|| invalid("invalid pcapng SHB length"))?
                as usize;
            if total_len < 28 || !total_len.is_multiple_of(4) || total_len > MAX_PCAPNG_BLOCK_BYTES
            {
                return Err(invalid("pcapng SHB total length out of bounds"));
            }
            let mut block = Vec::with_capacity(total_len);
            block.extend_from_slice(&magic);
            block.extend_from_slice(&shb_head);
            let remaining = total_len - 12;
            let mut tail = vec![0u8; remaining];
            reader.read_exact(&mut tail)?;
            block.extend_from_slice(&tail);

            let trailing_len = endian
                .u32(&block[total_len - 4..total_len])
                .ok_or_else(|| invalid("truncated pcapng SHB trailer"))?
                as usize;
            if trailing_len != total_len {
                return Err(invalid("pcapng SHB trailing length mismatch"));
            }

            return Ok(Self {
                reader,
                kind: ReaderKind::PcapNg {
                    endian,
                    interfaces: Vec::new(),
                    pending_first_shb: Some(block),
                },
            });
        }

        Err(invalid(
            "unrecognized capture file magic (expected .pcap or .pcapng)",
        ))
    }

    /// Reads the next packet from the underlying `.pcap` or `.pcapng` stream.
    pub fn read_next(&mut self) -> io::Result<Option<CapturedPacket>> {
        match &mut self.kind {
            ReaderKind::Classic {
                endian,
                nanosecond,
                link_type,
            } => read_classic_packet(&mut self.reader, *endian, *nanosecond, *link_type),
            ReaderKind::PcapNg {
                endian,
                interfaces,
                pending_first_shb,
            } => {
                // First SHB was already validated during `new()`.
                let _ = pending_first_shb.take();
                read_pcapng_next(&mut self.reader, endian, interfaces)
            }
        }
    }
}

impl<R: Read + Send> PacketSource for PcapReader<R> {
    fn backend_name(&self) -> &'static str {
        match self.kind {
            ReaderKind::Classic { .. } => "pcap-file",
            ReaderKind::PcapNg { .. } => "pcapng-file",
        }
    }

    fn next_packet(&mut self) -> io::Result<PacketPoll> {
        match self.read_next()? {
            Some(pkt) => Ok(PacketPoll::Packet(pkt)),
            None => Ok(PacketPoll::Eof),
        }
    }
}

fn read_classic_packet<R: Read>(
    reader: &mut R,
    endian: Endian,
    nanosecond: bool,
    link_type: LinkType,
) -> io::Result<Option<CapturedPacket>> {
    let mut hdr = [0u8; 16];
    if !read_exact_or_eof(reader, &mut hdr)? {
        return Ok(None);
    }
    let ts_sec = endian
        .u32(&hdr[0..4])
        .ok_or_else(|| invalid("pcap record ts_sec"))?;
    let ts_sub = endian
        .u32(&hdr[4..8])
        .ok_or_else(|| invalid("pcap record ts_sub"))?;
    let incl_len = endian
        .u32(&hdr[8..12])
        .ok_or_else(|| invalid("pcap record incl_len"))? as usize;

    if incl_len > MAX_PACKET_BYTES {
        return Err(invalid("pcap packet length exceeds 1 MiB safety ceiling"));
    }

    let mut data = vec![0u8; incl_len];
    reader.read_exact(&mut data)?;

    let sub_ns = if nanosecond {
        u64::from(ts_sub)
    } else {
        u64::from(ts_sub).saturating_mul(1_000)
    };
    let ts_ns = u64::from(ts_sec)
        .saturating_mul(1_000_000_000)
        .saturating_add(sub_ns);

    Ok(Some(CapturedPacket {
        ts_ns,
        link_type,
        meta: PacketMeta::default(),
        data,
    }))
}

fn read_pcapng_next<R: Read>(
    reader: &mut R,
    endian: &mut Endian,
    interfaces: &mut Vec<InterfaceDesc>,
) -> io::Result<Option<CapturedPacket>> {
    loop {
        let mut head = [0u8; 8];
        if !read_exact_or_eof(reader, &mut head)? {
            return Ok(None);
        }

        // Handle new SHB section (which can switch byte order mid-file!).
        if head[0..4] == PCAPNG_BLOCK_SHB.to_be_bytes() {
            let mut bom = [0u8; 4];
            reader.read_exact(&mut bom)?;
            let new_endian = if bom == PCAPNG_BYTE_ORDER_MAGIC_LE {
                Endian::Little
            } else if bom == PCAPNG_BYTE_ORDER_MAGIC_BE {
                Endian::Big
            } else {
                return Err(invalid(
                    "invalid pcapng SHB byte-order magic in new section",
                ));
            };
            let total_len = new_endian
                .u32(&head[4..8])
                .ok_or_else(|| invalid("invalid pcapng SHB length"))?
                as usize;
            if total_len < 28 || !total_len.is_multiple_of(4) || total_len > MAX_PCAPNG_BLOCK_BYTES
            {
                return Err(invalid("pcapng SHB total length out of bounds"));
            }
            let remaining = total_len - 12;
            let mut tail = vec![0u8; remaining];
            reader.read_exact(&mut tail)?;
            let trailing_len = new_endian
                .u32(&tail[remaining - 4..remaining])
                .ok_or_else(|| invalid("truncated pcapng SHB trailer"))?
                as usize;
            if trailing_len != total_len {
                return Err(invalid("pcapng SHB trailing length mismatch"));
            }
            *endian = new_endian;
            interfaces.clear();
            continue;
        }

        let block_type = endian
            .u32(&head[0..4])
            .ok_or_else(|| invalid("pcapng block type"))?;
        let total_len = endian
            .u32(&head[4..8])
            .ok_or_else(|| invalid("pcapng block length"))? as usize;

        if total_len < 12 || !total_len.is_multiple_of(4) || total_len > MAX_PCAPNG_BLOCK_BYTES {
            return Err(invalid("pcapng block total length out of bounds"));
        }

        let body_and_trailer_len = total_len - 8;
        let mut buf = vec![0u8; body_and_trailer_len];
        reader.read_exact(&mut buf)?;

        let body_len = body_and_trailer_len - 4;
        let trailing_len = endian
            .u32(&buf[body_len..body_and_trailer_len])
            .ok_or_else(|| invalid("pcapng block trailer"))? as usize;
        if trailing_len != total_len {
            return Err(invalid("pcapng block trailing length mismatch"));
        }
        let body = &buf[..body_len];

        match block_type {
            PCAPNG_BLOCK_IDB => {
                if body.len() < 8 {
                    return Err(invalid("pcapng IDB shorter than 8 bytes"));
                }
                let dlt = u32::from(
                    endian
                        .u16(&body[0..2])
                        .ok_or_else(|| invalid("pcapng IDB link_type"))?,
                );
                let snaplen = endian
                    .u32(&body[4..8])
                    .ok_or_else(|| invalid("pcapng IDB snaplen"))?;
                let (ts_resol, ts_offset_secs) = parse_idb_options(&body[8..], *endian);
                interfaces.push(InterfaceDesc {
                    link_type: LinkType::from_dlt(dlt),
                    snaplen,
                    ts_resol,
                    ts_offset_secs,
                });
            }
            PCAPNG_BLOCK_EPB => {
                if body.len() < 20 {
                    return Err(invalid("pcapng EPB shorter than 20 bytes"));
                }
                let iface_id = endian
                    .u32(&body[0..4])
                    .ok_or_else(|| invalid("pcapng EPB iface_id"))?
                    as usize;
                let ts_high = endian
                    .u32(&body[4..8])
                    .ok_or_else(|| invalid("pcapng EPB ts_high"))?;
                let ts_low = endian
                    .u32(&body[8..12])
                    .ok_or_else(|| invalid("pcapng EPB ts_low"))?;
                let cap_len = endian
                    .u32(&body[12..16])
                    .ok_or_else(|| invalid("pcapng EPB cap_len"))?
                    as usize;

                if cap_len > MAX_PACKET_BYTES || 20usize.saturating_add(cap_len) > body.len() {
                    return Err(invalid("pcapng EPB captured_len out of bounds"));
                }
                let Some(iface) = interfaces.get(iface_id).copied() else {
                    return Err(invalid("pcapng EPB references unknown interface_id"));
                };
                let Some(link_type) = iface.link_type else {
                    // Unsupported DLT interface: skip safely.
                    continue;
                };
                let raw_ts = (u64::from(ts_high) << 32) | u64::from(ts_low);
                let ts_ns = iface.convert_ts_ns(raw_ts);
                let data = body[20..20 + cap_len].to_vec();
                return Ok(Some(CapturedPacket {
                    ts_ns,
                    link_type,
                    meta: PacketMeta::default(),
                    data,
                }));
            }
            PCAPNG_BLOCK_SPB => {
                if body.len() < 4 {
                    return Err(invalid("pcapng SPB shorter than 4 bytes"));
                }
                let orig_len = endian
                    .u32(&body[0..4])
                    .ok_or_else(|| invalid("pcapng SPB orig_len"))?
                    as usize;
                let Some(iface) = interfaces.first().copied() else {
                    return Err(invalid("pcapng SPB encountered before any IDB"));
                };
                let Some(link_type) = iface.link_type else {
                    continue;
                };
                let snap = if iface.snaplen == 0 {
                    orig_len
                } else {
                    orig_len.min(iface.snaplen as usize)
                };
                let cap_len = snap.min(body.len() - 4);
                if cap_len > MAX_PACKET_BYTES {
                    return Err(invalid("pcapng SPB packet length exceeds ceiling"));
                }
                let data = body[4..4 + cap_len].to_vec();
                return Ok(Some(CapturedPacket {
                    ts_ns: 0,
                    link_type,
                    meta: PacketMeta::default(),
                    data,
                }));
            }
            _ => {
                // Unknown or non-packet blocks (ISB, NRB, DSB, etc.) are safely skipped.
            }
        }
    }
}

fn parse_idb_options(opts: &[u8], endian: Endian) -> (u8, i64) {
    let mut ts_resol: u8 = 6; // Default per pcapng spec: 10^-6 seconds (microseconds).
    let mut ts_offset_secs: i64 = 0;
    let mut pos = 0usize;

    while pos + 4 <= opts.len() {
        let Some(code) = endian.u16(&opts[pos..pos + 2]) else {
            break;
        };
        let Some(len) = endian.u16(&opts[pos + 2..pos + 4]) else {
            break;
        };
        pos += 4;
        if code == PCAPNG_OPT_ENDOFOPT {
            break;
        }
        let len_usize = usize::from(len);
        let padded = (len_usize + 3) & !3;
        if pos.saturating_add(len_usize) > opts.len() {
            break;
        }
        let val = &opts[pos..pos + len_usize];
        match code {
            PCAPNG_OPT_IF_TSRESOL if !val.is_empty() => {
                ts_resol = val[0];
            }
            PCAPNG_OPT_IF_TSOFFSET if val.len() == 8 => {
                if let Some(off) = endian.i64(val) {
                    ts_offset_secs = off;
                }
            }
            _ => {}
        }
        pos = pos.saturating_add(padded);
    }

    (ts_resol, ts_offset_secs)
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    let mut offset = 0usize;
    while offset < buf.len() {
        match reader.read(&mut buf[offset..]) {
            Ok(0) => {
                if offset == 0 {
                    return Ok(false);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated capture record",
                ));
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(true)
}

fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

/// Writes a classic little-endian `.pcap` global header (nanosecond precision by default).
pub fn write_pcap_global_header<W: Write>(
    writer: &mut W,
    link_type: LinkType,
    nanosecond: bool,
) -> io::Result<()> {
    let magic = if nanosecond {
        PCAP_MAGIC_NS_LE
    } else {
        PCAP_MAGIC_US_LE
    };
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&magic);
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // version_major
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // version_minor
    hdr[16..20].copy_from_slice(&65_535u32.to_le_bytes()); // snaplen
    hdr[20..24].copy_from_slice(&link_type.dlt().to_le_bytes());
    writer.write_all(&hdr)
}

/// Writes one classic little-endian `.pcap` packet record and returns total bytes written.
pub fn write_pcap_packet_record<W: Write>(
    writer: &mut W,
    ts_ns: u64,
    data: &[u8],
    nanosecond: bool,
) -> io::Result<usize> {
    let ts_sec = u32::try_from(ts_ns / 1_000_000_000).unwrap_or(u32::MAX);
    let ts_sub = if nanosecond {
        (ts_ns % 1_000_000_000) as u32
    } else {
        ((ts_ns % 1_000_000_000) / 1_000) as u32
    };
    let len = u32::try_from(data.len()).map_err(|_| invalid("packet length exceeds u32::MAX"))?;

    let mut rec = [0u8; 16];
    rec[0..4].copy_from_slice(&ts_sec.to_le_bytes());
    rec[4..8].copy_from_slice(&ts_sub.to_le_bytes());
    rec[8..12].copy_from_slice(&len.to_le_bytes());
    rec[12..16].copy_from_slice(&len.to_le_bytes());
    writer.write_all(&rec)?;
    writer.write_all(data)?;
    Ok(16 + data.len())
}

/// Serializes packets into a single classic little-endian `.pcap` buffer.
pub fn encode_classic_pcap(
    link_type: LinkType,
    nanosecond: bool,
    packets: &[(u64, &[u8])],
) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    write_pcap_global_header(&mut out, link_type, nanosecond)?;
    for &(ts_ns, data) in packets {
        write_pcap_packet_record(&mut out, ts_ns, data, nanosecond)?;
    }
    Ok(out)
}

/// Serializes packets into a valid `.pcapng` buffer (SHB + IDB with configurable
/// `if_tsresol` + EPB/SPB blocks) for testing and offline fixture generation.
pub fn encode_pcapng(
    link_type: LinkType,
    big_endian: bool,
    ts_resol: u8,
    packets: &[(u64, &[u8])],
) -> Vec<u8> {
    let mut out = Vec::new();
    let put_u16 = |buf: &mut Vec<u8>, v: u16| {
        if big_endian {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    let put_u32 = |buf: &mut Vec<u8>, v: u32| {
        if big_endian {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    let put_i64 = |buf: &mut Vec<u8>, v: i64| {
        if big_endian {
            buf.extend_from_slice(&v.to_be_bytes());
        } else {
            buf.extend_from_slice(&v.to_le_bytes());
        }
    };

    // 1. Section Header Block (28 bytes).
    out.extend_from_slice(&PCAPNG_BLOCK_SHB.to_be_bytes());
    put_u32(&mut out, 28);
    if big_endian {
        out.extend_from_slice(&PCAPNG_BYTE_ORDER_MAGIC_BE);
    } else {
        out.extend_from_slice(&PCAPNG_BYTE_ORDER_MAGIC_LE);
    }
    put_u16(&mut out, 1); // major
    put_u16(&mut out, 0); // minor
    put_i64(&mut out, -1); // unspecified section length
    put_u32(&mut out, 28);

    // 2. Interface Description Block with if_tsresol option (8 + 12 = 20 body -> 32 total).
    let mut idb_body = Vec::new();
    put_u16(&mut idb_body, link_type.dlt() as u16);
    put_u16(&mut idb_body, 0);
    put_u32(&mut idb_body, 65_535);
    // Option: if_tsresol (code 9, len 1, padded to 4) + endofopt (code 0, len 0).
    put_u16(&mut idb_body, PCAPNG_OPT_IF_TSRESOL);
    put_u16(&mut idb_body, 1);
    idb_body.extend_from_slice(&[ts_resol, 0, 0, 0]);
    put_u16(&mut idb_body, PCAPNG_OPT_ENDOFOPT);
    put_u16(&mut idb_body, 0);

    let idb_total = (12 + idb_body.len()) as u32;
    put_u32(&mut out, PCAPNG_BLOCK_IDB);
    put_u32(&mut out, idb_total);
    out.extend_from_slice(&idb_body);
    put_u32(&mut out, idb_total);

    // 3. Enhanced Packet Blocks.
    for &(ts_ns, data) in packets {
        let raw_ts: u64 = if ts_resol == 9 { ts_ns } else { ts_ns / 1_000 };
        let pad = (4 - (data.len() % 4)) % 4;
        let epb_total = (12 + 20 + data.len() + pad) as u32;
        put_u32(&mut out, PCAPNG_BLOCK_EPB);
        put_u32(&mut out, epb_total);
        put_u32(&mut out, 0); // interface_id = 0
        put_u32(&mut out, (raw_ts >> 32) as u32);
        put_u32(&mut out, (raw_ts & 0xffff_ffff) as u32);
        put_u32(&mut out, data.len() as u32);
        put_u32(&mut out, data.len() as u32);
        out.extend_from_slice(data);
        out.resize(out.len() + pad, 0);
        put_u32(&mut out, epb_total);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn round_trips_classic_pcap_le_and_be_us_and_ns() {
        let pkt_a = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
        let pkt_b = [0xaa, 0xbb, 0xcc, 0xdd];

        for nanosecond in [false, true] {
            let ts1 = if nanosecond {
                1_700_000_000_123_456_789
            } else {
                1_700_000_000_123_456_000
            };
            let ts2 = if nanosecond {
                1_700_000_001_987_654_321
            } else {
                1_700_000_001_987_654_000
            };
            let raw = encode_classic_pcap(
                LinkType::Ethernet,
                nanosecond,
                &[(ts1, &pkt_a), (ts2, &pkt_b)],
            )
            .unwrap();

            let mut reader = PcapReader::new(Cursor::new(raw)).unwrap();
            let p1 = reader.read_next().unwrap().unwrap();
            let p2 = reader.read_next().unwrap().unwrap();
            assert!(reader.read_next().unwrap().is_none());
            assert_eq!(p1.ts_ns, ts1);
            assert_eq!(p1.data, pkt_a);
            assert_eq!(p1.link_type, LinkType::Ethernet);
            assert_eq!(p2.ts_ns, ts2);
            assert_eq!(p2.data, pkt_b);
        }

        // Big-endian microsecond classic pcap with Raw IP DLT=101.
        let mut be = Vec::new();
        be.extend_from_slice(&PCAP_MAGIC_US_BE);
        be.extend_from_slice(&2u16.to_be_bytes());
        be.extend_from_slice(&4u16.to_be_bytes());
        be.extend_from_slice(&[0u8; 8]);
        be.extend_from_slice(&65_535u32.to_be_bytes());
        be.extend_from_slice(&101u32.to_be_bytes());
        be.extend_from_slice(&10u32.to_be_bytes());
        be.extend_from_slice(&500u32.to_be_bytes());
        be.extend_from_slice(&4u32.to_be_bytes());
        be.extend_from_slice(&4u32.to_be_bytes());
        be.extend_from_slice(&pkt_b);

        let mut reader = PcapReader::new(Cursor::new(be)).unwrap();
        let p = reader.read_next().unwrap().unwrap();
        assert_eq!(p.link_type, LinkType::RawIp);
        assert_eq!(p.ts_ns, 10_000_500_000);
        assert_eq!(p.data, pkt_b);
    }

    #[test]
    fn reads_pcapng_mixed_endian_nanosecond_microsecond_and_spb() {
        let p1 = b"packet-one-le-ns";
        let p2 = b"packet-two-be-us";

        let mut combined = encode_pcapng(
            LinkType::LinuxSll,
            false,
            9,
            &[(1_700_000_000_000_000_123, p1)],
        );
        // Append a second section in big-endian microsecond resolution with Linux SLL2.
        let mut sec2 = encode_pcapng(
            LinkType::LinuxSll2,
            true,
            6,
            &[(1_700_000_005_000_456_000, p2)],
        );
        // Also append a Simple Packet Block (SPB) inside section 2 (big endian).
        let spb_payload = b"spb-pkt!";
        let spb_total = (12 + 4 + spb_payload.len()) as u32;
        sec2.extend_from_slice(&PCAPNG_BLOCK_SPB.to_be_bytes());
        sec2.extend_from_slice(&spb_total.to_be_bytes());
        sec2.extend_from_slice(&(spb_payload.len() as u32).to_be_bytes());
        sec2.extend_from_slice(spb_payload);
        sec2.extend_from_slice(&spb_total.to_be_bytes());

        combined.extend_from_slice(&sec2);

        let mut reader = PcapReader::new(Cursor::new(combined)).unwrap();
        let r1 = reader.read_next().unwrap().unwrap();
        assert_eq!(r1.link_type, LinkType::LinuxSll);
        assert_eq!(r1.ts_ns, 1_700_000_000_000_000_123);
        assert_eq!(r1.data, p1);

        let r2 = reader.read_next().unwrap().unwrap();
        assert_eq!(r2.link_type, LinkType::LinuxSll2);
        assert_eq!(r2.ts_ns, 1_700_000_005_000_456_000);
        assert_eq!(r2.data, p2);

        let r3 = reader.read_next().unwrap().unwrap();
        assert_eq!(r3.link_type, LinkType::LinuxSll2);
        assert_eq!(r3.ts_ns, 0);
        assert_eq!(r3.data, spb_payload);

        assert!(reader.read_next().unwrap().is_none());
    }
}
