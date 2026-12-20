//! Strictly passive read-only Linux `AF_PACKET` (`SOCK_RAW`) `TPACKET_V3`
//! `PACKET_RX_RING` `mmap` packet capture backend (`R-L4-05`).
//!
//! Security & passive invariants:
//! 1. **RX-only**: NEVER creates `PACKET_TX_RING`, NEVER invokes `send`/`sendto`/
//!    `sendmsg`/`write`, and NEVER attaches XDP/tc/netfilter hooks.
//! 2. **No kernel defragmentation**: Fanout uses `PACKET_FANOUT_HASH` or
//!    `PACKET_FANOUT_QM` strictly WITHOUT `PACKET_FANOUT_FLAG_DEFRAG`, so
//!    fragmented evasion packets always reach `xdr-netsec-engine`'s `IpDefragPool`.
//! 3. **Hardware offload metadata**: Preserves `TP_STATUS_VLAN_VALID` (`tp_vlan_tci`)
//!    and `TP_STATUS_CSUMNOTREADY` (`PacketMeta { csum_not_ready, vlan_tci }`).
//! 4. **Kernel drop transparency**: Polls `PACKET_STATISTICS` (`tp_packets`,
//!    `tp_drops`, `tp_freeze_q_cnt`) for `Health` and `5020` self-audit.

#![cfg(target_os = "linux")]

use std::collections::VecDeque;
use std::ffi::CString;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering, fence};
use std::time::{Duration, Instant};

use xdr_netsec_engine::{LinkType, PacketMeta};

use crate::config::FanoutMode;

use super::{CaptureStats, CapturedPacket, PacketPoll, PacketSource};

// Linux `<linux/if_packet.h>` UAPI constants.
const SOL_PACKET: libc::c_int = 263;
const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
const PACKET_MR_PROMISC: u16 = 1;
const PACKET_RX_RING: libc::c_int = 5;
const PACKET_STATISTICS: libc::c_int = 6;
const PACKET_VERSION: libc::c_int = 10;
const PACKET_FANOUT: libc::c_int = 18;
const PACKET_QDISC_BYPASS: libc::c_int = 20;

const TPACKET_V3: libc::c_int = 2;

const PACKET_FANOUT_HASH: u32 = 0;
const PACKET_FANOUT_QM: u32 = 5;
/// Explicitly forbidden bit — NEVER OR'd into `PACKET_FANOUT` options.
const PACKET_FANOUT_FLAG_DEFRAG: u32 = 0x8000;

const TP_STATUS_KERNEL: u32 = 0;
const TP_STATUS_USER: u32 = 1 << 0;
const TP_STATUS_CSUMNOTREADY: u32 = 1 << 3;
const TP_STATUS_VLAN_VALID: u32 = 1 << 4;

/// Linux UAPI `struct tpacket_req3`.
#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketReq3 {
    tp_block_size: u32,
    tp_block_nr: u32,
    tp_frame_size: u32,
    tp_frame_nr: u32,
    tp_retire_blk_tov: u32,
    tp_sizeof_priv: u32,
    tp_feature_req_word: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketBdTs {
    ts_sec: u32,
    ts_usec: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketHdrV1 {
    block_status: u32,
    num_pkts: u32,
    offset_to_first_pkt: u32,
    blk_len: u32,
    seq_num: u64,
    ts_first_pkt: TpacketBdTs,
    ts_last_pkt: TpacketBdTs,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketBlockDesc {
    version: u32,
    offset_to_priv: u32,
    bh1: TpacketHdrV1,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketHdrVariant1 {
    tp_rxhash: u32,
    tp_vlan_tci: u32,
    tp_vlan_tpid: u16,
    tp_padding: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Tpacket3Hdr {
    tp_next_offset: u32,
    tp_sec: u32,
    tp_nsec: u32,
    tp_snaplen: u32,
    tp_len: u32,
    tp_status: u32,
    tp_mac: u16,
    tp_net: u16,
    hv1: TpacketHdrVariant1,
    tp_padding: [u8; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TpacketStatsV3 {
    tp_packets: u32,
    tp_drops: u32,
    tp_freeze_q_cnt: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PacketMreq {
    mr_ifindex: libc::c_int,
    mr_type: u16,
    mr_alen: u16,
    mr_address: [u8; 8],
}

// Compile-time Linux TPACKET_V3 ABI layout verification.
const _: () = {
    assert!(size_of::<TpacketReq3>() == 28);
    assert!(size_of::<TpacketBlockDesc>() == 48);
    assert!(size_of::<Tpacket3Hdr>() == 48);
    assert!(size_of::<TpacketStatsV3>() == 12);
};

/// Configuration parameters for opening an `AF_PACKET TPACKET_V3` RX ring.
#[derive(Debug, Clone)]
pub struct AfPacketConfig {
    pub iface: String,
    pub promisc: bool,
    pub block_size: u32,
    pub block_nr: u32,
    pub frame_size: u32,
    pub retire_tov_ms: u32,
    pub fanout_group: Option<u16>,
    pub fanout_mode: FanoutMode,
    pub poll_timeout_ms: i32,
}

impl AfPacketConfig {
    pub fn new(iface: impl Into<String>) -> Self {
        Self {
            iface: iface.into(),
            promisc: true,
            block_size: 1 << 20, // 1 MiB per block
            block_nr: 16,        // 16 MiB RX ring
            frame_size: 2048,
            retire_tov_ms: 64,
            fanout_group: None,
            fanout_mode: FanoutMode::Hash,
            poll_timeout_ms: 100,
        }
    }
}

/// Computes the `PACKET_FANOUT` socket option value, strictly ensuring
/// `PACKET_FANOUT_FLAG_DEFRAG` is NEVER set.
pub fn build_fanout_arg(group_id: u16, mode: FanoutMode) -> u32 {
    let mode_bits = match mode {
        FanoutMode::Hash => PACKET_FANOUT_HASH,
        FanoutMode::QueueMapping => PACKET_FANOUT_QM,
    };
    let arg = u32::from(group_id) | (mode_bits << 16);
    debug_assert_eq!(arg & (PACKET_FANOUT_FLAG_DEFRAG << 16), 0);
    arg
}

/// Passive read-only `AF_PACKET TPACKET_V3` RX ring packet source.
pub struct AfPacketSource {
    fd: OwnedFd,
    ring_ptr: *mut u8,
    ring_len: usize,
    block_size: usize,
    block_nr: usize,
    cur_block: usize,
    poll_timeout_ms: i32,
    last_idle_tick: Instant,
    pending: VecDeque<CapturedPacket>,
    stop: Arc<AtomicBool>,
}

// SAFETY: `AfPacketSource` exclusively owns its socket fd and mmap region;
// only one capture worker thread accesses `ring_ptr` at a time.
unsafe impl Send for AfPacketSource {}

impl Drop for AfPacketSource {
    fn drop(&mut self) {
        if !self.ring_ptr.is_null() && self.ring_len > 0 {
            // SAFETY: `ring_ptr` and `ring_len` were returned by a successful `mmap`.
            unsafe {
                let _ = libc::munmap(self.ring_ptr.cast::<libc::c_void>(), self.ring_len);
            }
            self.ring_ptr = ptr::null_mut();
        }
    }
}

impl AfPacketSource {
    /// Opens a read-only `AF_PACKET` `TPACKET_V3` RX ring bound to `cfg.iface`.
    pub fn open(cfg: &AfPacketConfig, stop: Arc<AtomicBool>) -> io::Result<Self> {
        if cfg.block_size < size_of::<TpacketBlockDesc>() as u32
            || cfg.block_nr == 0
            || cfg.frame_size < size_of::<Tpacket3Hdr>() as u32
            || !cfg.block_size.is_multiple_of(cfg.frame_size)
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid TPACKET_V3 ring geometry",
            ));
        }

        let c_iface = CString::new(cfg.iface.as_str()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "interface name contains NUL")
        })?;
        // SAFETY: `c_iface` is a valid NUL-terminated C string.
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("network interface {:?} not found", cfg.iface),
            ));
        }

        let eth_p_all = (libc::ETH_P_ALL as u16).to_be();
        // Pass protocol `0` at `socket()` creation and bind `ETH_P_ALL` ONLY in
        // `bind()` below so frames from unrelated interfaces never leak into the
        // RX ring prior to interface binding (`R-L4-C17`).
        // SAFETY: Opening a read-only AF_PACKET SOCK_RAW socket with CLOEXEC.
        let raw_fd =
            unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0) };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_fd >= 0` is a newly created file descriptor owned by us.
        let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        // 1. Select TPACKET_V3.
        let version = TPACKET_V3;
        set_sockopt(&fd, SOL_PACKET, PACKET_VERSION, &version)?;

        // 2. Best-effort PACKET_QDISC_BYPASS (safe for RX-only, ignore unsupported kernels).
        let bypass: libc::c_int = 1;
        let _ = set_sockopt(&fd, SOL_PACKET, PACKET_QDISC_BYPASS, &bypass);

        // 3. Configure RX-only TPACKET_V3 ring (NEVER PACKET_TX_RING).
        let frames_per_block = cfg.block_size / cfg.frame_size;
        let frame_nr = frames_per_block
            .checked_mul(cfg.block_nr)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame_nr overflow"))?;
        let req = TpacketReq3 {
            tp_block_size: cfg.block_size,
            tp_block_nr: cfg.block_nr,
            tp_frame_size: cfg.frame_size,
            tp_frame_nr: frame_nr,
            tp_retire_blk_tov: cfg.retire_tov_ms,
            tp_sizeof_priv: 0,
            tp_feature_req_word: 0,
        };
        set_sockopt(&fd, SOL_PACKET, PACKET_RX_RING, &req)?;

        // 4. mmap the RX ring (PROT_WRITE is required solely to reset block_status to TP_STATUS_KERNEL).
        let ring_len = (cfg.block_size as usize)
            .checked_mul(cfg.block_nr as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "ring_len overflow"))?;
        // SAFETY: `fd` has a configured PACKET_RX_RING of exact size `ring_len`.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                ring_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let source = Self {
            fd,
            ring_ptr: mapped.cast::<u8>(),
            ring_len,
            block_size: cfg.block_size as usize,
            block_nr: cfg.block_nr as usize,
            cur_block: 0,
            poll_timeout_ms: cfg.poll_timeout_ms,
            last_idle_tick: Instant::now(),
            pending: VecDeque::with_capacity(256),
            stop,
        };

        // 5. Bind to target interface.
        // SAFETY: `sockaddr_ll` is a pure C POD struct.
        let mut sll: libc::sockaddr_ll = unsafe { zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = eth_p_all;
        sll.sll_ifindex = ifindex as libc::c_int;
        // SAFETY: `sll` lives across the bind call with exact size.
        let bind_rc = unsafe {
            libc::bind(
                source.fd.as_raw_fd(),
                (&sll as *const libc::sockaddr_ll).cast::<libc::sockaddr>(),
                size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if bind_rc != 0 {
            return Err(io::Error::last_os_error());
        }

        // 6. Optional promiscuous mode on passive TAP/SPAN port.
        if cfg.promisc {
            let mreq = PacketMreq {
                mr_ifindex: ifindex as libc::c_int,
                mr_type: PACKET_MR_PROMISC,
                mr_alen: 0,
                mr_address: [0; 8],
            };
            set_sockopt(&source.fd, SOL_PACKET, PACKET_ADD_MEMBERSHIP, &mreq)?;
        }

        // 7. Optional multi-worker fanout strictly WITHOUT PACKET_FANOUT_FLAG_DEFRAG.
        if let Some(group_id) = cfg.fanout_group {
            let fanout_arg = build_fanout_arg(group_id, cfg.fanout_mode);
            set_sockopt(&source.fd, SOL_PACKET, PACKET_FANOUT, &fanout_arg)?;
        }

        Ok(source)
    }

    fn drain_current_block(&mut self) -> bool {
        let block_offset = self.cur_block * self.block_size;
        // SAFETY: `cur_block < block_nr`, so `block_offset + block_size <= ring_len`.
        let block_ptr = unsafe { self.ring_ptr.add(block_offset) };
        let desc_ptr = block_ptr.cast::<TpacketBlockDesc>();

        // SAFETY: Kernel aligns every block start to page size >= align_of::<TpacketBlockDesc>()
        // and `block_size >= size_of::<TpacketBlockDesc>()`. Raw-pointer projection avoids
        // forming any Rust `&`/`&mut` aliasing reference into kernel-shared `mmap` memory (`R-L4-C17`).
        let status_ptr = unsafe { &raw const (*desc_ptr).bh1.block_status };
        let status = unsafe { ptr::read_volatile(status_ptr) };
        if (status & TP_STATUS_USER) == 0 {
            return false;
        }
        fence(Ordering::Acquire);

        // SAFETY: Block is owned by userspace (`TP_STATUS_USER` is set); raw-pointer projection
        // avoids creating a Rust reference into kernel-shared mmap memory.
        let bh1_ptr = unsafe { &raw const (*desc_ptr).bh1 };
        let hdr = unsafe { ptr::read_volatile(bh1_ptr) };
        let mut pkt_off = hdr.offset_to_first_pkt as usize;

        for _ in 0..hdr.num_pkts {
            if pkt_off.saturating_add(size_of::<Tpacket3Hdr>()) > self.block_size {
                break;
            }
            // SAFETY: Bounds checked against `self.block_size`.
            let phdr = unsafe { ptr::read_unaligned(block_ptr.add(pkt_off).cast::<Tpacket3Hdr>()) };
            let mac_rel = usize::from(phdr.tp_mac);
            let snap_len = phdr.tp_snaplen as usize;
            if mac_rel >= size_of::<Tpacket3Hdr>()
                && let Some(mac_start) = pkt_off.checked_add(mac_rel)
                && let Some(mac_end) = mac_start.checked_add(snap_len)
                && mac_end <= self.block_size
                && snap_len <= super::pcap::MAX_PACKET_BYTES
            {
                let mut data = vec![0u8; snap_len];
                if snap_len > 0 {
                    // SAFETY: `[mac_start..mac_end]` lies strictly within the current
                    // userspace-owned mmap block and does not overlap the newly allocated `Vec`.
                    unsafe {
                        ptr::copy_nonoverlapping(
                            block_ptr.add(mac_start),
                            data.as_mut_ptr(),
                            snap_len,
                        );
                    }
                }
                let ts_ns = u64::from(phdr.tp_sec)
                    .saturating_mul(1_000_000_000)
                    .saturating_add(u64::from(phdr.tp_nsec));
                let meta = PacketMeta {
                    csum_not_ready: (phdr.tp_status & TP_STATUS_CSUMNOTREADY) != 0,
                    vlan_tci: if (phdr.tp_status & TP_STATUS_VLAN_VALID) != 0 {
                        Some((phdr.hv1.tp_vlan_tci & 0xffff) as u16)
                    } else {
                        None
                    },
                };
                self.pending.push_back(CapturedPacket {
                    ts_ns,
                    link_type: LinkType::Ethernet,
                    meta,
                    data,
                });
            }

            if phdr.tp_next_offset == 0 {
                break;
            }
            pkt_off = pkt_off.saturating_add(phdr.tp_next_offset as usize);
        }

        // Hand block back to kernel using raw-pointer projection (zero `&mut` UB).
        fence(Ordering::Release);
        // SAFETY: Block parsing finished; setting `TP_STATUS_KERNEL` returns ownership to kernel.
        unsafe {
            let status_mut = &raw mut (*desc_ptr).bh1.block_status;
            ptr::write_volatile(status_mut, TP_STATUS_KERNEL);
        }
        self.cur_block = (self.cur_block + 1) % self.block_nr;
        true
    }
}

impl PacketSource for AfPacketSource {
    fn backend_name(&self) -> &'static str {
        "linux-af-packet-tpacket-v3"
    }

    fn next_packet(&mut self) -> io::Result<PacketPoll> {
        loop {
            if self.stop.load(Ordering::Relaxed) && self.pending.is_empty() {
                return Ok(PacketPoll::Eof);
            }
            // REV-H19: Update `last_idle_tick` ONLY when emitting `PacketPoll::Timeout`
            // (never reset on packet pop) so 1s periodic housekeeping never starves on
            // low-rate steady links!
            if self.last_idle_tick.elapsed() >= Duration::from_secs(1) {
                self.last_idle_tick = Instant::now();
                return Ok(PacketPoll::Timeout);
            }
            if let Some(pkt) = self.pending.pop_front() {
                return Ok(PacketPoll::Packet(pkt));
            }
            if self.drain_current_block() {
                continue;
            }

            let mut pfd = libc::pollfd {
                fd: self.fd.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: Single valid pollfd struct passed to `poll`.
            let rc = unsafe { libc::poll(&mut pfd, 1, self.poll_timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if rc > 0
                && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && !self.drain_current_block()
            {
                // REV-H19: Clear pending socket error (`SO_ERROR`, e.g. `ENETDOWN`) and
                // back off boundedly instead of busy-spinning at 100% CPU.
                let mut so_err: libc::c_int = 0;
                let mut err_len = size_of::<libc::c_int>() as libc::socklen_t;
                // SAFETY: `so_err` is a valid `c_int` buffer of exact `err_len` for `SO_ERROR`.
                unsafe {
                    let _ = libc::getsockopt(
                        self.fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_ERROR,
                        (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut err_len,
                    );
                }
                let backoff_ms = self.poll_timeout_ms.clamp(10, 250) as u64;
                std::thread::sleep(Duration::from_millis(backoff_ms));
                if self.last_idle_tick.elapsed() >= Duration::from_secs(1) {
                    self.last_idle_tick = Instant::now();
                    return Ok(PacketPoll::Timeout);
                }
                continue;
            }
            if rc == 0 && self.last_idle_tick.elapsed() >= Duration::from_secs(1) {
                self.last_idle_tick = Instant::now();
                return Ok(PacketPoll::Timeout);
            }
        }
    }

    fn poll_stats_delta(&mut self) -> CaptureStats {
        let mut stats = TpacketStatsV3 {
            tp_packets: 0,
            tp_drops: 0,
            tp_freeze_q_cnt: 0,
        };
        let mut len = size_of::<TpacketStatsV3>() as libc::socklen_t;
        // SAFETY: `stats` is a valid repr(C) TpacketStatsV3 buffer of exact `len`.
        let rc = unsafe {
            libc::getsockopt(
                self.fd.as_raw_fd(),
                SOL_PACKET,
                PACKET_STATISTICS,
                (&mut stats as *mut TpacketStatsV3).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc == 0 {
            CaptureStats {
                packets: u64::from(stats.tp_packets),
                drops: u64::from(stats.tp_drops),
                freeze_q_cnt: u64::from(stats.tp_freeze_q_cnt),
            }
        } else {
            CaptureStats::default()
        }
    }
}

fn set_sockopt<T>(
    fd: &OwnedFd,
    level: libc::c_int,
    optname: libc::c_int,
    val: &T,
) -> io::Result<()> {
    // SAFETY: `val` is valid for `size_of::<T>()` bytes for the duration of `setsockopt`.
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            optname,
            (val as *const T).cast::<libc::c_void>(),
            size_of::<T>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
