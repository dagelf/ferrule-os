#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use shared::packet::{
    ConntrackDecision, FlowKey, FlowState, PacketPool, Verdict, READY_CT, READY_NIC,
    STAGE_CT_DONE, STAGE_NIC_DONE,
};
use shared::syscall::{
    current_cpl, sys_cap_find_shmem, sys_exit, sys_get_pid, sys_get_ticks, sys_shmem_map,
    sys_yield,
};
use shared::{uprintln, CT_POOL_VADDR};

const NUM_SHARDS: usize = 4;
const SHARD_ENTRIES: usize = 32;
const FLOW_TIMEOUT_TICKS: u64 = 10_000_000_000; // monotonic RDTSC expiration threshold

#[derive(Copy, Clone)]
struct FlowEntry {
    occupied: bool,
    flow_id: u32,
    key: FlowKey,
    state: FlowState,
    packets: u32,
    last_seen: u64,
}

impl FlowEntry {
    const fn empty() -> Self {
        Self {
            occupied: false,
            flow_id: 0,
            key: FlowKey {
                ip_a: 0,
                ip_b: 0,
                port_a: 0,
                port_b: 0,
                proto: 0,
                _pad: [0; 3],
            },
            state: FlowState::New,
            packets: 0,
            last_seen: 0,
        }
    }
}

/// Single-writer per-shard flow table: zero spinlocks, zero cross-core contention.
struct ConntrackShard {
    next_local_id: u32,
    entries: [FlowEntry; SHARD_ENTRIES],
}

impl ConntrackShard {
    const fn new() -> Self {
        Self {
            next_local_id: 1,
            entries: [FlowEntry::empty(); SHARD_ENTRIES],
        }
    }

    fn lookup_or_insert(
        &mut self,
        shard_id: u8,
        key: FlowKey,
        proto: u8,
        tcp_flags: u8,
        now: u64,
    ) -> (u32, FlowState, u32) {
        // Local lazy expiration + lookup in one pass (no global GC lock)
        let mut free_idx: Option<usize> = None;
        for (i, e) in self.entries.iter_mut().enumerate() {
            if e.occupied && now.saturating_sub(e.last_seen) > FLOW_TIMEOUT_TICKS {
                e.state = FlowState::Expired;
                e.occupied = false;
            }
            if e.occupied && e.key == key {
                e.packets += 1;
                e.last_seen = now;
                e.state = advance_state(e.state, proto, tcp_flags);
                return (e.flow_id, e.state, e.packets);
            }
            if !e.occupied && free_idx.is_none() {
                free_idx = Some(i);
            }
        }

        let idx = free_idx.unwrap_or(0);
        let flow_id = ((shard_id as u32) << 16) | self.next_local_id;
        self.next_local_id += 1;

        let init_state = advance_state(FlowState::New, proto, tcp_flags);
        self.entries[idx] = FlowEntry {
            occupied: true,
            flow_id,
            key,
            state: init_state,
            packets: 1,
            last_seen: now,
        };
        (flow_id, init_state, 1)
    }
}

/// Strictly monotonic state transitions along the flow DAG.
fn advance_state(cur: FlowState, proto: u8, tcp_flags: u8) -> FlowState {
    if proto == 6 {
        let syn = (tcp_flags & 0x02) != 0;
        let ack = (tcp_flags & 0x10) != 0;
        let fin_rst = (tcp_flags & 0x05) != 0;
        match cur {
            FlowState::New if syn && !ack => FlowState::SynRecv,
            FlowState::SynRecv if syn && ack => FlowState::Established,
            FlowState::New | FlowState::SynRecv if ack => FlowState::Established,
            FlowState::Established if fin_rst => FlowState::Closing,
            other => other,
        }
    } else {
        // UDP: New on first packet, Established on reply/subsequent packet
        match cur {
            FlowState::New => FlowState::New,
            other => other,
        }
    }
}

fn state_name(s: FlowState) -> &'static str {
    match s {
        FlowState::New => "NEW",
        FlowState::SynRecv => "SYN_RECV",
        FlowState::Established => "ESTABLISHED",
        FlowState::Closing => "CLOSING",
        FlowState::Expired => "EXPIRED",
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start() -> ! {
    let cpl = current_cpl();
    let pid = sys_get_pid();
    uprintln!(
        "[CT  R3] started pid={} CPL={} (zero initial shmem/IO/DMA caps)",
        pid,
        cpl
    );

    // Wait for NIC driver to grant us an unforgeable Shmem capability slot, then map at 0x5000_0000
    let cap_slot = loop {
        match sys_cap_find_shmem() {
            Ok(slot) => break slot,
            Err(_) => sys_yield(),
        }
    };
    let pool_vaddr = sys_shmem_map(cap_slot, CT_POOL_VADDR).expect("shmem_map failed");
    let pool = unsafe { &*(pool_vaddr as *const PacketPool) };
    while (pool.ready_flags.load(Ordering::Acquire) & READY_NIC) == 0 {
        sys_yield();
    }

    uprintln!(
        "[CT  R3] mapped granted cap_slot={} (phys={:#x}) at distinct vaddr={:#x}",
        cap_slot,
        pool.phys_base.load(Ordering::Acquire),
        pool_vaddr
    );
    pool.ready_flags.fetch_or(READY_CT, Ordering::Release);

    // 4 independent single-writer shards (zero locks!)
    let mut shards: [ConntrackShard; NUM_SHARDS] = [
        ConntrackShard::new(),
        ConntrackShard::new(),
        ConntrackShard::new(),
        ConntrackShard::new(),
    ];

    loop {
        if let Some(desc) = pool.rx_to_ct.try_pop() {
            let slot_idx = desc.slot_idx as usize;
            let eth_off = desc.eth_offset as usize;
            let eth_len = desc.eth_len as usize;
            // Read packet directly in-place in dual-mapped memory — ZERO copies!
            let frame = &pool.slots[slot_idx].data[eth_off..eth_off + eth_len];
            pool.ct_processed.fetch_add(1, Ordering::Relaxed);

            if eth_len < 14 {
                let _ = pool.ct_free_to_nic.try_push(desc.slot_idx);
                continue;
            }
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);

            if ethertype == 0x0806 {
                // Real ARP reply from QEMU SLIRP virtio-net!
                uprintln!(
                    "[CT  R3] slot={} ARP frame ({}B, HW DMA={}) -> ALLOW (bypass L4) -> POSIX",
                    slot_idx,
                    eth_len,
                    desc.flags
                );
                pool.ct_allowed.fetch_add(1, Ordering::Relaxed);
                let dec = ConntrackDecision {
                    slot_idx: desc.slot_idx,
                    eth_offset: desc.eth_offset,
                    eth_len: desc.eth_len,
                    flow_id: 0,
                    shard_id: 0,
                    proto: 0, // ARP
                    state: FlowState::Established as u8,
                    verdict: Verdict::Allow as u8,
                    src_ip: 0,
                    dst_ip: 0,
                    src_port: 0,
                    dst_port: 0,
                    payload_offset: 14,
                    payload_len: (eth_len - 14) as u16,
                };
                while pool.ct_to_posix.try_push(dec).is_err() {
                    sys_yield();
                }
                continue;
            }

            if ethertype != 0x0800 || eth_len < 34 {
                pool.ct_dropped.fetch_add(1, Ordering::Relaxed);
                let _ = pool.ct_free_to_nic.try_push(desc.slot_idx);
                continue;
            }

            let proto = frame[23];
            let src_ip = u32::from_be_bytes([frame[26], frame[27], frame[28], frame[29]]);
            let dst_ip = u32::from_be_bytes([frame[30], frame[31], frame[32], frame[33]]);
            let src_port = u16::from_be_bytes([frame[34], frame[35]]);
            let dst_port = u16::from_be_bytes([frame[36], frame[37]]);
            let tcp_flags = if proto == 6 && eth_len >= 48 {
                frame[47]
            } else {
                0
            };
            let l4_hdr_len = if proto == 6 { 20 } else { 8 };
            let payload_off = 34 + l4_hdr_len;
            let payload_len = eth_len.saturating_sub(payload_off);

            // Canonical 5-tuple + symmetric hash -> single-writer shard (no locks!)
            let key = FlowKey::canonical(src_ip, dst_ip, src_port, dst_port, proto);
            let shard_id = (key.symmetric_hash() as usize % NUM_SHARDS) as u8;
            let now = sys_get_ticks();
            let (flow_id, mut state, pkts) =
                shards[shard_id as usize].lookup_or_insert(shard_id, key, proto, tcp_flags, now);

            // For UDP bidirectional flows, promote second packet to ESTABLISHED
            if proto == 17 && pkts >= 2 {
                state = FlowState::Established;
            }

            // Policy check: drop Telnet (port 23)
            let verdict = if dst_port == 23 || src_port == 23 {
                Verdict::Drop
            } else {
                Verdict::Allow
            };

            let proto_str = if proto == 6 { "TCP" } else { "UDP" };
            uprintln!(
                "[CT  R3] slot={} {} {}:{} -> {}:{} | shard={} flow={:#x} pkts={} state={} -> {}",
                slot_idx,
                proto_str,
                src_ip & 0xFF,
                src_port,
                dst_ip & 0xFF,
                dst_port,
                shard_id,
                flow_id,
                pkts,
                state_name(state),
                if verdict == Verdict::Allow { "ALLOW" } else { "DROP" }
            );

            if verdict == Verdict::Allow {
                pool.ct_allowed.fetch_add(1, Ordering::Relaxed);
                let dec = ConntrackDecision {
                    slot_idx: desc.slot_idx,
                    eth_offset: desc.eth_offset,
                    eth_len: desc.eth_len,
                    flow_id,
                    shard_id,
                    proto,
                    state: state as u8,
                    verdict: verdict as u8,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    payload_offset: payload_off as u16,
                    payload_len: payload_len as u16,
                };
                while pool.ct_to_posix.try_push(dec).is_err() {
                    sys_yield();
                }
            } else {
                pool.ct_dropped.fetch_add(1, Ordering::Relaxed);
                // Short-circuit DAG edge: return dropped slot directly to NIC
                while pool.ct_free_to_nic.try_push(desc.slot_idx).is_err() {
                    sys_yield();
                }
            }
        } else {
            let flags = pool.ready_flags.load(Ordering::Acquire);
            if (flags & STAGE_NIC_DONE) != 0 && pool.rx_to_ct.is_empty() {
                break;
            }
            sys_yield();
        }
    }

    uprintln!(
        "[CT  R3] done: processed={} allowed={} dropped={} (0 spinlocks, 0 copies)",
        pool.ct_processed.load(Ordering::Relaxed),
        pool.ct_allowed.load(Ordering::Relaxed),
        pool.ct_dropped.load(Ordering::Relaxed)
    );
    pool.ready_flags.fetch_or(STAGE_CT_DONE, Ordering::Release);
    sys_exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("[CT R3 PANIC] {}", info);
    sys_exit(1);
}
