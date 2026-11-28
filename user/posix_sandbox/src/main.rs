#![no_std]
#![no_main]

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use shared::packet::{
    ConntrackDecision, PacketPool, READY_NIC, READY_POSIX, STAGE_ALL_DONE, STAGE_CT_DONE,
};
use shared::syscall::{
    current_cpl, sys_cap_find_shmem, sys_exit, sys_get_pid, sys_shmem_map, sys_yield,
};
use shared::{uprintln, POSIX_POOL_VADDR};

/// Sandboxed POSIX File Descriptor table running 100% in Ring 3 (zero Ring 0 POSIX code).
#[derive(Copy, Clone)]
enum FdKind {
    Empty,
    VfsFile { data: &'static [u8], offset: usize },
    ZeroCopySocket { _proto: u8, _bound_port: u16 },
}

struct PosixSandbox {
    fds: [FdKind; 16],
}

impl PosixSandbox {
    const fn new() -> Self {
        Self {
            fds: [FdKind::Empty; 16],
        }
    }

    fn open(&mut self, path: &str) -> Result<usize, i32> {
        let data: &'static [u8] = match path {
            "/etc/motd" => b"Ferrule Ring-3 POSIX Sandbox (0 bytes of POSIX in Ring 0)",
            "/dev/null" => b"",
            _ => return Err(-2), // ENOENT
        };
        self.alloc_fd(FdKind::VfsFile { data, offset: 0 })
    }

    fn socket(&mut self, proto: u8, port: u16) -> Result<usize, i32> {
        self.alloc_fd(FdKind::ZeroCopySocket {
            _proto: proto,
            _bound_port: port,
        })
    }

    fn read(&mut self, fd: usize, out: &mut [u8]) -> Result<usize, i32> {
        match self.fds.get_mut(fd) {
            Some(FdKind::VfsFile { data, offset }) => {
                if *offset >= data.len() {
                    return Ok(0);
                }
                let n = (data.len() - *offset).min(out.len());
                out[..n].copy_from_slice(&data[*offset..*offset + n]);
                *offset += n;
                Ok(n)
            }
            _ => Err(-9), // EBADF
        }
    }

    fn close(&mut self, fd: usize) -> Result<(), i32> {
        if fd < self.fds.len() {
            self.fds[fd] = FdKind::Empty;
            Ok(())
        } else {
            Err(-9)
        }
    }

    /// Zero-copy socket recv: borrows payload slice directly out of the dual-mapped
    /// physical PacketPool without copying a single byte.
    fn recv_zero_copy<'a>(
        &self,
        pool: &'a PacketPool,
        dec: &ConntrackDecision,
    ) -> &'a [u8] {
        let slot = &pool.slots[dec.slot_idx as usize];
        let start = dec.eth_offset as usize + dec.payload_offset as usize;
        let end = start + dec.payload_len as usize;
        &slot.data[start..end]
    }

    fn alloc_fd(&mut self, kind: FdKind) -> Result<usize, i32> {
        for (i, slot) in self.fds.iter_mut().enumerate().skip(3) {
            if matches!(slot, FdKind::Empty) {
                *slot = kind;
                return Ok(i);
            }
        }
        Err(-24) // EMFILE
    }
}

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start() -> ! {
    let cpl = current_cpl();
    let pid = sys_get_pid();
    uprintln!(
        "[PSX R3] started pid={} CPL={} (sandboxed POSIX in Ring 3)",
        pid,
        cpl
    );

    // Wait for NIC driver to grant us an unforgeable Shmem capability slot, then map at 0x6000_0000
    let cap_slot = loop {
        match sys_cap_find_shmem() {
            Ok(slot) => break slot,
            Err(_) => sys_yield(),
        }
    };
    let pool_vaddr = sys_shmem_map(cap_slot, POSIX_POOL_VADDR).expect("shmem_map failed");
    let pool = unsafe { &*(pool_vaddr as *const PacketPool) };
    while (pool.ready_flags.load(Ordering::Acquire) & READY_NIC) == 0 {
        sys_yield();
    }

    uprintln!(
        "[PSX R3] mapped granted cap_slot={} (phys={:#x}) at distinct vaddr={:#x}",
        cap_slot,
        pool.phys_base.load(Ordering::Acquire),
        pool_vaddr
    );
    pool.ready_flags.fetch_or(READY_POSIX, Ordering::Release);

    // Exercise Ring 3 POSIX VFS (open / read / close)
    let mut posix = PosixSandbox::new();
    let fd = posix.open("/etc/motd").expect("open /etc/motd");
    let mut buf = [0u8; 64];
    let n = posix.read(fd, &mut buf).expect("read /etc/motd");
    let motd = core::str::from_utf8(&buf[..n]).unwrap_or("");
    uprintln!("[PSX R3] POSIX open(\"/etc/motd\") -> fd={}, read {}B: \"{}\"", fd, n, motd);
    posix.close(fd).expect("close");

    let tcp_sock = posix.socket(6, 80).expect("tcp socket");
    let udp_sock = posix.socket(17, 53).expect("udp socket");
    uprintln!(
        "[PSX R3] POSIX zero-copy sockets opened: tcp_fd={} (port 80), udp_fd={} (port 53)",
        tcp_sock,
        udp_sock
    );

    // Consume allowed packet decisions from Conntrack's lock-free SPSC ring
    let mut delivered = 0u32;
    loop {
        if let Some(dec) = pool.ct_to_posix.try_pop() {
            delivered += 1;
            pool.posix_delivered.fetch_add(1, Ordering::Relaxed);
            let payload = posix.recv_zero_copy(pool, &dec);

            if dec.proto == 0 {
                uprintln!(
                    "[PSX R3] recv zero-copy ARP slot={} ptr={:#x} ({}B) from real QEMU virtio-net",
                    dec.slot_idx,
                    payload.as_ptr() as u64,
                    payload.len()
                );
            } else {
                let text = core::str::from_utf8(payload).unwrap_or("<binary>");
                let sock = if dec.proto == 6 { tcp_sock } else { udp_sock };
                uprintln!(
                    "[PSX R3] recv_zero_copy(fd={}) slot={} flow={:#x} ptr={:#x} ({}B): \"{}\"",
                    sock,
                    dec.slot_idx,
                    dec.flow_id,
                    payload.as_ptr() as u64,
                    payload.len(),
                    text
                );
            }

            // Return slot directly to NIC driver via dedicated SPSC free ring
            while pool.posix_free_to_nic.try_push(dec.slot_idx).is_err() {
                sys_yield();
            }
        } else {
            let flags = pool.ready_flags.load(Ordering::Acquire);
            if (flags & STAGE_CT_DONE) != 0 && pool.ct_to_posix.is_empty() {
                break;
            }
            sys_yield();
        }
    }

    uprintln!(
        "[PSX R3] done: delivered={} packets via zero-copy Ring 3 sockets",
        delivered
    );
    pool.ready_flags.fetch_or(STAGE_ALL_DONE, Ordering::Release);
    sys_exit(0);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("[PSX R3 PANIC] {}", info);
    sys_exit(1);
}
