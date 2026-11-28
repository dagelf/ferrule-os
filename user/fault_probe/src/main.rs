#![no_std]
#![no_main]

use core::arch::asm;
use core::panic::PanicInfo;

use shared::syscall::{
    current_cpl, sys_cap_find_shmem, sys_cap_grant, sys_cap_revoke, sys_exit, sys_get_pid,
    sys_get_preempt_ticks, sys_map_nic_mmio, sys_shmem_map, sys_yield,
};
use shared::{uprintln, VirtioMmioLayout, PID_POSIX_SANDBOX, RIGHT_READ, RIGHT_WRITE};

const PROBE_VADDR: u64 = 0x0000_0000_7000_0000;

#[no_mangle]
#[link_section = ".text.entry"]
pub extern "C" fn _start() -> ! {
    let cpl = current_cpl();
    let pid = sys_get_pid();
    uprintln!(
        "[PRB R3] started pid={} CPL={} (adversarial security, preemption & IOPB probe)",
        pid,
        cpl
    );

    let cap_slot = loop {
        match sys_cap_find_shmem() {
            Ok(slot) => break slot,
            Err(_) => sys_yield(),
        }
    };

    // Test 1: Capability escalation (R|GRANT -> R|W) -> DENIED
    let esc = sys_cap_grant(PID_POSIX_SANDBOX, cap_slot, RIGHT_READ | RIGHT_WRITE);
    assert!(esc.is_err());
    uprintln!(
        "[PRB R3] Test 1 PASS: capability escalation (R -> RW) denied (err={})",
        esc.unwrap_err()
    );

    // Test 2: Unowned capability slot -> DENIED
    let forged = sys_shmem_map(9, PROBE_VADDR);
    assert!(forged.is_err());
    uprintln!(
        "[PRB R3] Test 2 PASS: unowned cap_slot=9 denied (err={})",
        forged.unwrap_err()
    );

    // Test 3: Revoked capability -> DENIED
    sys_cap_revoke(cap_slot).expect("revoke own cap");
    let after_revoke = sys_shmem_map(cap_slot, PROBE_VADDR);
    assert!(after_revoke.is_err());
    uprintln!(
        "[PRB R3] Test 3 PASS: revoked cap_slot={} denied (err={})",
        cap_slot,
        after_revoke.unwrap_err()
    );

    // Test 4: Unauthorized NIC MMIO BAR mapping (lacks ObjKind::IoPort) -> DENIED
    let mut dummy_layout = VirtioMmioLayout::default();
    let nic_io = sys_map_nic_mmio(&mut dummy_layout);
    assert!(nic_io.is_err());
    uprintln!(
        "[PRB R3] Test 4 PASS: unauthorized NIC MMIO map denied (err={})",
        nic_io.unwrap_err()
    );

    // Test 5: Spin WITHOUT calling sys_yield() to prove LAPIC timer preemption breaks starvation
    let t0 = sys_get_preempt_ticks();
    while sys_get_preempt_ticks() < t0 + 2 {
        core::hint::spin_loop();
    }
    uprintln!(
        "[PRB R3] Test 5 PASS: preempted by LAPIC timer without yielding (ticks {} -> {})",
        t0,
        sys_get_preempt_ticks()
    );

    // Test 6: Attempt direct I/O port read (`in al, 0x3F8`) at IOPL=0 -> hardware #GP!
    // Ring 0 MUST contain the fault by killing ONLY fault_probe while other services finish!
    uprintln!("[PRB R3] Test 6: attempting unauthorized I/O port read (0x3F8) at IOPL=0...");
    unsafe {
        let _val: u8;
        asm!("in al, dx", in("dx") 0x3F8u16, out("al") _val, options(nomem, nostack));
    }

    uprintln!("[PRB R3] BUG: survived unauthorized I/O port instruction!");
    sys_exit(99);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    uprintln!("[PRB R3 PANIC] {}", info);
    sys_exit(1);
}
