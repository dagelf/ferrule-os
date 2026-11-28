use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};
use core::sync::atomic::{AtomicU64, Ordering};

use crate::kprintln;

const LAPIC_BASE: u64 = 0xFEE0_0000;
const LAPIC_EOI: u64 = LAPIC_BASE + 0x0B0;
const LAPIC_SVR: u64 = LAPIC_BASE + 0x0F0;
const LAPIC_LVT_TIMER: u64 = LAPIC_BASE + 0x320;
const LAPIC_TIMER_INIT: u64 = LAPIC_BASE + 0x380;
const LAPIC_TIMER_DIV: u64 = LAPIC_BASE + 0x3E0;

pub const TIMER_VECTOR: u8 = 0x20;
static PREEMPT_TICKS: AtomicU64 = AtomicU64::new(0);

#[inline]
unsafe fn outb(port: u16, val: u8) {
    asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
}

pub fn init() {
    unsafe {
        // Mask legacy 8259 PIC completely so only Local APIC interrupts fire
        outb(0x21, 0xFF);
        outb(0xA1, 0xFF);

        // Enable Local APIC in IA32_APIC_BASE MSR (0x1B, bit 11)
        let lo: u32;
        let hi: u32;
        asm!("rdmsr", in("ecx") 0x1Bu32, out("eax") lo, out("edx") hi, options(nomem, nostack));
        let lo_en = (lo & 0xFFFF_F000) | (1 << 11);
        asm!("wrmsr", in("ecx") 0x1Bu32, in("eax") lo_en, in("edx") hi, options(nomem, nostack));

        // Software-enable LAPIC with spurious vector 0xFF
        write_volatile(LAPIC_SVR as *mut u32, 0x0000_01FF);

        // Periodic timer on vector 0x20, divide by 16
        write_volatile(LAPIC_TIMER_DIV as *mut u32, 0x03);
        write_volatile(
            LAPIC_LVT_TIMER as *mut u32,
            (1 << 17) | (TIMER_VECTOR as u32),
        );
        // Short period (~1-2ms in QEMU) for responsive preemption
        write_volatile(LAPIC_TIMER_INIT as *mut u32, 0x0008_0000);

        let _ = read_volatile(LAPIC_SVR as *const u32);
    }
    kprintln!("[RING0] LAPIC periodic timer preemption enabled (vec=0x20)");
}

#[inline]
pub fn eoi() {
    unsafe {
        write_volatile(LAPIC_EOI as *mut u32, 0);
    }
}

#[inline]
pub fn on_tick() -> u64 {
    PREEMPT_TICKS.fetch_add(1, Ordering::Relaxed) + 1
}

#[inline]
pub fn ticks() -> u64 {
    PREEMPT_TICKS.load(Ordering::Relaxed)
}
