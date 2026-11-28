use core::arch::{asm, global_asm};
use core::mem::size_of;

use crate::apic;
use crate::gdt::KERNEL_CS;
use crate::kprintln;
use crate::proc::{self, TrapFrame};
use crate::serial::qemu_exit;

#[repr(C, packed)]
#[derive(Copy, Clone)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    const fn empty() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    fn new(handler: u64) -> Self {
        Self {
            offset_low: (handler & 0xFFFF) as u16,
            selector: KERNEL_CS,
            ist: 0,
            type_attr: 0x8E, // Present, DPL=0, 64-bit Interrupt Gate
            offset_mid: ((handler >> 16) & 0xFFFF) as u16,
            offset_high: (handler >> 32) as u32,
            zero: 0,
        }
    }
}

#[repr(C, packed)]
struct IdtPtr {
    limit: u16,
    base: u64,
}

#[link_section = ".data.kpti"]
static mut IDT: [IdtEntry; 48] = [IdtEntry::empty(); 48];

#[link_section = ".data.kpti"]
#[no_mangle]
static mut EXC_VEC_SCRATCH: u64 = 0;

#[link_section = ".data.kpti"]
#[no_mangle]
static mut EXC_ERR_SCRATCH: u64 = 0;

extern "C" {
    fn isr_ud();
    fn isr_df();
    fn isr_gp();
    fn isr_pf();
    fn isr_timer();
}

global_asm!(
    r#"
.section .text.kpti, "ax"

.macro ISR_NOERR name, vec
.global \name
\name:
    mov qword ptr [rip + EXC_VEC_SCRATCH], \vec
    mov qword ptr [rip + EXC_ERR_SCRATCH], 0
    jmp exception_common
.endm

.macro ISR_ERR name, vec
.global \name
\name:
    mov qword ptr [rip + EXC_VEC_SCRATCH], \vec
    pop qword ptr [rip + EXC_ERR_SCRATCH]
    jmp exception_common
.endm

ISR_NOERR isr_ud, 6
ISR_ERR   isr_df, 8
ISR_ERR   isr_gp, 13
ISR_ERR   isr_pf, 14

exception_common:
    cld
    push rax
    mov rax, [rip + KPTI_KERNEL_CR3]
    mov cr3, rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    mov rsi, [rip + EXC_VEC_SCRATCH]
    mov rdx, [rip + EXC_ERR_SCRATCH]
    mov rcx, cr2
    call exception_handler
    jmp kpti_return

.global isr_timer
isr_timer:
    cld
    push rax
    mov rax, [rip + KPTI_KERNEL_CR3]
    mov cr3, rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15

    mov rdi, rsp
    call timer_interrupt_handler
    jmp kpti_return
"#
);

#[no_mangle]
extern "C" fn timer_interrupt_handler(frame: &mut TrapFrame) {
    apic::eoi();
    apic::on_tick();
    // Charge bounded per-process CPU budget; preempt when slice is exhausted
    if (frame.cs & 3) == 3 {
        proc::on_timer_tick(frame);
    }
}

#[no_mangle]
extern "C" fn exception_handler(frame: &mut TrapFrame, vec: u64, err: u64, cr2: u64) {
    let cpl = frame.cs & 3;
    let p = proc::current();

    if cpl == 3 {
        match vec {
            13 => kprintln!(
                "[RING0 CONTAINED] killed pid={} ({}) on #GP err={:#x} RIP={:#x} (IOPL=0 / privilege violation)",
                p.pid,
                p.name,
                err,
                frame.rip
            ),
            14 => kprintln!(
                "[RING0 CONTAINED] killed pid={} ({}) on #PF err={:#x} RIP={:#x} CR2={:#x} (KPTI / MMU isolation enforced)",
                p.pid,
                p.name,
                err,
                frame.rip,
                cr2
            ),
            _ => kprintln!(
                "[RING0 CONTAINED] killed pid={} ({}) on vec={} err={:#x} RIP={:#x}",
                p.pid,
                p.name,
                vec,
                err,
                frame.rip
            ),
        }
        proc::kill_current_and_schedule(frame, 128 + vec);
        return;
    }

    kprintln!(
        "[RING0 FATAL] vec={} err={:#x} RIP={:#x} CR2={:#x} CPL=0",
        vec,
        err,
        frame.rip,
        cr2
    );
    qemu_exit(2);
}

pub fn init() {
    unsafe {
        IDT[6] = IdtEntry::new(isr_ud as *const () as u64);
        IDT[8] = IdtEntry::new(isr_df as *const () as u64);
        IDT[13] = IdtEntry::new(isr_gp as *const () as u64);
        IDT[14] = IdtEntry::new(isr_pf as *const () as u64);
        IDT[apic::TIMER_VECTOR as usize] = IdtEntry::new(isr_timer as *const () as u64);

        let ptr = IdtPtr {
            limit: (size_of::<[IdtEntry; 48]>() - 1) as u16,
            base: &raw const IDT as u64,
        };
        asm!("lidt [{0}]", in(reg) &ptr, options(nostack));
    }
}
