use core::arch::{asm, global_asm};
use kernel_model::{
    ObjKind, RIGHT_DMA, RIGHT_GRANT, RIGHT_READ, RIGHT_WRITE, USER_VA_MAX, USER_VA_MIN,
};
use shared::syscall::*;

use crate::apic;
use crate::gdt::KERNEL_CS;
use crate::iommu;
use crate::kprintln;
use crate::mm;
use crate::proc::{self, TrapFrame};
use crate::serial;

const MSR_EFER: u32 = 0xC000_0080;
const MSR_STAR: u32 = 0xC000_0081;
const MSR_LSTAR: u32 = 0xC000_0082;
const MSR_FMASK: u32 = 0xC000_0084;

#[repr(C, align(16))]
struct SyscallStack([u8; 32768]);

static mut SYSCALL_STACK: SyscallStack = SyscallStack([0; 32768]);

#[no_mangle]
static mut KERNEL_SYSCALL_STACK_TOP: u64 = 0;

#[no_mangle]
static mut USER_RSP_SCRATCH: u64 = 0;

static mut SMAP_ACTIVE: bool = false;

extern "C" {
    fn syscall_entry();
}

global_asm!(
    r#"
.global syscall_entry
syscall_entry:
    mov [rip + USER_RSP_SCRATCH], rsp
    mov rsp, [rip + KERNEL_SYSCALL_STACK_TOP]

    push 0x1B
    push qword ptr [rip + USER_RSP_SCRATCH]
    push r11
    push 0x23
    push rcx

    push rax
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
    call syscall_dispatch

.global syscall_return
syscall_return:
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    iretq

.global enter_first_user
enter_first_user:
    mov rsp, [rip + KERNEL_SYSCALL_STACK_TOP]
    sub rsp, 160
    mov rsi, rdi
    mov rdi, rsp
    mov rcx, 20
    rep movsq
    jmp syscall_return
"#
);

#[inline]
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
    ((hi as u64) << 32) | (lo as u64)
}

#[inline]
unsafe fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") lo, in("edx") hi, options(nomem, nostack));
}

#[inline]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        asm!("rdtsc", out("eax") lo, out("edx") hi, options(nomem, nostack));
    }
    ((hi as u64) << 32) | (lo as u64)
}

/// Enable hardware SMEP and SMAP in CR4 when supported by the CPU.
pub fn init_cpu_hardening() {
    let ebx: u32;
    unsafe {
        asm!(
            "push rbx",
            "mov eax, 7",
            "xor ecx, ecx",
            "cpuid",
            "mov {0:e}, ebx",
            "pop rbx",
            out(reg) ebx,
            out("eax") _,
            out("ecx") _,
            out("edx") _,
        );
    }
    let has_smep = (ebx & (1 << 7)) != 0;
    let has_smap = (ebx & (1 << 20)) != 0;

    let mut cr4: u64;
    unsafe {
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        if has_smep {
            cr4 |= 1 << 20;
        }
        if has_smap {
            cr4 |= 1 << 21;
            SMAP_ACTIVE = true;
        }
        asm!("mov cr4, {}", in(reg) cr4, options(nomem, nostack));
    }

    kprintln!(
        "[RING0] hardware hardening: NX=on W^X=on SMEP={} SMAP={}",
        if has_smep { "on" } else { "off" },
        if has_smap { "on" } else { "off" }
    );
}

/// SMAP-safe checked copy from Ring 3 user memory into a Ring 0 buffer.
fn copy_from_user(dst: &mut [u8], user_ptr: u64) -> bool {
    let len = dst.len();
    if user_ptr < USER_VA_MIN || user_ptr.saturating_add(len as u64) > USER_VA_MAX {
        return false;
    }
    unsafe {
        if SMAP_ACTIVE {
            asm!("stac", options(nomem, nostack));
        }
        core::ptr::copy_nonoverlapping(user_ptr as *const u8, dst.as_mut_ptr(), len);
        if SMAP_ACTIVE {
            asm!("clac", options(nomem, nostack));
        }
    }
    true
}

/// SMAP-safe checked write of a single `u64` to Ring 3 user memory.
fn write_user_u64(user_ptr: u64, val: u64) -> bool {
    if user_ptr < USER_VA_MIN || user_ptr.saturating_add(8) > USER_VA_MAX {
        return false;
    }
    unsafe {
        if SMAP_ACTIVE {
            asm!("stac", options(nomem, nostack));
        }
        *(user_ptr as *mut u64) = val;
        if SMAP_ACTIVE {
            asm!("clac", options(nomem, nostack));
        }
    }
    true
}

pub fn init() {
    unsafe {
        KERNEL_SYSCALL_STACK_TOP = (&raw const SYSCALL_STACK.0 as *const u8 as u64) + 32768;

        let efer = rdmsr(MSR_EFER);
        wrmsr(MSR_EFER, efer | 1); // EFER.SCE

        let star = (0x0010u64 << 48) | ((KERNEL_CS as u64) << 32);
        wrmsr(MSR_STAR, star);
        wrmsr(MSR_LSTAR, syscall_entry as *const () as u64);

        // Mask IF (0x200) and AC (0x40000) on SYSCALL entry for SMAP enforcement
        wrmsr(MSR_FMASK, 0x40200);
    }
    init_cpu_hardening();
}

#[no_mangle]
extern "C" fn syscall_dispatch(frame: &mut TrapFrame) {
    let num = frame.rax;
    let a0 = frame.rdi;
    let a1 = frame.rsi;
    let a2 = frame.rdx;

    match num {
        SYS_YIELD => {
            frame.rax = 0;
            proc::schedule(frame, false, 0);
        }
        SYS_LOG => {
            let mut buf = [0u8; 512];
            let len = (a1 as usize).min(buf.len());
            if !copy_from_user(&mut buf[..len], a0) {
                frame.rax = (-14i64) as u64;
                return;
            }
            serial::write_bytes(&buf[..len]);
            frame.rax = len as u64;
        }
        SYS_SHMEM_CREATE => {
            let p = proc::current();
            let num_pages = a0 as usize;
            let vaddr_hint = a1;
            let out_phys_ptr = a2;

            let (obj_id, phys_base) = match mm::create_shared_region(p.idx, num_pages, p.has_dma) {
                Ok(v) => v,
                Err(e) => {
                    frame.rax = e as u64;
                    return;
                }
            };

            if let Err(e) = mm::map_shared_region(p.idx, p.cr3, obj_id, vaddr_hint, true) {
                frame.rax = e as u64;
                return;
            }
            proc::load_cr3(p.cr3);

            let mut rights = RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT;
            if p.has_dma {
                rights |= RIGHT_DMA;
                if let Err(e) = iommu::map_nic_dma_range(phys_base, num_pages) {
                    frame.rax = e as u64;
                    return;
                }
            }
            let cap_slot = match proc::cnodes().mint(p.idx, ObjKind::Shmem, obj_id, rights) {
                Ok(slot) => slot,
                Err(_) => {
                    frame.rax = (-12i64) as u64;
                    return;
                }
            };

            if out_phys_ptr != 0 {
                if !p.has_dma || !write_user_u64(out_phys_ptr, phys_base) {
                    frame.rax = (-13i64) as u64;
                    return;
                }
            }
            frame.rax = cap_slot as u64;
        }
        SYS_SHMEM_MAP => {
            let p = proc::current();
            let cap_slot = a0 as usize;
            let vaddr_hint = a1;

            let entry = match proc::cnodes().lookup(p.idx, cap_slot, ObjKind::Shmem, RIGHT_READ) {
                Ok(e) => e,
                Err(_) => {
                    frame.rax = (-13i64) as u64; // EPERM
                    return;
                }
            };
            let writable = (entry.rights & RIGHT_WRITE) != 0;
            match mm::map_shared_region(p.idx, p.cr3, entry.obj_id, vaddr_hint, writable) {
                Ok(_) => {
                    proc::load_cr3(p.cr3);
                    frame.rax = vaddr_hint;
                }
                Err(e) => {
                    frame.rax = e as u64;
                }
            }
        }
        SYS_CAP_GRANT => {
            let p = proc::current();
            let target_pid = a0;
            let src_slot = a1 as usize;
            let req_rights = a2 as u32;

            let dst_idx = match proc::pid_to_idx(target_pid) {
                Some(idx) => idx,
                None => {
                    frame.rax = (-3i64) as u64; // ESRCH
                    return;
                }
            };
            match proc::cnodes().grant(p.idx, src_slot, dst_idx, req_rights) {
                Ok(dst_slot) => frame.rax = dst_slot as u64,
                Err(_) => frame.rax = (-13i64) as u64, // EPERM (escalation or missing RIGHT_GRANT)
            }
        }
        SYS_CAP_FIND_SHMEM => {
            let p = proc::current();
            match proc::cnodes().find_first(p.idx, ObjKind::Shmem) {
                Some(slot) => frame.rax = slot as u64,
                None => frame.rax = (-2i64) as u64, // ENOENT
            }
        }
        SYS_CAP_REVOKE => {
            let p = proc::current();
            match proc::cnodes().revoke(p.idx, a0 as usize) {
                Ok(()) => frame.rax = 0,
                Err(_) => frame.rax = (-13i64) as u64,
            }
        }
        SYS_GET_TICKS => {
            frame.rax = rdtsc();
        }
        SYS_EXIT => {
            proc::schedule(frame, true, a0);
        }
        SYS_GET_PID => {
            frame.rax = proc::current().pid;
        }
        SYS_MAP_NIC_MMIO => {
            let out_ptr = a0;
            let p = proc::current();
            if proc::cnodes().find_first(p.idx, ObjKind::IoPort).is_none() {
                frame.rax = (-13i64) as u64; // EPERM
                return;
            }
            let info = match iommu::nic_info() {
                Some(i) => i,
                None => {
                    frame.rax = (-19i64) as u64; // ENODEV
                    return;
                }
            };
            let base_va = shared::NIC_MMIO_VADDR;
            for i in 0..info.mmio_pages {
                let va = base_va + (i * shared::PAGE_SIZE) as u64;
                let pa = info.mmio_phys + (i * shared::PAGE_SIZE) as u64;
                if let Err(e) = mm::map_user_mmio_page(p.cr3, va, pa) {
                    frame.rax = e as u64;
                    return;
                }
            }
            proc::load_cr3(p.cr3);
            let layout_bytes = unsafe {
                core::slice::from_raw_parts(
                    &info.layout as *const shared::VirtioMmioLayout as *const u8,
                    core::mem::size_of::<shared::VirtioMmioLayout>(),
                )
            };
            if out_ptr < USER_VA_MIN
                || out_ptr.saturating_add(layout_bytes.len() as u64) > USER_VA_MAX
            {
                frame.rax = (-14i64) as u64;
                return;
            }
            unsafe {
                asm!("stac", options(nomem, nostack));
                core::ptr::copy_nonoverlapping(
                    layout_bytes.as_ptr(),
                    out_ptr as *mut u8,
                    layout_bytes.len(),
                );
                asm!("clac", options(nomem, nostack));
            }
            frame.rax = base_va;
        }
        SYS_GET_PREEMPT_TICKS => {
            frame.rax = apic::ticks();
        }
        _ => {
            frame.rax = (-38i64) as u64;
        }
    }
}
