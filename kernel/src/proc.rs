use core::arch::asm;
use kernel_model::{CNodeTable, ObjKind, RIGHT_CONSOLE, RIGHT_DMA, RIGHT_IO_PORT};
use shared::PAGE_SIZE;

use crate::apic;
use crate::boot;
use crate::elf;
use crate::gdt::{self, USER_CS, USER_DS};
use crate::iommu;
use crate::kprintln;
use crate::mm;
use crate::serial::qemu_exit;

pub const MAX_PROCS: usize = 8;
pub const CNODE_SLOTS: usize = 16;
const USER_STACK_TOP: u64 = 0x0000_0000_2000_0000;
const USER_STACK_PAGES: usize = 16; // 64 KiB per Ring 3 process

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub enum ProcState {
    Empty,
    Runnable,
    Exited,
    Killed,
}

#[derive(Copy, Clone)]
pub struct Process {
    pub pid: u64,
    pub idx: usize,
    pub name: &'static str,
    pub state: ProcState,
    pub cr3: u64,
    pub has_dma: bool,
    pub io_range: Option<(u16, u16)>,
    pub exit_code: u64,
    pub frame: TrapFrame,
}

impl Process {
    const fn empty() -> Self {
        Self {
            pid: 0,
            idx: 0,
            name: "",
            state: ProcState::Empty,
            cr3: 0,
            has_dma: false,
            io_range: None,
            exit_code: 0,
            frame: TrapFrame {
                r15: 0,
                r14: 0,
                r13: 0,
                r12: 0,
                r11: 0,
                r10: 0,
                r9: 0,
                r8: 0,
                rbp: 0,
                rdi: 0,
                rsi: 0,
                rdx: 0,
                rcx: 0,
                rbx: 0,
                rax: 0,
                rip: 0,
                cs: 0,
                rflags: 0,
                rsp: 0,
                ss: 0,
            },
        }
    }
}

static mut PROCS: [Process; MAX_PROCS] = [Process::empty(); MAX_PROCS];
static mut CNODES: CNodeTable<MAX_PROCS, CNODE_SLOTS> = CNodeTable::new();
static mut CURRENT_IDX: usize = 0;
static mut PROC_COUNT: usize = 0;

pub fn cnodes() -> &'static mut CNodeTable<MAX_PROCS, CNODE_SLOTS> {
    unsafe { &mut *(&raw mut CNODES) }
}

pub fn pid_to_idx(pid: u64) -> Option<usize> {
    if pid == 0 {
        return None;
    }
    let idx = (pid - 1) as usize;
    unsafe {
        if idx < PROC_COUNT && PROCS[idx].state == ProcState::Runnable {
            Some(idx)
        } else {
            None
        }
    }
}

pub fn spawn(name: &'static str, elf_bytes: &[u8], grant_io_dma: bool) -> u64 {
    unsafe {
        let idx = PROC_COUNT;
        assert!(idx < MAX_PROCS, "process table full");
        PROC_COUNT += 1;

        let cr3 = mm::create_user_address_space();
        let entry = elf::load_elf(cr3, elf_bytes);

        // Map private 64 KiB Ring 3 stack (RW, NX=1 via kernel_model W^X)
        for i in 0..USER_STACK_PAGES {
            let frame = mm::alloc_frame();
            let va = USER_STACK_TOP - ((i + 1) * PAGE_SIZE) as u64;
            mm::map_user_page(cr3, va, frame, true, false).expect("stack map");
        }

        // Mint initial capabilities into this process's verified CNode
        let _ = cnodes().mint(idx, ObjKind::Console, 0, RIGHT_CONSOLE);
        if grant_io_dma {
            let _ = cnodes().mint(idx, ObjKind::IoPort, 0, RIGHT_IO_PORT | RIGHT_DMA);
        }
        // Zero x86 I/O ports granted to ANY Ring 3 process (VirtIO 1.0 uses pure MMIO!)
        let io_range: Option<(u16, u16)> = None;

        // EVERY Ring 3 process runs at IOPL=0 (IF=1 -> 0x202).
        // Hardware I/O access is strictly scoped by the TSS I/O Permission Bitmap (IOPB).
        let rflags: u64 = 0x202;
        let pid = (idx + 1) as u64;
        PROCS[idx] = Process {
            pid,
            idx,
            name,
            state: ProcState::Runnable,
            cr3,
            has_dma: grant_io_dma,
            io_range,
            exit_code: 0,
            frame: TrapFrame {
                rip: entry,
                cs: USER_CS as u64,
                rflags,
                rsp: USER_STACK_TOP - 8,
                ss: USER_DS as u64,
                ..Default::default()
            },
        };

        kprintln!(
            "[RING0] spawned pid={} name={} cr3={:#x} iopl=0 iopb={:?}",
            pid,
            name,
            cr3,
            io_range
        );
        pid
    }
}

pub fn current() -> &'static mut Process {
    unsafe { &mut PROCS[CURRENT_IDX] }
}

#[inline]
pub fn load_cr3(cr3: u64) {
    unsafe {
        asm!("mov cr3, {}", in(reg) cr3, options(nostack));
    }
}

pub fn kill_current_and_schedule(frame: &mut TrapFrame, code: u64) {
    unsafe {
        let cur = CURRENT_IDX;
        let old_cr3 = PROCS[cur].cr3;
        PROCS[cur].state = ProcState::Killed;
        PROCS[cur].exit_code = code;
        cnodes().clear_proc(cur);
        load_cr3(boot::boot_pml4_phys());
        mm::destroy_user_address_space(cur, old_cr3);
        schedule_next(frame);
    }
}

pub fn schedule(frame: &mut TrapFrame, exiting: bool, exit_code: u64) {
    unsafe {
        let cur = CURRENT_IDX;
        PROCS[cur].frame = *frame;
        if exiting {
            let old_cr3 = PROCS[cur].cr3;
            PROCS[cur].state = ProcState::Exited;
            PROCS[cur].exit_code = exit_code;
            cnodes().clear_proc(cur);
            load_cr3(boot::boot_pml4_phys());
            mm::destroy_user_address_space(cur, old_cr3);
            kprintln!(
                "[RING0] pid={} ({}) exited with code {} (address space reclaimed)",
                PROCS[cur].pid,
                PROCS[cur].name,
                exit_code
            );
        }
        schedule_next(frame);
    }
}

unsafe fn schedule_next(frame: &mut TrapFrame) {
    let cur = CURRENT_IDX;
    for step in 1..=PROC_COUNT {
        let cand = (cur + step) % PROC_COUNT;
        if PROCS[cand].state == ProcState::Runnable {
            CURRENT_IDX = cand;
            gdt::apply_iopb(PROCS[cand].io_range);
            load_cr3(PROCS[cand].cr3);
            *frame = PROCS[cand].frame;
            return;
        }
    }

    kprintln!("[RING0] LAPIC preemption ticks observed: {}", apic::ticks());
    iommu::report_status();
    let (active_user, reclaimed, free_frames) = mm::memory_stats();
    kprintln!(
        "[RING0] memory summary: reclaimed_frames={} active_user_frames={} free_frames={}",
        reclaimed,
        active_user,
        free_frames
    );
    assert!(active_user == 0, "physical frame leak detected!");
    kprintln!("[RING0] all Ring 3 services finished cleanly — halting VM");
    qemu_exit(0x10);
}

extern "C" {
    fn enter_first_user(frame_ptr: *const TrapFrame) -> !;
}

pub fn start_first_process() -> ! {
    unsafe {
        CURRENT_IDX = 0;
        gdt::apply_iopb(PROCS[0].io_range);
        load_cr3(PROCS[0].cr3);
        enter_first_user(&raw const PROCS[0].frame);
    }
}
