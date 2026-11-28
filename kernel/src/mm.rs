use core::ptr;
use kernel_model::{validate_user_mapping, FrameBitmapAllocator, MemoryQuota};
use shared::PAGE_SIZE;

use crate::iommu;
use crate::smp::SpinLock;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_NX: u64 = 1 << 63;

const PHYS_ALLOC_START: u64 = 0x0080_0000; // 8 MiB
const BITMAP_WORDS: usize = 476; // 476 * 64 = 30,464 frames (~119 MiB up to 127 MiB)
const DEFAULT_PROC_QUOTA_FRAMES: usize = 256; // 1 MiB per Ring 3 process

static MM_LOCK: SpinLock = SpinLock::new();

static mut FRAME_ALLOC: FrameBitmapAllocator<BITMAP_WORDS> =
    FrameBitmapAllocator::new(PHYS_ALLOC_START);
static mut QUOTAS: MemoryQuota<8> = MemoryQuota::new(DEFAULT_PROC_QUOTA_FRAMES);
static mut KERNEL_BASELINE_FRAMES: usize = 0;
static mut RECLAIMED_FRAMES: usize = 0;

pub fn mark_kernel_baseline() {
    let _g = MM_LOCK.lock();
    unsafe {
        KERNEL_BASELINE_FRAMES = (*(&raw const FRAME_ALLOC)).allocated_frames();
    }
}

unsafe fn alloc_contiguous_unlocked(num_pages: usize) -> u64 {
    let alloc = &mut *(&raw mut FRAME_ALLOC);
    let base = alloc
        .alloc_contiguous(num_pages)
        .expect("out of physical memory");
    ptr::write_bytes(base as *mut u8, 0, num_pages * PAGE_SIZE);
    base
}

unsafe fn free_contiguous_unlocked(phys_base: u64, num_pages: usize) {
    ptr::write_bytes(phys_base as *mut u8, 0, num_pages * PAGE_SIZE);
    let alloc = &mut *(&raw mut FRAME_ALLOC);
    alloc
        .free_contiguous(phys_base, num_pages)
        .expect("double-free or invalid frame address");
    RECLAIMED_FRAMES += num_pages;
}

pub fn alloc_contiguous_frames(num_pages: usize) -> u64 {
    let _g = MM_LOCK.lock();
    unsafe { alloc_contiguous_unlocked(num_pages) }
}

pub fn alloc_frame() -> u64 {
    alloc_contiguous_frames(1)
}

#[allow(dead_code)]
pub fn free_contiguous_frames(phys_base: u64, num_pages: usize) {
    let _g = MM_LOCK.lock();
    unsafe { free_contiguous_unlocked(phys_base, num_pages) }
}

#[allow(dead_code)]
pub fn free_frame(phys: u64) {
    free_contiguous_frames(phys, 1);
}

/// Returns `(active_user_frames, reclaimed_frames, free_frames)`.
pub fn memory_stats() -> (usize, usize, usize) {
    let _g = MM_LOCK.lock();
    unsafe {
        let alloc = &*(&raw const FRAME_ALLOC);
        let baseline = KERNEL_BASELINE_FRAMES + iommu::vtd_extra_table_frames();
        let active_user = alloc.allocated_frames().saturating_sub(baseline);
        (active_user, RECLAIMED_FRAMES, alloc.free_frames())
    }
}

extern "C" {
    static _kpti_text_start: u8;
    static _kpti_text_end: u8;
    static _kpti_data_start: u8;
    static _kpti_data_end: u8;
}

/// Map a 4 KiB Supervisor-only (U/S = 0) page into a user PML4 for KPTI trampolines.
unsafe fn map_kpti_supervisor_page(pml4_phys: u64, addr: u64, writable: bool, executable: bool) {
    let pml4_idx = ((addr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((addr >> 30) & 0x1FF) as usize;
    let pd_idx = ((addr >> 21) & 0x1FF) as usize;
    let pt_idx = ((addr >> 12) & 0x1FF) as usize;

    let pml4 = (pml4_phys & 0x000F_FFFF_FFFF_F000) as *mut u64;
    let pdpt = ensure_table(pml4.add(pml4_idx));
    let pd = ensure_table(pdpt.add(pdpt_idx));
    let pt = ensure_table(pd.add(pd_idx));

    let mut flags = PTE_PRESENT; // U/S = 0 (Supervisor-only!)
    if writable {
        flags |= PTE_WRITABLE;
    }
    if !executable {
        flags |= PTE_NX;
    }
    *pt.add(pt_idx) = (addr & !0xFFF) | flags;
}

/// Create a KPTI-isolated 4-level page table (CR3) for a Ring 3 process.
/// Maps ONLY the minimal KPTI trampoline code/data pages (Supervisor-only, U/S = 0).
/// Kernel RAM, kernel stacks, and VT-d/LAPIC MMIO are completely unmapped from user CR3!
pub fn create_user_address_space() -> u64 {
    let pml4 = alloc_frame();

    unsafe {
        let mut va = (&raw const _kpti_text_start as u64) & !0xFFF;
        let text_end = &raw const _kpti_text_end as u64;
        while va < text_end {
            map_kpti_supervisor_page(pml4, va, false, true);
            va += PAGE_SIZE as u64;
        }

        let mut va = (&raw const _kpti_data_start as u64) & !0xFFF;
        let data_end = &raw const _kpti_data_end as u64;
        while va < data_end {
            map_kpti_supervisor_page(pml4, va, true, false);
            va += PAGE_SIZE as u64;
        }
    }

    pml4
}

/// Return how many 4 KiB supervisor trampoline pages are mapped inside each user CR3 (KPTI).
pub fn kpti_trampoline_pages() -> usize {
    let text = ((&raw const _kpti_text_end as usize) - (&raw const _kpti_text_start as usize))
        .div_ceil(PAGE_SIZE);
    let data = ((&raw const _kpti_data_end as usize) - (&raw const _kpti_data_start as usize))
        .div_ceil(PAGE_SIZE);
    text + data
}

/// Tear down a Ring 3 address space upon process exit or fault termination:
/// 1. Walks all user 4-level page tables, zeroes & frees every private user frame.
/// 2. Frees all user page-table frames (PT, PD, PDPT, PML4).
/// 3. Releases shared-memory references; when the last holder exits, unmaps VT-d DMA
///    and zeroes & frees the contiguous shared physical frames.
/// 4. Releases the process's memory quota.
pub fn destroy_user_address_space(proc_idx: usize, pml4_phys: u64) {
    let _g = MM_LOCK.lock();
    let pml4_phys = pml4_phys & 0x000F_FFFF_FFFF_F000;
    unsafe {
        let pml4 = pml4_phys as *const u64;
        for pml4_i in 0..256usize {
            let e1 = *pml4.add(pml4_i);
            if (e1 & PTE_PRESENT) == 0 {
                continue;
            }
            let pdpt_phys = e1 & 0x000F_FFFF_FFFF_F000;
            let pdpt = pdpt_phys as *const u64;
            for pdpt_i in 0..512usize {
                let e2 = *pdpt.add(pdpt_i);
                if (e2 & PTE_PRESENT) == 0 {
                    continue;
                }
                let pd_phys = e2 & 0x000F_FFFF_FFFF_F000;
                let pd = pd_phys as *const u64;
                for pd_i in 0..512usize {
                    let e3 = *pd.add(pd_i);
                    if (e3 & PTE_PRESENT) == 0 || (e3 & PTE_HUGE) != 0 {
                        continue;
                    }
                    let pt_phys = e3 & 0x000F_FFFF_FFFF_F000;
                    let pt = pt_phys as *const u64;
                    for pt_i in 0..512usize {
                        let e4 = *pt.add(pt_i);
                        if (e4 & PTE_PRESENT) == 0 || (e4 & PTE_USER) == 0 {
                            continue;
                        }
                        let pa = e4 & 0x000F_FFFF_FFFF_F000;
                        // Only free private RAM frames (skip MMIO and refcounted SharedRegions)
                        if (*(&raw const FRAME_ALLOC)).contains(pa) && !is_shared_phys(pa) {
                            free_contiguous_unlocked(pa, 1);
                        }
                    }
                    free_contiguous_unlocked(pt_phys, 1);
                }
                free_contiguous_unlocked(pd_phys, 1);
            }
            free_contiguous_unlocked(pdpt_phys, 1);
        }
        free_contiguous_unlocked(pml4_phys, 1);

        // Release refcounted shared regions held by this process
        let mask = 1u8 << (proc_idx as u8);
        let regions = &mut *(&raw mut SHARED_REGIONS);
        for r in regions.iter_mut() {
            if r.active && (r.holders_mask & mask) != 0 {
                r.holders_mask &= !mask;
                if r.holders_mask == 0 {
                    if r.dma_mapped {
                        iommu::unmap_nic_dma_range(r.phys_base, r.num_pages);
                    }
                    free_contiguous_unlocked(r.phys_base, r.num_pages);
                    r.active = false;
                }
            }
        }

        // Reset process memory quota
        let quotas = &mut *(&raw mut QUOTAS);
        let used = quotas.used(proc_idx);
        quotas.release(proc_idx, used);
    }
}

/// Look up a user virtual address in `pml4_phys`, returning `(phys_page, pte_flags)`
/// only if the leaf PTE has `PTE_PRESENT | PTE_USER`.
pub fn lookup_user_pte(pml4_phys: u64, vaddr: u64) -> Option<(u64, u64)> {
    let pml4_phys = pml4_phys & 0x000F_FFFF_FFFF_F000;
    let pml4_idx = ((vaddr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((vaddr >> 30) & 0x1FF) as usize;
    let pd_idx = ((vaddr >> 21) & 0x1FF) as usize;
    let pt_idx = ((vaddr >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4 = pml4_phys as *const u64;
        let e1 = *pml4.add(pml4_idx);
        if (e1 & PTE_PRESENT) == 0 {
            return None;
        }
        let pdpt = (e1 & 0x000F_FFFF_FFFF_F000) as *const u64;
        let e2 = *pdpt.add(pdpt_idx);
        if (e2 & PTE_PRESENT) == 0 {
            return None;
        }
        let pd = (e2 & 0x000F_FFFF_FFFF_F000) as *const u64;
        let e3 = *pd.add(pd_idx);
        if (e3 & PTE_PRESENT) == 0 || (e3 & PTE_HUGE) != 0 {
            return None;
        }
        let pt = (e3 & 0x000F_FFFF_FFFF_F000) as *const u64;
        let e4 = *pt.add(pt_idx);
        if (e4 & (PTE_PRESENT | PTE_USER)) != (PTE_PRESENT | PTE_USER) {
            return None;
        }
        Some((e4 & 0x000F_FFFF_FFFF_F000, e4))
    }
}

pub fn lookup_user_page(pml4_phys: u64, vaddr: u64) -> Option<u64> {
    lookup_user_pte(pml4_phys, vaddr).map(|(pa, _)| pa)
}

/// Safely copy bytes from a Ring 3 process's address space into Ring 0 via
/// page-table translation (works under KPTI without ever touching user VAs).
pub fn copy_from_user_phys(pml4_phys: u64, user_ptr: u64, dst: &mut [u8]) -> bool {
    let mut off = 0usize;
    while off < dst.len() {
        let va = match user_ptr.checked_add(off as u64) {
            Some(v) => v,
            None => return false,
        };
        let (pa_page, _) = match lookup_user_pte(pml4_phys, va) {
            Some(v) => v,
            None => return false,
        };
        let page_off = (va & 0xFFF) as usize;
        let chunk = (PAGE_SIZE - page_off).min(dst.len() - off);
        unsafe {
            ptr::copy_nonoverlapping(
                (pa_page + page_off as u64) as *const u8,
                dst.as_mut_ptr().add(off),
                chunk,
            );
        }
        off += chunk;
    }
    true
}

/// Safely write bytes into writable Ring 3 pages via page-table translation (KPTI-safe).
pub fn copy_to_user_phys(pml4_phys: u64, user_ptr: u64, src: &[u8]) -> bool {
    let mut off = 0usize;
    while off < src.len() {
        let va = match user_ptr.checked_add(off as u64) {
            Some(v) => v,
            None => return false,
        };
        let (pa_page, flags) = match lookup_user_pte(pml4_phys, va) {
            Some(v) => v,
            None => return false,
        };
        if (flags & PTE_WRITABLE) == 0 {
            return false;
        }
        let page_off = (va & 0xFFF) as usize;
        let chunk = (PAGE_SIZE - page_off).min(src.len() - off);
        unsafe {
            ptr::copy_nonoverlapping(
                src.as_ptr().add(off),
                (pa_page + page_off as u64) as *mut u8,
                chunk,
            );
        }
        off += chunk;
    }
    true
}

/// Safely write a `u64` into a writable Ring 3 page via page-table translation (KPTI-safe).
pub fn write_user_u64_phys(pml4_phys: u64, user_ptr: u64, val: u64) -> bool {
    copy_to_user_phys(pml4_phys, user_ptr, &val.to_le_bytes())
}

/// Map a 4 KiB physical page into a user process's CR3, enforcing `kernel_model`
/// spatial boundary and hardware W^X (PTE_NX) invariants.
pub fn map_user_page(
    pml4_phys: u64,
    vaddr: u64,
    paddr: u64,
    writable: bool,
    executable: bool,
) -> Result<(), i64> {
    let validated = validate_user_mapping(vaddr, writable, executable).map_err(|_| -22i64)?;

    let pml4_idx = ((validated.vaddr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((validated.vaddr >> 30) & 0x1FF) as usize;
    let pd_idx = ((validated.vaddr >> 21) & 0x1FF) as usize;
    let pt_idx = ((validated.vaddr >> 12) & 0x1FF) as usize;

    unsafe {
        let pml4 = pml4_phys as *mut u64;
        let pdpt = ensure_table(pml4.add(pml4_idx));
        let pd = ensure_table(pdpt.add(pdpt_idx));
        let pt = ensure_table(pd.add(pd_idx));

        let mut flags = PTE_PRESENT | PTE_USER;
        if validated.writable {
            flags |= PTE_WRITABLE;
        }
        if validated.no_execute {
            flags |= PTE_NX;
        }
        *pt.add(pt_idx) = (paddr & !0xFFF) | flags;
    }
    Ok(())
}

/// Map a 4 KiB uncacheable, non-executable MMIO page into a Ring 3 address space.
pub fn map_user_mmio_page(pml4_phys: u64, vaddr: u64, paddr: u64) -> Result<(), i64> {
    let validated = validate_user_mapping(vaddr, true, false).map_err(|_| -22i64)?;
    let pml4_idx = ((validated.vaddr >> 39) & 0x1FF) as usize;
    let pdpt_idx = ((validated.vaddr >> 30) & 0x1FF) as usize;
    let pd_idx = ((validated.vaddr >> 21) & 0x1FF) as usize;
    let pt_idx = ((validated.vaddr >> 12) & 0x1FF) as usize;
    unsafe {
        let pml4 = pml4_phys as *mut u64;
        let pdpt = ensure_table(pml4.add(pml4_idx));
        let pd = ensure_table(pdpt.add(pdpt_idx));
        let pt = ensure_table(pd.add(pd_idx));
        let flags = PTE_PRESENT | PTE_WRITABLE | PTE_USER | PTE_NX | (1 << 3) | (1 << 4);
        *pt.add(pt_idx) = (paddr & !0xFFF) | flags;
    }
    Ok(())
}

unsafe fn ensure_table(entry: *mut u64) -> *mut u64 {
    let val = *entry;
    if (val & PTE_PRESENT) != 0 {
        debug_assert!((val & PTE_HUGE) == 0, "cannot split huge supervisor page");
        (val & 0x000F_FFFF_FFFF_F000) as *mut u64
    } else {
        let frame = alloc_frame();
        *entry = frame | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        frame as *mut u64
    }
}

#[derive(Copy, Clone)]
struct SharedRegion {
    obj_id: u32,
    phys_base: u64,
    num_pages: usize,
    holders_mask: u8,
    dma_mapped: bool,
    active: bool,
}

const MAX_SHARED_REGIONS: usize = 16;

static mut SHARED_REGIONS: [SharedRegion; MAX_SHARED_REGIONS] = [SharedRegion {
    obj_id: 0,
    phys_base: 0,
    num_pages: 0,
    holders_mask: 0,
    dma_mapped: false,
    active: false,
}; MAX_SHARED_REGIONS];

static mut NEXT_OBJ_ID: u32 = 1;

unsafe fn is_shared_phys(pa: u64) -> bool {
    let regions = &*(&raw const SHARED_REGIONS);
    for r in regions.iter() {
        if r.active {
            let end = r.phys_base + (r.num_pages * PAGE_SIZE) as u64;
            if pa >= r.phys_base && pa < end {
                return true;
            }
        }
    }
    false
}

/// Allocate a quota-checked, refcounted physical shared-memory object.
pub fn create_shared_region(
    owner_idx: usize,
    num_pages: usize,
    dma_mapped: bool,
) -> Result<(u32, u64), i64> {
    if num_pages == 0 || num_pages > 1024 {
        return Err(-1);
    }
    let _g = MM_LOCK.lock();
    unsafe {
        (*(&raw mut QUOTAS))
            .charge(owner_idx, num_pages)
            .map_err(|_| -12i64)?;
        let regions = &mut *(&raw mut SHARED_REGIONS);
        for r in regions.iter_mut() {
            if !r.active {
                let obj_id = NEXT_OBJ_ID;
                NEXT_OBJ_ID += 1;
                let phys_base = alloc_contiguous_unlocked(num_pages);
                *r = SharedRegion {
                    obj_id,
                    phys_base,
                    num_pages,
                    holders_mask: 1u8 << (owner_idx as u8),
                    dma_mapped,
                    active: true,
                };
                return Ok((obj_id, phys_base));
            }
        }
        (*(&raw mut QUOTAS)).release(owner_idx, num_pages);
    }
    Err(-3)
}

/// Map a capability-authorized shared region into `pml4_phys` with NX=1 (non-executable)
/// and record `proc_idx` in `holders_mask` for refcounted teardown.
pub fn map_shared_region(
    proc_idx: usize,
    pml4_phys: u64,
    obj_id: u32,
    vaddr_base: u64,
    writable: bool,
) -> Result<(u64, usize), i64> {
    let (phys_base, num_pages) = {
        let _g = MM_LOCK.lock();
        unsafe {
            let regions = &mut *(&raw mut SHARED_REGIONS);
            let mut found = None;
            for r in regions.iter_mut() {
                if r.active && r.obj_id == obj_id {
                    r.holders_mask |= 1u8 << (proc_idx as u8);
                    found = Some((r.phys_base, r.num_pages));
                    break;
                }
            }
            match found {
                Some(v) => v,
                None => return Err(-5),
            }
        }
    };
    for i in 0..num_pages {
        let va = vaddr_base + (i * PAGE_SIZE) as u64;
        let pa = phys_base + (i * PAGE_SIZE) as u64;
        map_user_page(pml4_phys, va, pa, writable, false)?;
    }
    Ok((phys_base, num_pages))
}
