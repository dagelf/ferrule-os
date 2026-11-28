use core::ptr;
use kernel_model::validate_user_mapping;
use shared::PAGE_SIZE;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_NX: u64 = 1 << 63;

const PHYS_ALLOC_START: u64 = 0x0080_0000; // 8 MiB
const PHYS_ALLOC_END: u64 = 0x07F0_0000;   // 127 MiB

static mut NEXT_FREE_PHYS: u64 = PHYS_ALLOC_START;

pub fn alloc_contiguous_frames(num_pages: usize) -> u64 {
    unsafe {
        let size = (num_pages * PAGE_SIZE) as u64;
        let base = NEXT_FREE_PHYS;
        assert!(base + size <= PHYS_ALLOC_END, "out of physical memory");
        NEXT_FREE_PHYS = base + size;
        ptr::write_bytes(base as *mut u8, 0, num_pages * PAGE_SIZE);
        base
    }
}

pub fn alloc_frame() -> u64 {
    alloc_contiguous_frames(1)
}

/// Create a fresh, isolated 4-level page table (CR3) for a Ring 3 process.
/// Maps physical RAM 0..128 MiB and Supervisor MMIO (VT-d + LAPIC) as Supervisor-only (U/S = 0).
pub fn create_user_address_space() -> u64 {
    let pml4 = alloc_frame();
    let pdpt = alloc_frame();
    let pd0 = alloc_frame();
    let pd3 = alloc_frame();

    unsafe {
        let pml4_e = pml4 as *mut u64;
        let pdpt_e = pdpt as *mut u64;
        let pd0_e = pd0 as *mut u64;
        let pd3_e = pd3 as *mut u64;

        *pml4_e.add(0) = pdpt | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        *pdpt_e.add(0) = pd0 | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
        // PDPT[3] is Supervisor-only (U/S = 0) for VT-d (0xFED9_0000) & LAPIC (0xFEE0_0000)
        *pdpt_e.add(3) = pd3 | PTE_PRESENT | PTE_WRITABLE;
        *pd3_e.add(502) = 0xFEC0_0000 | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | (1 << 3) | (1 << 4);
        *pd3_e.add(503) = 0xFEE0_0000 | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | (1 << 3) | (1 << 4);

        for i in 0..64u64 {
            *pd0_e.add(i as usize) = (i * 0x20_0000) | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE;
        }
    }

    pml4
}

pub fn lookup_user_page(pml4_phys: u64, vaddr: u64) -> Option<u64> {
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
        if (e4 & PTE_PRESENT) == 0 {
            return None;
        }
        Some(e4 & 0x000F_FFFF_FFFF_F000)
    }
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
    active: bool,
}

const MAX_SHARED_REGIONS: usize = 16;

static mut SHARED_REGIONS: [SharedRegion; MAX_SHARED_REGIONS] = [SharedRegion {
    obj_id: 0,
    phys_base: 0,
    num_pages: 0,
    active: false,
}; MAX_SHARED_REGIONS];

static mut NEXT_OBJ_ID: u32 = 1;

/// Allocate a new physical shared-memory object (internal obj_id is never guessed by Ring 3;
/// access is exclusively through unforgeable CNode capabilities).
pub fn create_shared_region(num_pages: usize) -> Result<(u32, u64), i64> {
    if num_pages == 0 || num_pages > 1024 {
        return Err(-1);
    }
    unsafe {
        let regions = &mut *(&raw mut SHARED_REGIONS);
        for r in regions.iter_mut() {
            if !r.active {
                let obj_id = NEXT_OBJ_ID;
                NEXT_OBJ_ID += 1;
                let phys_base = alloc_contiguous_frames(num_pages);
                *r = SharedRegion {
                    obj_id,
                    phys_base,
                    num_pages,
                    active: true,
                };
                return Ok((obj_id, phys_base));
            }
        }
    }
    Err(-3)
}

/// Map a capability-authorized shared region into `pml4_phys` with NX=1 (non-executable)
/// and `writable` matching the caller's capability rights.
pub fn map_shared_region(
    pml4_phys: u64,
    obj_id: u32,
    vaddr_base: u64,
    writable: bool,
) -> Result<(u64, usize), i64> {
    unsafe {
        let regions = &*(&raw const SHARED_REGIONS);
        for r in regions.iter() {
            if r.active && r.obj_id == obj_id {
                for i in 0..r.num_pages {
                    let va = vaddr_base + (i * PAGE_SIZE) as u64;
                    let pa = r.phys_base + (i * PAGE_SIZE) as u64;
                    map_user_page(pml4_phys, va, pa, writable, false)?;
                }
                return Ok((r.phys_base, r.num_pages));
            }
        }
    }
    Err(-5)
}
