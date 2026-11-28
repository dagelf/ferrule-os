#![no_std]
#![forbid(unsafe_code)]

//! Pure, `unsafe`-free Ring 0 security state machine.
//!
//! Used directly by the Ring 0 microkernel (`kernel/`) AND verified on the host
//! via exhaustive tests, randomized invariant fuzzing, and Kani proof harnesses.

pub const RIGHT_READ: u32 = 1 << 0;
pub const RIGHT_WRITE: u32 = 1 << 1;
pub const RIGHT_EXEC: u32 = 1 << 2;
pub const RIGHT_GRANT: u32 = 1 << 3;
pub const RIGHT_DMA: u32 = 1 << 4;
pub const RIGHT_IO_PORT: u32 = 1 << 5;
pub const RIGHT_CONSOLE: u32 = 1 << 6;
pub const RIGHTS_ALL_MASK: u32 = (1 << 7) - 1;

pub const USER_VA_MIN: u64 = 0x0000_0000_1000_0000;
pub const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_F000;

/// Physical RAM below 8 MiB is reserved for Ring 0 kernel & boot tables.
/// Hardware IOMMU DMA mappings are strictly forbidden from aliasing this region.
pub const KERNEL_PHYS_END: u64 = 0x0080_0000;
pub const DMA_PHYS_MAX: u64 = 0x0800_0000;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ObjKind {
    Empty = 0,
    Shmem = 1,
    Console = 2,
    IoPort = 3,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CapError {
    InvalidProc,
    InvalidSlot,
    EmptySlot,
    WrongKind,
    InsufficientRights,
    EscalationDenied,
    TableFull,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MapError {
    UnalignedAddress,
    KernelBoundaryViolation,
    WxViolation,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ValidatedPage {
    pub vaddr: u64,
    pub writable: bool,
    pub no_execute: bool,
}

/// Hardware W^X and spatial boundary validator.
///
/// Guarantees:
/// 1. User virtual addresses never overlap Ring 0 (< USER_VA_MIN) or non-canonical space.
/// 2. No page is ever both writable and executable (W^X).
#[inline]
pub const fn validate_user_mapping(
    vaddr: u64,
    writable: bool,
    executable: bool,
) -> Result<ValidatedPage, MapError> {
    if (vaddr & 0xFFF) != 0 {
        return Err(MapError::UnalignedAddress);
    }
    if vaddr < USER_VA_MIN || vaddr >= USER_VA_MAX {
        return Err(MapError::KernelBoundaryViolation);
    }
    if writable && executable {
        return Err(MapError::WxViolation);
    }
    Ok(ValidatedPage {
        vaddr,
        writable,
        no_execute: !executable,
    })
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DmaError {
    UnalignedAddress,
    KernelMemoryForbidden,
    OutOfRamBounds,
}

/// Verified IOMMU DMA mapping validator.
///
/// Guarantees no PCI device DMA domain can ever map Ring 0 physical memory
/// (`< KERNEL_PHYS_END`), preventing compromised Ring 3 drivers from DMA-overwriting
/// or DMA-reading the microkernel.
#[inline]
pub const fn validate_dma_mapping(phys_addr: u64, num_pages: usize) -> Result<u64, DmaError> {
    if (phys_addr & 0xFFF) != 0 {
        return Err(DmaError::UnalignedAddress);
    }
    if num_pages == 0 {
        return Err(DmaError::OutOfRamBounds);
    }
    let size = (num_pages as u64).saturating_mul(4096);
    let end = phys_addr.saturating_add(size);
    if phys_addr < KERNEL_PHYS_END {
        return Err(DmaError::KernelMemoryForbidden);
    }
    if end > DMA_PHYS_MAX || end <= phys_addr {
        return Err(DmaError::OutOfRamBounds);
    }
    Ok(phys_addr)
}

/// Monotonic right attenuation: requested rights MUST be a subset of held rights.
#[inline]
pub const fn attenuate_rights(held: u32, requested: u32) -> Result<u32, CapError> {
    let clean_req = requested & RIGHTS_ALL_MASK;
    if (clean_req & !held) != 0 || (requested & !RIGHTS_ALL_MASK) != 0 {
        return Err(CapError::EscalationDenied);
    }
    Ok(clean_req)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CapEntry {
    pub kind: ObjKind,
    pub obj_id: u32,
    pub rights: u32,
}

impl CapEntry {
    pub const fn empty() -> Self {
        Self {
            kind: ObjKind::Empty,
            obj_id: 0,
            rights: 0,
        }
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        matches!(self.kind, ObjKind::Empty)
    }
}

/// Per-process unforgeable capability table (CNode).
/// All operations are strictly O(SLOTS) = O(1) bounded with zero heap allocation.
pub struct CNodeTable<const MAX_PROCS: usize, const SLOTS: usize> {
    nodes: [[CapEntry; SLOTS]; MAX_PROCS],
}

impl<const MAX_PROCS: usize, const SLOTS: usize> CNodeTable<MAX_PROCS, SLOTS> {
    pub const fn new() -> Self {
        Self {
            nodes: [[CapEntry::empty(); SLOTS]; MAX_PROCS],
        }
    }

    /// Ring 0 minting of a new capability into `proc_idx`'s CNode.
    pub fn mint(
        &mut self,
        proc_idx: usize,
        kind: ObjKind,
        obj_id: u32,
        rights: u32,
    ) -> Result<usize, CapError> {
        if proc_idx >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        let clean = rights & RIGHTS_ALL_MASK;
        let table = &mut self.nodes[proc_idx];
        let mut i = 0;
        while i < SLOTS {
            if table[i].is_empty() {
                table[i] = CapEntry {
                    kind,
                    obj_id,
                    rights: clean,
                };
                return Ok(i);
            }
            i += 1;
        }
        Err(CapError::TableFull)
    }

    /// Delegate a capability from `src_proc[src_slot]` to `dst_proc` with
    /// strictly attenuated rights (never escalated).
    pub fn grant(
        &mut self,
        src_proc: usize,
        src_slot: usize,
        dst_proc: usize,
        requested_rights: u32,
    ) -> Result<usize, CapError> {
        if src_proc >= MAX_PROCS || dst_proc >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        if src_slot >= SLOTS {
            return Err(CapError::InvalidSlot);
        }
        let src = self.nodes[src_proc][src_slot];
        if src.is_empty() {
            return Err(CapError::EmptySlot);
        }
        if (src.rights & RIGHT_GRANT) == 0 {
            return Err(CapError::InsufficientRights);
        }
        let new_rights = attenuate_rights(src.rights, requested_rights)?;
        self.mint(dst_proc, src.kind, src.obj_id, new_rights)
    }

    /// Verify that `proc_idx[slot]` holds a capability of `expected_kind` with at least `req_rights`.
    pub fn lookup(
        &self,
        proc_idx: usize,
        slot: usize,
        expected_kind: ObjKind,
        req_rights: u32,
    ) -> Result<CapEntry, CapError> {
        if proc_idx >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        if slot >= SLOTS {
            return Err(CapError::InvalidSlot);
        }
        let entry = self.nodes[proc_idx][slot];
        if entry.is_empty() {
            return Err(CapError::EmptySlot);
        }
        if entry.kind != expected_kind {
            return Err(CapError::WrongKind);
        }
        if (entry.rights & req_rights) != req_rights {
            return Err(CapError::InsufficientRights);
        }
        Ok(entry)
    }

    /// Revoke a capability slot in `proc_idx`.
    pub fn revoke(&mut self, proc_idx: usize, slot: usize) -> Result<(), CapError> {
        if proc_idx >= MAX_PROCS {
            return Err(CapError::InvalidProc);
        }
        if slot >= SLOTS {
            return Err(CapError::InvalidSlot);
        }
        if self.nodes[proc_idx][slot].is_empty() {
            return Err(CapError::EmptySlot);
        }
        self.nodes[proc_idx][slot] = CapEntry::empty();
        Ok(())
    }

    /// Find the first slot in `proc_idx` matching `kind` (allows a receiver to discover
    /// a newly granted capability without knowing any global object ID).
    pub fn find_first(&self, proc_idx: usize, kind: ObjKind) -> Option<usize> {
        if proc_idx >= MAX_PROCS {
            return None;
        }
        let table = &self.nodes[proc_idx];
        let mut i = 0;
        while i < SLOTS {
            if table[i].kind == kind {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    /// Clear all capabilities of a terminated process.
    pub fn clear_proc(&mut self, proc_idx: usize) {
        if proc_idx < MAX_PROCS {
            let mut i = 0;
            while i < SLOTS {
                self.nodes[proc_idx][i] = CapEntry::empty();
                i += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exhaustive_monotonic_attenuation() {
        for held in 0..=RIGHTS_ALL_MASK {
            for req in 0..=(RIGHTS_ALL_MASK + 16) {
                let res = attenuate_rights(held, req);
                let is_subset = (req & !held) == 0 && (req & !RIGHTS_ALL_MASK) == 0;
                if is_subset {
                    assert_eq!(res, Ok(req));
                } else {
                    assert_eq!(res, Err(CapError::EscalationDenied));
                }
            }
        }
    }

    #[test]
    fn grant_enforces_no_escalation_and_isolation() {
        let mut cnodes: CNodeTable<4, 16> = CNodeTable::new();
        let nic_slot = cnodes
            .mint(0, ObjKind::Shmem, 1, RIGHT_READ | RIGHT_WRITE | RIGHT_GRANT | RIGHT_DMA)
            .unwrap();

        // Grant attenuated RW (without GRANT or DMA) to conntrack (proc 1)
        let ct_slot = cnodes
            .grant(0, nic_slot, 1, RIGHT_READ | RIGHT_WRITE)
            .unwrap();
        assert_eq!(
            cnodes.lookup(1, ct_slot, ObjKind::Shmem, RIGHT_READ | RIGHT_WRITE).unwrap().obj_id,
            1
        );

        // Conntrack cannot re-grant (lacks RIGHT_GRANT)
        assert_eq!(
            cnodes.grant(1, ct_slot, 2, RIGHT_READ),
            Err(CapError::InsufficientRights)
        );

        // Conntrack cannot claim DMA right
        assert_eq!(
            cnodes.lookup(1, ct_slot, ObjKind::Shmem, RIGHT_DMA),
            Err(CapError::InsufficientRights)
        );

        // Fault probe (proc 3) has no access to slot 0
        assert_eq!(
            cnodes.lookup(3, 0, ObjKind::Shmem, RIGHT_READ),
            Err(CapError::EmptySlot)
        );

        // Grant READ-only + GRANT to proc 3; proc 3 tries to escalate to WRITE -> DENIED
        let probe_slot = cnodes
            .grant(0, nic_slot, 3, RIGHT_READ | RIGHT_GRANT)
            .unwrap();
        assert_eq!(
            cnodes.grant(3, probe_slot, 2, RIGHT_READ | RIGHT_WRITE),
            Err(CapError::EscalationDenied)
        );

        // Revocation permanently removes access
        cnodes.revoke(3, probe_slot).unwrap();
        assert_eq!(
            cnodes.lookup(3, probe_slot, ObjKind::Shmem, RIGHT_READ),
            Err(CapError::EmptySlot)
        );
    }

    #[test]
    fn wx_and_spatial_isolation_invariants() {
        // Kernel memory (< 0x1000_0000) is always rejected
        assert_eq!(
            validate_user_mapping(0x0010_0000, false, true),
            Err(MapError::KernelBoundaryViolation)
        );
        assert_eq!(
            validate_user_mapping(0x0000_0000, true, false),
            Err(MapError::KernelBoundaryViolation)
        );
        // Unaligned rejected
        assert_eq!(
            validate_user_mapping(0x4000_0123, true, false),
            Err(MapError::UnalignedAddress)
        );
        // W+X rejected
        assert_eq!(
            validate_user_mapping(0x1000_0000, true, true),
            Err(MapError::WxViolation)
        );
        // R-X code page allowed with NX=false
        let code = validate_user_mapping(0x1000_0000, false, true).unwrap();
        assert!(!code.writable && !code.no_execute);
        // RW- data page allowed with NX=true
        let data = validate_user_mapping(0x4000_0000, true, false).unwrap();
        assert!(data.writable && data.no_execute);
    }

    #[test]
    fn dma_domain_forbids_ring0_memory() {
        assert_eq!(
            validate_dma_mapping(0x0010_0000, 1),
            Err(DmaError::KernelMemoryForbidden)
        );
        assert_eq!(
            validate_dma_mapping(0x007F_F000, 4),
            Err(DmaError::KernelMemoryForbidden)
        );
        assert_eq!(
            validate_dma_mapping(0x0080_0123, 1),
            Err(DmaError::UnalignedAddress)
        );
        assert_eq!(
            validate_dma_mapping(0x0086_0000, 34),
            Ok(0x0086_0000)
        );
    }

    #[test]
    fn fuzz_50000_capability_operations_invariants() {
        let mut cnodes: CNodeTable<8, 16> = CNodeTable::new();
        // Track maximum rights ever minted for each obj_id
        let mut max_minted_rights = [0u32; 8];
        let mut seed: u64 = 0xDEAD_BEEF_CAFE_BABEu64;
        let next = |s: &mut u64| -> u64 {
            *s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *s >> 32
        };

        for _ in 0..50_000 {
            let op = next(&mut seed) % 4;
            match op {
                0 => {
                    let p = (next(&mut seed) % 8) as usize;
                    let obj = (next(&mut seed) % 8) as u32;
                    let rights = (next(&mut seed) as u32) & RIGHTS_ALL_MASK;
                    if cnodes.mint(p, ObjKind::Shmem, obj, rights).is_ok() {
                        max_minted_rights[obj as usize] |= rights;
                    }
                }
                1 => {
                    let sp = (next(&mut seed) % 8) as usize;
                    let ss = (next(&mut seed) % 16) as usize;
                    let dp = (next(&mut seed) % 8) as usize;
                    let req = (next(&mut seed) as u32) & (RIGHTS_ALL_MASK | 0x100);
                    if let Ok(dst_slot) = cnodes.grant(sp, ss, dp, req) {
                        // Invariant: granted capability rights are ALWAYS <= max minted rights
                        let entry = cnodes.lookup(dp, dst_slot, ObjKind::Shmem, 0).unwrap();
                        assert_eq!(entry.rights & !max_minted_rights[entry.obj_id as usize], 0);
                    }
                }
                2 => {
                    let p = (next(&mut seed) % 8) as usize;
                    let s = (next(&mut seed) % 16) as usize;
                    let _ = cnodes.revoke(p, s);
                }
                _ => {
                    let p = (next(&mut seed) % 8) as usize;
                    let s = (next(&mut seed) % 16) as usize;
                    let req = (next(&mut seed) as u32) & RIGHTS_ALL_MASK;
                    if let Ok(e) = cnodes.lookup(p, s, ObjKind::Shmem, req) {
                        assert_eq!(e.rights & req, req);
                    }
                }
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    fn prove_attenuation_never_escalates() {
        let held: u32 = kani::any();
        let req: u32 = kani::any();
        if let Ok(res) = attenuate_rights(held, req) {
            assert!((res & !held) == 0);
            assert!((res & !RIGHTS_ALL_MASK) == 0);
        }
    }

    #[kani::proof]
    fn prove_wx_and_kernel_isolation() {
        let va: u64 = kani::any();
        let w: bool = kani::any();
        let x: bool = kani::any();
        if let Ok(p) = validate_user_mapping(va, w, x) {
            assert!(p.vaddr >= USER_VA_MIN && p.vaddr < USER_VA_MAX);
            assert!(!(p.writable && !p.no_execute));
        }
    }

    #[kani::proof]
    fn prove_dma_never_aliases_ring0() {
        let pa: u64 = kani::any();
        let pages: usize = kani::any();
        if let Ok(base) = validate_dma_mapping(pa, pages) {
            assert!(base >= KERNEL_PHYS_END);
            assert!((base & 0xFFF) == 0);
        }
    }
}
