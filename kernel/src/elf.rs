use core::ptr;
use shared::PAGE_SIZE;

use crate::mm;

#[repr(C)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;

/// Load a static ELF64 binary into an isolated Ring 3 CR3, enforcing hardware W^X.
pub fn load_elf(pml4_phys: u64, elf_bytes: &[u8]) -> u64 {
    assert!(elf_bytes.len() >= core::mem::size_of::<Elf64Ehdr>());
    let ehdr = unsafe { &*(elf_bytes.as_ptr() as *const Elf64Ehdr) };
    assert_eq!(&ehdr.e_ident[0..4], b"\x7fELF", "invalid ELF magic");
    assert_eq!(ehdr.e_ident[4], 2, "expected ELF64");

    for i in 0..ehdr.e_phnum as usize {
        let ph_off = ehdr.e_phoff as usize + i * ehdr.e_phentsize as usize;
        let phdr = unsafe { &*(elf_bytes.as_ptr().add(ph_off) as *const Elf64Phdr) };
        if phdr.p_type != PT_LOAD || phdr.p_memsz == 0 {
            continue;
        }

        let writable = (phdr.p_flags & PF_W) != 0;
        let executable = (phdr.p_flags & PF_X) != 0;
        let seg_start = phdr.p_vaddr & !0xFFF;
        let seg_end = (phdr.p_vaddr + phdr.p_memsz + 0xFFF) & !0xFFF;

        let mut va = seg_start;
        while va < seg_end {
            let frame = match mm::lookup_user_page(pml4_phys, va) {
                Some(existing) => {
                    if writable {
                        mm::map_private_user_page(pml4_phys, va, existing, true, false)
                            .expect("W^X violation in ELF");
                    }
                    existing
                }
                None => {
                    let f = mm::alloc_frame();
                    mm::map_private_user_page(pml4_phys, va, f, writable, executable)
                        .expect("W^X or boundary violation in ELF");
                    f
                }
            };

            let page_start = va;
            let page_end = va + PAGE_SIZE as u64;
            let file_start = phdr.p_vaddr;
            let file_end = phdr.p_vaddr + phdr.p_filesz;

            let copy_start = page_start.max(file_start);
            let copy_end = page_end.min(file_end);
            if copy_start < copy_end {
                let dst_off = (copy_start - page_start) as usize;
                let src_off = (phdr.p_offset + (copy_start - file_start)) as usize;
                let len = (copy_end - copy_start) as usize;
                unsafe {
                    ptr::copy_nonoverlapping(
                        elf_bytes.as_ptr().add(src_off),
                        (frame as *mut u8).add(dst_off),
                        len,
                    );
                }
            }

            va += PAGE_SIZE as u64;
        }
    }

    ehdr.e_entry
}
