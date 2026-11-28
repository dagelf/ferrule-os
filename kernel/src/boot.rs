use core::arch::global_asm;

global_asm!(
    r#"
.section .multiboot, "a"
.align 4
    .long 0x1BADB002              /* Multiboot1 magic */
    .long 0x00000000              /* Flags */
    .long -(0x1BADB002 + 0)       /* Checksum */

.section .text.boot, "ax"
.code32
.global _start
_start:
    cli
    mov esp, offset boot_stack + 32768

    /* Zero boot page tables (4 * 4096 bytes) */
    mov edi, offset boot_pml4
    xor eax, eax
    mov ecx, (4 * 4096) / 4
    rep stosd

    /* PML4[0] -> PDPT (present | writable) */
    mov eax, offset boot_pdpt
    or eax, 0x03
    mov [boot_pml4], eax

    /* PDPT[0] -> PD (present | writable) */
    mov eax, offset boot_pd
    or eax, 0x03
    mov [boot_pdpt], eax

    /* PDPT[3] -> PD3 for Supervisor MMIO (VT-d 0xFED90000 + LAPIC 0xFEE00000) */
    mov eax, offset boot_pd3
    or eax, 0x03
    mov [boot_pdpt + 3 * 8], eax
    mov dword ptr [boot_pd3 + 502 * 8], 0xFEC0009B   /* 0xFEC00000..0xFEE00000 (VT-d) */
    mov dword ptr [boot_pd3 + 502 * 8 + 4], 0
    mov dword ptr [boot_pd3 + 503 * 8], 0xFEE0009B   /* 0xFEE00000..0xFF000000 (LAPIC) */
    mov dword ptr [boot_pd3 + 503 * 8 + 4], 0

    /* Identity map first 1 GiB using 512 x 2 MiB pages (present | writable | huge) */
    mov edi, offset boot_pd
    mov eax, 0x83
    mov ecx, 512
1:
    mov [edi], eax
    mov dword ptr [edi + 4], 0
    add eax, 0x200000
    add edi, 8
    loop 1b

    /* Load CR3 with PML4 */
    mov eax, offset boot_pml4
    mov cr3, eax

    /* Enable PAE (CR4.PAE = bit 5) */
    mov eax, cr4
    or eax, (1 << 5)
    mov cr4, eax

    /* Enable Long Mode (EFER.LME = bit 8) and No-Execute (EFER.NXE = bit 11) */
    mov ecx, 0xC0000080
    rdmsr
    or eax, (1 << 8) | (1 << 11)
    wrmsr

    /* Enable Paging (CR0.PG = bit 31) and Write Protect (CR0.WP = bit 16) */
    mov eax, cr0
    or eax, (1 << 31) | (1 << 16)
    mov cr0, eax

    /* Load temporary 64-bit GDT and far jump to 64-bit mode */
    lgdt [boot_gdt_ptr]
    ljmp 0x08, offset long_mode_start

.code64
long_mode_start:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov fs, ax
    mov gs, ax

    mov rsp, offset boot_stack + 32768

    /* Enable SSE/FXSR so Ring 3 Rust code can use XMM registers */
    mov rax, cr0
    and rax, ~(1 << 2)            /* clear EM */
    or rax, (1 << 1)              /* set MP */
    mov cr0, rax

    mov rax, cr4
    or rax, (1 << 9) | (1 << 10)  /* set OSFXSR | OSXMMEXCPT */
    mov cr4, rax

    /* Clear kernel BSS above boot tables if needed, then jump to Rust */
    call kmain

2:
    hlt
    jmp 2b

.section .rodata
.align 8
boot_gdt:
    .quad 0x0000000000000000      /* 0x00: null */
    .quad 0x00AF9A000000FFFF      /* 0x08: 64-bit kernel code */
    .quad 0x00CF92000000FFFF      /* 0x10: kernel data */
boot_gdt_end:

boot_gdt_ptr:
    .word boot_gdt_end - boot_gdt - 1
    .quad boot_gdt
"#
);

#[repr(C, align(4096))]
struct PageTable([u8; 4096]);

#[repr(C, align(16))]
struct BootStack([u8; 32768]);

#[no_mangle]
static mut boot_pml4: PageTable = PageTable([0; 4096]);
#[no_mangle]
static mut boot_pdpt: PageTable = PageTable([0; 4096]);
#[no_mangle]
static mut boot_pd: PageTable = PageTable([0; 4096]);
#[no_mangle]
static mut boot_pd3: PageTable = PageTable([0; 4096]);
#[no_mangle]
static mut boot_stack: BootStack = BootStack([0; 32768]);

pub fn boot_pml4_phys() -> u64 {
    &raw const boot_pml4 as u64
}
