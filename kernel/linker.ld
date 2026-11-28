ENTRY(_start)

SECTIONS {
    . = 0x00100000;

    _kernel_start = .;

    .multiboot ALIGN(4) : {
        KEEP(*(.multiboot))
    }

    /* KPTI trampoline code: ONLY supervisor executable pages mapped in user CR3 */
    . = ALIGN(4096);
    _kpti_text_start = .;
    .text.kpti ALIGN(4096) : {
        KEEP(*(.text.kpti))
    }
    . = ALIGN(4096);
    _kpti_text_end = .;

    .text ALIGN(4096) : {
        *(.text.boot)
        *(.text .text.*)
    }

    .rodata ALIGN(4096) : {
        *(.rodata .rodata.*)
    }

    /* KPTI trampoline data (GDT, IDT, TSS, trap stack, CR3 slots): ONLY supervisor RW pages in user CR3 */
    . = ALIGN(4096);
    _kpti_data_start = .;
    .data.kpti ALIGN(4096) : {
        KEEP(*(.data.kpti))
    }
    . = ALIGN(4096);
    _kpti_data_end = .;

    .data ALIGN(4096) : {
        *(.data .data.*)
    }

    .bss ALIGN(4096) : {
        _bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        _bss_end = .;
    }

    . = ALIGN(4096);
    _kernel_end = .;

    /DISCARD/ : {
        *(.eh_frame)
        *(.note.*)
        *(.comment)
    }
}
