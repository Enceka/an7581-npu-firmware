OUTPUT_ARCH(riscv)
ENTRY(_start)

/* Code and AES tables in the cached DRAM code window; stacks follow at 0x84020000. */
SECTIONS {
    .text 0x84000000 : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) *(.srodata*) }
    ASSERT(ADDR(.text) + SIZEOF(.text) <= 0x84020000, "image overlaps the hart stacks")
    .writable (NOLOAD) : { *(.data*) *(.sdata*) *(.bss*) *(.sbss*) *(COMMON) }
    ASSERT(SIZEOF(.writable) == 0, "unexpected writable data")
}
