OUTPUT_ARCH(riscv)
ENTRY(_start)

SECTIONS {
    .text 0x84000000 : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) *(.srodata*) }
    .writable 0x3e902000 (NOLOAD) : { *(.data*) *(.sdata*) *(.bss*) *(.sbss*) *(COMMON) }
    ASSERT(SIZEOF(.writable) == 0, "standalone service must not require writable static storage")
}
