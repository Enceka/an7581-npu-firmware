OUTPUT_ARCH(riscv)
ENTRY(_start)
MEMORY
{
    CODE (rx) : ORIGIN = 0x84000000, LENGTH = 0x1c000
    DATA (rw) : ORIGIN = 0x3e900000, LENGTH = 0x8000
    STACK (rw) : ORIGIN = 0x84018000, LENGTH = 16K
}
SECTIONS
{
    .text : { KEEP(*(.text.entry)) *(.text*) *(.rodata*) } > CODE
    .data : { *(.data*) *(.sdata*) } > DATA
    .bss (NOLOAD) :
    {
        . = ALIGN(4);
        __bss_start = .;
        *(.bss*) *(.sbss*) *(COMMON)
        . = ALIGN(4);
        __bss_end = .;
    } > DATA
    .stack ORIGIN(STACK) (NOLOAD) :
    {
        . = ALIGN(16);
        __stack_bottom = .;
        . += LENGTH(STACK);
        __stack_top = .;
    } > STACK
    ASSERT(SIZEOF(.data) == 0, "Lab loader has no initialized-data copy implementation")
    ASSERT(SIZEOF(.text) <= LENGTH(CODE), "Lab CODE overflow")
    ASSERT(__bss_end <= ORIGIN(DATA) + LENGTH(DATA), "Lab DATA overflow")
    ASSERT(__stack_top <= ORIGIN(STACK) + LENGTH(STACK), "Lab STACK overflow")
}
