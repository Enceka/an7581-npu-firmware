OUTPUT_ARCH(riscv)
ENTRY(_start)
MEMORY
{
    CODE (rx) : ORIGIN = 0x84000000, LENGTH = 0x18000
    DATA (rw) : ORIGIN = 0x3e900000, LENGTH = 0x8000
    STACK (rw) : ORIGIN = 0x84018000, LENGTH = 0x20000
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
        __hart0_stack_top = . - 7 * 0x4000;
    } > STACK
    ASSERT(SIZEOF(.data) == 0, "Lab loader has no initialized-data copy implementation")
    ASSERT(SIZEOF(.text) <= LENGTH(CODE), "Lab CODE overflow")
    ASSERT(__bss_end <= ORIGIN(DATA) + LENGTH(DATA), "Lab DATA overflow")
    ASSERT(__bss_end <= 0x3e9037c8, "Lab BSS overlaps the Connac2 host flag word")
    ASSERT(__hart0_stack_top == 0x8401c000, "Unexpected hart0 stack top")
    ASSERT(__stack_top <= ORIGIN(STACK) + LENGTH(STACK), "Lab STACK overflow")
}
