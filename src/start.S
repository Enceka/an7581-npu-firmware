.section .text.entry,"ax",@progbits
.balign 4
.global _start
.type _start,@function
_start:
    csrci mstatus, 8
    csrw mie, zero
    csrr t0, mhartid
    bnez t0, .Lpark
    .option push
    .option norelax
    la sp, __stack_top
    la t0, .Ltrap
    csrw mtvec, t0
    la t0, __bss_start
    la t1, __bss_end
    .option pop
.Lclear:
    bgeu t0, t1, .Lrun
    sw zero, 0(t0)
    addi t0, t0, 4
    j .Lclear
.Lrun:
    call npu_main
.Lpark:
    j .Lpark
.balign 4
.Ltrap:
    csrr t0, mcause
    csrr t1, mepc
    csrr t2, mtval
.Ltrap_stop:
    j .Ltrap_stop
.size _start, .-_start
