.section .text.entry,"ax",@progbits
.balign 4
.global _start
.type _start,@function
_start:
    fence.i
    fence
    csrci mstatus, 8
    csrr t0, mhartid
    li t1, 8
    bgeu t0, t1, .Lpark
    .option push
    .option norelax
    la sp, __hart0_stack_top
    la t2, __bss_start
    la t3, __bss_end
    .option pop
    slli t1, t0, 14
    add sp, sp, t1
    bnez t0, .Lsecondary_wait
.Lbss_clear:
    bgeu t2, t3, .Lprimary_init
    sw zero, 0(t2)
    addi t2, t2, 4
    j .Lbss_clear
.Lsecondary_wait:
    .option push
    .option norelax
    la t2, npu_secondary_release
    .option pop
.Lsecondary_poll:
    lw t3, 0(t2)
    beqz t3, .Lsecondary_poll
    fence r, rw
    j .Lhart_init
.Lprimary_init:
    .option push
    .option norelax
    la t0, npu_trap_entry
    .option pop
    csrw mtvec, t0
    call npu_stock_boot_init
    .option push
    .option norelax
    la t0, npu_secondary_release
    .option pop
    li t1, 1
    fence rw, w
    sw t1, 0(t0)
.Lhart_init:
    csrr a0, mhartid
    .option push
    .option norelax
    la t0, npu_trap_entry
    .option pop
    csrw mtvec, t0
    call npu_stock_hart_init
    li t0, 0x800
    csrw mie, t0
    csrsi mstatus, 8
    call npu_payload_entry
.Lpark:
    wfi
    j .Lpark
.size _start, .-_start

.section .boot_sync,"aw",@nobits
.balign 4
.global npu_secondary_release
.type npu_secondary_release,@object
npu_secondary_release:
    .zero 4
.size npu_secondary_release, .-npu_secondary_release

.section .text.trap,"ax",@progbits
.balign 4
.global npu_trap_entry
.type npu_trap_entry,@function
npu_trap_entry:
    addi sp, sp, -128
    sw ra, 4(sp)
    sw t0, 20(sp)
    addi t0, sp, 128
    sw t0, 8(sp)
    sw gp, 12(sp)
    sw tp, 16(sp)
    sw t1, 24(sp)
    sw t2, 28(sp)
    sw s0, 32(sp)
    sw s1, 36(sp)
    sw a0, 40(sp)
    sw a1, 44(sp)
    sw a2, 48(sp)
    sw a3, 52(sp)
    sw a4, 56(sp)
    sw a5, 60(sp)
    sw a6, 64(sp)
    sw a7, 68(sp)
    sw s2, 72(sp)
    sw s3, 76(sp)
    sw s4, 80(sp)
    sw s5, 84(sp)
    sw s6, 88(sp)
    sw s7, 92(sp)
    sw s8, 96(sp)
    sw s9, 100(sp)
    sw s10, 104(sp)
    sw s11, 108(sp)
    sw t3, 112(sp)
    sw t4, 116(sp)
    sw t5, 120(sp)
    sw t6, 124(sp)
    csrr a0, mcause
    csrr a1, mepc
    csrr a2, mtval
    mv a3, sp
    call npu_trap_dispatch
    beqz a0, .Ltrap_halt
    csrw mepc, a0
    lw ra, 4(sp)
    lw gp, 12(sp)
    lw tp, 16(sp)
    lw t0, 20(sp)
    lw t1, 24(sp)
    lw t2, 28(sp)
    lw s0, 32(sp)
    lw s1, 36(sp)
    lw a0, 40(sp)
    lw a1, 44(sp)
    lw a2, 48(sp)
    lw a3, 52(sp)
    lw a4, 56(sp)
    lw a5, 60(sp)
    lw a6, 64(sp)
    lw a7, 68(sp)
    lw s2, 72(sp)
    lw s3, 76(sp)
    lw s4, 80(sp)
    lw s5, 84(sp)
    lw s6, 88(sp)
    lw s7, 92(sp)
    lw s8, 96(sp)
    lw s9, 100(sp)
    lw s10, 104(sp)
    lw s11, 108(sp)
    lw t3, 112(sp)
    lw t4, 116(sp)
    lw t5, 120(sp)
    lw t6, 124(sp)
    lw sp, 8(sp)
    mret
.Ltrap_halt:
    csrci mstatus, 8
.Ltrap_halt_loop:
    wfi
    j .Ltrap_halt_loop
.size npu_trap_entry, .-npu_trap_entry
