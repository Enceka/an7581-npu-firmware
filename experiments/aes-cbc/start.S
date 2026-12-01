#ifndef NPU_STANDALONE_ENTRY
#define NPU_STANDALONE_ENTRY npu_aes_cbc_serve
#endif

.section .text.entry,"ax",@progbits
.balign 4
.global _start
_start:
	fence.i
	csrci mstatus, 8
	csrw mie, zero
	csrr t0, mhartid
	bnez t0, .Lpark
	li s0, 0x3e900000
	la t0, .Lfault
	csrw mtvec, t0
	sw zero, 0(s0)
	sw zero, 16(s0)
	sw zero, 20(s0)
	li sp, 0x3e908000
	mv a0, s0
	call NPU_STANDALONE_ENTRY
.Lpark:
	wfi
	j .Lpark
.balign 4
.Lfault:
	li t2, 0x3e900000
	csrr t0, mcause
	sw t0, 16(t2)
	csrr t0, mepc
	sw t0, 20(t2)
	fence rw,rw
	sw zero, 0(t2)
	j .Lpark
