/*
 * NPU core timing probe. Each test runs 256 iterations of a 16-instruction
 * body and records mcycle deltas. Hart 0 runs every test alone while the other
 * harts wait; then all eight harts run the SRAM and DRAM load tests together.
 *
 * SRAM 0x3e900000: +0 magic 0x50455246, +4 phase, +8 tests done,
 * +0x100 hart-0 cycles per test, +0x200 + 4*hart concurrent SRAM loads,
 * +0x240 + 4*hart concurrent DRAM loads, +0x280 + 4*hart concurrent ALU,
 * +0x1000.. load targets (pointer chain at +0x1000).
 */
#define SRAM 0x3e900000
#define ITER 256

.macro rep16 insn:vararg
	.rept 16
	\insn
	.endr
.endm

.macro timed index, setup, body:vararg
	\setup
	li t5, ITER
	csrr t6, mcycle
1:	\body
	addi t5, t5, -1
	bnez t5, 1b
	csrr t4, mcycle
	sub t4, t4, t6
	sw t4, 0x100 + 4 * \index(s0)
.endm

.macro nothing
.endm
.macro sram_base
	li a2, SRAM + 0x1000
.endm
.macro dram_base
	li a2, 0x84000000
.endm
.macro chain_base
	li a0, SRAM + 0x1000
.endm

.macro loads
	lw a3, 0(a2); lw a4, 4(a2); lw a5, 8(a2); lw a6, 12(a2)
	lw a3, 16(a2); lw a4, 20(a2); lw a5, 24(a2); lw a6, 28(a2)
	lw a3, 32(a2); lw a4, 36(a2); lw a5, 40(a2); lw a6, 44(a2)
	lw a3, 48(a2); lw a4, 52(a2); lw a5, 56(a2); lw a6, 60(a2)
.endm
.macro stores
	sw a3, 0(a2); sw a4, 4(a2); sw a5, 8(a2); sw a6, 12(a2)
	sw a3, 16(a2); sw a4, 20(a2); sw a5, 24(a2); sw a6, 28(a2)
	sw a3, 32(a2); sw a4, 36(a2); sw a5, 40(a2); sw a6, 44(a2)
	sw a3, 48(a2); sw a4, 52(a2); sw a5, 56(a2); sw a6, 60(a2)
.endm
.macro independent
	add a3, a3, a1; add a4, a4, a1; add a5, a5, a1; add a6, a6, a1
	add a3, a3, a1; add a4, a4, a1; add a5, a5, a1; add a6, a6, a1
	add a3, a3, a1; add a4, a4, a1; add a5, a5, a1; add a6, a6, a1
	add a3, a3, a1; add a4, a4, a1; add a5, a5, a1; add a6, a6, a1
.endm
/* One T-table lookup: byte select, scale, address and load (x4 = 16 insns). */
.macro lookup
	srli a3, a1, 8; andi a3, a3, 0x3fc; add a3, a3, a2; lw a4, 0(a3)
	srli a3, a1, 16; andi a3, a3, 0x3fc; add a3, a3, a2; lw a5, 0(a3)
	srli a3, a1, 24; andi a3, a3, 0x3fc; add a3, a3, a2; lw a6, 0(a3)
	andi a3, a1, 0x3fc; add a3, a3, a2; lw a7, 0(a3); xor a1, a1, a4
.endm

.section .text.entry,"ax",@progbits
.balign 4
.global _start
_start:
	csrci mstatus, 8
	csrw mie, zero
	li s0, SRAM
	la t0, .Lpark
	csrw mtvec, t0
	csrr s1, mhartid
	li t0, 8
	bgeu s1, t0, .Lpark
	bnez s1, .Lwait
	/* SRAM +0x1000: self-referencing pointer chain and load targets. */
	li t0, SRAM + 0x1000
	sw t0, 0(t0)
	li t0, 0x50455246
	sw t0, 0(s0)
	li a1, 0x01020304
	timed 0, nothing, nop
	timed 1, nothing, rep16 nop
	timed 2, nothing, rep16 add a1, a1, a1
	timed 3, nothing, independent
	timed 4, sram_base, loads
	timed 5, chain_base, rep16 lw a0, 0(a0)
	timed 6, dram_base, loads
	timed 7, sram_base, stores
	timed 8, sram_base, lookup
	timed 9, dram_base, lookup
	timed 10, nothing, rep16 sll a1, a1, a1
	timed 11, nothing, rep16 xor a1, a1, a1
	li t0, 12
	sw t0, 8(s0)
	fence rw, rw
	li t0, 1
	sw t0, 4(s0)
	j .Lconcurrent
.Lwait:
	lw t0, 4(s0)
	beqz t0, .Lwait
.Lconcurrent:
	/* Phase 1: every hart starts together on the SRAM, DRAM and ALU bodies. */
	slli s2, s1, 2
	add s2, s2, s0
	li a2, SRAM + 0x1000
	li t5, ITER
	csrr t6, mcycle
2:	loads
	addi t5, t5, -1
	bnez t5, 2b
	csrr t4, mcycle
	sub t4, t4, t6
	sw t4, 0x200(s2)
	li a2, 0x84000000
	li t5, ITER
	csrr t6, mcycle
3:	loads
	addi t5, t5, -1
	bnez t5, 3b
	csrr t4, mcycle
	sub t4, t4, t6
	sw t4, 0x240(s2)
	li t5, ITER
	csrr t6, mcycle
4:	independent
	addi t5, t5, -1
	bnez t5, 4b
	csrr t4, mcycle
	sub t4, t4, t6
	sw t4, 0x280(s2)
.Lpark:
	wfi
	j .Lpark
