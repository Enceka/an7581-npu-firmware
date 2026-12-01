/*
 * Eight-hart entry: every hart takes its own DRAM stack and serves its own
 * request slot in local SRAM. Hart 0 publishes the header first.
 */
#define SRAM 0x3e900000
#define SLOT_OFFSET 0x100
#define SLOT_BYTES 0x490
#define STACK_BASE 0x84020000
#define STACK_SHIFT 14
#define HARTS 8
#define HEADER_MAGIC 0x41454d48

.section .text.entry,"ax",@progbits
.balign 4
.global _start
_start:
	fence.i
	csrci mstatus, 8
	csrw mie, zero
	csrr s1, mhartid
	li t0, HARTS
	bgeu s1, t0, .Lpark
	li s0, SRAM
	la t0, .Ltrap
	csrw mtvec, t0
	bnez s1, .Lwait
	li t0, HEADER_MAGIC
	sw t0, 0(s0)
	fence rw, rw
	li t0, 1
	sw t0, 4(s0)
	fence rw, rw
	j .Lenter
.Lwait:
	lw t0, 4(s0)
	beqz t0, .Lwait
	fence rw, rw
.Lenter:
	addi t0, s1, 1
	slli t0, t0, STACK_SHIFT
	li sp, STACK_BASE
	add sp, sp, t0
	mv a0, s0
	mv a1, s1
	call npu_aes_mc_serve
.Lpark:
	wfi
	j .Lpark

/* Record the first fault in this hart's slot and stop the hart. */
.balign 4
.Ltrap:
	li t0, SLOT_BYTES
	li t1, SRAM + SLOT_OFFSET
	csrr t2, mhartid
.Lslot:
	beqz t2, .Lfound
	add t1, t1, t0
	addi t2, t2, -1
	j .Lslot
.Lfound:
	csrr t0, mcause
	sw t0, 0x50(t1)
	csrr t0, mepc
	sw t0, 0x54(t1)
	li t0, 5
	sw t0, 8(t1)
	fence rw, rw
	sw zero, 4(t1)
	j .Lpark
