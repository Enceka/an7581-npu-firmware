/*
 * Hand-scheduled RV32I AES-CBC with four 1 KiB T-tables (no Zbb, no Zkn).
 *
 *   void npu_aes_tt_cbc_encrypt(const uint32_t *rk, uint32_t nr, uint32_t iv[4],
 *                               uint32_t *data, uint32_t blocks);
 *   void npu_aes_tt_cbc_decrypt(same);
 *
 * rk is an mbedtls round-key schedule (setkey_enc or setkey_dec), nr is 10,
 * 12 or 14, data is word aligned and blocks is non-zero. Words are
 * little-endian, so the tables match mbedtls' FT/RT and a plain lw loads a
 * state column. The tables (gen_tables.py) live in the cached DRAM code
 * window; one base register a5 points 2 KiB into them so every table is a
 * 12-bit immediate away.
 *
 * Registers: a0 rk, a1 end of the double-round loop, a2 round-key cursor,
 * a3 data, a4 data end, a5 table base. State Y = s0-s3, X = s4-s7. Decrypt
 * keeps the chaining value in s8-s11 and the current ciphertext in a6, a7,
 * gp, tp. Temporaries t0-t6 and ra. ra, gp and tp are saved and restored.
 */
#define T(k) (-2048+1024*(k))

/* Scaled byte index of y for table k: ((y >> 8k) & 0xff) * 4. */
.macro idx t, y, k
	.if \k == 0
	slli \t, \y, 2
	.else
	srli \t, \y, 8 * \k - 2
	.endif
.endm

/* Two output columns of one full round: xa = rka ^ T0[a0] ^ T1[a1] ^ T2[a2] ^ T3[a3]. */
.macro col2 xa, xb, rka, rkb, a0, a1, a2, a3, b0, b1, b2, b3
	idx t0, \a0, 0
	idx t1, \a1, 1
	idx t2, \a2, 2
	idx t3, \a3, 3
	idx t4, \b0, 0
	idx t5, \b1, 1
	idx t6, \b2, 2
	idx ra, \b3, 3
	andi t0, t0, 0x3fc
	andi t1, t1, 0x3fc
	andi t2, t2, 0x3fc
	andi t3, t3, 0x3fc
	andi t4, t4, 0x3fc
	andi t5, t5, 0x3fc
	andi t6, t6, 0x3fc
	andi ra, ra, 0x3fc
	add t0, t0, a5
	add t1, t1, a5
	add t2, t2, a5
	add t3, t3, a5
	add t4, t4, a5
	add t5, t5, a5
	add t6, t6, a5
	add ra, ra, a5
	lw \xa, \rka(a2)
	lw \xb, \rkb(a2)
	lw t0, T(0)(t0)
	lw t1, T(1)(t1)
	lw t2, T(2)(t2)
	lw t3, T(3)(t3)
	lw t4, T(0)(t4)
	lw t5, T(1)(t5)
	lw t6, T(2)(t6)
	lw ra, T(3)(ra)
	xor \xa, \xa, t0
	xor t1, t1, t2
	xor \xa, \xa, t3
	xor \xa, \xa, t1
	xor \xb, \xb, t4
	xor t5, t5, t6
	xor \xb, \xb, ra
	xor \xb, \xb, t5
.endm

/* Final round, two columns: S-box bytes at offset sb from the scaled index. */
.macro last2 xa, xb, rka, rkb, sb, a0, a1, a2, a3, b0, b1, b2, b3
	idx t0, \a0, 0
	idx t1, \a1, 1
	idx t2, \a2, 2
	idx t3, \a3, 3
	idx t4, \b0, 0
	idx t5, \b1, 1
	idx t6, \b2, 2
	idx ra, \b3, 3
	andi t0, t0, 0x3fc
	andi t1, t1, 0x3fc
	andi t2, t2, 0x3fc
	andi t3, t3, 0x3fc
	andi t4, t4, 0x3fc
	andi t5, t5, 0x3fc
	andi t6, t6, 0x3fc
	andi ra, ra, 0x3fc
	add t0, t0, a5
	add t1, t1, a5
	add t2, t2, a5
	add t3, t3, a5
	add t4, t4, a5
	add t5, t5, a5
	add t6, t6, a5
	add ra, ra, a5
	lw \xa, \rka(a2)
	lw \xb, \rkb(a2)
	lbu t0, \sb(t0)
	lbu t1, \sb(t1)
	lbu t2, \sb(t2)
	lbu t3, \sb(t3)
	lbu t4, \sb(t4)
	lbu t5, \sb(t5)
	lbu t6, \sb(t6)
	lbu ra, \sb(ra)
	slli t1, t1, 8
	slli t2, t2, 16
	slli t3, t3, 24
	slli t5, t5, 8
	slli t6, t6, 16
	slli ra, ra, 24
	xor \xa, \xa, t0
	xor t1, t1, t2
	xor \xa, \xa, t3
	xor \xa, \xa, t1
	xor \xb, \xb, t4
	xor t5, t5, t6
	xor \xb, \xb, ra
	xor \xb, \xb, t5
.endm

/* Column k of a forward round takes bytes 0..3 from Y[k], Y[k+1], Y[k+2], Y[k+3]. */
.macro fround x0, x1, x2, x3, y0, y1, y2, y3, rk
	col2 \x0, \x1, \rk, \rk+4, \y0, \y1, \y2, \y3, \y1, \y2, \y3, \y0
	col2 \x2, \x3, \rk+8, \rk+12, \y2, \y3, \y0, \y1, \y3, \y0, \y1, \y2
.endm
.macro flast x0, x1, x2, x3, y0, y1, y2, y3, rk
	last2 \x0, \x1, \rk, \rk+4, -2047, \y0, \y1, \y2, \y3, \y1, \y2, \y3, \y0
	last2 \x2, \x3, \rk+8, \rk+12, -2047, \y2, \y3, \y0, \y1, \y3, \y0, \y1, \y2
.endm
/* Inverse rounds take bytes 0..3 from Y[k], Y[k-1], Y[k-2], Y[k-3]. */
.macro rround x0, x1, x2, x3, y0, y1, y2, y3, rk
	col2 \x0, \x1, \rk, \rk+4, \y0, \y3, \y2, \y1, \y1, \y0, \y3, \y2
	col2 \x2, \x3, \rk+8, \rk+12, \y2, \y1, \y0, \y3, \y3, \y2, \y1, \y0
.endm
/* Called with a5 moved 2047 bytes forward so the RSb word table sits at +1. */
.macro rlast x0, x1, x2, x3, y0, y1, y2, y3, rk
	last2 \x0, \x1, \rk, \rk+4, 1, \y0, \y3, \y2, \y1, \y1, \y0, \y3, \y2
	last2 \x2, \x3, \rk+8, \rk+12, 1, \y2, \y1, \y0, \y3, \y3, \y2, \y1, \y0
.endm

#define FRAME 64
.macro save
	addi sp, sp, -FRAME
	sw ra, 0(sp)
	sw gp, 4(sp)
	sw tp, 8(sp)
	sw s0, 12(sp)
	sw s1, 16(sp)
	sw s2, 20(sp)
	sw s3, 24(sp)
	sw s4, 28(sp)
	sw s5, 32(sp)
	sw s6, 36(sp)
	sw s7, 40(sp)
	sw s8, 44(sp)
	sw s9, 48(sp)
	sw s10, 52(sp)
	sw s11, 56(sp)
	sw a2, 60(sp)
	/* a1 = rk + 16 * (nr - 1), a4 = data + 16 * blocks */
	addi a1, a1, -1
	slli a1, a1, 4
	add a1, a1, a0
	slli a4, a4, 4
	add a4, a4, a3
.endm
.macro restore
	lw ra, 0(sp)
	lw gp, 4(sp)
	lw tp, 8(sp)
	lw s0, 12(sp)
	lw s1, 16(sp)
	lw s2, 20(sp)
	lw s3, 24(sp)
	lw s4, 28(sp)
	lw s5, 32(sp)
	lw s6, 36(sp)
	lw s7, 40(sp)
	lw s8, 44(sp)
	lw s9, 48(sp)
	lw s10, 52(sp)
	lw s11, 56(sp)
	addi sp, sp, FRAME
.endm

.section .text.npu_aes_tt,"ax",@progbits
.balign 4
.global npu_aes_tt_cbc_encrypt
npu_aes_tt_cbc_encrypt:
	save
	la a5, npu_aes_ft + 2048
	/* Y holds the chaining value: the IV, then each ciphertext block. */
	lw s0, 0(a2)
	lw s1, 4(a2)
	lw s2, 8(a2)
	lw s3, 12(a2)
.Lenc_block:
	lw s4, 0(a3)
	lw s5, 4(a3)
	lw s6, 8(a3)
	lw s7, 12(a3)
	lw t0, 0(a0)
	lw t1, 4(a0)
	lw t2, 8(a0)
	lw t3, 12(a0)
	xor s4, s4, s0
	xor s5, s5, s1
	xor s6, s6, s2
	xor s7, s7, s3
	xor s0, s4, t0
	xor s1, s5, t1
	xor s2, s6, t2
	xor s3, s7, t3
	addi a2, a0, 16
.Lenc_round:
	fround s4, s5, s6, s7, s0, s1, s2, s3, 0
	fround s0, s1, s2, s3, s4, s5, s6, s7, 16
	addi a2, a2, 32
	bne a2, a1, .Lenc_round
	fround s4, s5, s6, s7, s0, s1, s2, s3, 0
	flast s0, s1, s2, s3, s4, s5, s6, s7, 16
	sw s0, 0(a3)
	sw s1, 4(a3)
	sw s2, 8(a3)
	sw s3, 12(a3)
	addi a3, a3, 16
	bne a3, a4, .Lenc_block
	lw a2, 60(sp)
	sw s0, 0(a2)
	sw s1, 4(a2)
	sw s2, 8(a2)
	sw s3, 12(a2)
	restore
	ret

.balign 4
.global npu_aes_tt_cbc_decrypt
npu_aes_tt_cbc_decrypt:
	save
	la a5, npu_aes_rt + 2048
	lw s8, 0(a2)
	lw s9, 4(a2)
	lw s10, 8(a2)
	lw s11, 12(a2)
.Ldec_block:
	lw a6, 0(a3)
	lw a7, 4(a3)
	lw gp, 8(a3)
	lw tp, 12(a3)
	lw t0, 0(a0)
	lw t1, 4(a0)
	lw t2, 8(a0)
	lw t3, 12(a0)
	xor s0, a6, t0
	xor s1, a7, t1
	xor s2, gp, t2
	xor s3, tp, t3
	addi a2, a0, 16
.Ldec_round:
	rround s4, s5, s6, s7, s0, s1, s2, s3, 0
	rround s0, s1, s2, s3, s4, s5, s6, s7, 16
	addi a2, a2, 32
	bne a2, a1, .Ldec_round
	rround s4, s5, s6, s7, s0, s1, s2, s3, 0
	addi a5, a5, 2047
	rlast s0, s1, s2, s3, s4, s5, s6, s7, 16
	addi a5, a5, -2047
	xor s0, s0, s8
	xor s1, s1, s9
	xor s2, s2, s10
	xor s3, s3, s11
	sw s0, 0(a3)
	sw s1, 4(a3)
	sw s2, 8(a3)
	sw s3, 12(a3)
	mv s8, a6
	mv s9, a7
	mv s10, gp
	mv s11, tp
	addi a3, a3, 16
	bne a3, a4, .Ldec_block
	lw a2, 60(sp)
	sw s8, 0(a2)
	sw s9, 4(a2)
	sw s10, 8(a2)
	sw s11, 12(a2)
	restore
	ret
