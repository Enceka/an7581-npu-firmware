.section .text.npu_add_encoded,"ax",@progbits
.balign 4
.global npu_add_encoded
.type npu_add_encoded,@function
npu_add_encoded:
    .insn r 0x33, 0, 0, a0, a0, a1
    ret
.size npu_add_encoded, .-npu_add_encoded

.section .text.npu_xor_shift,"ax",@progbits
.global npu_xor_shift
.type npu_xor_shift,@function
npu_xor_shift:
    slli t0, a0, 7
    xor a0, a0, t0
    ret
.size npu_xor_shift, .-npu_xor_shift
