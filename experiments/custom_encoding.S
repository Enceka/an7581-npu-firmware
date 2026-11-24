.section .text.custom_encoding,"ax",@progbits
.balign 4
.global custom_encoding_example
.type custom_encoding_example,@function
custom_encoding_example:
    .insn r 0x0b, 0, 0, a0, a0, a1
    ret
.size custom_encoding_example, .-custom_encoding_example
