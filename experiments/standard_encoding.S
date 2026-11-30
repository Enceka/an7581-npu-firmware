.section .text.standard_encoding,"ax",@progbits
.balign 4
.global standard_encoding_example
.type standard_encoding_example,@function
standard_encoding_example:
    .insn r 0x33, 0, 0, a0, a0, a1
    ret
.size standard_encoding_example, .-standard_encoding_example
