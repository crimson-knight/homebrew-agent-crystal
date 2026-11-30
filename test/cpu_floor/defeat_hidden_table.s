# Defeat d6 from the review of #28 at 0bf065e5 (defeats/d6_table.s there).
# AVX2 code placed where a constant table would sit (after a return, at an address a lea
# names), with a byte that swallows the next branch target, reached by an indirect call:
# the skipped table bytes are decoded, and code above the floor in them fails.
# check_cpu_floor.rb must fail it.
#
# address a lea names, followed by a byte that misaligns the linear decode before a
# branch target. It runs through an indirect call.
        .text
        .globl main
main:
        leaq .Lhidden(%rip), %rax
        testl %edi, %edi
        je .Llanding
        call *%rax
        jmp .Llanding2
        ret
.Lhidden:
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
        ret
        .byte 0x48, 0xb8
.Llanding:
        nop
.Llanding2:
        xorl %eax, %eax
        ret
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        nop
        .globl after
after:
        ret
