# Defeat d1 from the review of #28 at 0bf065e5 (defeats/d1_wrong_flag.s there).
# The flag is leaf 1 EDX bit 26 (SSE2, set on every x86-64 CPU), and AVX2 runs behind it:
# a CPUID bit that does not cover the class proves nothing.
# check_cpu_floor.rb must fail it.
#
        .text
        .globl main
main:
        pushq %rbx
        movl $1, %eax
        xorl %ecx, %ecx
        cpuid
        shrl $26, %edx
        andl $1, %edx
        movb %dl, has_sse2(%rip)
        cmpb $0, has_sse2(%rip)
        je 1f
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
1:
        popq %rbx
        xorl %eax, %eax
        ret
        .bss
has_sse2: .byte 0
