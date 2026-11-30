# Defeat d3 from the review of #28 at 0bf065e5 (defeats/d3_inverted.s there).
# The flag test branches the wrong way: AVX2 runs on the flag-clear side.
# check_cpu_floor.rb must fail it.
#
        .text
        .globl main
main:
        pushq %rbx
        movl $7, %eax
        xorl %ecx, %ecx
        cpuid
        shrl $5, %ebx
        andl $1, %ebx
        movb %bl, has_avx2(%rip)
        cmpb $0, has_avx2(%rip)
        jne 1f
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
1:
        popq %rbx
        xorl %eax, %eax
        ret
        .bss
has_avx2: .byte 0
