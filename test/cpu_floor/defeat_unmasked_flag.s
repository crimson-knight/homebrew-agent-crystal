# Defeat d9 from the review of #28 at 0bf065e5 (defeats/d9_unmasked.s there).
# Leaf 7 EBX is shifted but not masked, so the byte holds AVX2 (bit 5) together with BMI2,
# ERMS and others: a byte of several bits proves none of them.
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
        movb %bl, has_avx2(%rip)
        cmpb $0, has_avx2(%rip)
        je 1f
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
1:
        popq %rbx
        xorl %eax, %eax
        ret
        .bss
has_avx2: .byte 0
