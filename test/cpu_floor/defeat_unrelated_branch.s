# Defeat d2 from the review of #28 at 0bf065e5 (defeats/d2_unrelated_branch.s there).
# A CPUID byte is stored, but the branch before AVX2 tests an unrelated argument.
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
        cmpl $0, %edi
        je 1f
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
1:
        popq %rbx
        xorl %eax, %eax
        ret
        .bss
has_avx2: .byte 0
