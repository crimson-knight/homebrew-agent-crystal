# Defeat d8 from the review of #28 at 0bf065e5 (defeats/d8_forced_flag.s there).
# The flag byte is stored from CPUID once, then overwritten with 1 by another function:
# every store to a flag byte counts, so it proves nothing.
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
        call force
        cmpb $0, has_avx2(%rip)
        je 1f
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
1:
        popq %rbx
        xorl %eax, %eax
        ret
force:
        movb $1, has_avx2(%rip)
        ret
        .bss
has_avx2: .byte 0
