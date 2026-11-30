# Defeat d4 from the review of #28 at 0bf065e5 (defeats/d4_inverted_argument.s there).
# A listed function branches the wrong way on its flag argument: BMI2 runs when it is clear.
# check_cpu_floor.rb must fail it.
#
        .text
        .globl main
main:
        pushq %rbx
        movl $7, %eax
        xorl %ecx, %ecx
        cpuid
        shrl $8, %ebx
        andl $1, %ebx
        movb %bl, has_bmi2(%rip)
        movzbl has_bmi2(%rip), %esi
        call "*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil"
        popq %rbx
        xorl %eax, %eax
        ret
"*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil":
        testb %sil, %sil
        jne 3f
        mulxq %rdi, %rax, %rdx
3:
        ret
        .bss
has_bmi2: .byte 0
