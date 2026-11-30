# A listed function that branches on its Bool argument (double_into, in
# fixture_dispatched.txt), called with that argument set to true and no flag branch:
# its BMI2 and ADX code then runs on any CPU, so check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        movl    $1, %esi
        call    "*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil"
        xorl    %eax, %eax
        ret

"*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil":
        testb   %sil, %sil
        je      1f
        mulxq   %rdi, %rax, %rdx
        adcxq   %rax, %rdx
1:
        ret
