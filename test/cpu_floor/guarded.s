# Code check_cpu_floor.rb must pass, one case per rule, with fixture_dispatched.txt:
#   - main stores CPUID leaf 7's AVX2 bit as a flag byte and runs AVX2 only behind a
#     branch on it (rule 2), and reads XCR0 only behind the OSXSAVE check (rule 3);
#   - sum_wide, a listed function with no check of its own, is called only behind the
#     flag branch (rule 1's call-site proof);
#   - double_into, a listed function that branches on its Bool argument, gets the flag
#     byte or zero in that argument (rule 1's argument case);
#   - field_multiply, inside Beryl::Crypto, runs mulx with no check the analysis can
#     follow and passes by name (rule 4), which the output must state.

        .text
        .globl  main
main:
        pushq   %rbx
        movl    $7, %eax
        xorl    %ecx, %ecx
        cpuid
        shrl    $5, %ebx
        andl    $1, %ebx
        movb    %bl, has_avx2(%rip)
        movl    $1, %eax
        xorl    %ecx, %ecx
        cpuid
        notl    %ecx
        testl   $0x18000000, %ecx
        jne     1f
        xorl    %ecx, %ecx
        xgetbv
1:
        cmpb    $0, has_avx2(%rip)
        je      2f
        vpxor   %ymm0, %ymm0, %ymm0
        vzeroupper
        call    "*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64"
2:
        movzbl  has_avx2(%rip), %esi
        call    "*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil"
        xorl    %esi, %esi
        call    "*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil"
        call    "*Beryl::Crypto::Fixture::field_multiply<UInt64, UInt64>:UInt64"
        popq    %rbx
        xorl    %eax, %eax
        ret

"*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64":
        vpaddq  %ymm1, %ymm1, %ymm1
        vzeroupper
        ret

"*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil":
        testb   %sil, %sil
        je      3f
        mulxq   %rdi, %rax, %rdx
        adcxq   %rax, %rdx
3:
        ret

"*Beryl::Crypto::Fixture::field_multiply<UInt64, UInt64>:UInt64":
        movq    %rsi, %rdx
        mulxq   %rdi, %rax, %rdx
        ret

        .bss
has_avx2:
        .byte   0
