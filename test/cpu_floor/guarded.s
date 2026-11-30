# Code check_cpu_floor.rb must pass, one case per rule, with fixture_dispatched.txt:
#   - main stores three flag bytes the way Beryl's ProcessorFeatures does: has_avx2 from
#     OSXSAVE and AVX (leaf 1 ECX bits 27 and 28), XCR0 bits 1 and 2 and leaf 7 EBX bit 5
#     (masked, then shifted), after a reset of the byte to zero; has_mulx_adx from leaf 7
#     EBX bits 8 (BMI2) and 19 (ADX), zero on the path without BMI2; has_ssse3_sse41 by
#     sete from leaf 1 ECX bits 9 and 19. Each guards only the classes its bits cover.
#   - xgetbv runs only behind the OSXSAVE check.
#   - init_width stores a derived constant, 256 with AVX2 and 0 without, and a branch on it
#     proves AVX2 (Beryl's VECTOR_REGISTER_BITSIZE).
#   - sum_wide, a listed function with no check of its own, is called behind has_avx2,
#     directly and through relay, a listed function that runs nothing above the floor and
#     calls sum_wide with no check of its own (rule 1 through a listed caller).
#   - double_into, a listed function that branches on its Bool argument, gets the
#     has_mulx_adx byte or zero in that argument (rule 1's argument case).
#   - field_multiply, inside Beryl::Crypto, runs mulx behind its own branch on
#     has_mulx_adx: a Beryl::Crypto name passes nothing by itself.
#   - tabled keeps a constant table after its return, read by lea, whose bytes swallow
#     the next branch target; the table is dropped and holds nothing above the floor.

        .text
        .globl  main
main:
        pushq   %rbx
        movb    $0, has_avx2(%rip)
        movl    $1, %eax
        xorl    %ecx, %ecx
        cpuid
        notl    %ecx
        testl   $0x18000000, %ecx
        jne     1f
        xorl    %ecx, %ecx
        xgetbv
        notl    %eax
        testb   $6, %al
        jne     1f
        movl    $7, %eax
        xorl    %ecx, %ecx
        cpuid
        movl    %ebx, %esi
        andl    $0x20, %esi
        shrl    $5, %esi
        movb    %sil, has_avx2(%rip)
1:
        xorl    %esi, %esi
        movl    $7, %eax
        xorl    %ecx, %ecx
        cpuid
        testl   $0x100, %ebx
        je      2f
        movl    %ebx, %esi
        shrl    $19, %esi
        andl    $1, %esi
2:
        movb    %sil, has_mulx_adx(%rip)
        movl    $1, %eax
        xorl    %ecx, %ecx
        cpuid
        notl    %ecx
        testl   $0x80200, %ecx
        sete    has_ssse3_sse41(%rip)
        call    init_width
        cmpb    $0, has_avx2(%rip)
        je      4f
        vpxor   %ymm0, %ymm0, %ymm0
        vzeroupper
        call    "*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64"
        call    "*Fixture::Kernels::relay<Pointer(UInt64)>:UInt64"
4:
        cmpl    $0, vector_width(%rip)
        je      5f
        vpaddq  %ymm1, %ymm1, %ymm1
        vzeroupper
5:
        cmpb    $0, has_ssse3_sse41(%rip)
        je      6f
        pshufb  %xmm1, %xmm0
        pinsrd  $1, %eax, %xmm0
6:
        movzbl  has_mulx_adx(%rip), %esi
        call    "*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil"
        xorl    %esi, %esi
        call    "*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil"
        call    "*Beryl::Crypto::Fixture::field_multiply<UInt64, UInt64>:UInt64"
        xorl    %edi, %edi
        call    tabled
        popq    %rbx
        xorl    %eax, %eax
        ret

init_width:
        xorl    %eax, %eax
        cmpb    $0, has_avx2(%rip)
        je      3f
        movl    $256, %eax
3:
        movl    %eax, vector_width(%rip)
        ret

"*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64":
        vpaddq  %ymm1, %ymm1, %ymm1
        vzeroupper
        ret

"*Fixture::Kernels::relay<Pointer(UInt64)>:UInt64":
        call    "*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64"
        ret

"*Fixture::Kernels::double_into<Pointer(UInt64), Bool>:Nil":
        testb   %sil, %sil
        je      7f
        mulxq   %rdi, %rax, %rdx
        adcxq   %rax, %rdx
7:
        ret

"*Beryl::Crypto::Fixture::field_multiply<UInt64, UInt64>:UInt64":
        cmpb    $0, has_mulx_adx(%rip)
        je      8f
        movq    %rsi, %rdx
        mulxq   %rdi, %rax, %rdx
8:
        ret

tabled:
        leaq    .Ltable(%rip), %rax
        testl   %edi, %edi
        jne     .Lafter
        ret
.Ltable:
        .byte   0x48, 0xb8
.Lafter:
        movl    (%rax), %eax
        ret
        .byte   0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90

        .globl  after_tabled
after_tabled:
        ret

        .bss
has_avx2:
        .byte   0
has_mulx_adx:
        .byte   0
has_ssse3_sse41:
        .byte   0
        .balign 4
vector_width:
        .long   0
