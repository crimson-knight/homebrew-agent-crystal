# The three kinds check_cpu_floor.rb names rather than proves, each as narrow as the gate
# allows, with fixture_dispatched.txt and fixture_reviewed.txt:
#   - init-flag: __crystal_main reads the CPUID bits of BMI1, BMI2, LZCNT and MOVBE and
#     stores has_v3 once, from a value the analysis cannot follow (Grant's X86_64_V3 is
#     built from the FEATURES strings); Varint's decode_long_with_bit_extract runs those
#     four classes and is called only behind has_v3.
#   - known-defect: known_defect runs SSSE3 with no check, the only class its line names.
#   - object state: an instance method of RivestShamirAdleman::PrivateKey runs BMI2, ADX
#     and AVX-512 (IFMA), the classes of RSA's own predicates, with no check at its call
#     site, then a VEX vpextrq and vzeroupper, which pass because AVX-512 has run first.

        .text
        .globl  main
main:
        call    __crystal_main
        cmpb    $0, has_v3(%rip)
        je      1f
        call    "*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract<Slice(UInt8), Int32, Int32>:Tuple(Int64, Int32)"
1:
        call    "*Fixture::Kernels::known_defect<Pointer(UInt8)>:Nil"
        call    "*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#compute_private_operation<Slice(UInt8)>:UInt64"
        xorl    %eax, %eax
        ret

__crystal_main:
        pushq   %rbx
        movl    $1, %eax
        xorl    %ecx, %ecx
        cpuid
        testl   $0x400000, %ecx
        setne   -1(%rsp)
        movl    $7, %eax
        xorl    %ecx, %ecx
        cpuid
        testl   $0x8, %ebx
        setne   -2(%rsp)
        testl   $0x100, %ebx
        setne   -3(%rsp)
        movl    $0x80000001, %eax
        xorl    %ecx, %ecx
        cpuid
        testl   $0x20, %ecx
        setne   -4(%rsp)
        movl    -4(%rsp), %eax
        cmpl    $0x01010101, %eax
        sete    has_v3(%rip)
        popq    %rbx
        ret

"*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract<Slice(UInt8), Int32, Int32>:Tuple(Int64, Int32)":
        lzcntq  %rdi, %rax
        movbeq  (%rsi), %rdx
        pdepq   %rdx, %rax, %rax
        andnq   %rax, %rdx, %rax
        ret

"*Fixture::Kernels::known_defect<Pointer(UInt8)>:Nil":
        pshufb  %xmm1, %xmm0
        ret

"*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#compute_private_operation<Slice(UInt8)>:UInt64":
        mulxq   %rdi, %rax, %rdx
        adcxq   %rax, %rdx
        vpmadd52luq %zmm1, %zmm2, %zmm3
        vpextrq $1, %xmm3, %rax
        vzeroupper
        ret

        .bss
has_v3:
        .byte   0
