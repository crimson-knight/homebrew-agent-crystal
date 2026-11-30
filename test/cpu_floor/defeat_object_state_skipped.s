# An IFMA modulus method runs AVX-512 on one path only, then vzeroupper (VEX) where both
# paths meet. The object-state exemption passes a VEX or ymm instruction only where an
# AVX-512 instruction has run on every path to it, so check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    "*Beryl::Crypto::V1::MontgomeryMultiplicationWithIntegerFusedMultiplyAdd::PublicModulus#exponentiate<Slice(UInt64)>:Nil"
        xorl    %eax, %eax
        ret

"*Beryl::Crypto::V1::MontgomeryMultiplicationWithIntegerFusedMultiplyAdd::PublicModulus#exponentiate<Slice(UInt64)>:Nil":
        testq   %rdi, %rdi
        je      1f
        vpmadd52luq %zmm1, %zmm2, %zmm3
1:
        vzeroupper
        ret
