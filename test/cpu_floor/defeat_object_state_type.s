# An instance method of ChaCha20WithVectorInstructions (a "TYPE # *" line of the list)
# runs SSSE3 with no check at its call site. The object-state exemption covers only
# Beryl's RSA key and IFMA modulus types, so check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    "*Beryl::Crypto::V1::ChaCha20WithVectorInstructions#xor_lanes<Pointer(UInt8)>:Nil"
        xorl    %eax, %eax
        ret

"*Beryl::Crypto::V1::ChaCha20WithVectorInstructions#xor_lanes<Pointer(UInt8)>:Nil":
        pshufb  %xmm1, %xmm0
        ret
