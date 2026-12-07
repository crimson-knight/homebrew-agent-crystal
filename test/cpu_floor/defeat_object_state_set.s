# An instance method of RivestShamirAdleman::PrivateKey runs SHA (sha256rnds2) with no
# check at its call site. The object-state exemption passes only the classes RSA's own
# predicates cover (BMI2, ADX and AVX-512), so check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    "*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#digest<Slice(UInt8)>:Nil"
        xorl    %eax, %eax
        ret

"*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#digest<Slice(UInt8)>:Nil":
        sha256rnds2 %xmm0, %xmm1, %xmm2
        ret
