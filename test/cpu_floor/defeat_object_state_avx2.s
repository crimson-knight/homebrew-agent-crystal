# The review of #30 at 3da8e16c, MINOR 3: an RSA key method holds compiler-vectorized
# AVX2 with no check at its call site, as PublicKey#verify_pss_signature did in main's
# host-CPU bottle. RSA keys are built on every CPU, and the object-state exemption passes
# only BMI2, ADX and AVX-512, so check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    "*Beryl::Crypto::V1::RivestShamirAdleman::PublicKey#verify_pss_signature<Slice(UInt8), Slice(UInt8)>:Bool"
        xorl    %eax, %eax
        ret

"*Beryl::Crypto::V1::RivestShamirAdleman::PublicKey#verify_pss_signature<Slice(UInt8), Slice(UInt8)>:Bool":
        vpxor   %ymm0, %ymm0, %ymm0
        vpaddq  (%rdi), %ymm0, %ymm0
        vmovdqu %ymm0, (%rsi)
        vzeroupper
        ret
