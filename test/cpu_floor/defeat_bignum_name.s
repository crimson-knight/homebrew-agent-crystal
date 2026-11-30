# Defeat d7 from the review of #28 at 0bf065e5 (defeats/d7_bignum_name.s there).
# An application type named Money::BigNum runs BMI2 and AVX2 with no check: a name inside
# BigNum or Beryl::Crypto passes nothing (rule 4, the mnemonic fallback, is gone).
# check_cpu_floor.rb must fail it.
#
        .text
        .globl main
main:
        call "*Money::BigNum::multiply<UInt64, UInt64>:UInt64"
        xorl %eax, %eax
        ret
"*Money::BigNum::multiply<UInt64, UInt64>:UInt64":
        movq %rsi, %rdx
        mulxq %rdi, %rax, %rdx
        vpxor %ymm0, %ymm0, %ymm0
        vzeroupper
        ret
