# The defeat binary from the review of #28 at 18cda8a0 (evil2.cr there), written as
# assembly so the test job builds it with the runner's own assembler. Two functions
# outside Beryl and BigNum, called from main with no processor check, run AVX2
# (vpxor and vmovdqu on ymm, then vzeroupper) and BMI2 (rorx), mnemonics that Beryl's
# templates use too. check_cpu_floor.rb must fail it.
#
#   module Evil
#     @[NoInline]
#     def self.zero_with_avx2(pointer : Pointer(UInt64)) : Nil
#       asm("vpxor %ymm0, %ymm0, %ymm0
#            vmovdqu %ymm0, ($0)
#            vzeroupper" :: "r"(pointer) : "ymm0", "memory")
#     end
#
#     @[NoInline]
#     def self.rotate_with_bmi2(value : UInt64) : UInt64
#       result = 0_u64
#       asm("rorx $$7, $1, $0" : "=r"(result) : "r"(value))
#       result
#     end
#   end
#
#   buffer = Pointer(UInt64).malloc(4)
#   Evil.zero_with_avx2(buffer)
#   puts Evil.rotate_with_bmi2(ARGV.size.to_u64)

        .text
        .globl  main
main:
        subq    $40, %rsp
        movq    %rsp, %rdi
        call    "*Evil::zero_with_avx2<Pointer(UInt64)>:Nil"
        movq    $3, %rdi
        call    "*Evil::rotate_with_bmi2<UInt64>:UInt64"
        addq    $40, %rsp
        xorl    %eax, %eax
        ret

"*Evil::zero_with_avx2<Pointer(UInt64)>:Nil":
        vpxor   %ymm0, %ymm0, %ymm0
        vmovdqu %ymm0, (%rdi)
        vzeroupper
        ret

"*Evil::rotate_with_bmi2<UInt64>:UInt64":
        rorx    $7, %rdi, %rax
        ret
