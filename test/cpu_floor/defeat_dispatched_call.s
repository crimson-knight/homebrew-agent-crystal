# A listed function with no processor check of its own (sum_wide, in
# fixture_dispatched.txt), called from main with no flag branch: the call site
# fails rule 1's call-site proof, so check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    "*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64"
        xorl    %eax, %eax
        ret

"*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64":
        vpaddq  %ymm1, %ymm1, %ymm1
        vzeroupper
        ret
