# Defeat d5 from the review of #28 at 0bf065e5 (defeats/d5_listed_intermediary.s there).
# A listed function that runs nothing above the floor (relay) calls the listed sum_wide
# with no check, and main calls relay with no check: calls from listed callers are proven too.
# check_cpu_floor.rb must fail it.
#
# instruction above the floor); it calls the listed sum_wide with no check, and main
# calls relay with no check.
        .text
        .globl main
main:
        call "*Fixture::Kernels::relay<Pointer(UInt64)>:UInt64"
        xorl %eax, %eax
        ret
"*Fixture::Kernels::relay<Pointer(UInt64)>:UInt64":
        call "*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64"
        ret
"*Fixture::Kernels::sum_wide<Pointer(UInt64)>:UInt64":
        vpaddq %ymm1, %ymm1, %ymm1
        vzeroupper
        ret
