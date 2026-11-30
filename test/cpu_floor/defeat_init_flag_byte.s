# The init-flag fixture of reviewed.s, but the byte the kernel's callers test is stored
# once by __crystal_main as a plain 1, with no CPUID read: the init-flag review holds
# only for the byte computed where the reviewed classes' CPUID bits are read, so
# check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    __crystal_main
        cmpb    $0, has_v3(%rip)
        je      1f
        call    "*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract<Slice(UInt8), Int32, Int32>:Tuple(Int64, Int32)"
1:
        xorl    %eax, %eax
        ret

__crystal_main:
        movb    $1, has_v3(%rip)
        ret

"*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract<Slice(UInt8), Int32, Int32>:Tuple(Int64, Int32)":
        lzcntq  %rdi, %rax
        movbeq  (%rsi), %rdx
        pdepq   %rdx, %rax, %rax
        ret

        .bss
has_v3:
        .byte   0
