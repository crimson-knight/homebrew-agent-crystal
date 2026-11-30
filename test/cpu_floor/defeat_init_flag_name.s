# The init-flag fixture of reviewed.s, with the kernel named MyGrant::SQLiteEngine::Varint:
# the reviewed symbol Grant::SQLiteEngine::Varint::decode_long_with_bit_extract< is
# matched from the start of a symbol (in each vendored copy), not as a substring, so
# check_cpu_floor.rb must fail it.

        .text
        .globl  main
main:
        call    __crystal_main
        cmpb    $0, has_v3(%rip)
        je      1f
        call    "*MyGrant::SQLiteEngine::Varint::decode_long_with_bit_extract<Slice(UInt8), Int32, Int32>:Tuple(Int64, Int32)"
1:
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

"*MyGrant::SQLiteEngine::Varint::decode_long_with_bit_extract<Slice(UInt8), Int32, Int32>:Tuple(Int64, Int32)":
        lzcntq  %rdi, %rax
        movbeq  (%rsi), %rdx
        pdepq   %rdx, %rax, %rax
        ret

        .bss
has_v3:
        .byte   0
