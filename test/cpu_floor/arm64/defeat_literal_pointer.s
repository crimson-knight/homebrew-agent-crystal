// Code check_cpu_floor.rb must fail on arm64 (review of #30 at 3da8e16c, a3): the
// function branches indirectly, so its constants are not dropped as data and the SVE
// they decode to is counted.
// Shape: the table layout of table.s, but the constants' address is loaded from a literal
// pool word (ldr x9, =.Lconstants) and run with blr.
        .text
        .globl  main
main:
        stp     x29, x30, [sp, #-16]!
        bl      hash_block
        mov     w0, #0
        ldp     x29, x30, [sp], #16
        ret

hash_block:
        stp     x29, x30, [sp, #-16]!
        ldr     x9, .Lpointer
        adr     x12, .Lconstants
        ldr     q28, [x12]
        ldr     q29, [x12, #0x10]
        add     v0.4s, v28.4s, v29.4s
        blr     x9
        ldp     x29, x30, [sp], #16
        b       .Ldone
.Lconstants:
        .inst   0x2518e3e0
        .inst   0x04e10000
        .inst   0x2518e3e0
        .inst   0x04e10000
        .inst   0x2518e3e0
        .inst   0x04e10000
        .inst   0x2518e3e0
        .inst   0x04e10000
        ret
.Ldone:
        ret
        .data
        .p2align 3
.Lpointer:
        .xword  .Lconstants
        .text
        .globl  after_hash_block
after_hash_block:
        ret
