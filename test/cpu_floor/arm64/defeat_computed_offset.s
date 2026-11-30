// Code check_cpu_floor.rb must fail on arm64 (review of #30 at 3da8e16c, a1): the
// function branches indirectly, so its constants are not dropped as data and the SVE
// they decode to is counted.
// Shape: the table layout of table.s (x12 only loads), but a different register, x13, set by
// adr to the function's own start, plus a constant offset, branches into the constants.
        .text
        .globl  main
main:
        stp     x29, x30, [sp, #-16]!
        bl      hash_block
        mov     w0, #0
        ldp     x29, x30, [sp], #16
        ret

hash_block:
        adr     x13, hash_block
        add     x13, x13, #(.Lconstants - hash_block)
        adr     x12, .Lconstants
        ldr     q28, [x12]
        ldr     q29, [x12, #0x10]
        add     v0.4s, v28.4s, v29.4s
        cbz     w0, .Lskip
        br      x13
.Lskip:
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

        .globl  after_hash_block
after_hash_block:
        ret
