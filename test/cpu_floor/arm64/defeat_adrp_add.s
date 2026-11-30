// Code check_cpu_floor.rb must fail on arm64 (review of #30 at 3da8e16c, a2): the
// function branches indirectly, so its constants are not dropped as data and the SVE
// they decode to is counted.
// Shape: the table layout of table.s, but adrp + add :lo12: builds the table address in x9 and
// blr runs the constants as code.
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
        adrp    x9, .Lconstants
        add     x9, x9, :lo12:.Lconstants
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

        .globl  after_hash_block
after_hash_block:
        ret
