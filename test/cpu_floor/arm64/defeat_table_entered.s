// Code check_cpu_floor.rb must fail on arm64: the same constant layout as table.s, but
// main also calls into the constants (.Lentry), so their bytes run as code: SVE that
// the gate must count.

        .text
        .globl  main
main:
        stp     x29, x30, [sp, #-16]!
        bl      hash_block
        bl      .Lentry
        mov     w0, #0
        ldp     x29, x30, [sp], #16
        ret

hash_block:
        adr     x12, .Lconstants
        ldr     q28, [x12]
        ldr     q29, [x12, #0x10]
        add     v0.4s, v28.4s, v29.4s
        b       .Ldone
.Lconstants:
        .inst   0x2518e3e0
.Lentry:
        .inst   0x04e10000
        .inst   0x2518e3e0
        .inst   0x04e10000
        .inst   0x2518e3e0
        .inst   0x04e10000
        .inst   0x2518e3e0
        .inst   0x04e10000
.Ldone:
        ret

        .globl  after_hash_block
after_hash_block:
        ret
