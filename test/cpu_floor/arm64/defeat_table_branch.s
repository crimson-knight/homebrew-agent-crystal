// Code check_cpu_floor.rb must fail on arm64: the same constant layout as table.s,
// but x12, set by adr, is also the target of an indirect branch, so the bytes after
// the b run as code: SVE that the gate must count.

        .text
        .globl  main
main:
        stp     x29, x30, [sp, #-16]!
        bl      hash_block
        mov     w0, #0
        ldp     x29, x30, [sp], #16
        ret

hash_block:
        adr     x12, .Lconstants
        ldr     q28, [x12]
        ldr     q29, [x12, #0x10]
        cbz     x0, .Ldone
        blr     x12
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
.Ldone:
        ret

        .globl  after_hash_block
after_hash_block:
        ret
