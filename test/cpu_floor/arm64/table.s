// Code check_cpu_floor.rb must pass on arm64: hash_block keeps its round constants
// inside the function, after an unconditional branch, and reads them through x12, set
// by adr and used only as a load base (Beryl's SHA-256 and SHA-512 compress). The
// constants are written with .inst so both objdumps decode them as SVE; the gate
// drops them as data.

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
        add     v0.4s, v28.4s, v29.4s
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
