# The arm64 counterpart of ../defeat_unguarded.s (kept in its own folder, since
# build_fixtures.sh assembles every x86_64 fixture beside it), for the agent-crystal keg check's
# must-fail control on arm64 Linux and macOS. One function outside Beryl, with no
# processor check, runs an LSE atomic (above Armv8.0-A) and an I8MM matrix multiply
# (above the M1 core). check_cpu_floor.rb must fail it at armv8.0 and at apple-m1. The
# .arch line lets the GNU assembler of build_fixtures.sh take both instructions.
  .arch armv8.6-a+i8mm
.text
.globl main
main:
  ldaddal w0, w1, [x2]
  smmla v0.4s, v1.16b, v2.16b
  ret
