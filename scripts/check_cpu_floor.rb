# From amberframework/homebrew-amber_cli#30 (head 4c20ef1f79b3a879e1765d55b36a094e20f780fc). This copy adds the core2 floor.
#
# Checks that a binary runs on the oldest CPU its bottle serves: every instruction above
# that floor must sit in code that picks it at run time.
#
# Known limits. This static check is a strong filter for what compilers emit, not a proof
# against a hand-crafted binary. The qemu runs on the oldest CPU models and the TLS probe
# in check_bottle_cpu_baseline.rb are the second line. Each limit below has a defeat
# fixture from the review of #30 at 3da8e16c that passes this check today:
#   - Rule 1 follows direct calls only. A listed function between an unlisted caller and
#     an open listed function can also be entered through its address, and that way in
#     goes unchecked (d12_intermediary_address_taken).
#   - Rule 1 hands contexts down a chain of listed functions for six rounds. A chain
#     longer than that leaves its deepest edge with no context, so it is never checked
#     (d13_long_chain).
#   - Rule 2 counts a flag's stores only through rip-relative operands at its exact
#     address. A store through another pointer into a structure whose address is taken
#     (d11_offset_in_taken_struct), or through an absolute address
#     (d10_absolute_overwrite), is not seen.
#   - An init-flag review checks that the flag byte is stored once, by the named
#     constant's initializer or __crystal_main, and that this function tests the needed
#     CPUID bits. It does not check that the stored value comes from those bits
#     (d16_init_flag_main_tests_bits).
#   - A block that no direct branch reaches inherits the facts of the function's
#     indirect jumps, even when it is really entered through an address taken elsewhere
#     or by the unwinder (d18_orphan_after_indirect_jump).
#
# Floors:
#
#   x86-64    the x86-64 baseline as qemu64 models it: SSE, SSE2, SSE3 and CMPXCHG16B.
#             Above it: SSSE3, SSE4.1, SSE4.2, POPCNT, LZCNT, BMI1, BMI2, ADX, MOVBE,
#             AES-NI, PCLMULQDQ, SHA, RDRAND/RDSEED, XSAVE, and every VEX or EVEX
#             instruction (AVX, AVX2, FMA, F16C, AVX-512, vzeroupper) on any register.
#             TZCNT is allowed: it is `rep bsf`, which every x86-64 CPU runs as BSF.
#   core2     Homebrew's x86_64 bottle floor (hardware.rb INTEL_64BIT_OLDEST_CPU = :core2):
#             the x86-64 floor plus SSSE3, which homebrew-core's C and C++ code is
#             built for. This floor is the agent-crystal tap's addition.
#   armv8.0   `generic` AArch64: Armv8.0-A with NEON. Above it: LSE atomics, RCPC,
#             dotprod, I8MM, BF16, SVE/SME, CRC32, AES/SHA/PMULL/SHA3, FP16 arithmetic
#             and the Armv8.5 flag and rounding instructions.
#   apple-m1  the M1 core. Above it: I8MM, BF16 and SVE/SME (M2 and later).
#
# An instruction above the floor passes when one of these holds:
#
#   1. Its function is on the list list_dispatched_functions.rb reads from the source the
#      binary was built from (--dispatched FILE): a def marked @[TargetFeature] (LLVM
#      never inlines one into a caller without the feature, so its code stays under its
#      own name), a def that runs inline assembly (Beryl writes each processor path as
#      assembly; its caller checks ProcessorFeatures before calling it), or a method of
#      a type that keeps a processor predicate's answer in its state.
#      On x86-64 the list is checked against the binary too. A listed function whose
#      code above the floor does not all pass rule 2 by itself is analyzed once for each
#      way it is entered: every direct call or tail jump to it, from any function, listed
#      or not, hands it the CPU facts known at the call site and the argument registers
#      that hold a flag there (Beryl's double_into(..., wide) gets `wide` as a flag byte,
#      or as zero on the caller's path without the flag). Its code must then pass rule 2
#      for every caller. A listed caller is itself analyzed once for each of its own
#      callers, so a chain of listed functions is proven from the first unlisted caller
#      down, and a listed function between them that runs nothing above the floor is no
#      longer trusted. Taking its address fails, since indirect calls cannot be followed.
#      Three kinds are not proven this way, and each is named in the output: the BMI2,
#      ADX and AVX-512 (IFMA) code in instance methods of Beryl's IFMA modulus types, which
#      exist only when their predicate held, and of the RSA keys, which reach it only
#      through their gated @modulus_in_digits (VEX and ymm instructions there pass only
#      after AVX-512 has run on every path to them); and the reviewed exceptions of
#      --reviewed FILE (scripts/cpu_floor_reviewed.txt).
#   2. x86-64: every path to it passes branches that prove the CPUID bits its instruction
#      class needs. Each function's control-flow graph is built from its disassembly,
#      and a forward analysis finds the CPU facts known at each block: the facts every
#      path into the block has proven. A conditional branch proves facts on one of its
#      edges when it tests a CPUID result (`testl $0x100, %ebx` after leaf 7 proves BMI2
#      on the nonzero edge; `notl %ecx; testl $0x18000000, %ecx` proves OSXSAVE and AVX
#      on the zero edge), or a byte or word in memory whose every store is known.
#      The facts a stored value carries come from the code that stores it: the CPUID leaf,
#      register and bit it holds (masks and shifts followed, so `shrl $5, %ebx` without
#      `andl $1` holds eight bits and proves nothing), the facts known where it is stored,
#      and, for a value copied or combined from other stored values (Beryl's
#      HAS_GALOIS_COUNTER_MODE_INSTRUCTIONS from HAS_AES_INSTRUCTIONS, the GCM
#      VECTOR_REGISTER_BITSIZE of 0, 256 or 512), their facts. A test that a value is
#      nonzero, or equals a constant, proves what every store of a matching value carries.
#      Every store to the address in the binary counts, so a byte overwritten with 1
#      elsewhere, or one whose address is taken, or one with no store at all, proves
#      nothing. Registers that hold such a value (loaded, copied, masked or ANDed with
#      another) are followed through the graph, and hold it at a join only if they do on
#      every path in. Instruction classes need: SSSE3 leaf 1 ECX bit 9; SSE4.1 bit 19;
#      SSE4.2 bit 20; POPCNT bit 23; MOVBE bit 22; AES bit 25; PCLMULQDQ bit 1; FMA bit 12
#      and F16C bit 29 with AVX; LZCNT leaf 0x80000001 ECX bit 5; BMI1, BMI2, ADX and SHA
#      leaf 7 EBX bits 3, 8, 19 and 29; AVX OSXSAVE and AVX (leaf 1 ECX bits 27 and 28)
#      and XCR0 bits 1 and 2 from xgetbv; AVX2 integer instructions on 256-bit registers
#      also leaf 7 EBX bit 5; VAES and VPCLMULQDQ on 256 or 512 bits leaf 7 ECX bits 9 and
#      10; AVX-512 leaf 7 EBX bit 16, XCR0 bits 5 to 7, bit 31 (VL) on 128 or 256 bits and
#      bit 21 for IFMA; xgetbv OSXSAVE. A constant table inside a function (Beryl keeps
#      them after its assembly) is skipped, and the code after it is disassembled again
#      from the branch target; the skipped bytes are decoded too, and an instruction
#      above the floor in them fails the binary.
#   3. arm64: it is an LSE instruction in libgcc's outline-atomics helper
#      (__aarch64_<op><size>_<order>), whose body loads __aarch64_have_lse_atomics and
#      branches on it (cbz) before the LSE instruction; that shape is checked.
#      A constant table inside an arm64 function (Beryl's SHA round constants) is dropped
#      as data only when the register an `adr` points at it is used for nothing but loads
#      and nothing branches into it (without_arm_tables).
#
# usage: ruby scripts/check_cpu_floor.rb --floor FLOOR [--objdump OBJDUMP] [--dispatched FILE]... [--reviewed FILE] [--list-call-edges] BINARY...
require "open3"
require "set"

X86_SETS = {
  "SSSE3" => %w[pshufb phaddw phaddd phaddsw phsubw phsubd phsubsw pmaddubsw pmulhrsw psignb psignw psignd pabsb pabsw pabsd palignr],
  "SSE4.1" => %w[pblendvb blendps blendpd blendvps blendvpd pblendw dpps dppd extractps insertps pminsb pminsd pminuw pminud pmaxsb pmaxsd pmaxuw pmaxud pmovsxbw pmovsxbd pmovsxbq pmovsxwd pmovsxwq pmovsxdq pmovzxbw pmovzxbd pmovzxbq pmovzxwd pmovzxwq pmovzxdq pmuldq pmulld ptest roundps roundpd roundss roundsd pcmpeqq packusdw pextrb pextrd pextrq pinsrb pinsrd pinsrq phminposuw mpsadbw movntdqa],
  "SSE4.2" => %w[pcmpgtq pcmpestri pcmpestrm pcmpistri pcmpistrm crc32b crc32w crc32l crc32q crc32],
  "POPCNT" => %w[popcnt popcntw popcntl popcntq],
  "LZCNT" => %w[lzcnt lzcntw lzcntl lzcntq],
  "BMI1" => %w[andn andnl andnq bextr bextrl bextrq blsi blsil blsiq blsmsk blsmskl blsmskq blsr blsrl blsrq],
  "BMI2" => %w[bzhi bzhil bzhiq mulx mulxl mulxq pdep pdepl pdepq pext pextl pextq rorx rorxl rorxq sarx sarxl sarxq shlx shlxl shlxq shrx shrxl shrxq],
  "MOVBE" => %w[movbe movbew movbel movbeq],
  "ADX" => %w[adcx adcxl adcxq adox adoxl adoxq],
  "AES" => %w[aesenc aesenclast aesdec aesdeclast aesimc aeskeygenassist],
  "PCLMUL" => %w[pclmulqdq pclmullqlqdq pclmulhqlqdq pclmullqhqdq pclmulhqhqdq],
  "SHA" => %w[sha1rnds4 sha1nexte sha1msg1 sha1msg2 sha256rnds2 sha256msg1 sha256msg2],
  "RDRAND" => %w[rdrand rdrandw rdrandl rdrandq],
  "RDSEED" => %w[rdseed rdseedw rdseedl rdseedq],
  "XSAVE" => %w[xgetbv xsave xsaveopt xsavec xrstor],
}.each_with_object({}) { |(set, list), by_mnemonic| list.each { |mnemonic| by_mnemonic[mnemonic] = set } }

# The CPU facts each instruction class needs, as LEAF.REGISTER.BIT (leaf 7 is subleaf 0)
# or xcr0.BIT (XCR0 from xgetbv with ECX 0).
AVX_STATE = %w[1.ecx.27 1.ecx.28 xcr0.1 xcr0.2].freeze
AVX512_STATE = (AVX_STATE + %w[xcr0.5 xcr0.6 xcr0.7 7.ebx.16]).freeze
AVX_IMPLIES = Set["1.ecx.0", "1.ecx.9", "1.ecx.19", "1.ecx.20", "1.ecx.23"].freeze
X86_REQUIREMENTS = {
  "SSSE3" => %w[1.ecx.9], "SSE4.1" => %w[1.ecx.19], "SSE4.2" => %w[1.ecx.20], "POPCNT" => %w[1.ecx.23],
  "LZCNT" => %w[0x80000001.ecx.5], "BMI1" => %w[7.ebx.3], "BMI2" => %w[7.ebx.8], "MOVBE" => %w[1.ecx.22],
  "ADX" => %w[7.ebx.19], "AES" => %w[1.ecx.25], "PCLMUL" => %w[1.ecx.1], "SHA" => %w[7.ebx.29],
  "RDRAND" => %w[1.ecx.30], "RDSEED" => %w[7.ebx.18], "XSAVE" => %w[1.ecx.27],
  "AVX (VEX)" => AVX_STATE, "AVX/AVX2 (ymm)" => AVX_STATE, "FMA" => AVX_STATE + %w[1.ecx.12],
  "F16C" => AVX_STATE + %w[1.ecx.29], "AVX-512" => AVX512_STATE,
}.freeze
# VEX instructions that AVX2 added on 128-bit registers too.
AVX2_ONLY_MNEMONIC = /\Av(?:pbroadcast|pblendd|psllv|psrlv|psrav|pmaskmov|gather|pgather|broadcasti128|inserti128|extracti128|perm2i128|permq|permd\b)/
# Leaves whose answer depends on the subleaf in ECX.
LEAVES_WITH_SUBLEAVES = [4, 7, 0xb, 0xd, 0xf, 0x10, 0x12, 0x14, 0x17, 0x18, 0x1d, 0x1e, 0x1f, 0x20, 0x23, 0x24].freeze

# The IFMA moduli (PublicModulus, PrimePair) are built only after PublicModulus.usable_for?
# holds, and the RSA keys reach that code only through their optional @modulus_in_digits,
# which is set the same way. So instance methods of these types run their BMI2, ADX and
# AVX-512 (IFMA) code, which a floor build gets only from Beryl's inline assembly, with
# no check at the call site. Those three classes pass named, and no other class does.
# A VEX or ymm instruction in such a method passes only where an AVX-512 instruction has
# already run on every path to it (object_state_remaining): a CPU that ran it has AVX and
# AVX2. Compiler-vectorized AVX or AVX2 anywhere else in these methods still fails.
OBJECT_STATE_TYPE = /\A_?\*(?:(?:Crystal|Grant|AssetPipeline|Shards)::)?Beryl::Crypto::V1::(?:RivestShamirAdleman::(?:PrivateKey|PublicKey)|MontgomeryMultiplicationWithIntegerFusedMultiplyAdd::(?:PrimePair|PublicModulus))#/
OBJECT_STATE_SETS = Set["BMI2", "ADX", "AVX-512"].freeze
OBJECT_STATE_AFTER_AVX512_SETS = Set["AVX (VEX)", "AVX/AVX2 (ymm)"].freeze
# The namespaces Beryl and Grant are vendored under; a reviewed symbol matches each copy.
VENDORED_PREFIX = "(?:(?:Crystal|Grant|AssetPipeline|Shards)::)?".freeze

ARM_RULES = [
  ["LSE atomics (v8.1)", /\A(ldadd|ldclr|ldeor|ldset|ldsmax|ldsmin|ldumax|ldumin|stadd|stclr|steor|stset|swp|casp?)(a|l|al)?(b|h)?\z/],
  ["RCPC (v8.3)", /\Aldapr/],
  ["dotprod (v8.2)", /\A(sdot|udot)\z/],
  ["I8MM (v8.6)", /\A(smmla|ummla|usmmla|usdot|sudot)\z/],
  ["BF16 (v8.6)", /\A(bfcvt|bfcvtn2?|bfdot|bfmmla|bfmlal[bt])\z/],
  ["SVE/SME", /\A(smstart|smstop|ptrue|whilelo|ld1[bhwd]|st1[bhwd])\z/],
  ["CRC32", /\Acrc32/],
  ["AES/SHA/PMULL/SHA3", /\A(aese|aesd|aesmc|aesimc|sha1[a-z0-9]*|sha256[a-z0-9]*|sha512[a-z0-9]*|pmull2?|eor3|rax1|xar|bcax)\z/],
  ["v8.5 (flagm/frint)", /\A(frint32[xz]|frint64[xz]|axflag|xaflag|cfinv)\z/],
].freeze
ABOVE_APPLE_M1 = ["I8MM (v8.6)", "BF16 (v8.6)", "SVE/SME"].freeze
OUTLINE_ATOMICS_HELPER = /\A__aarch64_(?:cas|casp|swp|ldadd|ldclr|ldeor|ldset)(?:1|2|4|8|16)_(?:relax|acq|rel|acq_rel|sync)\z/

FUNCTION_HEADER = /\A[0-9a-f]+ <(.*)>:\s*\z/
INSTRUCTION_LINE = /\A\s*([0-9a-f]+):\s+(?:(?:lock|rep|repe|repz|repne|repnz|notrack|data16|bnd|cs|ds)\s+)*([a-z][a-z0-9.]*)\b\s*(.*)\z/
ADDRESS_NOTE = /#\s*(?:0x)?([0-9a-f]+)/
BRANCH_TARGET = /\A(?:0x)?([0-9a-f]+)\s+</
CONDITIONAL_BRANCH = /\Aj(?!mp)[a-z]+\z/
UNCONDITIONAL_BRANCH = /\Ajmpq?\z/
ENDS_FLOW = /\A(?:jmpq?|retq?|ud2|hlt)\z/

Instruction = Struct.new(:address, :mnemonic, :operands)

floor = nil
objdump = "objdump"
list_of_dispatched_files = []
reviewed_file = nil
is_listing_call_edges = false
list_of_binaries = []
list_of_arguments = ARGV.dup
until list_of_arguments.empty?
  argument = list_of_arguments.shift
  case argument
  when "--floor" then floor = list_of_arguments.shift
  when "--objdump" then objdump = list_of_arguments.shift
  when "--dispatched" then list_of_dispatched_files << list_of_arguments.shift
  when "--reviewed" then reviewed_file = list_of_arguments.shift
  when "--list-call-edges" then is_listing_call_edges = true
  else list_of_binaries << argument
  end
end
abort "usage: check_cpu_floor.rb --floor x86-64|core2|armv8.0|apple-m1 [--objdump OBJDUMP] [--dispatched FILE]... [--reviewed FILE] [--list-call-edges] BINARY..." unless %w[x86-64 core2 armv8.0 apple-m1].include?(floor) && !list_of_binaries.empty?

# The x86 instruction sets the floor runs although qemu64 does not: core2 adds SSSE3.
SET_OF_SETS_AT_FLOOR = (floor == "core2" ? Set["SSSE3"] : Set.new).freeze

# "TYPE SEP NAME" lines from list_dispatched_functions.rb, as symbol patterns. A Crystal
# symbol is *TYPE::name<args>:return for a class method and *TYPE#name<args>:return for
# an instance method; a method inherited from a module reads *TYPE~at~MODULE#name.
# Mach-O symbols carry a leading underscore and write ~at~ as @.
def dispatched_pattern(line)
  type_name, _separator, method_name = line.split(" ", 3)
  name_pattern = method_name.split("*", -1).map { |part| Regexp.escape(part) }.join("[A-Za-z0-9_]*")
  return /\A_?\*#{name_pattern}(?:<|:|\.|\z)/ if type_name == "<top>"

  list_of_segments = type_name.split("::")
  is_open_ended = list_of_segments.last == "*"
  list_of_segments.pop if is_open_ended
  type_pattern = list_of_segments.map { |segment| Regexp.escape(segment) + "(?:\\([^)]*\\))?" }.join("::")
  type_pattern += "(?:::[A-Za-z0-9_]+(?:\\([^)]*\\))?)*" if is_open_ended
  /\A_?\*(?:[^<]*(?:~at~|@))?#{type_pattern}(?:::|#)#{name_pattern}(?:<|:|\.|\z)/
end

# A constant's initializer (~TYPE::NAME:const_init) of a type named exactly in the list
# runs that type's dispatched code once (ProcessorFeatures reads XCR0 with xgetbv only
# after CPUID reports OSXSAVE), so it counts as dispatched too.
def const_init_pattern(type_name)
  /\A_?~#{Regexp.escape(type_name)}::[A-Z][A-Z0-9_]*:const_init\z/
end

list_of_all_lines = list_of_dispatched_files.flat_map do |path|
  File.readlines(path).map(&:chomp).reject { |line| line.strip.empty? || line.start_with?("#") }
end
# "<asm> MNEMONIC" lines name the mnemonics of Beryl's assembly templates; the gate no
# longer passes code by its mnemonics, so they are read and ignored.
list_of_dispatched_lines = list_of_all_lines.reject { |line| line.start_with?("<asm> ") }
list_of_exact_types = list_of_dispatched_lines.map { |line| line.split(" ", 3).first }.reject { |type_name| type_name.include?("*") || type_name == "<top>" }.uniq
list_of_dispatched_patterns = list_of_dispatched_lines.map { |line| dispatched_pattern(line) } + list_of_exact_types.map { |type_name| const_init_pattern(type_name) }

# A reviewed symbol, matched from the start of the function's symbol, in each vendored copy.
def reviewed_symbol_pattern(symbol)
  /\A_?\*#{VENDORED_PREFIX}#{Regexp.escape(symbol)}/
end

# Reviewed exceptions to the call-site proof (--reviewed FILE):
#   init-flag SYMBOL SETS FLAG -- reason
#   known-defect SYMBOL SETS -- reason
list_of_reviewed = (reviewed_file ? File.readlines(reviewed_file) : []).map(&:strip).reject { |line| line.empty? || line.start_with?("#") }.map do |line|
  fields, reason = line.split(" -- ", 2)
  kind, symbol, sets, flag = fields.split(" ")
  abort "#{reviewed_file}: unknown kind #{kind}" unless %w[init-flag known-defect].include?(kind)
  abort "#{reviewed_file}: an init-flag line names its flag constant (TYPE::NAME) after its sets" if kind == "init-flag" && flag.to_s.empty?
  list_of_sets = sets.to_s.split(",").map(&:strip)
  list_of_sets.each { |set| abort "#{reviewed_file}: unknown instruction set #{set}" unless X86_REQUIREMENTS.key?(set) }
  { kind: kind, symbol: symbol, pattern: reviewed_symbol_pattern(symbol), sets: list_of_sets.to_set, flag: flag, reason: reason.to_s.strip }
end

def x86_set_of(instruction)
  mnemonic, operands = instruction.mnemonic, instruction.operands
  return nil if mnemonic.start_with?("tzcnt")

  set = X86_SETS[mnemonic]
  return (SET_OF_SETS_AT_FLOOR.include?(set) ? nil : set) if set
  return nil unless mnemonic.start_with?("v") && !%w[verr verw].include?(mnemonic)
  return "AVX-512" if operands.match?(/%zmm|%k[0-7]\b|\{|%[xy]mm(?:1[6-9]|2[0-9]|3[01])\b/) || mnemonic.start_with?("vpmadd52")
  return "FMA" if mnemonic.match?(/\Avfn?m(add|sub)/)
  return "F16C" if mnemonic.match?(/\Avcvt(ph2ps|ps2ph)\z/)
  return "AVX/AVX2 (ymm)" if operands.include?("%ymm")

  "AVX (VEX)"
end

# The CPU facts the x86 instruction (of *set*) needs before it runs.
def x86_requirement_of(instruction, set)
  mnemonic, operands = instruction.mnemonic, instruction.operands
  list_of_facts = X86_REQUIREMENTS.fetch(set).dup
  list_of_facts << "1.ecx.26" if set == "XSAVE" && mnemonic != "xgetbv"
  if mnemonic.start_with?("v")
    is_wide = operands.match?(/%[yz]mm/)
    list_of_facts << "7.ebx.5" if set == "AVX/AVX2 (ymm)" && mnemonic.match?(/\Avp(?!ermil)|\Av(?:inserti128|extracti128|perm2i128|broadcasti128|gather|movntdqa)/)
    list_of_facts << "7.ebx.5" if mnemonic.match?(AVX2_ONLY_MNEMONIC)
    if mnemonic.start_with?("vaes")
      list_of_facts << "1.ecx.25"
      list_of_facts << "7.ecx.9" if is_wide
    end
    if mnemonic.start_with?("vpclmul")
      list_of_facts << "1.ecx.1"
      list_of_facts << "7.ecx.10" if is_wide
    end
    list_of_facts << "7.ebx.21" if mnemonic.start_with?("vpmadd52")
    list_of_facts << "7.ebx.31" if set == "AVX-512" && !operands.include?("%zmm")
  end
  list_of_facts.to_set
end

def arm_set_of(instruction, floor)
  mnemonic, operands = instruction.mnemonic, instruction.operands
  set = ARM_RULES.find { |_, rule| mnemonic.match?(rule) }&.first
  set ||= "SVE/SME" if operands.match?(/\bz\d+\.|\bp\d+\/[zm]\b|\bza\b/)
  set ||= "FP16 arithmetic (v8.2)" if mnemonic.match?(/\Af(add|sub|mul|div|madd|msub|nmul|sqrt|abs|neg|cmp|max|min)/) && operands.match?(/\bh\d+\b|\.[48]h\b/)
  return nil unless set
  return nil if floor == "apple-m1" && !ABOVE_APPLE_M1.include?(set)

  set
end

def parse_disassembly(disassembly)
  list_of_functions = []
  disassembly.each_line do |line|
    line = line.chomp
    if (match = line.match(FUNCTION_HEADER))
      list_of_functions << [match[1], [], line[/\A[0-9a-f]+/].to_i(16)]
    elsif (match = line.match(INSTRUCTION_LINE)) && !list_of_functions.empty?
      # llvm-objdump's annotations (`# imm = 0x200`, `# zmm13 = mem[...]`) are dropped, so
      # the only comment left is the address a rip-relative operand names.
      list_of_functions.last[1] << Instruction.new(match[1].to_i(16), match[2], match[3].sub(/\s*#[^#<]*=[^#]*/, "").strip)
    elsif (match = line.match(/\A\s+(#\s*(?:0x)?[0-9a-f]+\s*<.*)\z/)) && !list_of_functions.empty? && !list_of_functions.last[1].empty?
      # llvm-objdump puts the address note on its own line after an annotation.
      list_of_functions.last[1].last.operands += " #{match[1]}"
    end
  end
  list_of_functions
end

# Constant tables whose bytes decode to instructions above the floor: [function, table
# address, count]. Each fails the binary.
$list_of_hidden_tables = []

def read_functions(objdump, path, is_x86 = false)
  disassembly, status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", path)
  abort "objdump failed on #{path}" unless status.success?
  list_of_functions = parse_disassembly(disassembly)
  return without_arm_tables(list_of_functions) unless is_x86

  list_of_functions.each_with_index.map do |(name, list_of_instructions, start), position|
    finish = list_of_functions[position + 1] ? list_of_functions[position + 1][2] : nil
    [name, resynchronized(objdump, path, name, list_of_instructions, start, finish)]
  end
end

# Beryl's assembly keeps constant tables inside its functions, after an unconditional
# jump or return, and reads them with `lea TABLE(%rip)`. A linear disassembly decodes
# the table as instructions and can run past the next real instruction, so a branch
# targets an address that is not an instruction start. Each such function is
# disassembled again from the branch target, and the bytes from the table (the last
# address a `lea` in the function points to before the target) up to the target are
# dropped as data. A table that does not follow an unconditional jump or return, or
# that no `lea` points to, keeps its decoded bytes, which then count as instructions.
# The dropped bytes are decoded first: if they hold an instruction above the floor, the
# table is not dropped and the binary fails, since code can be hidden that way and
# reached through an indirect call.
def resynchronized(objdump, path, name, list_of_instructions, start, finish)
  16.times do
    break if list_of_instructions.empty? || finish.nil?

    set_of_addresses = list_of_instructions.map(&:address).to_set
    # [branch address, target] for each branch whose target is not an instruction start.
    list_of_lost_branches = list_of_instructions.map { |instruction| instruction.mnemonic.start_with?("j") ? [instruction.address, branch_target(instruction)] : nil }
                                                .compact.select { |_, target| target && target > start && target < finish && !set_of_addresses.include?(target) }
    break if list_of_lost_branches.empty?

    list_of_table_addresses = list_of_instructions.map { |instruction| instruction.mnemonic.start_with?("lea") ? instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) : nil }.compact.uniq
    # The first lost target with a table before it that follows an unconditional jump or
    # return, branched to from code before the table; a lost target with none is left.
    lost_target, table, before_table = list_of_lost_branches.uniq.sort_by { |branch, target| [target, branch] }.lazy.map do |branch, target|
      candidate = list_of_table_addresses.select { |address| address < target && address > start }.max
      # Only a branch from the code before the table counts: the table's own bytes,
      # decoded as instructions, branch anywhere.
      next nil unless candidate && branch < candidate

      candidate_before = list_of_instructions.select { |instruction| instruction.address < candidate }
      is_after_flow_end = candidate_before.last && candidate_before.last.mnemonic.match?(/\A(?:jmpq?|retq?|ud2|int3|nop[a-z]*)\z/) &&
                          candidate_before.reverse.find { |instruction| !instruction.mnemonic.start_with?("nop") && instruction.mnemonic != "int3" }&.mnemonic&.match?(/\A(?:jmpq?|retq?|ud2)\z/)
      is_after_flow_end ? [target, candidate, candidate_before] : nil
    end.reject(&:nil?).first
    break unless lost_target

    # The table decoded from its own start, so code placed there is seen as it would run.
    table_disassembly, table_status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", "--start-address=0x#{table.to_s(16)}",
                                                     "--stop-address=0x#{lost_target.to_s(16)}", path)
    break unless table_status.success?

    hidden_count = (parse_disassembly(table_disassembly).flat_map { |_, list, _| list } +
                    list_of_instructions.select { |instruction| instruction.address >= table && instruction.address < lost_target }).count { |instruction| x86_set_of(instruction) }
    if hidden_count > 0
      $list_of_hidden_tables << [name, table, hidden_count]
      break
    end

    disassembly, status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", "--start-address=0x#{lost_target.to_s(16)}",
                                         "--stop-address=0x#{finish.to_s(16)}", path)
    break unless status.success?

    list_of_instructions = before_table + parse_disassembly(disassembly).flat_map { |_, list, _| list }
  end
  without_aligned_tables(objdump, path, name, list_of_instructions, start, finish)
end

ARM_BRANCH = /\A(?:b|bl|b\.[a-z]+|cbn?z|tbn?z)\z/
ARM_ENDS_FLOW = /\A(?:b|br|ret|retaa|retab|brk|udf)\z/
ARM_INDIRECT_BRANCH = /\Ab(?:l)?r(?:aaz?|abz?)?\z/
ARM_CODE_ADDRESS = /(?:\A|,\s*)(?:0x)?([0-9a-f]+)\s*<.*>\s*\z/

# The address a direct arm64 branch, cbz or tbz names, or nil.
def arm_branch_target(instruction)
  return nil unless instruction.mnemonic.match?(ARM_BRANCH)

  instruction.operands[ARM_CODE_ADDRESS, 1]&.to_i(16)
end

# Beryl's arm64 assembly keeps constant tables (SHA round constants) inside its functions
# too: after an unconditional `b` or `ret`, read through a register set by `adr`. The
# instructions are 4 bytes each, so the code after a table decodes in step, but the
# table's own bytes decode to junk, much of it SVE. A region is dropped as data when all
# of these hold:
#   - the function has no indirect branch (`br`, `blr` or their pointer-authenticated
#     forms) outside the region, so no computed address can run the bytes;
#   - it starts at the address an `adr` in the same function names, right after an
#     unconditional `b`, `br` or `ret`;
#   - it runs up to the first address the code before it branches to past its start, or
#     to the end of the function;
#   - no branch in the binary lands inside it, and no instruction outside that `adr`
#     names an address inside it;
#   - every use of the `adr` register, up to the table, is the base of a load
#     (`ldr q28, [x12, #0x10]`), so the bytes are only ever read as data, never run.
# The decoded bytes are not checked for instructions above the floor, since constants
# decode to SVE at random; the load-only rule is what shows they cannot run.
def without_arm_tables(list_of_functions)
  # [source, named address] for every instruction that names a code address.
  list_of_references = list_of_functions.flat_map do |_, list_of_instructions, _|
    list_of_instructions.map do |instruction|
      target = instruction.operands[ARM_CODE_ADDRESS, 1]
      target ? [instruction.address, target.to_i(16)] : nil
    end.compact
  end

  list_of_functions.each_with_index.map do |(name, list_of_instructions, start), position|
    finish = list_of_functions[position + 1] ? list_of_functions[position + 1][2] : nil
    next [name, list_of_instructions] if finish.nil?

    list_of_instructions.select { |instruction| instruction.mnemonic == "adr" }.each do |adr|
      register, table = adr.operands[/\A(x\d+)/, 1], adr.operands[ARM_CODE_ADDRESS, 1]&.to_i(16)
      next unless register && table && table > adr.address && table < finish

      before_table = list_of_instructions.select { |instruction| instruction.address < table }
      next unless before_table.last && before_table.last.address == table - 4 && before_table.last.mnemonic.match?(ARM_ENDS_FLOW)

      anchor = before_table.map { |instruction| arm_branch_target(instruction) }.compact.select { |target| target > table && target < finish }.min || finish
      # References from the table's own bytes, decoded as junk, do not count.
      next if list_of_instructions.any? { |instruction| (instruction.address < table || instruction.address >= anchor) && instruction.mnemonic.match?(ARM_INDIRECT_BRANCH) }
      next if list_of_references.any? do |source, address|
        next false if source == adr.address || (source >= table && source < anchor)

        address >= table && address < anchor
      end

      register_family = register[1..-1]
      is_load_only = before_table.select { |instruction| instruction.address > adr.address }.all? do |instruction|
        mentions = instruction.operands.scan(/\b[xw]#{register_family}\b/).size
        next true if mentions.zero?

        instruction.mnemonic.start_with?("ld") && instruction.operands.scan(/\[x#{register_family}\b/).size == mentions &&
          !instruction.operands.match?(/\[x#{register_family}[^\]]*\]!|\[x#{register_family}\],/)
      end
      next unless is_load_only

      list_of_instructions = list_of_instructions.reject { |instruction| instruction.address >= table && instruction.address < anchor }
    end
    [name, list_of_instructions]
  end
end

# A table whose bytes happen to decode in step with the code after it leaves no lost
# branch target, so it is found by its reference instead: an address the function reads
# rip-relative (`lea TABLE(%rip)`, `vpaddd TABLE(%rip), ...`) that follows an unconditional
# jump or return, up to the first address the code before it branches to. Nothing outside
# may branch into the bytes in between, and they must hold no instruction above the floor.
def without_aligned_tables(objdump, path, name, list_of_instructions, start, finish)
  return list_of_instructions if finish.nil?

  list_of_references = list_of_instructions.map { |instruction| instruction.operands.include?("(%rip)") || instruction.mnemonic.start_with?("lea") ? instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) : nil }
                                           .compact.select { |address| address > start && address < finish }.uniq.sort
  list_of_references.each do |table|
    before_table = list_of_instructions.select { |instruction| instruction.address < table }
    last_code = before_table.reverse.find { |instruction| !instruction.mnemonic.start_with?("nop") && instruction.mnemonic != "int3" }
    next unless last_code && last_code.mnemonic.match?(/\A(?:jmpq?|retq?|ud2)\z/)

    list_of_anchors = before_table.map { |instruction| instruction.mnemonic.start_with?("j") ? branch_target(instruction) : nil }.compact.select { |target| target > table }
    anchor = list_of_anchors.min
    next unless anchor && anchor < finish

    list_of_table_instructions = list_of_instructions.select { |instruction| instruction.address >= table && instruction.address < anchor }
    next if list_of_table_instructions.empty?

    is_entered = list_of_instructions.any? do |instruction|
      next false if instruction.address >= table && instruction.address < anchor

      target = instruction.mnemonic.start_with?("j") || instruction.mnemonic.start_with?("call") ? branch_target(instruction) : nil
      target && target >= table && target < anchor
    end
    next if is_entered

    hidden_count = list_of_table_instructions.count { |instruction| x86_set_of(instruction) }
    if hidden_count > 0
      $list_of_hidden_tables << [name, table, hidden_count]
      next
    end

    after_table = list_of_instructions.select { |instruction| instruction.address >= anchor }
    unless after_table.first && after_table.first.address == anchor
      disassembly, status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", "--start-address=0x#{anchor.to_s(16)}",
                                           "--stop-address=0x#{finish.to_s(16)}", path)
      next unless status.success?

      after_table = parse_disassembly(disassembly).flat_map { |_, list, _| list }
    end
    list_of_instructions = before_table + after_table
  end
  list_of_instructions
end

# The address ranges of the binary's zero-initialized sections (.bss), from objdump -h:
# llvm-objdump marks them BSS; GNU objdump lists ALLOC without CONTENTS.
def zero_initialized_ranges(objdump, path)
  output, status = Open3.capture2(objdump, "-h", path)
  return [] unless status.success?

  list_of_ranges = []
  list_of_lines = output.lines
  list_of_lines.each_with_index do |line, index|
    match = line.chomp.match(/\A\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\b(.*)\z/)
    next unless match && !match[1].start_with?(".tbss")

    flags = match[4].to_s + (list_of_lines[index + 1] || "")
    is_zero = match[4].to_s.include?("BSS") || (flags.include?("ALLOC") && !flags.include?("CONTENTS") && match[4].to_s !~ /TEXT|DATA/)
    list_of_ranges << (match[3].to_i(16)...(match[3].to_i(16) + match[2].to_i(16))) if is_zero
  end
  list_of_ranges
end

# The register an operand names, by family: %al, %ax, %eax and %rax are all "ax";
# %sil and %rsi are "si"; %r8b and %r8 are "r8". nil for any other operand.
def register_family(operand)
  case operand.strip.delete_prefix("%")
  when /\Ar(\d+)[bwd]?\z/ then "r#{Regexp.last_match(1)}"
  when /\A[re]?([abcd])[xlh]\z/ then "#{Regexp.last_match(1)}x"
  when /\A[re]?(si|di|bp|sp)l?\z/ then Regexp.last_match(1)
  end
end

# The width in bits of a general register operand, or nil (%ah and the like count as nil:
# they are the second byte).
def register_width(operand)
  case operand.strip.delete_prefix("%")
  when /\Ar\d+b\z/, /\A[abcd]l\z/, /\A(?:sil|dil|bpl|spl)\z/ then 8
  when /\Ar\d+w\z/, /\A[abcd]x\z/, /\A(?:si|di|bp|sp)\z/ then 16
  when /\Ar\d+d\z/, /\Ae(?:[abcd]x|si|di|bp|sp)\z/ then 32
  when /\Ar\d+\z/, /\Ar(?:[abcd]x|si|di|bp|sp)\z/ then 64
  end
end

# The operands of an AT&T instruction, split at the commas outside parentheses.
def operands_of(instruction)
  instruction.operands.sub(/\s*#.*\z/, "").scan(/(?:\([^)]*\)|[^,(])+/).map(&:strip).reject(&:empty?)
end

def rip_relative_address(instruction, operand)
  return nil unless operand.end_with?("(%rip)")

  instruction.operands[ADDRESS_NOTE, 1]&.to_i(16)
end

# The width in bytes of the memory operand of *instruction*: from its size suffix
# (llvm-objdump writes movb, cmpl; both write movzbl), or from its register operand as
# GNU objdump prints it without a suffix. nil when unknown.
def memory_width(instruction, list_of_operands)
  mnemonic = instruction.mnemonic
  return 1 if mnemonic.match?(/\Aset[a-z]+\z/)
  return (Regexp.last_match(1) == "b" ? 1 : 2) if mnemonic =~ /\Amov[zs]([bw])[wlq]\z/
  return 4 if mnemonic == "movslq"
  if mnemonic =~ /\A(?:mov|cmp|test|and|or|xor|add|sub|inc|dec|not|neg|adc|sbb|xchg|bt|bts|btr|btc|shl|shr|sar|sal|rol|ror|xadd|cmpxchg)([bwlq])\z/
    return { "b" => 1, "w" => 2, "l" => 4, "q" => 8 }[Regexp.last_match(1)]
  end
  register = list_of_operands.find { |operand| register_width(operand) }
  return register_width(register) / 8 if register
  return 64 if instruction.operands.include?("%zmm")
  return 32 if instruction.operands.include?("%ymm")
  return 16 if instruction.operands.include?("%xmm")

  nil
end

def branch_target(instruction)
  target = instruction.operands[BRANCH_TARGET, 1]
  target && target.to_i(16)
end

# The addresses every direct branch, call or jump in *list_of_instructions* targets.
def branch_target_addresses(list_of_instructions)
  list_of_instructions.map { |instruction| instruction.mnemonic.start_with?("j") ? branch_target(instruction) : nil }.compact.to_set
end

def width_mask(bits)
  (1 << bits) - 1
end

def bit_count(value)
  value.to_s(2).count("1")
end

def parse_immediate(text, bits)
  value = text.start_with?("-") ? -Integer(text.delete_prefix("-")) : Integer(text)
  value & width_mask(bits)
rescue ArgumentError
  nil
end

# --- CPU facts, for rule 2 -------------------------------------------------------------
# A fact set holds atoms:
#   [:cpu, "7.ebx.5"]                      a CPUID (or XCR0) bit known to be set;
#   [:mem, ADDRESS, BYTES, :nz, MASK]      the value stored at ADDRESS has a bit of MASK set;
#   [:mem, ADDRESS, BYTES, :eq|:ne, VALUE] it equals (or not) VALUE;
#   [:never]                               the path cannot run (a zero tested nonzero).
# A memory atom stands for the facts every store of a matching value carries, worked out
# from the stores themselves (FactEngine#cpu_facts).
#
# A register value is one of:
#   [:const, VALUE]
#   [:bits, SOURCE, SHIFT, MASK, INVERTED]  (SOURCE >> SHIFT) & MASK, of ~SOURCE when
#        INVERTED; SOURCE is [:cpuid, LEAF, REGISTER], [:xcr0] or [:mem, ADDRESS, BYTES]
#   [:lin, BITS, MULTIPLIER, ADDEND]        BITS * MULTIPLIER + ADDEND (`shll $8; addl
#        $0x100` after loading a flag byte: Beryl's VECTOR_REGISTER_BITSIZE)
#   [:nz, ATOMS]                            any value; nonzero only when ATOMS hold
#   [:alt, [[VALUE, ATOMS], ...]]           one of the values, each where its atoms hold
#        (a join of paths that set the register differently keeps each path's value)
MAX_ALTERNATIVES = 8
NEVER = [:never].freeze
EMPTY_FACTS = Set.new.freeze
CALLER_SAVED = %w[ax cx dx si di r8 r9 r10 r11].freeze
ARGUMENT_REGISTERS = %w[di si dx cx r8 r9].freeze
# Instructions that leave EFLAGS as they are.
KEEPS_FLAGS = /\A(?:j[a-z]+|mov[a-z0-9]*|lea[lq]?|push[a-z]*|pop[lqw]?|nop[a-z]*|set[a-z]+|cmov[a-z]+|xchg[a-z]*|bswap[lq]?|prefetch[a-z0-9]*|endbr(?:32|64)|vzero(?:upper|all)|not[bwlq]?|cpuid|xgetbv)\z|\Av?(?:mov|xorp|andp|andnp|orp|addp|adds|subp|subs|mulp|muls|divp|divs|sqrt|maxp|minp|shufp|unpck|cvt|pxor|pand|pandn|por|padd|psub|pmul|pmadd|psll|psrl|psra|pshuf|punpck|pack|pcmpeq|pcmpgt|pinsr|pextr|pbroadcast|broadcast|perm|insert|extract|blend|pblend|palignr|pavg|pmin|pmax|pabs|psign|phadd|phsub|aes|pclmul|sha|prol|pror|pternlog|pmovzx|pmovsx)/
IMPLICIT_WRITES = {
  "cpuid" => %w[ax bx cx dx], "xgetbv" => %w[ax dx], "rdtsc" => %w[ax dx], "rdtscp" => %w[ax cx dx],
  "cltq" => %w[ax], "cwtl" => %w[ax], "cqto" => %w[dx], "cltd" => %w[dx], "syscall" => %w[ax cx r11],
}.freeze

def cpu_key(source, bit)
  source.first == :xcr0 ? "xcr0.#{bit}" : "#{source[1]}.#{source[2]}.#{bit}"
end

def cpu_source?(source)
  source.first == :cpuid || source.first == :xcr0
end

# The atoms that hold whenever *value* is nonzero.
def nonzero_atoms(value)
  return EMPTY_FACTS if value.nil?

  case value.first
  when :const then value[1].zero? ? Set[NEVER] : EMPTY_FACTS
  when :nz then value[1]
  when :lin then value[3].zero? && !value[2].zero? ? nonzero_atoms(value[1]) : EMPTY_FACTS
  when :alt
    list_of_sides = value[1].map { |alternative, atoms| (inner = nonzero_atoms(alternative)).include?(NEVER) ? nil : inner | atoms }.compact
    list_of_sides.empty? ? Set[NEVER] : list_of_sides.reduce { |left, right| left & right }
  when :bits
    _, source, shift, mask, is_inverted = value
    return Set[NEVER] if mask.zero?
    return EMPTY_FACTS if is_inverted

    if cpu_source?(source)
      bit_count(mask) == 1 ? Set[[:cpu, cpu_key(source, mask.bit_length - 1 + shift)]] : EMPTY_FACTS
    else
      Set[[:mem, source[1], source[2], :nz, (mask << shift) & width_mask(8 * source[2])]]
    end
  else EMPTY_FACTS
  end
end

# The atoms that hold whenever *value* equals *constant* (:eq) or differs from it (:ne),
# or nil when it cannot.
def comparison_atoms(value, predicate, constant)
  return EMPTY_FACTS if value.nil?

  case value.first
  when :const then (value[1] == constant) == (predicate == :eq) ? EMPTY_FACTS : nil
  when :alt
    list_of_sides = value[1].map { |alternative, atoms| (inner = comparison_atoms(alternative, predicate, constant)) && inner | atoms }.compact
    list_of_sides.empty? ? nil : list_of_sides.reduce { |left, right| left & right }
  when :bits
    _, source, shift, mask, is_inverted = value
    if predicate == :ne && constant.zero?
      nonzero_atoms(value)
    elsif !is_inverted && !cpu_source?(source) && shift.zero? && mask == width_mask(8 * source[2])
      Set[[:mem, source[1], source[2], predicate, constant]]
    elsif predicate == :ne && constant.zero?
      nonzero_atoms(value)
    elsif predicate == :eq && !is_inverted && cpu_source?(source) && bit_count(mask) == 1
      constant == mask ? nonzero_atoms(value) : (constant.zero? ? EMPTY_FACTS : nil)
    else
      EMPTY_FACTS
    end
  when :lin
    _, bits, multiplier, addend = value
    return EMPTY_FACTS if multiplier.zero?
    return (predicate == :eq ? nil : EMPTY_FACTS) unless ((constant - addend) % multiplier).zero?

    comparison_atoms(bits, predicate, (constant - addend) / multiplier)
  when :nz then (predicate == :ne) == constant.zero? ? value[1] : EMPTY_FACTS
  else EMPTY_FACTS
  end
end

# Applies *operation* to each alternative of *value*, or to the value itself.
def mapped(value)
  return nil if value.nil?
  return yield(value) unless value.first == :alt

  alternatives(value[1].map { |alternative, atoms| [yield(alternative), atoms] })
end

# Builds an :alt value: equal values merged (their atoms intersected), a value nothing
# is known of drops the whole, and too many fall back to what nonzero implies.
def alternatives(list_of_pairs)
  by_value = {}
  list_of_pairs.each do |value, atoms|
    return nil if value.nil?

    if value.first == :alt
      value[1].each { |inner, inner_atoms| by_value[inner] = by_value.key?(inner) ? by_value[inner] & (inner_atoms | atoms) : inner_atoms | atoms }
    else
      by_value[value] = by_value.key?(value) ? by_value[value] & atoms : atoms
    end
  end
  return by_value.keys.first if by_value.size == 1
  if by_value.size > MAX_ALTERNATIVES
    atoms = nonzero_atoms([:alt, by_value.to_a])
    return atoms.empty? ? nil : [:nz, atoms]
  end

  [:alt, by_value.to_a.sort_by { |value, _| value.inspect }]
end

def truncated(value, bits)
  mapped(value) do |inner|
    case inner.first
    when :const then [:const, inner[1] & width_mask(bits)]
    when :bits then [:bits, inner[1], inner[2], inner[3] & width_mask(bits), inner[4]]
    else inner
    end
  end
end

def and_values(left, right)
  return left if left && left == right

  left, right = right, left if left && left.first == :const && !(right && right.first == :const)
  if right && right.first == :const && left && left.first == :alt
    return mapped(left) { |inner| and_values(inner, right) }
  end
  if left && left.first == :const && right && right.first == :const
    return [:const, left[1] & right[1]]
  end
  return [:const, 0] if (left && left.first == :const && left[1].zero?) || (right && right.first == :const && right[1].zero?)
  if right && right.first == :const && left && left.first == :bits
    return [:bits, left[1], left[2], left[3] & right[1], left[4]]
  end
  return left if right && right.first == :const && left && left.first == :nz

  atoms = nonzero_atoms(left) | nonzero_atoms(right)
  atoms.empty? ? nil : [:nz, atoms]
end

def shifted_left(value, count)
  mapped(value) do |inner|
    case inner.first
    when :const then [:const, (inner[1] << count) & width_mask(64)]
    when :bits then inner[4] ? nil : [:lin, inner, 1 << count, 0]
    when :lin then [:lin, inner[1], inner[2] << count, inner[3] << count]
    end
  end
end

def shifted_right(value, count)
  mapped(value) do |inner|
    case inner.first
    when :const then [:const, inner[1] >> count]
    when :bits then [:bits, inner[1], inner[2] + count, inner[3] >> count, inner[4]]
    end
  end
end

def added(value, constant)
  mapped(value) do |inner|
    case inner.first
    when :const then [:const, (inner[1] + constant) & width_mask(64)]
    when :bits then inner[4] ? nil : [:lin, inner, 1, constant]
    when :lin then [:lin, inner[1], inner[2], inner[3] + constant]
    end
  end
end

# The flags a test of *value* (an AND result) leaves, for a *bits*-wide operation:
# :zf0 (result nonzero), :zf1 (zero), :sf1 (top bit set) map to the atoms each implies,
# and :tested lists the CPUID bits it read.
def test_flags(value, bits)
  flags = { zf0: nonzero_atoms(value) }
  if value && value.first == :bits && cpu_source?(value[1])
    _, source, shift, mask, is_inverted = value
    list_of_bits = (0...64).select { |bit| mask[bit] == 1 }.map { |bit| bit + shift }
    flags[:tested] = list_of_bits.map { |bit| cpu_key(source, bit) }
    if is_inverted
      flags[:zf0] = EMPTY_FACTS
      flags[:zf1] = list_of_bits.map { |bit| [:cpu, cpu_key(source, bit)] }.to_set unless list_of_bits.empty?
    elsif mask[bits - 1] == 1 && bits - 1 + shift < 32
      flags[:sf1] = Set[[:cpu, cpu_key(source, bits - 1 + shift)]]
    end
  end
  flags
end

def read_register(registers, operand)
  family = register_family(operand)
  width = register_width(operand)
  return nil unless family && width

  entry = registers[family]
  return nil unless entry && entry[1] >= width

  truncated(entry[0], width)
end

def write_register(registers, operand, value)
  family = register_family(operand)
  return unless family

  width = register_width(operand)
  if width.nil? || value.nil?
    registers.delete(family)
  else
    registers[family] = [truncated(value, width), width >= 32 ? 64 : width]
  end
end

def read_operand(registers, instruction, operand, bytes)
  if (immediate = operand[/\A\$(-?(?:0x)?[0-9a-f]+)\z/, 1])
    value = parse_immediate(immediate, 8 * (bytes || 8))
    return value && [:const, value]
  end
  return read_register(registers, operand) if operand.start_with?("%")

  address = rip_relative_address(instruction, operand)
  return nil unless address && bytes && bytes <= 8

  [:bits, [:mem, address, bytes], 0, width_mask(8 * bytes), false]
end

# The atoms a condition code implies, from the flags left by the last flag-setting
# instruction; nil when they say nothing.
def condition_atoms(flags, condition)
  return nil unless flags

  case condition
  when "e", "z" then flags[:zf1]
  when "ne", "nz" then flags[:zf0]
  when "b", "c", "nae" then flags[:cf1]
  when "ae", "nb", "nc" then flags[:cf0]
  when "s" then flags[:sf1]
  when "ns" then flags[:sf0]
  end
end

OPPOSITE_CONDITION = {
  "e" => "ne", "z" => "nz", "ne" => "e", "nz" => "z", "b" => "ae", "c" => "nc", "nae" => "ae",
  "ae" => "b", "nb" => "b", "nc" => "c", "s" => "ns", "ns" => "s",
}.freeze

# Applies *instruction* to *registers* (family => [value, valid bits]) and returns the
# flags it leaves: a hash (see test_flags), :kept when it leaves them alone, or nil.
def step_facts(instruction, registers, tested_keys = nil)
  mnemonic = instruction.mnemonic
  list_of_operands = operands_of(instruction)
  source = list_of_operands.size >= 2 ? list_of_operands[-2] : nil
  destination = list_of_operands.last
  bytes = memory_width(instruction, list_of_operands)
  operation_bits = destination && register_width(destination) || (bytes ? 8 * bytes : 64)
  flags = nil
  case mnemonic
  when /\Amov[bwlq]?\z/, "movabsq", "movabs"
    if destination && destination.start_with?("%")
      write_register(registers, destination, source && read_operand(registers, instruction, source, bytes))
    end
    return :kept
  when /\Amov[zs][bw][wlq]\z/, "movslq"
    value = source && read_operand(registers, instruction, source, bytes)
    value = (value && value.first == :const) ? value : (value && [:nz, nonzero_atoms(value)]) if mnemonic.start_with?("movs") && value
    write_register(registers, destination, value) if destination
    return :kept
  when /\Aset([a-z]+)\z/
    # The caller passes the flags of the instruction before; see FactAnalysis.
    return :kept
  when /\Axor[bwlq]?\z/
    if source && destination && register_family(source) && register_family(source) == register_family(destination)
      write_register(registers, destination, [:const, 0])
      return {}
    end
    if source && read_operand(registers, instruction, source, bytes) == [:const, 0]
      return nil
    end
    write_register(registers, destination, nil) if destination
    return nil
  when /\Aand[bwlq]?\z/
    result = and_values(read_operand(registers, instruction, destination, bytes), read_operand(registers, instruction, source, bytes))
    write_register(registers, destination, result) if destination.start_with?("%")
    flags = test_flags(result, operation_bits)
  when /\Atest[bwlq]?\z/
    left = read_operand(registers, instruction, destination, bytes)
    right = source == destination ? left : read_operand(registers, instruction, source, bytes)
    flags = test_flags(and_values(left, right), operation_bits)
  when /\Acmp[bwlq]?\z/
    immediate = source && source[/\A\$(-?(?:0x)?[0-9a-f]+)\z/, 1]
    value = destination && read_operand(registers, instruction, destination, bytes)
    flags = {}
    constant = immediate && parse_immediate(immediate, operation_bits)
    if constant && value
      flags[:zf1] = comparison_atoms(value, :eq, constant) || Set[NEVER]
      flags[:zf0] = comparison_atoms(value, :ne, constant) || Set[NEVER]
    end
  when /\Abt[wlq]?\z/
    immediate = source && source[/\A\$((?:0x)?[0-9a-f]+)\z/, 1]
    value = destination && read_operand(registers, instruction, destination, bytes)
    flags = {}
    if immediate && value
      bit_value = and_values(value, [:const, 1 << Integer(immediate)])
      flags[:cf1] = nonzero_atoms(bit_value)
      flags[:tested] = test_flags(bit_value, 64)[:tested]
    end
  when /\Ashr[bwlq]?\z/
    count = list_of_operands.size == 1 ? 1 : (source.to_s[/\A\$((?:0x)?[0-9a-f]+)\z/, 1] && Integer(source[/\A\$((?:0x)?[0-9a-f]+)\z/, 1]))
    value = read_operand(registers, instruction, destination, bytes)
    result = count && value ? shifted_right(value, count) : nil
    write_register(registers, destination, result) if destination.start_with?("%")
    flags = result ? test_flags(result, operation_bits) : nil
  when /\A(?:shl|sal)[bwlq]?\z/
    count = list_of_operands.size == 1 ? 1 : (source.to_s[/\A\$((?:0x)?[0-9a-f]+)\z/, 1] && Integer(source[/\A\$((?:0x)?[0-9a-f]+)\z/, 1]))
    value = read_operand(registers, instruction, destination, bytes)
    result = count && value ? truncated(shifted_left(value, count), operation_bits) : nil
    write_register(registers, destination, result) if destination.start_with?("%")
    return nil
  when /\A(?:add|sub)[bwlq]?\z/
    immediate = source && source[/\A\$(-?(?:0x)?[0-9a-f]+)\z/, 1]
    value = read_operand(registers, instruction, destination, bytes)
    constant = immediate && parse_immediate(immediate, 64)
    constant = immediate.start_with?("-") ? -Integer(immediate.delete_prefix("-")) : Integer(immediate) if immediate
    constant = -constant if constant && mnemonic.start_with?("sub")
    result = constant && value ? truncated(added(value, constant), operation_bits) : nil
    write_register(registers, destination, result) if destination.start_with?("%")
    return nil
  when /\Anot[bwlq]?\z/
    value = read_operand(registers, instruction, destination, bytes)
    result = nil
    if value && value.first == :const
      result = [:const, ~value[1] & width_mask(operation_bits)]
    elsif value && value.first == :bits && value[2].zero? && value[3] == width_mask([operation_bits, 32].min)
      result = [:bits, value[1], 0, value[3], !value[4]]
    end
    write_register(registers, destination, result) if destination.start_with?("%")
    return :kept
  when /\Aor[bwlq]?\z/
    left = read_operand(registers, instruction, destination, bytes)
    right = read_operand(registers, instruction, source, bytes)
    result = right == [:const, 0] ? left : (left == [:const, 0] ? right : nil)
    write_register(registers, destination, result) if destination.start_with?("%")
    return nil
  when "cpuid"
    leaf = registers["ax"] && registers["ax"][1] >= 32 && registers["ax"][0] && registers["ax"][0].first == :const ? registers["ax"][0][1] & 0xffff_ffff : nil
    subleaf = registers["cx"] && registers["cx"][1] >= 32 && registers["cx"][0] && registers["cx"][0].first == :const ? registers["cx"][0][1] & 0xffff_ffff : nil
    leaf_name = nil
    if leaf
      if LEAVES_WITH_SUBLEAVES.include?(leaf)
        leaf_name = subleaf.zero? ? leaf.to_s : "#{leaf}:#{subleaf}" if subleaf
      else
        leaf_name = leaf >= 0x8000_0000 ? format("0x%x", leaf) : leaf.to_s
      end
    end
    %w[ax bx cx dx].each do |family|
      registers[family] = leaf_name ? [[:bits, [:cpuid, leaf_name, "e#{family}"], 0, 0xffff_ffff, false], 64] : nil
      registers.delete(family) unless leaf_name
    end
    return :kept
  when "xgetbv"
    is_zero_index = registers["cx"] && registers["cx"][1] >= 32 && registers["cx"][0] == [:const, 0]
    registers.delete("dx")
    if is_zero_index
      registers["ax"] = [[:bits, [:xcr0], 0, 0xffff_ffff, false], 64]
    else
      registers.delete("ax")
    end
    return :kept
  when /\Acall/
    CALLER_SAVED.each { |family| registers.delete(family) }
    return nil
  when /\Apush/
    return :kept
  end
  tested_keys&.merge(flags[:tested]) if flags && flags[:tested]
  return flags if flags

  (IMPLICIT_WRITES[mnemonic] || []).each { |family| registers.delete(family) }
  # Anything else may write any register it names (mulx and xchg write two).
  list_of_operands.each do |operand|
    family = register_family(operand)
    registers.delete(family) if family && !mnemonic.match?(/\A(?:bt[wlq]?|cmp[bwlq]?|test[bwlq]?)\z/)
  end
  %w[ax dx].each { |family| registers.delete(family) } if mnemonic.match?(/\A(?:i?mul|i?div)[bwlq]?\z/) && list_of_operands.size == 1
  %w[cx si di].each { |family| registers.delete(family) } if mnemonic.match?(/\A(?:movs|stos|scas|cmps|lods)/)
  mnemonic.match?(KEEPS_FLAGS) ? :kept : nil
end

# Steps one instruction with the flags carried in: a setCC writes the value its condition
# gives. Returns the flags after it.
def step_with_flags(instruction, registers, flags, tested_keys = nil)
  if (condition = instruction.mnemonic[/\Aset([a-z]+)\z/, 1])
    list_of_operands = operands_of(instruction)
    destination = list_of_operands.last
    if destination && destination.start_with?("%")
      atoms = condition_atoms(flags, condition)
      value = atoms ? (atoms.include?(NEVER) ? [:const, 0] : [:nz, atoms]) : nil
      value = nil if value && value.first == :nz && value[1].empty?
      write_register(registers, destination, value)
    end
    return flags
  end
  result = step_facts(instruction, registers, tested_keys)
  result == :kept ? flags : result
end

# Merges register states at a join, each side with the facts its path proved: a register
# keeps a value both sides agree on; otherwise it holds both values, each with its path's
# facts (Beryl's `xorl %esi, %esi` on the paths without a feature, the feature bit on the
# one with it), so a store or a test after the join sees which value came with which facts.
def merged_registers(left, left_atoms, right, right_atoms)
  merged = {}
  left.each do |family, (value, bits)|
    other = right[family]
    next unless other

    width = [bits, other[1]].min
    merged_value = value == other[0] ? value : alternatives([[value, left_atoms], [other[0], right_atoms]])
    merged[family] = [merged_value, width] if merged_value
  end
  merged
end

# One function's analysis: the facts and registers each block starts with.
FactAnalysis = Struct.new(:list_of_instructions, :list_of_starts, :block_of_index, :list_of_entry_states, :set_of_tested_keys, :list_of_successors, :list_of_roots)

def fact_analysis(list_of_instructions, entry_atoms = EMPTY_FACTS, entry_registers = {})
  index_by_address = {}
  list_of_instructions.each_with_index { |instruction, index| index_by_address[instruction.address] = index }
  # Basic blocks: a leader is the entry, a branch target, or the instruction after a branch.
  set_of_leaders = Set[0]
  list_of_instructions.each_with_index do |instruction, index|
    next unless instruction.mnemonic.match?(CONDITIONAL_BRANCH) || instruction.mnemonic.match?(ENDS_FLOW)

    set_of_leaders << index + 1 if index + 1 < list_of_instructions.size
    target = branch_target(instruction)
    set_of_leaders << index_by_address[target] if target && index_by_address[target]
  end
  list_of_starts = set_of_leaders.to_a.sort
  block_of_index = Array.new(list_of_instructions.size)
  list_of_starts.each_with_index do |start, block|
    finish = (list_of_starts[block + 1] || list_of_instructions.size) - 1
    (start..finish).each { |index| block_of_index[index] = block }
  end
  finish_of = ->(block) { (list_of_starts[block + 1] || list_of_instructions.size) - 1 }
  # Successors as [block, condition taken to get there] (nil for fall-through and jumps).
  list_of_successors = Array.new(list_of_starts.size) { [] }
  list_of_starts.each_index do |block|
    last = list_of_instructions[finish_of.call(block)]
    target = branch_target(last)
    target_block = target && index_by_address[target] ? block_of_index[index_by_address[target]] : nil
    if last.mnemonic.match?(CONDITIONAL_BRANCH)
      condition = last.mnemonic.delete_prefix("j")
      list_of_successors[block] << [target_block, condition] if target_block
      list_of_successors[block] << [block + 1, OPPOSITE_CONDITION[condition] || :other] if block + 1 < list_of_starts.size
    elsif last.mnemonic.match?(UNCONDITIONAL_BRANCH)
      list_of_successors[block] << [target_block, nil] if target_block
    elsif !last.mnemonic.match?(ENDS_FLOW) && block + 1 < list_of_starts.size
      list_of_successors[block] << [block + 1, nil]
    end
  end
  # A block no direct branch or fall-through reaches is a jump-table target. Each indirect
  # jump (`jmp *...`) in the function may lead to any of them, so they get an edge from
  # every indirect jump. With no indirect jump in the function, they are roots: entered
  # from somewhere unknown, with no facts.
  list_of_has_predecessor = Array.new(list_of_starts.size, false)
  list_of_successors.each { |successors| successors.each { |successor, _| list_of_has_predecessor[successor] = true } }
  is_padding = lambda do |block|
    list_of_instructions[list_of_starts[block]..finish_of.call(block)].all? { |instruction| instruction.mnemonic.start_with?("nop") }
  end
  list_of_orphans = (1...list_of_starts.size).reject { |block| list_of_has_predecessor[block] || is_padding.call(block) }
  list_of_indirect_jumps = list_of_starts.each_index.select do |block|
    last = list_of_instructions[finish_of.call(block)]
    last.mnemonic.match?(UNCONDITIONAL_BRANCH) && last.operands.start_with?("*")
  end
  list_of_roots = [0]
  if list_of_indirect_jumps.empty?
    list_of_roots += list_of_orphans
  else
    list_of_indirect_jumps.each { |block| list_of_successors[block] += list_of_orphans.map { |orphan| [orphan, nil] } }
  end

  set_of_tested_keys = Set.new
  list_of_entry_states = Array.new(list_of_starts.size)
  list_of_roots.each { |block| list_of_entry_states[block] = block.zero? ? [entry_atoms, entry_registers.dup] : [EMPTY_FACTS, {}] }
  list_of_pending = list_of_roots.dup
  set_of_pending = Set.new(list_of_pending)
  visit_count = Hash.new(0)
  until list_of_pending.empty?
    block = list_of_pending.shift
    set_of_pending.delete(block)
    visit_count[block] += 1
    atoms, registers = list_of_entry_states[block]
    registers = registers.dup
    flags = nil
    (list_of_starts[block]..finish_of.call(block)).each do |index|
      flags = step_with_flags(list_of_instructions[index], registers, flags, set_of_tested_keys)
    end
    list_of_successors[block].each do |successor, condition|
      edge_atoms = condition.is_a?(String) ? condition_atoms(flags, condition) : nil
      tested = flags && flags[:tested]
      next if edge_atoms && edge_atoms.include?(NEVER)

      out_atoms = edge_atoms && !edge_atoms.empty? ? atoms | edge_atoms : atoms
      entry = list_of_entry_states[successor]
      merged = if entry.nil?
                 [out_atoms, registers.dup]
               else
                 [entry[0] & out_atoms, merged_registers(entry[1], entry[0], registers, out_atoms)]
               end
      # A loop that keeps changing a register's value settles with the register unknown.
      merged[1] = {} if visit_count[successor] > 8
      next if entry == merged

      list_of_entry_states[successor] = merged
      next if set_of_pending.include?(successor)

      set_of_pending << successor
      list_of_pending << successor
    end
  end
  FactAnalysis.new(list_of_instructions, list_of_starts, block_of_index, list_of_entry_states, set_of_tested_keys, list_of_successors, list_of_roots)
end

# The facts known and the registers just before the instruction at *index*, or nil when
# no path reaches it.
def state_before(analysis, index)
  block = analysis.block_of_index[index]
  entry = analysis.list_of_entry_states[block]
  return nil unless entry

  registers = entry[1].dup
  flags = nil
  (analysis.list_of_starts[block]...index).each { |position| flags = step_with_flags(analysis.list_of_instructions[position], registers, flags) }
  [entry[0], registers, flags]
end

# Binary-wide knowledge for rule 2: every store to a rip-relative address, the addresses
# whose pointer is taken, and the facts each memory atom stands for.
class FactEngine
  READ_ONLY = /\A(?:cmp[a-z]*|test[a-z]*|bt[wlq]?|push[a-z]*|jmp[a-z]*|call[a-z]*|ucomis[sd]|comis[sd]|v?ucomis[sd]|v?comis[sd]|prefetch[a-z0-9]*|nop[a-z]*|lea[a-z]*|j[a-z]+)\z/

  attr_reader :list_of_functions

  def initialize(list_of_functions, list_of_zero_ranges)
    @list_of_functions = list_of_functions
    @list_of_zero_ranges = list_of_zero_ranges
    @list_of_writes_by_address = Hash.new { |hash, key| hash[key] = [] }
    @set_of_taken_addresses = Set.new
    list_of_functions.each_with_index do |(_, list_of_instructions), function_index|
      list_of_instructions.each_with_index do |instruction, index|
        next unless instruction.operands.include?("(%rip)")

        list_of_operands = operands_of(instruction)
        if instruction.mnemonic.start_with?("lea")
          address = list_of_operands.first && rip_relative_address(instruction, list_of_operands.first)
          @set_of_taken_addresses << address if address
          next
        end
        next if instruction.mnemonic.match?(READ_ONLY)

        list_of_operands.each_with_index do |operand, position|
          address = rip_relative_address(instruction, operand)
          next unless address
          # A memory source is read, not written, except by xchg and xadd.
          next unless position == list_of_operands.size - 1 || instruction.mnemonic.match?(/\A(?:xchg|xadd)/)

          width = memory_width(instruction, list_of_operands) || 8
          is_store = position == list_of_operands.size - 1 && instruction.mnemonic.match?(/\A(?:mov[bwlq]?|set[a-z]+)\z/) && memory_width(instruction, list_of_operands)
          @list_of_writes_by_address[address] << [function_index, index, width, is_store ? :store : :other]
        end
      end
    end
    @analysis_by_function = {}
    @outcomes_by_address = {}
    @facts_by_atom = {}
    @set_of_open_atoms = Set.new
    @set_of_open_addresses = Set.new
  end

  def analysis_of(function_index)
    @analysis_by_function[function_index] ||= fact_analysis(@list_of_functions[function_index][1])
  end

  def writes_to(address)
    @list_of_writes_by_address.fetch(address, [])
  end

  # Whether some write in the binary covers *address* without starting there, or its
  # pointer is taken: then no store to it can be trusted.
  def tainted?(address)
    return true if @set_of_taken_addresses.include?(address)

    (1..63).any? do |distance|
      writes = @list_of_writes_by_address[address - distance] if @list_of_writes_by_address.key?(address - distance)
      writes && writes.any? { |_, _, width, _| width > distance }
    end
  end

  # The values the *bytes*-wide read at *address* can see, each with the atoms known when
  # it was stored: [[VALUE, ATOMS]], VALUE an Integer, :nonzero or :unknown.
  def outcomes_of(address, bytes)
    key = [address, bytes]
    return @outcomes_by_address[key] if @outcomes_by_address.key?(key)
    return [[:unknown, EMPTY_FACTS]] if @set_of_open_addresses.include?(key)

    @set_of_open_addresses << key
    list_of_writes = writes_to(address)
    list_of_outcomes = nil
    if list_of_writes.empty? || tainted?(address) || list_of_writes.any? { |_, _, width, kind| kind != :store || width < bytes }
      list_of_outcomes = [[:unknown, EMPTY_FACTS]]
    else
      list_of_outcomes = []
      list_of_outcomes << [0, EMPTY_FACTS] if @list_of_zero_ranges.any? { |range| range.cover?(address) }
      list_of_outcomes << [:unknown, EMPTY_FACTS] unless @list_of_zero_ranges.any? { |range| range.cover?(address) }
      list_of_writes.each do |function_index, index, width, _|
        list_of_outcomes.concat(store_outcomes(function_index, index, width, bytes))
      end
    end
    @set_of_open_addresses.delete(key)
    @outcomes_by_address[key] = list_of_outcomes.uniq
  end

  # The outcomes of the store at *index* of a function, read back *bytes* wide.
  def store_outcomes(function_index, index, width, bytes)
    analysis = analysis_of(function_index)
    state = state_before(analysis, index)
    return [] unless state

    atoms, registers, flags = state
    instruction = analysis.list_of_instructions[index]
    read_mask = width_mask(8 * bytes)
    if (condition = instruction.mnemonic[/\Aset([a-z]+)\z/, 1])
      condition_set = condition_atoms(flags, condition)
      return [[:unknown, atoms]] if condition_set.nil?
      return [[0, atoms]] if condition_set.include?(NEVER)

      return [[1, atoms | condition_set], [0, atoms]]
    end
    list_of_operands = operands_of(instruction)
    value = read_operand(registers, instruction, list_of_operands[-2].to_s, width)
    value = truncated(value, 8 * width)
    value_outcomes(value, atoms, read_mask)
  end

  def value_outcomes(value, atoms, read_mask)
    return [[:unknown, atoms]] if value.nil?

    case value.first
    when :const then [[value[1] & read_mask, atoms]]
    when :alt then value[1].flat_map { |alternative, alternative_atoms| value_outcomes(alternative, atoms | alternative_atoms, read_mask) }
    when :lin
      _, bits, multiplier, addend = value
      value_outcomes(bits, atoms, width_mask(64)).map do |stored, stored_atoms|
        [stored.is_a?(Integer) ? (stored * multiplier + addend) & read_mask : :unknown, stored_atoms]
      end
    when :nz
      return [[0, atoms]] if value[1].include?(NEVER)

      [[:nonzero, atoms | value[1]], [0, atoms]]
    when :bits
      _, source, shift, mask, is_inverted = value
      mask &= read_mask
      return [[0, atoms]] if mask.zero? && !is_inverted
      return [[:unknown, atoms]] if is_inverted

      if cpu_source?(source)
        return [[:unknown, atoms]] unless bit_count(mask) == 1

        [[mask, atoms | Set[[:cpu, cpu_key(source, mask.bit_length - 1 + shift)]]], [0, atoms]]
      else
        outcomes_of(source[1], source[2]).map do |stored, stored_atoms|
          shown = stored.is_a?(Integer) ? (stored >> shift) & mask : (stored == :nonzero && shift.zero? && mask == width_mask(8 * source[2]) ? :nonzero : :unknown)
          [shown, atoms | stored_atoms]
        end
      end
    else [[:unknown, atoms]]
    end
  end

  def self.may_hold?(value, predicate, operand)
    return true if value == :unknown
    return predicate == :eq ? operand != 0 : true if value == :nonzero

    case predicate
    when :nz then (value & operand) != 0
    when :eq then value == operand
    when :ne then value != operand
    end
  end

  # The CPU facts (a Set of keys, or :all for a path that cannot run) *atoms* prove.
  def cpu_facts(atoms)
    facts = atoms.reduce(Set.new) do |known, atom|
      atom_facts = facts_of_atom(atom)
      return :all if atom_facts == :all

      known | atom_facts
    end
    with_implied(facts)
  end

  # A processor with AVX (leaf 1 ECX bit 28) has every x86-64-v2 instruction set: SSE3,
  # SSSE3, SSE4.1, SSE4.2 and POPCNT (no AVX processor lacks them, and the
  # microarchitecture levels nest), so the AVX bit proves those bits too.
  def self.with_implied(facts)
    facts.include?("1.ecx.28") ? facts | AVX_IMPLIES : facts
  end

  def with_implied(facts)
    FactEngine.with_implied(facts)
  end

  def facts_of_atom(atom)
    case atom.first
    when :cpu then Set[atom[1]]
    when :never then :all
    when :mem
      return @facts_by_atom[atom] if @facts_by_atom.key?(atom)
      return EMPTY_FACTS if @set_of_open_atoms.include?(atom)

      @set_of_open_atoms << atom
      _, address, bytes, predicate, operand = atom
      list_of_matching = outcomes_of(address, bytes).select { |value, _| FactEngine.may_hold?(value, predicate, operand) }
      result = :all
      list_of_matching.each do |_, stored_atoms|
        stored_facts = cpu_facts(stored_atoms)
        next if stored_facts == :all

        result = result == :all ? stored_facts : result & stored_facts
      end
      @set_of_open_atoms.delete(atom)
      @facts_by_atom[atom] = result
    else EMPTY_FACTS
    end
  end

  # Whether the facts *atoms* prove cover *requirement*.
  def covers?(atoms, requirement)
    facts = Set.new
    atoms.each do |atom|
      atom_facts = facts_of_atom(atom)
      return true if atom_facts == :all

      facts.merge(atom_facts)
      return true if requirement.subset?(with_implied(facts))
    end
    requirement.subset?(with_implied(facts))
  end
end

# libgcc's outline-atomics helper: a load of __aarch64_have_lse_atomics into w16 and a
# cbz on it come before its LSE instruction.
def outline_atomics_helper?(name, list_of_instructions, index)
  return false unless name.match?(OUTLINE_ATOMICS_HELPER)

  before = list_of_instructions[0...index]
  load = before.index { |instruction| instruction.mnemonic == "ldrb" && instruction.operands.start_with?("w16,") }
  load && before[load..-1].any? { |instruction| instruction.mnemonic == "cbz" && instruction.operands.start_with?("w16,") }
end

# The unproven instructions above the floor in *analysis*: [[index, set]].
def unproven_in(engine, analysis)
  list_of_unproven = []
  analysis.list_of_instructions.each_with_index do |instruction, index|
    set = x86_set_of(instruction)
    next unless set

    entry = analysis.list_of_entry_states[analysis.block_of_index[index]]
    # No path reaches it in this analysis (a caller's constant argument rules its block out).
    next unless entry

    list_of_unproven << [index, set] unless engine.covers?(entry[0], x86_requirement_of(instruction, set))
  end
  list_of_unproven
end

# For an object-state method: the unproven instructions of *list_of_unproven* that the
# exemption does not pass. BMI2, ADX and AVX-512 pass. A VEX or ymm instruction passes
# only when an AVX-512 instruction has run before it on every path from the function's
# entry (a must-analysis over the blocks: a root starts with none run).
def object_state_remaining(analysis, list_of_unproven)
  list_of_instructions = analysis.list_of_instructions
  block_count = analysis.list_of_starts.size
  finish_of = ->(block) { (analysis.list_of_starts[block + 1] || list_of_instructions.size) - 1 }
  runs_avx512 = ->(index) { x86_set_of(list_of_instructions[index]) == "AVX-512" }
  list_of_predecessors = Array.new(block_count) { [] }
  analysis.list_of_successors.each_with_index { |successors, block| successors.each { |successor, _| list_of_predecessors[successor] << block } }
  set_of_roots = analysis.list_of_roots.to_set
  # has_run_at_entry[block]: an AVX-512 instruction ran on every path into the block.
  has_run_at_entry = Array.new(block_count) { |block| !set_of_roots.include?(block) }
  has_run_at_exit = ->(block) { has_run_at_entry[block] || (analysis.list_of_starts[block]..finish_of.call(block)).any?(&runs_avx512) }
  loop do
    is_changed = false
    (0...block_count).each do |block|
      next if set_of_roots.include?(block)

      value = list_of_predecessors[block].all? { |predecessor| has_run_at_exit.call(predecessor) }
      next if value == has_run_at_entry[block]

      has_run_at_entry[block] = value
      is_changed = true
    end
    break unless is_changed
  end
  list_of_unproven.reject do |index, set|
    next true if OBJECT_STATE_SETS.include?(set)
    next false unless OBJECT_STATE_AFTER_AVX512_SETS.include?(set)

    block = analysis.block_of_index[index]
    has_run_at_entry[block] || (analysis.list_of_starts[block]...index).any?(&runs_avx512)
  end
end

# For an "init-flag" review: the byte *atoms* test that is the flag constant the review
# names. It must be stored exactly once in the binary, by that constant's initializer
# (~TYPE::NAME:const_init, in any vendored copy) or by __crystal_main where initializers
# are inlined, and the function that stores it must read CPUID for every bit the
# reviewed sets need (the constant is computed from them).
def init_flag_atom?(engine, atom, review)
  return false unless atom.first == :mem && (atom[3] == :nz || (atom[3] == :ne && atom[4].zero?) || (atom[3] == :eq && !atom[4].zero?))

  list_of_writes = engine.writes_to(atom[1])
  return false unless list_of_writes.size == 1 && !engine.tainted?(atom[1])

  function_index, _, _, kind = list_of_writes.first
  return false unless kind == :store

  name = engine.list_of_functions[function_index][0]
  type_name, constant_name = review[:flag].rpartition("::").values_at(0, 2)
  is_initializer = name.match?(/\A_?~#{VENDORED_PREFIX}#{Regexp.escape(type_name)}::#{Regexp.escape(constant_name)}:const_init\z/) ||
                   name.match?(/(?:\A|\.)__crystal_main\z/)
  return false unless is_initializer

  list_of_needed_keys = review[:sets].flat_map { |set| X86_REQUIREMENTS.fetch(set) }
  list_of_needed_keys.all? { |key| engine.analysis_of(function_index).set_of_tested_keys.include?(key) }
end

is_passing = true
list_of_binaries.each do |path|
  is_x86 = %w[x86-64 core2].include?(floor)
  $list_of_hidden_tables = []
  list_of_functions = read_functions(objdump, path, is_x86)
  engine = is_x86 ? FactEngine.new(list_of_functions, zero_initialized_ranges(objdump, path)) : nil
  dispatched_count = 0
  guarded_count = 0
  guarded_function_count = 0
  osxsave_count = 0
  helper_count = 0
  count_by_set = Hash.new(0)
  count_by_function = Hash.new(0)
  # Listed functions that run an instruction above the floor without proof of their own,
  # by function index: they are proven per caller.
  set_of_open_functions = Set.new
  set_of_dispatched_indices = Set.new
  list_of_functions.each_with_index do |(name, list_of_instructions), function_index|
    is_dispatched = list_of_dispatched_patterns.any? { |pattern| name.match?(pattern) }
    set_of_dispatched_indices << function_index if is_dispatched
    list_of_above = list_of_instructions.each_with_index.map do |instruction, index|
      set = is_x86 ? x86_set_of(instruction) : arm_set_of(instruction, floor)
      set ? [index, set] : nil
    end.compact
    next if list_of_above.empty?

    if is_x86
      analysis = engine.analysis_of(function_index)
      list_of_unproven = unproven_in(engine, analysis).map(&:first).to_set
    end
    if is_dispatched
      dispatched_count += list_of_above.size
      set_of_open_functions << function_index if is_x86 && !list_of_unproven.empty?
      next
    end
    is_guarded_function = false
    list_of_failing = []
    list_of_above.each do |index, set|
      if is_x86 && !list_of_unproven.include?(index)
        if list_of_instructions[index].mnemonic == "xgetbv"
          osxsave_count += 1
        else
          guarded_count += 1
          is_guarded_function = true
        end
      elsif floor == "armv8.0" && set.start_with?("LSE") && outline_atomics_helper?(name, list_of_instructions, index)
        helper_count += 1
      else
        list_of_failing << set
      end
    end
    guarded_function_count += 1 if is_guarded_function
    list_of_failing.each do |set|
      count_by_set[set] += 1
      count_by_function[name] += 1
    end
  end

  # Rule 1's call-site proof (x86-64). The functions to analyze per caller: each open
  # listed function, and each listed function that calls one of them, up to the first
  # unlisted callers. A function's contexts are the facts and argument registers at each
  # of its call sites, in each context of a listed caller.
  call_site_count = 0
  listed_call_site_count = 0
  list_of_unguarded_call_sites = []
  list_of_state_functions = []
  list_of_known_defects = []
  list_of_init_flag_functions = []
  list_of_call_edges = []
  unless set_of_open_functions.empty?
    index_by_entry = {}
    list_of_functions.each_with_index { |(_, list_of_instructions), function_index| index_by_entry[list_of_instructions.first.address] = function_index unless list_of_instructions.empty? }
    list_of_references = Hash.new { |hash, key| hash[key] = [] }
    list_of_functions.each_with_index do |(_, list_of_instructions), function_index|
      list_of_instructions.each_with_index do |instruction, index|
        target = instruction.operands[/\A(?:0x)?([0-9a-f]+)\s+</, 1]&.to_i(16) if instruction.mnemonic.match?(/\A(?:call|jmp)/)
        target ||= instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) if instruction.mnemonic.start_with?("lea")
        callee = target && index_by_entry[target]
        list_of_references[callee] << [function_index, index, instruction.mnemonic.start_with?("lea") ? :address : :call] if callee
      end
    end
    set_of_needed = set_of_open_functions.dup
    list_of_pending = set_of_open_functions.to_a
    until list_of_pending.empty?
      callee = list_of_pending.shift
      list_of_references[callee].each do |caller_index, _, kind|
        next unless kind == :call && set_of_dispatched_indices.include?(caller_index) && !set_of_needed.include?(caller_index)

        set_of_needed << caller_index
        list_of_pending << caller_index
      end
    end

    # Contexts: function index => { [atoms, argument registers] => [call sites] }.
    contexts_by_function = Hash.new { |hash, key| hash[key] = {} }
    analysis_by_context = {}
    analysis_in = lambda do |function_index, context|
      next engine.analysis_of(function_index) if context.nil?

      analysis_by_context[[function_index, context]] ||= fact_analysis(list_of_functions[function_index][1], context[0], context[1])
    end
    caller_contexts = lambda do |caller_index|
      next [nil] unless set_of_needed.include?(caller_index)

      list = contexts_by_function[caller_index].keys
      # A listed caller no direct call reaches is entered from somewhere unknown.
      list.empty? && list_of_references[caller_index].none? { |_, _, kind| kind == :call } ? [[EMPTY_FACTS, {}]] : list
    end
    6.times do
      is_changed = false
      set_of_needed.each do |callee|
        list_of_references[callee].each do |caller_index, index, kind|
          next unless kind == :call

          caller_contexts.call(caller_index).each do |caller_context|
            state = state_before(analysis_in.call(caller_index, caller_context), index)
            next unless state

            argument_registers = state[1].select { |family, _| ARGUMENT_REGISTERS.include?(family) }
            context = [state[0], argument_registers]
            site = [caller_index, index]
            sites = (contexts_by_function[callee][context] ||= [])
            next if sites.include?(site)

            sites << site
            is_changed = true
          end
        end
        # Too many ways in: merged into one, whose facts every way in shares.
        next unless contexts_by_function[callee].size > 32

        list_of_contexts = contexts_by_function[callee].keys
        atoms = list_of_contexts.map(&:first).reduce { |left, right| left & right }
        registers = list_of_contexts.map(&:last).reduce { |left, right| merged_registers(left, EMPTY_FACTS, right, EMPTY_FACTS) }
        contexts_by_function[callee] = { [atoms, registers] => contexts_by_function[callee].values.flatten(1).uniq }
      end
      break unless is_changed
    end

    set_of_needed.each do |callee|
      name = list_of_functions[callee][0]
      list_of_sites = list_of_references[callee]
      call_site_count += list_of_sites.count { |caller_index, _, kind| kind == :call && !set_of_dispatched_indices.include?(caller_index) }
      listed_call_site_count += list_of_sites.count { |caller_index, _, kind| kind == :call && set_of_dispatched_indices.include?(caller_index) }
      next unless set_of_open_functions.include?(callee)

      list_of_address_sites = list_of_sites.select { |_, _, kind| kind == :address }
      contexts = contexts_by_function[callee]
      contexts = { [EMPTY_FACTS, {}] => [] } if contexts.empty?
      unproven_by_context = {}
      contexts.each_key do |context|
        unproven_by_context[context] = unproven_in(engine, analysis_in.call(callee, context))
      end
      set_of_unproven_sets = unproven_by_context.values.flatten(1).map(&:last).to_set
      describe_site = lambda do |caller_index, index|
        caller_name = list_of_functions[caller_index][0]
        "0x#{list_of_functions[caller_index][1][index].address.to_s(16)} in #{caller_name[0, 100]}"
      end
      # Edge lines mark a caller that is itself listed, whose own callers proved its facts.
      describe_edge = lambda do |caller_index, index|
        "#{set_of_dispatched_indices.include?(caller_index) ? "listed   " : "unlisted "}#{describe_site.call(caller_index, index)}"
      end
      if set_of_unproven_sets.empty? && list_of_address_sites.empty?
        contexts.each_value { |sites| sites.each { |caller_index, index| list_of_call_edges << "proven     #{describe_edge.call(caller_index, index)} -> #{name[0, 100]}" } }
        next
      end

      if name.match?(OBJECT_STATE_TYPE) && contexts.keys.all? { |context| object_state_remaining(analysis_in.call(callee, context), unproven_by_context[context]).empty? }
        list_of_after = (set_of_unproven_sets & OBJECT_STATE_AFTER_AVX512_SETS).to_a.sort
        description = (set_of_unproven_sets & OBJECT_STATE_SETS).to_a.sort.join(", ")
        description += "; #{list_of_after.join(", ")} only after AVX-512 has run" unless list_of_after.empty?
        list_of_state_functions << "#{name[0, 140]} (#{description})"
        contexts.each_value { |sites| sites.each { |caller_index, index| list_of_call_edges << "named      #{describe_edge.call(caller_index, index)} -> #{name[0, 100]}: object state" } }
        next
      end
      review = list_of_reviewed.find { |entry_line| name.match?(entry_line[:pattern]) }
      if review && list_of_address_sites.empty? && set_of_unproven_sets.subset?(review[:sets])
        if review[:kind] == "known-defect"
          list_of_known_defects << "#{name[0, 140]} (#{set_of_unproven_sets.to_a.sort.join(", ")}): #{review[:reason]}"
          contexts.each_value { |sites| sites.each { |caller_index, index| list_of_call_edges << "named      #{describe_edge.call(caller_index, index)} -> #{name[0, 100]}: known defect" } }
          next
        end
        list_of_failing_contexts = contexts.keys.reject do |context|
          unproven_by_context[context].empty? || context[0].any? { |atom| init_flag_atom?(engine, atom, review) }
        end
        if list_of_failing_contexts.empty?
          site_count = contexts.values.flatten(1).uniq.size
          list_of_init_flag_functions << "#{name[0, 140]} (#{site_count} call sites, flag #{review[:flag]}): #{review[:reason]}"
          contexts.each_value { |sites| sites.each { |caller_index, index| list_of_call_edges << "named      #{describe_edge.call(caller_index, index)} -> #{name[0, 100]}: init flag #{review[:flag]}" } }
          next
        end
      end
      list_of_address_sites.each do |caller_index, index, _|
        list_of_unguarded_call_sites << "address taken at #{describe_site.call(caller_index, index)} -> #{name[0, 100]}"
      end
      contexts.each do |context, sites|
        list_of_unproven = unproven_by_context[context]
        sites.each do |caller_index, index|
          if list_of_unproven.empty?
            list_of_call_edges << "proven     #{describe_edge.call(caller_index, index)} -> #{name[0, 100]}"
            next
          end
          list_of_sets = list_of_unproven.map(&:last).uniq.sort
          kind = set_of_dispatched_indices.include?(caller_index) ? "unguarded call from a listed function" : "unguarded call"
          list_of_unguarded_call_sites << "#{kind} at #{describe_site.call(caller_index, index)} -> #{name[0, 100]} (#{list_of_sets.join(", ")})"
          list_of_call_edges << "UNPROVEN   #{describe_edge.call(caller_index, index)} -> #{name[0, 100]} (#{list_of_sets.join(", ")})"
        end
      end
      if contexts.values.all?(&:empty?)
        list_of_unguarded_call_sites << "no direct caller of #{name[0, 100]}, which runs #{set_of_unproven_sets.to_a.sort.join(", ")} unproven"
      end
    end
  end

  summary = "static  #{path} (floor #{floor}): #{dispatched_count} instructions above the floor in dispatched functions"
  summary += " (#{set_of_open_functions.size} proven per caller, #{call_site_count} call sites checked, #{listed_call_site_count} of them in listed functions)" if is_x86
  summary += ", #{guarded_count} behind a processor-flag branch in #{guarded_function_count} other functions" if is_x86
  summary += ", #{osxsave_count} xgetbv behind the OSXSAVE check" if is_x86 && osxsave_count > 0
  summary += ", #{helper_count} in outline-atomics helpers" if floor == "armv8.0"
  if count_by_set.empty? && list_of_unguarded_call_sites.empty? && $list_of_hidden_tables.empty?
    puts "#{summary}; none anywhere else"
  else
    is_passing = false
    puts "#{summary}; unguarded: #{count_by_set.sort.map { |set, count| "#{set}=#{count}" }.join(", ")} in #{count_by_function.size} functions, for example:" unless count_by_set.empty?
    count_by_function.sort_by { |_, count| -count }.first(8).each { |name, count| puts "          #{count} #{name[0, 140]}" }
    unless list_of_unguarded_call_sites.empty?
      puts "#{summary}; #{list_of_unguarded_call_sites.size} call sites of dispatched functions with no processor check, for example:" if count_by_set.empty?
      puts "          #{list_of_unguarded_call_sites.size} call sites of dispatched functions with no processor check:" unless count_by_set.empty?
      list_of_unguarded_call_sites.first(12).each { |site| puts "          #{site}" }
    end
    puts summary if count_by_set.empty? && list_of_unguarded_call_sites.empty?
    $list_of_hidden_tables.uniq { |name, table, _| [name, table] }.each do |name, table, count|
      puts "          constant table at 0x#{table.to_s(16)} in #{name[0, 120]} decodes to #{count} instructions above the floor"
    end
  end
  list_of_state_functions.each { |line| puts "          dispatched on object state, call sites not checked: #{line[0, 200]}" }
  list_of_init_flag_functions.each { |line| puts "          reviewed, every call site behind the constant's flag byte: #{line}" }
  list_of_known_defects.each { |line| puts "          KNOWN DEFECT, reviewed and passed: #{line}" }
  list_of_call_edges.each { |line| puts "          edge #{line}" } if is_listing_call_edges
end
exit(is_passing ? 0 : 1)
