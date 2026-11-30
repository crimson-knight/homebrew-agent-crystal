# From amberframework/homebrew-amber_cli#28 (merge head 0bf065e5e98c9c8c7f5e66ecd06f80252a55409b). This copy adds the core2 floor.
#
# Proves a binary runs on the oldest CPU its bottle serves: every instruction above that
# floor must sit in code that picks it at run time. Floors:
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
#      a type that keeps a processor predicate's answer in its state (RSA keys and the
#      IFMA moduli, whose objects exist only when PublicModulus.usable_for? is true).
#      On x86-64 the list is checked against the binary too. A listed function whose
#      code above the floor does not all pass rules 2 and 3 by itself must be reached
#      only behind a flag. Each direct call or tail jump to it from a function not on the
#      list must pass rule 2 in its caller, or else hand over the flag in an argument
#      register the function branches on, and the function's code must then pass rule 2
#      with those registers holding the flag at entry (Beryl's double_into(..., wide)
#      gets `wide` as the flag byte, or as zero on the caller's path without the flag).
#      Taking its address outside listed code fails, since indirect calls cannot be
#      followed. Two kinds are not checked this way, and each is named in the output: an
#      instance method of a type inside Beryl::Crypto or BigNum that keeps a predicate's
#      answer in its objects (its callers have no check by design), and the reviewed
#      exceptions of --reviewed FILE (scripts/cpu_floor_reviewed.txt).
#   2. x86-64: every path to it passes a branch taken only when a processor flag is set. LLVM
#      inlines Beryl's assembly into callers (the AVX2 table select is @[AlwaysInline]
#      and lands in TLS::ClientHandshake#complete; Montgomery multiplication lands in
#      RSA; the P-256 field code lands in __crystal_main), where function names cannot
#      tell it from compiled code. So each such function's control-flow graph is built
#      from its disassembly, and the instruction's block must be unreachable from the
#      function entry once the flag-set edges are cut: the edges a conditional branch
#      takes only when a flag is set. Such a branch is a jump on the zero flag after a
#      compare or test of a flag byte, or of a register that holds one: loaded from it,
#      copied, or masked with it (`andb FLAG(%rip), %al`), followed through the graph, so
#      that a register holds the flag at a join only if it does on every path in. A
#      constant table inside a function (Beryl keeps them after its assembly) is
#      skipped, and the code after it is disassembled again from the branch target.
#      The flag bytes come from the code itself:
#        - every byte a function stores from a CPUID result it read (a register CPUID
#          wrote, or the flags of a test on one, followed through moves, masks and
#          shifts: `movb %sil, FLAG(%rip)`, `sete FLAG(%rip)`), and
#        - every byte stored by the const_init of a type on the list that reads CPUID
#          (ProcessorFeatures::HAS_AVX2 and the like).
#      A call site without its check fails.
#   3. x86-64: it is `xgetbv` behind the OSXSAVE check: CPUID leaf 1 is read, a branch
#      leaves unless ECX bit 27 is set, and only fall-through reaches the xgetbv (no
#      other branch enters between them). That shape is checked.
#   4. Its function is named inside Beryl::Crypto or BigNum, and every unproven
#      instruction in it uses a mnemonic of Beryl's assembly templates (the "<asm>"
#      lines of the list): Beryl's own assembly whose check sits where this analysis
#      cannot follow it. Each such function is named in the output. Code in any other
#      function must pass rules 1 to 3 or 5.
#   5. arm64: it is an LSE instruction in libgcc's outline-atomics helper
#      (__aarch64_<op><size>_<order>), whose body loads __aarch64_have_lse_atomics and
#      branches on it (cbz) before the LSE instruction; that shape is checked.
#
# usage: ruby scripts/check_cpu_floor.rb --floor FLOOR [--objdump OBJDUMP] [--dispatched FILE]... [--reviewed FILE] BINARY...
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
  "AES/PCLMUL" => %w[aesenc aesenclast aesdec aesdeclast aesimc aeskeygenassist pclmulqdq pclmullqlqdq pclmulhqlqdq pclmullqhqdq pclmulhqhqdq],
  "SHA" => %w[sha1rnds4 sha1nexte sha1msg1 sha1msg2 sha256rnds2 sha256msg1 sha256msg2],
  "RDRAND/RDSEED" => %w[rdrand rdrandl rdrandq rdseed rdseedl rdseedq],
  "XSAVE" => %w[xgetbv xsave xsaveopt xsavec xrstor],
}.each_with_object({}) { |(set, list), by_mnemonic| list.each { |mnemonic| by_mnemonic[mnemonic] = set } }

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
list_of_binaries = []
list_of_arguments = ARGV.dup
until list_of_arguments.empty?
  argument = list_of_arguments.shift
  case argument
  when "--floor" then floor = list_of_arguments.shift
  when "--objdump" then objdump = list_of_arguments.shift
  when "--dispatched" then list_of_dispatched_files << list_of_arguments.shift
  when "--reviewed" then reviewed_file = list_of_arguments.shift
  else list_of_binaries << argument
  end
end
abort "usage: check_cpu_floor.rb --floor x86-64|core2|armv8.0|apple-m1 [--objdump OBJDUMP] [--dispatched FILE]... [--reviewed FILE] BINARY..." unless %w[x86-64 core2 armv8.0 apple-m1].include?(floor) && !list_of_binaries.empty?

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
set_of_assembly_mnemonics = list_of_all_lines.select { |line| line.start_with?("<asm> ") }.map { |line| line.split(" ", 2).last }.to_set
list_of_dispatched_lines = list_of_all_lines.reject { |line| line.start_with?("<asm> ") }
list_of_exact_types = list_of_dispatched_lines.map { |line| line.split(" ", 3).first }.reject { |type_name| type_name.include?("*") || type_name == "<top>" }.uniq
list_of_dispatched_patterns = list_of_dispatched_lines.map { |line| dispatched_pattern(line) } + list_of_exact_types.map { |type_name| const_init_pattern(type_name) }
# Types that keep a processor predicate's answer in their objects ("TYPE # *" lines).
list_of_state_patterns = list_of_dispatched_lines.select { |line| line.end_with?(" # *") }.map { |line| dispatched_pattern(line) }
# Reviewed exceptions to the call-site proof (--reviewed FILE): "KIND SYMBOL SETS -- reason".
list_of_reviewed = (reviewed_file ? File.readlines(reviewed_file) : []).map(&:strip).reject { |line| line.empty? || line.start_with?("#") }.map do |line|
  fields, reason = line.split(" -- ", 2)
  kind, symbol, sets = fields.split(" ", 3)
  abort "#{reviewed_file}: unknown kind #{kind}" unless %w[init-flag known-defect].include?(kind)
  { kind: kind, symbol: symbol, sets: sets.to_s.split(",").map(&:strip).to_set, reason: reason.to_s.strip }
end
# Types that read CPUID: their constants are the processor flags branches test.
list_of_flag_types = list_of_dispatched_lines.select { |line| line.end_with?(" processor_identification") }.map { |line| line.split(" ", 3).first }.uniq
list_of_flag_patterns = list_of_flag_types.map { |type_name| const_init_pattern(type_name) }

def x86_set_of(instruction)
  mnemonic, operands = instruction.mnemonic, instruction.operands
  return nil if mnemonic.start_with?("tzcnt")

  set = X86_SETS[mnemonic]
  return set if set
  return nil unless mnemonic.start_with?("v") && !%w[verr verw].include?(mnemonic)
  return "AVX-512" if operands.match?(/%zmm|%k[0-7]\b|\{/)
  return "FMA" if mnemonic.match?(/\Avfn?m(add|sub)/)
  return "F16C" if mnemonic.match?(/\Avcvt(ph2ps|ps2ph)\z/)
  return "AVX/AVX2 (ymm)" if operands.include?("%ymm")

  "AVX (VEX)"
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
      list_of_functions.last[1] << Instruction.new(match[1].to_i(16), match[2], match[3].strip)
    end
  end
  list_of_functions
end

def read_functions(objdump, path, is_x86 = false)
  disassembly, status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", path)
  abort "objdump failed on #{path}" unless status.success?
  list_of_functions = parse_disassembly(disassembly)
  return list_of_functions.map { |name, list_of_instructions, _| [name, list_of_instructions] } unless is_x86

  list_of_functions.each_with_index.map do |(name, list_of_instructions, start), position|
    finish = list_of_functions[position + 1] ? list_of_functions[position + 1][2] : nil
    [name, resynchronized(objdump, path, list_of_instructions, start, finish)]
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
def resynchronized(objdump, path, list_of_instructions, start, finish)
  8.times do
    break if list_of_instructions.empty? || finish.nil?

    set_of_addresses = list_of_instructions.map(&:address).to_set
    list_of_lost_targets = list_of_instructions.map { |instruction| instruction.mnemonic.start_with?("j") ? branch_target(instruction) : nil }
                                               .compact.select { |target| target > start && target < finish && !set_of_addresses.include?(target) }
    break if list_of_lost_targets.empty?

    lost_target = list_of_lost_targets.min
    table = list_of_instructions.map { |instruction| instruction.mnemonic.start_with?("lea") ? instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) : nil }
                                .compact.select { |address| address < lost_target && address > start }.max
    break unless table

    before_table = list_of_instructions.select { |instruction| instruction.address < table }
    break unless before_table.last && before_table.last.mnemonic.match?(/\A(?:jmpq?|retq?|ud2|int3|nop[a-z]*)\z/) &&
                 before_table.reverse.find { |instruction| !instruction.mnemonic.start_with?("nop") && instruction.mnemonic != "int3" }&.mnemonic&.match?(/\A(?:jmpq?|retq?|ud2)\z/)

    disassembly, status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", "--start-address=0x#{lost_target.to_s(16)}",
                                         "--stop-address=0x#{finish.to_s(16)}", path)
    break unless status.success?

    list_of_instructions = before_table + parse_disassembly(disassembly).flat_map { |_, list, _| list }
  end
  list_of_instructions
end

# The addresses of the processor flag bytes: those the processor-flag constants'
# const_init functions store to, and those any function stores from a CPUID result.
def flag_addresses(list_of_functions, list_of_flag_patterns)
  set_of_addresses = list_of_functions.select { |name, _| list_of_flag_patterns.any? { |pattern| name.match?(pattern) } }.flat_map do |_, list_of_instructions|
    list_of_instructions.select { |instruction| instruction.mnemonic.start_with?("mov") && instruction.operands.match?(/,\s*-?(?:0x)?[0-9a-f]*\(%rip\)/) }
                        .map { |instruction| instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) }.compact
  end.to_set
  list_of_functions.each { |_, list_of_instructions| set_of_addresses.merge(cpuid_flag_addresses(list_of_instructions)) }
  set_of_addresses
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

# The operands of an AT&T instruction, split at the commas outside parentheses.
def operands_of(instruction)
  instruction.operands.sub(/\s*#.*\z/, "").scan(/(?:\([^)]*\)|[^,(])+/).map(&:strip).reject(&:empty?)
end

def rip_relative_address(instruction, operand)
  return nil unless operand.end_with?("(%rip)")

  instruction.operands[ADDRESS_NOTE, 1]&.to_i(16)
end

# The addresses a function stores a CPUID result to. From each `cpuid`, the four
# registers it writes are followed forward along the straight-line code (up to the next
# call, return, unconditional jump or cpuid, at most 40 instructions): a move, mask,
# shift or other operation with a followed register as a source passes it on to its
# destination, a write from anything else drops the destination, and a test or compare
# of a followed register makes the flags followed until the next flag-setting
# instruction. A rip-relative store of a followed register, or a `setCC` of followed
# flags into a rip-relative byte, is a processor flag byte. `xgetbv` writes processor
# state too, so its EAX and EDX are followed as well.
def cpuid_flag_addresses(list_of_instructions)
  set_of_addresses = Set.new
  list_of_instructions.each_with_index do |instruction, index|
    next unless instruction.mnemonic == "cpuid"

    set_of_followed = Set["ax", "bx", "cx", "dx"]
    is_flags_followed = false
    (list_of_instructions[(index + 1), 40] || []).each do |following|
      mnemonic = following.mnemonic
      break if mnemonic.match?(/\A(?:call|ret|jmp|cpuid)/)
      next if mnemonic.match?(CONDITIONAL_BRANCH) || mnemonic.start_with?("nop")

      list_of_operands = operands_of(following)
      list_of_sources = list_of_operands[0...-1]
      destination = list_of_operands.last
      is_source_followed = list_of_sources.any? { |operand| set_of_followed.include?(register_family(operand)) }
      destination_family = destination && register_family(destination)
      is_destination_followed = destination_family && set_of_followed.include?(destination_family)
      if mnemonic == "xgetbv"
        set_of_followed << "ax" << "dx"
      elsif mnemonic.match?(/\Aset[a-z]+\z/)
        if (address = destination && rip_relative_address(following, destination))
          set_of_addresses << address if is_flags_followed
        elsif destination_family
          is_flags_followed ? set_of_followed << destination_family : set_of_followed.delete(destination_family)
        end
      elsif mnemonic.match?(/\A(?:test|cmp|bt)[a-z]*\z/)
        is_flags_followed = is_source_followed || !!is_destination_followed
      elsif mnemonic.match?(/\Amov/)
        if (address = destination && rip_relative_address(following, destination))
          set_of_addresses << address if is_source_followed
        elsif destination_family
          is_source_followed ? set_of_followed << destination_family : set_of_followed.delete(destination_family)
        end
      elsif mnemonic.match?(/\Axor[bwlq]?\z/) && list_of_sources.size == 1 && destination_family && register_family(list_of_sources.first) == destination_family
        set_of_followed.delete(destination_family)
        is_flags_followed = false
      elsif mnemonic.match?(/\A(?:and|or|xor|shr|shl|sar|sal|ror|rol|not|neg|add|sub|inc|dec)[bwlq]?\z/)
        is_result_followed = is_source_followed || !!is_destination_followed
        if destination_family
          is_result_followed ? set_of_followed << destination_family : set_of_followed.delete(destination_family)
        end
        is_flags_followed = is_result_followed unless mnemonic.start_with?("not")
      else
        set_of_followed.delete(destination_family) if destination_family
        is_flags_followed = false
      end
    end
  end
  set_of_addresses
end

# The addresses every direct branch, call or jump in *list_of_instructions* targets.
def branch_target_addresses(list_of_instructions)
  list_of_instructions.map { |instruction| instruction.mnemonic.start_with?("j") ? branch_target(instruction) : nil }.compact.to_set
end

# Whether the conditional branch at *index* leaves unless CPUID leaf 1 reported OSXSAVE
# (ECX bit 27), so that its fall-through runs only with OSXSAVE set. Shapes:
#   cpuid; notl %ecx; testl $MASK, %ecx; jne    (MASK includes bit 27)
#   cpuid; testl $0x8000000, %ecx; je
#   cpuid; btl $0x1b, %ecx; jae
# with `movl $0x1, %eax` just before the cpuid, and nothing else writing ECX between.
def osxsave_branch?(list_of_instructions, index)
  branch = list_of_instructions[index]
  test = list_of_instructions[index - 1]
  return false unless test && index >= 3

  test_operands = test.operands.sub(/\s*#.*\z/, "")
  mask = test_operands[/\A\$((?:0x)?[0-9a-f]+),\s*%ecx\z/, 1]
  return false unless mask

  mask = mask.start_with?("0x") ? mask.to_i(16) : mask.to_i
  is_inverted = list_of_instructions[index - 2].mnemonic.match?(/\Anotl?\z/) && list_of_instructions[index - 2].operands == "%ecx"
  cpuid_index = is_inverted ? index - 3 : index - 2
  return false unless list_of_instructions[cpuid_index]&.mnemonic == "cpuid"

  leaf = list_of_instructions[[cpuid_index - 3, 0].max...cpuid_index].reverse.find { |instruction| instruction.operands.end_with?("%eax") }
  return false unless leaf && leaf.mnemonic.match?(/\Amovl?\z/) && leaf.operands.sub(/\s*#.*\z/, "").match?(/\A\$0x1,\s*%eax\z/)

  osxsave = 1 << 27
  case test.mnemonic
  when "testl", "test"
    if is_inverted
      %w[jne jnz].include?(branch.mnemonic) && (mask & osxsave) != 0
    else
      %w[je jz].include?(branch.mnemonic) && mask == osxsave
    end
  when "btl", "bt"
    !is_inverted && mask == 27 && %w[jae jnb jnc].include?(branch.mnemonic)
  else
    false
  end
end

# Whether the `xgetbv` at *index* runs only behind the OSXSAVE check: walking back
# along the straight-line code, an OSXSAVE branch comes before any unconditional
# jump, call or return, and no branch in the function enters the code in between.
def osxsave_checked?(list_of_instructions, index, set_of_branch_targets)
  (index - 1).downto([index - 24, 0].max) do |position|
    instruction = list_of_instructions[position]
    return false if set_of_branch_targets.include?(list_of_instructions[position + 1].address)
    return false if instruction.mnemonic.match?(/\A(?:call|ret|jmp|ud2|hlt)/)
    return true if instruction.mnemonic.match?(CONDITIONAL_BRANCH) && osxsave_branch?(list_of_instructions, position)
  end
  false
end

# Rule 4's names: a function whose own type path (the part of the symbol before its
# arguments) lies inside Beryl::Crypto or BigNum.
def beryl_or_big_num_function?(name)
  owner = name.sub(/\A_?\*/, "")[/\A[^<(#~]*/]
  owner.match?(/(?:\A|::)(?:Beryl::Crypto|BigNum)(?:::|\z)/)
end

def branch_target(instruction)
  target = instruction.operands[BRANCH_TARGET, 1]
  target && target.to_i(16)
end

# --- Processor-flag dataflow, for rule 2 -------------------------------------------------
# A register "holds a flag" when its value can be nonzero only if a processor flag byte
# is set: a byte load of a flag (`movzbl FLAG(%rip), %eax`), a copy of such a register,
# an `and` with one (`andb FLAG(%rip), %al` after `setge %al`), or zero (`xorl %ecx,
# %ecx`: a Bool argument passed as false on the path without the flag). :full means the whole
# register holds it, :byte only its low byte (after `movb FLAG(%rip), %al`, the upper
# bits are left from before).
LOW_BYTE_REGISTER = /\A%(?:[abcd]l|sil|dil|bpl|spl|r\d+b)\z/
CALLER_SAVED = %w[ax cx dx si di r8 r9 r10 r11].freeze
ARGUMENT_REGISTERS = %w[di si dx cx r8 r9].freeze
# Instructions that leave EFLAGS as they are: moves, branches, `set`/`cmov`, stack pushes
# and pops, and the vector instructions (SSE, AVX) other than the compares and tests
# that write EFLAGS (comis, ucomis, ptest, testp).
KEEPS_FLAGS = /\A(?:j[a-z]+|mov[a-z0-9]*|lea[lq]?|push[a-z]*|pop[lqw]?|nop[a-z]*|set[a-z]+|cmov[a-z]+|xchg[a-z]*|bswap[lq]?|prefetch[a-z0-9]*|endbr(?:32|64)|vzero(?:upper|all))\z|\Av?(?:mov|xorp|andp|andnp|orp|addp|adds|subp|subs|mulp|muls|divp|divs|sqrt|maxp|minp|shufp|unpck|cvt|pxor|pand|pandn|por|padd|psub|pmul|pmadd|psll|psrl|psra|pshuf|punpck|pack|pcmpeq|pcmpgt|pinsr|pextr|pbroadcast|broadcast|perm|insert|extract|blend|pblend|palignr|pavg|pmin|pmax|pabs|psign|phadd|phsub|aes|pclmul|sha|prol|pror|pternlog|pmovzx|pmovsx)/
IMPLICIT_WRITES = {
  "cpuid" => %w[ax bx cx dx], "xgetbv" => %w[ax dx], "rdtsc" => %w[ax dx], "rdtscp" => %w[ax cx dx],
  "cltq" => %w[ax], "cwtl" => %w[ax], "cqto" => %w[dx], "cltd" => %w[dx], "syscall" => %w[ax cx r11],
}.freeze

# Whether *instruction* reads or writes one byte of memory: a `b` size suffix (llvm-objdump
# writes `movb`, `cmpb`, `andb`; both write `movzbl`), or, as GNU objdump prints it
# without a suffix, a one-byte register operand (`and 0x10(%rip),%al`).
def byte_sized?(instruction)
  instruction.mnemonic.match?(/\A(?:movb|movzb[wlq]|movsb[wlq]|andb|cmpb|testb|orb)\z/) ||
    (instruction.mnemonic.match?(/\A(?:mov|and|cmp|test|or)\z/) && operands_of(instruction).any? { |operand| operand.match?(LOW_BYTE_REGISTER) })
end

def flag_operand?(instruction, operand, set_of_flag_addresses)
  byte_sized?(instruction) && set_of_flag_addresses.include?(rip_relative_address(instruction, operand))
end

# Whether *operand* is a register that holds a flag in *state* at the operand's width.
def flag_register?(operand, state)
  family = register_family(operand)
  width = family && state[family]
  width == :full || (width == :byte && operand.match?(LOW_BYTE_REGISTER))
end

# Applies *instruction* to *state* (register family => :full or :byte) and returns the
# condition its flags now carry: :zero_means_set (ZF set only if the flag is set),
# :nonzero_means_set, nil for none, or :kept when the instruction leaves the flags alone.
def step_flag_state(instruction, state, set_of_flag_addresses)
  mnemonic = instruction.mnemonic
  list_of_operands = operands_of(instruction)
  source = list_of_operands.size >= 2 ? list_of_operands[-2] : nil
  destination = list_of_operands.last
  destination_family = destination && register_family(destination)
  is_source_flag = source && (flag_register?(source, state) || flag_operand?(instruction, source, set_of_flag_addresses))
  is_destination_flag = destination && (flag_register?(destination, state) || flag_operand?(instruction, destination, set_of_flag_addresses))
  case mnemonic
  when /\Atest[bwlq]?\z/
    return is_source_flag || is_destination_flag ? :nonzero_means_set : nil
  when /\Acmp[bwlq]?\z/
    immediate = source && source[/\A\$(-?(?:0x)?[0-9a-f]+)\z/, 1]
    return nil unless immediate && is_destination_flag

    return immediate.match?(/\A-?(?:0x)?0+\z/) ? :nonzero_means_set : :zero_means_set
  when /\Amov(?:[bwlq]|z[bw][wlq]|s[bw][wlq]|slq)?\z/
    if destination_family
      if source && flag_register?(source, state)
        state[destination_family] = mnemonic.match?(/\Amovz/) || (state[register_family(source)] == :full && !destination.match?(LOW_BYTE_REGISTER)) ? :full : :byte
      elsif source && flag_operand?(instruction, source, set_of_flag_addresses)
        state[destination_family] = mnemonic.start_with?("movz") ? :full : :byte
      elsif source && source.match?(/\A\$0x0\z/)
        state[destination_family] = destination.match?(LOW_BYTE_REGISTER) || destination.match?(/\A%(?:[abcd]x|si|di|bp|sp|r\d+w)\z/) ? :byte : :full
      else
        state.delete(destination_family)
      end
    end
    return :kept
  when /\Aand[bwlq]?\z/
    if destination_family
      if is_destination_flag
        nil # an and only clears bits, so the register still holds the flag
      elsif is_source_flag
        is_full = source.start_with?("%") && state[register_family(source)] == :full && !destination.match?(LOW_BYTE_REGISTER)
        state[destination_family] = is_full ? :full : :byte
      else
        state.delete(destination_family)
      end
      return flag_register?(destination, state) ? :nonzero_means_set : nil
    end
    return is_source_flag || is_destination_flag ? :nonzero_means_set : nil
  when /\Axor[lq]?\z/
    if destination_family && register_family(source.to_s) == destination_family
      state[destination_family] = :full
      return nil
    end
  when /\Acall/
    CALLER_SAVED.each { |family| state.delete(family) }
    return nil
  when /\Apush/
    return :kept
  end
  (IMPLICIT_WRITES[mnemonic] || []).each { |family| state.delete(family) }
  # Anything else may write any register it names (mulx and xchg write two).
  list_of_operands.each do |operand|
    family = register_family(operand)
    state.delete(family) if family && !mnemonic.match?(/\A(?:bt[wlq]?|cmp[bwlq]?|test[bwlq]?)\z/)
  end
  %w[ax dx].each { |family| state.delete(family) } if mnemonic.match?(/\A(?:i?mul|i?div)[bwlq]?\z/) && list_of_operands.size == 1
  %w[cx si di].each { |family| state.delete(family) } if mnemonic.match?(/\A(?:movs|stos|scas|cmps|lods)/)
  mnemonic.match?(KEEPS_FLAGS) ? :kept : nil
end

# The flag-set edges of a function: [block, successor] pairs where a conditional branch
# goes to *successor* only when a processor flag is set. A forward must-analysis over
# the control-flow graph finds which registers hold a flag at each block's entry (a
# register holds one at a join only if it does on every incoming edge; roots start with
# none).
def flag_edges(list_of_instructions, list_of_starts, list_of_successors, list_of_roots, index_by_address, block_of_index, set_of_flag_addresses, entry_state)
  finish_of = ->(block) { (list_of_starts[block + 1] || list_of_instructions.size) - 1 }
  list_of_entry_states = Array.new(list_of_starts.size)
  list_of_roots.each { |block| list_of_entry_states[block] = block.zero? ? entry_state.dup : {} }
  list_of_pending = list_of_roots.dup
  set_of_pending = Set.new(list_of_pending)
  list_of_exit_conditions = Array.new(list_of_starts.size)
  until list_of_pending.empty?
    block = list_of_pending.shift
    set_of_pending.delete(block)
    state = list_of_entry_states[block].dup
    condition = nil
    (list_of_starts[block]..finish_of.call(block)).each do |index|
      result = step_flag_state(list_of_instructions[index], state, set_of_flag_addresses)
      condition = result unless result == :kept
    end
    list_of_exit_conditions[block] = condition
    list_of_successors[block].each do |successor|
      entry = list_of_entry_states[successor]
      merged = entry.nil? ? state.dup : entry.select { |family, width| state[family] == width }
      next if entry == merged && !entry.nil?

      list_of_entry_states[successor] = merged
      next if set_of_pending.include?(successor)

      set_of_pending << successor
      list_of_pending << successor
    end
  end
  set_of_flag_edges = Set.new
  list_of_starts.each_index do |block|
    condition = list_of_exit_conditions[block]
    next unless condition

    branch = list_of_instructions[finish_of.call(block)]
    next unless %w[je jz jne jnz].include?(branch.mnemonic)

    target_index = index_by_address[branch_target(branch)]
    next unless target_index

    target_block = block_of_index[target_index]
    fall_through_block = block + 1
    next if target_block == fall_through_block

    is_jump_when_zero = %w[je jz].include?(branch.mnemonic)
    set_of_flag_edges << [block, is_jump_when_zero == (condition == :zero_means_set) ? target_block : fall_through_block]
  end
  [set_of_flag_edges, list_of_entry_states]
end

FlagAnalysis = Struct.new(:set_of_guarded_indices, :list_of_starts, :block_of_index, :list_of_entry_states)

# The indices of the instructions in *list_of_instructions* (one function) that run only
# after a branch taken when a processor flag is set.
def guarded_indices(list_of_instructions, set_of_flag_addresses, entry_state = {})
  flag_analysis(list_of_instructions, set_of_flag_addresses, entry_state).set_of_guarded_indices
end

# The flag analysis of one function: its guarded instructions, and what each block
# starts with (*entry_state*: the registers that hold a flag when the function is entered).
def flag_analysis(list_of_instructions, set_of_flag_addresses, entry_state = {})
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
  list_of_successors = Array.new(list_of_starts.size) { [] }
  list_of_starts.each_with_index do |start, block|
    finish = (list_of_starts[block + 1] || list_of_instructions.size) - 1
    last = list_of_instructions[finish]
    target = branch_target(last)
    target_block = target && index_by_address[target] ? block_of_index[index_by_address[target]] : nil
    if last.mnemonic.match?(CONDITIONAL_BRANCH)
      list_of_successors[block] << target_block if target_block
      list_of_successors[block] << block + 1 if block + 1 < list_of_starts.size
    elsif last.mnemonic.match?(UNCONDITIONAL_BRANCH)
      list_of_successors[block] << target_block if target_block
    elsif !last.mnemonic.match?(ENDS_FLOW) && block + 1 < list_of_starts.size
      list_of_successors[block] << block + 1
    end
  end
  # A block no direct branch or fall-through reaches is a jump-table target. Each indirect
  # jump (`jmp *...`) in the function may lead to any of them, so they get an edge from
  # every indirect jump. With no indirect jump in the function, they are roots: entered
  # from somewhere unknown, so unguarded.
  list_of_has_predecessor = Array.new(list_of_starts.size, false)
  list_of_successors.each { |successors| successors.each { |successor| list_of_has_predecessor[successor] = true } }
  # An orphan made only of nops is alignment padding after a jump; it never runs.
  is_padding = lambda do |block|
    list_of_instructions[list_of_starts[block]...(list_of_starts[block + 1] || list_of_instructions.size)].all? { |instruction| instruction.mnemonic.start_with?("nop") }
  end
  list_of_orphans = (1...list_of_starts.size).reject { |block| list_of_has_predecessor[block] || is_padding.call(block) }
  list_of_indirect_jumps = list_of_starts.each_index.select do |block|
    last = list_of_instructions[(list_of_starts[block + 1] || list_of_instructions.size) - 1]
    last.mnemonic.match?(UNCONDITIONAL_BRANCH) && last.operands.start_with?("*")
  end
  list_of_roots = [0]
  if list_of_indirect_jumps.empty?
    list_of_roots += list_of_orphans
  else
    list_of_indirect_jumps.each { |block| list_of_successors[block] += list_of_orphans }
  end
  set_of_flag_edges, list_of_entry_states = flag_edges(list_of_instructions, list_of_starts, list_of_successors, list_of_roots, index_by_address, block_of_index, set_of_flag_addresses, entry_state)
  # A block is guarded when a root reaches it, but not once every flag-set edge is cut:
  # every path to it then passes a branch taken only with the flag set.
  reachable = lambda do |is_cutting|
    set_of_seen = Set.new(list_of_roots)
    list_of_pending = list_of_roots.dup
    until list_of_pending.empty?
      block = list_of_pending.pop
      list_of_successors[block].each do |successor|
        next if is_cutting && set_of_flag_edges.include?([block, successor])
        next if set_of_seen.include?(successor)

        set_of_seen << successor
        list_of_pending << successor
      end
    end
    set_of_seen
  end
  set_of_guarded_blocks = reachable.call(false) - reachable.call(true)
  set_of_guarded_indices = (0...list_of_instructions.size).select { |index| set_of_guarded_blocks.include?(block_of_index[index]) }.to_set
  FlagAnalysis.new(set_of_guarded_indices, list_of_starts, block_of_index, list_of_entry_states)
end

# The registers that hold a flag just before the instruction at *index*.
def flag_state_before(analysis, list_of_instructions, index, set_of_flag_addresses)
  block = analysis.block_of_index[index]
  state = (analysis.list_of_entry_states[block] || {}).dup
  (analysis.list_of_starts[block]...index).each { |position| step_flag_state(list_of_instructions[position], state, set_of_flag_addresses) }
  state
end

# Rule 1's object-state case: an instance method (TYPE#name) of a type that keeps a
# processor predicate's answer in its objects (RSA keys, the IFMA moduli), inside
# Beryl::Crypto or BigNum. It branches on that state, which a control-flow check cannot
# follow, so its call sites are not checked; each such function is named in the output.
def object_state_function?(name, list_of_state_patterns)
  owner = name.sub(/\A_?\*/, "")[/\A[^<(]*/]
  owner.include?("#") && beryl_or_big_num_function?(name) && list_of_state_patterns.any? { |pattern| name.match?(pattern) }
end

# For "init-flag" reviews: bytes stored exactly once in the binary, by __crystal_main or
# a constant's initializer, as a Crystal constant is (ProcessorKernels::X86_64_V3, made
# from the FEATURES list CPUID fills, which this analysis cannot follow through memory).
def init_flag_addresses(list_of_functions)
  count_by_address = Hash.new(0)
  set_of_init_addresses = Set.new
  list_of_functions.each do |name, list_of_instructions|
    is_initializer = name.match?(/(?:\A|\.)__crystal_main\z|:const_init\z/)
    list_of_instructions.each do |instruction|
      next unless instruction.mnemonic.match?(/\A(?:mov[a-z]*|set[a-z]+)\z/)

      destination = operands_of(instruction).last
      address = destination && rip_relative_address(instruction, destination)
      next unless address

      count_by_address[address] += 1
      set_of_init_addresses << address if is_initializer && (byte_sized?(instruction) || instruction.mnemonic.start_with?("set"))
    end
  end
  set_of_init_addresses.select { |address| count_by_address[address] == 1 }.to_set
end

# Whether *mnemonic* is one Beryl's assembly templates use (objdump adds a size suffix
# such as mulx -> mulxq).
def assembly_mnemonic?(mnemonic, set_of_assembly_mnemonics)
  set_of_assembly_mnemonics.include?(mnemonic) || set_of_assembly_mnemonics.include?(mnemonic.sub(/[bwlq]\z/, ""))
end

# libgcc's outline-atomics helper: a load of __aarch64_have_lse_atomics into w16 and a
# cbz on it come before its LSE instruction.
def outline_atomics_helper?(name, list_of_instructions, index)
  return false unless name.match?(OUTLINE_ATOMICS_HELPER)

  before = list_of_instructions[0...index]
  load = before.index { |instruction| instruction.mnemonic == "ldrb" && instruction.operands.start_with?("w16,") }
  load && before[load..-1].any? { |instruction| instruction.mnemonic == "cbz" && instruction.operands.start_with?("w16,") }
end

is_passing = true
list_of_binaries.each do |path|
  is_x86 = %w[x86-64 core2].include?(floor)
  list_of_functions = read_functions(objdump, path, is_x86)
  set_of_flag_addresses = is_x86 ? flag_addresses(list_of_functions, list_of_flag_patterns) : Set.new
  dispatched_count = 0
  guarded_count = 0
  guarded_function_count = 0
  osxsave_count = 0
  helper_count = 0
  inlined_count = 0
  list_of_inlined_functions = []
  count_by_set = Hash.new(0)
  count_by_function = Hash.new(0)
  # Listed functions that run an instruction above the floor without a flag branch of
  # their own, by entry address: their callers must hold the check.
  name_by_open_entry = {}
  set_of_dispatched_names = Set.new
  list_of_functions.each do |name, list_of_instructions|
    is_dispatched = list_of_dispatched_patterns.any? { |pattern| name.match?(pattern) }
    set_of_dispatched_names << name if is_dispatched
    list_of_above = list_of_instructions.each_with_index.map do |instruction, index|
      set = is_x86 ? x86_set_of(instruction) : arm_set_of(instruction, floor)
      set = nil if floor == "core2" && set == "SSSE3"
      set ? [index, set] : nil
    end.compact
    next if list_of_above.empty?

    set_of_guarded = is_x86 && !set_of_flag_addresses.empty? ? guarded_indices(list_of_instructions, set_of_flag_addresses) : Set.new
    set_of_branch_targets = is_x86 ? branch_target_addresses(list_of_instructions) : Set.new
    is_proven = lambda do |index|
      set_of_guarded.include?(index) ||
        (is_x86 && list_of_instructions[index].mnemonic == "xgetbv" && osxsave_checked?(list_of_instructions, index, set_of_branch_targets))
    end
    if is_dispatched
      dispatched_count += list_of_above.size
      name_by_open_entry[list_of_instructions.first.address] = name if is_x86 && !list_of_above.all? { |index, _| is_proven.call(index) }
      next
    end
    is_guarded_function = false
    list_of_unproven = []
    list_of_above.each do |index, set|
      if set_of_guarded.include?(index)
        guarded_count += 1
        is_guarded_function = true
      elsif is_proven.call(index)
        osxsave_count += 1
      elsif floor == "armv8.0" && set.start_with?("LSE") && outline_atomics_helper?(name, list_of_instructions, index)
        helper_count += 1
      else
        list_of_unproven << [index, set]
      end
    end
    guarded_function_count += 1 if is_guarded_function
    next if list_of_unproven.empty?

    # Rule 4: Beryl's own assembly, in a function named inside Beryl::Crypto or BigNum,
    # whose processor check this analysis cannot follow. Named in the output.
    if beryl_or_big_num_function?(name) &&
       list_of_unproven.all? { |index, _| assembly_mnemonic?(list_of_instructions[index].mnemonic, set_of_assembly_mnemonics) }
      inlined_count += list_of_unproven.size
      list_of_inlined_functions << name
    else
      list_of_unproven.each do |_, set|
        count_by_set[set] += 1
        count_by_function[name] += 1
      end
    end
  end

  # Rule 1's call-site check, for each listed function whose code above the floor has
  # no flag branch of its own: every direct call or tail jump to it from a function not
  # on the list must pass a flag branch in its caller, or else pass the flag itself in
  # an argument register that the function branches on (Beryl's `double_into(..., wide)`
  # gets `wide` as a flag byte, or as zero on the caller's path without the flag). The
  # argument registers that hold a flag at every unguarded call site make the function's
  # entry state, and its code above the floor must then pass rule 2. Taking its address
  # outside listed code fails.
  call_site_count = 0
  list_of_unguarded_call_sites = []
  list_of_state_functions = []
  list_of_known_defects = []
  list_of_init_flag_functions = []
  set_of_init_flags = nil
  unless name_by_open_entry.empty?
    list_of_sites_by_entry = Hash.new { |hash, key| hash[key] = [] }
    list_of_functions.each do |name, list_of_instructions|
      next if set_of_dispatched_names.include?(name)

      list_of_references = list_of_instructions.each_with_index.map do |instruction, index|
        target = instruction.operands[/\A(?:0x)?([0-9a-f]+)\s+</, 1]&.to_i(16) if instruction.mnemonic.match?(/\A(?:call|jmp)/)
        target ||= instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) if instruction.mnemonic.start_with?("lea")
        target && name_by_open_entry.key?(target) ? [target, index] : nil
      end.compact
      next if list_of_references.empty?

      analysis = flag_analysis(list_of_instructions, set_of_flag_addresses)
      list_of_references.each do |target, index|
        instruction = list_of_instructions[index]
        call_site_count += 1
        site = { caller: name, address: instruction.address, instructions: list_of_instructions, index: index }
        if instruction.mnemonic.start_with?("lea")
          site[:kind] = "address taken"
        elsif analysis.set_of_guarded_indices.include?(index)
          site[:kind] = "guarded"
        else
          site[:kind] = "unguarded call"
          site[:state] = flag_state_before(analysis, list_of_instructions, index, set_of_flag_addresses).select { |family, _| ARGUMENT_REGISTERS.include?(family) }
        end
        list_of_sites_by_entry[target] << site
      end
    end
    instructions_by_entry = {}
    list_of_functions.each { |_, list_of_instructions| instructions_by_entry[list_of_instructions.first.address] = list_of_instructions if !list_of_instructions.empty? && name_by_open_entry.key?(list_of_instructions.first.address) }
    list_of_sites_by_entry.each do |entry, list_of_sites|
      name = name_by_open_entry[entry]
      list_of_open_sites = list_of_sites.reject { |site| site[:kind] == "guarded" }
      next if list_of_open_sites.empty?

      if object_state_function?(name, list_of_state_patterns)
        list_of_state_functions << name
        next
      end
      unless list_of_open_sites.any? { |site| site[:kind] == "address taken" }
        entry_state = list_of_open_sites.map { |site| site[:state] }.reduce { |left, right| left.select { |family, width| right[family] == width } }
        list_of_instructions = instructions_by_entry[entry]
        set_of_guarded = guarded_indices(list_of_instructions, set_of_flag_addresses, entry_state)
        set_of_targets = branch_target_addresses(list_of_instructions)
        set_of_unproven_sets = list_of_instructions.each_index.map do |index|
          set = x86_set_of(list_of_instructions[index])
          set = nil if floor == "core2" && set == "SSSE3"
          next nil if set.nil? || set_of_guarded.include?(index)
          next nil if list_of_instructions[index].mnemonic == "xgetbv" && osxsave_checked?(list_of_instructions, index, set_of_targets)

          set
        end.compact.to_set
        next if set_of_unproven_sets.empty?

        review = list_of_reviewed.find { |entry_line| name.include?(entry_line[:symbol]) }
        if review && set_of_unproven_sets.subset?(review[:sets])
          if review[:kind] == "known-defect"
            list_of_known_defects << "#{name[0, 140]} (#{set_of_unproven_sets.to_a.sort.join(", ")}): #{review[:reason]}"
            next
          end
          set_of_init_flags ||= set_of_flag_addresses | init_flag_addresses(list_of_functions)
          is_behind_init_flag = list_of_open_sites.all? do |site|
            guarded_indices(site[:instructions], set_of_init_flags).include?(site[:index])
          end
          if is_behind_init_flag
            list_of_init_flag_functions << "#{name[0, 140]} (#{list_of_open_sites.size} call sites): #{review[:reason]}"
            next
          end
        end
      end
      list_of_open_sites.each do |site|
        list_of_unguarded_call_sites << "#{site[:kind]} at 0x#{site[:address].to_s(16)} in #{site[:caller][0, 100]} -> #{name[0, 100]}"
      end
    end
  end

  summary = "static  #{path} (floor #{floor}): #{dispatched_count} instructions above the floor in dispatched functions"
  summary += " (#{name_by_open_entry.size} reached only through call sites, #{call_site_count} checked)" if is_x86
  summary += ", #{guarded_count} behind a processor-flag branch in #{guarded_function_count} other functions" if is_x86
  summary += ", #{osxsave_count} xgetbv behind the OSXSAVE check" if is_x86 && osxsave_count > 0
  summary += ", #{helper_count} in outline-atomics helpers" if floor == "armv8.0"
  summary += ", #{inlined_count} of Beryl's assembly in #{list_of_inlined_functions.size} Beryl::Crypto or BigNum functions whose check is not followed" unless list_of_inlined_functions.empty?
  if count_by_set.empty? && list_of_unguarded_call_sites.empty?
    puts "#{summary}; none anywhere else"
  else
    is_passing = false
    unless count_by_set.empty?
      puts "#{summary}; unguarded: #{count_by_set.sort.map { |set, count| "#{set}=#{count}" }.join(", ")} in #{count_by_function.size} functions, for example:"
      count_by_function.sort_by { |_, count| -count }.first(8).each { |name, count| puts "          #{count} #{name[0, 140]}" }
    end
    unless list_of_unguarded_call_sites.empty?
      puts "#{summary}; #{list_of_unguarded_call_sites.size} call sites of dispatched functions with no processor check, for example:" if count_by_set.empty?
      puts "          #{list_of_unguarded_call_sites.size} call sites of dispatched functions with no processor check:" unless count_by_set.empty?
      list_of_unguarded_call_sites.first(8).each { |site| puts "          #{site}" }
    end
  end
  list_of_inlined_functions.each { |name| puts "          Beryl::Crypto or BigNum assembly, check not followed: #{name[0, 160]}" }
  list_of_state_functions.each { |name| puts "          dispatched on object state, call sites not checked: #{name[0, 160]}" }
  list_of_init_flag_functions.each { |line| puts "          reviewed, every call site behind a constant's flag byte: #{line}" }
  list_of_known_defects.each { |line| puts "          KNOWN DEFECT, reviewed and passed: #{line}" }
end
exit(is_passing ? 0 : 1)
