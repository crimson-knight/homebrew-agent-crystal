# From amberframework/homebrew-amber_cli#28 (commit 18cda8a0eb49c43e61edba7c68451c477e2e0f44). This copy adds the core2 floor.
#
# Proves a binary runs on the oldest CPU its bottle serves: every instruction above that
# floor must sit in code that picks it at run time. Floors:
#
#   x86-64    the x86-64 baseline as qemu64 models it: SSE, SSE2, SSE3 and CMPXCHG16B.
#   core2     Homebrew's x86_64 bottle floor (INTEL_64BIT_OLDEST_CPU = :core2): the
#             x86-64 floor plus SSSE3, which homebrew-core's C and C++ code is built for.
#             Above it: SSSE3, SSE4.1, SSE4.2, POPCNT, LZCNT, BMI1, BMI2, ADX, MOVBE,
#             AES-NI, PCLMULQDQ, SHA, RDRAND/RDSEED, XSAVE, and every VEX or EVEX
#             instruction (AVX, AVX2, FMA, F16C, AVX-512, vzeroupper) on any register.
#             TZCNT is allowed: it is `rep bsf`, which every x86-64 CPU runs as BSF.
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
#   2. x86-64: every path to it passes a branch taken only when a processor flag is set. LLVM
#      inlines Beryl's assembly into callers (the AVX2 table select is @[AlwaysInline]
#      and lands in TLS::ClientHandshake#complete; Montgomery multiplication lands in
#      RSA), where function names cannot tell it from compiled code. So each such
#      function's control-flow graph is built from its disassembly, and the instruction's
#      block must be unreachable from the function entry once the flag-set edges are cut:
#      the edges a conditional branch takes when a flag byte reads true, a byte stored by
#      the const_init of a type on the list that reads CPUID
#      (ProcessorFeatures::HAS_AVX2 and the like). A call site without its check fails.
#   3. Its function's unproven instructions all use mnemonics of Beryl's assembly
#      templates (the "<asm>" lines of the list): assembly inlined so far from its check
#      that this analysis cannot follow it (made far up __crystal_main, say). The
#      compiler, at a baseline --mcpu, generates no instruction above the floor, so code
#      it generated for a newer CPU brings mnemonics of its own (shlx, andn, popcnt,
#      kmov, vpternlog...) and fails. These functions are named in the output; the qemu
#      runs and the TLS probe are their guard proof.
#   4. arm64: it is an LSE instruction in libgcc's outline-atomics helper
#      (__aarch64_<op><size>_<order>), whose body loads __aarch64_have_lse_atomics and
#      branches on it (cbz) before the LSE instruction; that shape is checked.
#
# usage: ruby scripts/check_cpu_floor.rb --floor FLOOR [--objdump OBJDUMP] [--dispatched FILE]... BINARY...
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
INSTRUCTION_LINE = /\A\s*([0-9a-f]+):\s+(?:(?:lock|rep|repe|repz|repne|repnz|notrack|data16|bnd)\s+)*([a-z][a-z0-9.]*)\b\s*(.*)\z/
ADDRESS_NOTE = /#\s*(?:0x)?([0-9a-f]+)/
BRANCH_TARGET = /\A(?:0x)?([0-9a-f]+)\s+</
CONDITIONAL_BRANCH = /\Aj(?!mp)[a-z]+\z/
UNCONDITIONAL_BRANCH = /\Ajmpq?\z/
ENDS_FLOW = /\A(?:jmpq?|retq?|ud2|hlt)\z/

Instruction = Struct.new(:address, :mnemonic, :operands)

floor = nil
objdump = "objdump"
list_of_dispatched_files = []
list_of_binaries = []
list_of_arguments = ARGV.dup
until list_of_arguments.empty?
  argument = list_of_arguments.shift
  case argument
  when "--floor" then floor = list_of_arguments.shift
  when "--objdump" then objdump = list_of_arguments.shift
  when "--dispatched" then list_of_dispatched_files << list_of_arguments.shift
  else list_of_binaries << argument
  end
end
abort "usage: check_cpu_floor.rb --floor x86-64|core2|armv8.0|apple-m1 [--objdump OBJDUMP] [--dispatched FILE]... BINARY..." unless %w[x86-64 core2 armv8.0 apple-m1].include?(floor) && !list_of_binaries.empty?

is_x86 = %w[x86-64 core2].include?(floor)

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

def read_functions(objdump, path)
  disassembly, status = Open3.capture2(objdump, "-d", "--no-show-raw-insn", path)
  abort "objdump failed on #{path}" unless status.success?
  list_of_functions = []
  disassembly.each_line do |line|
    line = line.chomp
    if (match = line.match(FUNCTION_HEADER))
      list_of_functions << [match[1], []]
    elsif (match = line.match(INSTRUCTION_LINE)) && !list_of_functions.empty?
      list_of_functions.last[1] << Instruction.new(match[1].to_i(16), match[2], match[3].strip)
    end
  end
  list_of_functions
end

# The addresses the processor-flag constants' const_init functions store to.
def flag_addresses(list_of_functions, list_of_flag_patterns)
  list_of_functions.select { |name, _| list_of_flag_patterns.any? { |pattern| name.match?(pattern) } }.flat_map do |_, list_of_instructions|
    list_of_instructions.select { |instruction| instruction.mnemonic.start_with?("mov") && instruction.operands.match?(/,\s*-?(?:0x)?[0-9a-f]*\(%rip\)/) }
                        .map { |instruction| instruction.operands[ADDRESS_NOTE, 1]&.to_i(16) }.compact
  end.to_set
end

def branch_target(instruction)
  target = instruction.operands[BRANCH_TARGET, 1]
  target && target.to_i(16)
end

# For a conditional branch at *index* whose flags come from reading a processor flag
# byte (`cmpb $0x0,FLAG(%rip)`, or a load of FLAG then `test` of that register), the
# index of the instruction that runs when the flag is set: the fall-through after
# `je`/`jz`, the target after `jne`/`jnz`. nil for any other branch.
def flag_set_successor(list_of_instructions, index, set_of_flag_addresses, index_by_address)
  branch = list_of_instructions[index]
  return nil unless %w[je jz jne jnz].include?(branch.mnemonic)

  window = list_of_instructions[[index - 12, 0].max...index]
  reader_index = window.rindex { |instruction| set_of_flag_addresses.include?(instruction.operands[ADDRESS_NOTE, 1]&.to_i(16)) }
  return nil unless reader_index

  reader = window[reader_index]
  between = window[(reader_index + 1)..-1]
  sets_flags = /\A(?:cmp|test|add|sub|and|or|xor|inc|dec|neg|shl|shr|sar|bt)/
  is_untouched = between.none? { |instruction| instruction.mnemonic.match?(sets_flags) }
  # Whether "equal" (ZF set) means the flag is set: `cmpb $0x1,FLAG` compares with true;
  # `cmpb $0x0,FLAG`, `testb $IMM,FLAG` and a load followed by `test` compare with false.
  is_equal_set =
    if reader.mnemonic.match?(/\Acmpb?\z/) && reader.operands.start_with?("$0x1,") && is_untouched
      true
    elsif reader.mnemonic.match?(/\A(?:cmpb?|testb?)\z/) && reader.operands.match?(/\A\$0x[01],/) && is_untouched
      false
    elsif reader.mnemonic.match?(/\Amov/) && (register = reader.operands[/,\s*%([a-z0-9]+)\z/, 1])
      tests = between.select { |instruction| instruction.mnemonic.match?(sets_flags) }
      stem = register.sub(/\Ae/, "").sub(/d\z/, "")[0, 2]
      false if tests.size == 1 && tests.first.mnemonic.start_with?("test") && tests.first.operands.include?(stem)
    end
  return nil if is_equal_set.nil?

  is_jump_on_equal = %w[je jz].include?(branch.mnemonic)
  is_jump_on_equal == is_equal_set ? index_by_address[branch_target(branch)] : index + 1
end

# The indices of the instructions in *list_of_instructions* (one function) that run only
# after a branch taken when a processor flag is set.
def guarded_indices(list_of_instructions, set_of_flag_addresses)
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
  # Flag-set edges: guard block -> the block that runs when the flag is set.
  set_of_flag_edges = Set.new
  list_of_starts.each_with_index do |start, block|
    finish = (list_of_starts[block + 1] || list_of_instructions.size) - 1
    successor_index = flag_set_successor(list_of_instructions, finish, set_of_flag_addresses, index_by_address)
    set_of_flag_edges << [block, block_of_index[successor_index]] if successor_index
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
  (0...list_of_instructions.size).select { |index| set_of_guarded_blocks.include?(block_of_index[index]) }.to_set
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
  list_of_functions = read_functions(objdump, path)
  set_of_flag_addresses = is_x86 ? flag_addresses(list_of_functions, list_of_flag_patterns) : Set.new
  dispatched_count = 0
  guarded_count = 0
  guarded_function_count = 0
  helper_count = 0
  inlined_count = 0
  list_of_inlined_functions = []
  count_by_set = Hash.new(0)
  count_by_function = Hash.new(0)
  list_of_functions.each do |name, list_of_instructions|
    is_dispatched = list_of_dispatched_patterns.any? { |pattern| name.match?(pattern) }
    list_of_above = list_of_instructions.each_with_index.map do |instruction, index|
      set = is_x86 ? x86_set_of(instruction) : arm_set_of(instruction, floor)
      set = nil if floor == "core2" && set == "SSSE3"
      set ? [index, set] : nil
    end.compact
    next if list_of_above.empty?

    if is_dispatched
      dispatched_count += list_of_above.size
      next
    end
    set_of_guarded = is_x86 && !set_of_flag_addresses.empty? ? guarded_indices(list_of_instructions, set_of_flag_addresses) : Set.new
    is_guarded_function = false
    list_of_unproven = []
    list_of_above.each do |index, set|
      if set_of_guarded.include?(index)
        guarded_count += 1
        is_guarded_function = true
      elsif floor == "armv8.0" && set.start_with?("LSE") && outline_atomics_helper?(name, list_of_instructions, index)
        helper_count += 1
      else
        list_of_unproven << [index, set]
      end
    end
    guarded_function_count += 1 if is_guarded_function
    next if list_of_unproven.empty?

    # Inlined assembly whose processor check this analysis cannot follow (made when an
    # object was built, or far up a large function): passes only when every unproven
    # instruction in the function uses a mnemonic of Beryl's templates.
    if list_of_unproven.all? { |index, _| assembly_mnemonic?(list_of_instructions[index].mnemonic, set_of_assembly_mnemonics) }
      inlined_count += list_of_unproven.size
      list_of_inlined_functions << name
    else
      list_of_unproven.each do |_, set|
        count_by_set[set] += 1
        count_by_function[name] += 1
      end
    end
  end

  summary = "static  #{path} (floor #{floor}): #{dispatched_count} instructions above the floor in dispatched functions"
  summary += ", #{guarded_count} behind a processor-flag branch in #{guarded_function_count} other functions" if is_x86
  summary += ", #{helper_count} in outline-atomics helpers" if floor == "armv8.0"
  summary += ", #{inlined_count} of Beryl's assembly inlined into #{list_of_inlined_functions.size} functions (the qemu runs are their guard proof)" unless list_of_inlined_functions.empty?
  if count_by_set.empty?
    puts "#{summary}; none anywhere else"
    list_of_inlined_functions.first(12).each { |name| puts "          inlined assembly in #{name[0, 140]}" }
  else
    is_passing = false
    puts "#{summary}; unguarded: #{count_by_set.sort.map { |set, count| "#{set}=#{count}" }.join(", ")} in #{count_by_function.size} functions, for example:"
    count_by_function.sort_by { |_, count| -count }.first(8).each { |name, count| puts "          #{count} #{name[0, 140]}" }
  end
end
exit(is_passing ? 0 : 1)
