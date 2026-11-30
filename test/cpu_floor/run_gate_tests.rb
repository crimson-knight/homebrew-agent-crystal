# From amberframework/homebrew-amber_cli#30 (head 4c20ef1f79b3a879e1765d55b36a094e20f780fc). This copy
# also runs the x86_64 fixtures at core2, the agent-crystal tap's x86_64 floor, and
# runs the keg check's arm64 must-fail control.
#
# Tests scripts/check_cpu_floor.rb on this machine's architecture:
#
#   x86_64   the assembly fixtures here (build_fixtures.sh), with fixture_dispatched.txt
#            and fixture_reviewed.txt: guarded.s and reviewed.s must pass, with each rule
#            and named exception they exercise in the output; every defeat fixture (the
#            reviews' defeat binaries among them) must fail, each on what it plants.
#            Each fixture runs again at core2 and must give the same result, except
#            where its only instructions above the floor are SSSE3, which core2 runs
#            (Fixture#at_core2 names those). Then main's x86_64 bottles from before #28.
#   aarch64  the arm64 fixtures (arm64/*.s): table.s, whose constant table is read only
#            through its adr register, must pass; the defeats, whose table is branched
#            into or whose function branches indirectly, must fail on the SVE its bytes
#            decode to. defeat_unguarded, the keg check's must-fail control (an LSE
#            atomic and an I8MM multiply), must fail at armv8.0 and at apple-m1. Then
#            main's arm64_linux bottles from before #28.
#
# main's bottles from before #28 were built for the build machine's CPU and stop with
# SIGILL on older ones, so the gate must fail every one of them. Each is downloaded from
# its tap release and checked against the sha256 main's formula pinned (commit 8d821664).
#
# usage: ruby test/cpu_floor/run_gate_tests.rb [--objdump OBJDUMP]
require "digest"
require "fileutils"
require "open3"
require "tmpdir"

HERE = __dir__
GATE = File.expand_path("../../scripts/check_cpu_floor.rb", HERE)
REVIEWED = File.expand_path("../../scripts/cpu_floor_reviewed.txt", HERE)
FIXTURE_REVIEWED = File.join(HERE, "fixture_reviewed.txt")
RELEASES = "https://github.com/amberframework/homebrew-amber_cli/releases/download".freeze

# at_core2: [status, lines] expected at the core2 floor, when they differ from the x86-64 floor's.
Fixture = Struct.new(:name, :expected_status, :list_of_expected_lines, :at_core2)
OldBottle = Struct.new(:label, :url, :sha256, :list, :binary_glob)

LIST_OF_FIXTURES = {
  "x86_64" => [
  Fixture.new("guarded", 0, [
    /2 proven per caller, 4 call sites checked, 1 of them in listed functions/,
    /7 behind a processor-flag branch in 2 other functions, 1 xgetbv behind the OSXSAVE check; none anywhere else/,
  ], [0, [
    /2 proven per caller, 4 call sites checked, 1 of them in listed functions/,
    /6 behind a processor-flag branch in 2 other functions, 1 xgetbv behind the OSXSAVE check; none anywhere else/,
  ]]),
  Fixture.new("reviewed", 0, [
    /dispatched on object state, call sites not checked: \*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#compute_private_operation.* \(ADX, AVX-512, BMI2; AVX \(VEX\) only after AVX-512 has run\)/,
    /reviewed, every call site behind the constant's flag byte: \*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract.*flag Grant::SQLiteEngine::ProcessorKernels::X86_64_V3/,
    /KNOWN DEFECT, reviewed and passed: \*Fixture::Kernels::known_defect.* \(SSSE3\)/,
  ], [0, [
    /dispatched on object state, call sites not checked: \*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#compute_private_operation.* \(ADX, AVX-512, BMI2; AVX \(VEX\) only after AVX-512 has run\)/,
    /reviewed, every call site behind the constant's flag byte: \*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract.*flag Grant::SQLiteEngine::ProcessorKernels::X86_64_V3/,
  ]]),
  # The review of #28 at 18cda8a0.
  Fixture.new("defeat_unguarded", 1, [/\*Evil::zero_with_avx2/, /\*Evil::rotate_with_bmi2/]),
  Fixture.new("defeat_dispatched_call", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Fixture::Kernels::sum_wide/]),
  Fixture.new("defeat_dispatched_argument", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Fixture::Kernels::double_into/]),
  # The review of #28 at 0bf065e5, d1 to d9.
  Fixture.new("defeat_wrong_flag", 1, [/unguarded: AVX \(VEX\)=1, AVX\/AVX2 \(ymm\)=1 in 1 functions/, /^\s+2 main$/]),
  Fixture.new("defeat_unrelated_branch", 1, [/unguarded: AVX \(VEX\)=1, AVX\/AVX2 \(ymm\)=1 in 1 functions/, /^\s+2 main$/]),
  Fixture.new("defeat_inverted_branch", 1, [/unguarded: AVX \(VEX\)=1, AVX\/AVX2 \(ymm\)=1 in 1 functions/, /^\s+2 main$/]),
  Fixture.new("defeat_inverted_argument", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Fixture::Kernels::double_into.* \(BMI2\)/]),
  Fixture.new("defeat_listed_intermediary", 1, [/unguarded call from a listed function at 0x[0-9a-f]+ in \*Fixture::Kernels::relay.* -> \*Fixture::Kernels::sum_wide/]),
  Fixture.new("defeat_hidden_table", 1, [/constant table at 0x[0-9a-f]+ in main decodes to \d+ instructions above the floor/]),
  Fixture.new("defeat_bignum_name", 1, [/unguarded: AVX \(VEX\)=1, AVX\/AVX2 \(ymm\)=1, BMI2=1 in 1 functions/, /\*Money::BigNum::multiply/]),
  Fixture.new("defeat_forced_flag", 1, [/unguarded: AVX \(VEX\)=1, AVX\/AVX2 \(ymm\)=1 in 1 functions/, /^\s+2 main$/]),
  Fixture.new("defeat_unmasked_flag", 1, [/unguarded: AVX \(VEX\)=1, AVX\/AVX2 \(ymm\)=1 in 1 functions/, /^\s+2 main$/]),
  # The NITs of that review: the object-state exemption and the init-flag review.
  Fixture.new("defeat_object_state_type", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Beryl::Crypto::V1::ChaCha20WithVectorInstructions#xor_lanes.* \(SSSE3\)/], [0, []]),
  Fixture.new("defeat_object_state_set", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Beryl::Crypto::V1::RivestShamirAdleman::PrivateKey#digest.* \(SHA\)/]),
  # The review of #30 at 3da8e16c, MINOR 3: AVX and AVX2 in an object-state method pass
  # only after an AVX-512 instruction has run on every path to them.
  Fixture.new("defeat_object_state_avx2", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Beryl::Crypto::V1::RivestShamirAdleman::PublicKey#verify_pss_signature.* \(AVX \(VEX\), AVX\/AVX2 \(ymm\)\)/]),
  Fixture.new("defeat_object_state_skipped", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Beryl::Crypto::V1::MontgomeryMultiplicationWithIntegerFusedMultiplyAdd::PublicModulus#exponentiate.* \(AVX \(VEX\)/]),
  Fixture.new("defeat_init_flag_name", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*MyGrant::SQLiteEngine::Varint::decode_long_with_bit_extract/]),
  Fixture.new("defeat_init_flag_byte", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Grant::SQLiteEngine::Varint::decode_long_with_bit_extract/]),
  ],
  # The arm64 constant tables of Beryl's SHA compress functions.
  "aarch64" => [
    # The keg check's must-fail control (scripts/check_keg_cpu_floor.rb).
    Fixture.new("defeat_unguarded", 1, [/unguarded: .*LSE atomics \(v8.1\)=1.* in 1 functions/, /I8MM \(v8.6\)=1/, /^\s+2 main$/]),
    Fixture.new("table", 0, [/0 instructions above the floor in dispatched functions, 0 in outline-atomics helpers; none anywhere else/]),
    Fixture.new("defeat_table_branch", 1, [/unguarded: SVE\/SME=\d+ in 1 functions/, /^\s+\d+ hash_block$/]),
    Fixture.new("defeat_table_entered", 1, [/unguarded: SVE\/SME=\d+ in 1 functions/, /^\s+\d+ hash_block$/]),
    # The review of #30 at 3da8e16c, a1 to a3: an indirect branch anywhere in the function.
    Fixture.new("defeat_computed_offset", 1, [/unguarded: SVE\/SME=\d+ in 1 functions/, /^\s+\d+ hash_block$/]),
    Fixture.new("defeat_adrp_add", 1, [/unguarded: SVE\/SME=\d+ in 1 functions/, /^\s+\d+ hash_block$/]),
    Fixture.new("defeat_literal_pointer", 1, [/unguarded: SVE\/SME=\d+ in 1 functions/, /^\s+\d+ hash_block$/]),
  ],
}.freeze

LIST_OF_OLD_BOTTLES = {
  "x86_64" => [
    OldBottle.new("amber_cli 2.0.19 x86_64_linux", "#{RELEASES}/amber_cli-2.0.19/amber_cli-2.0.19.x86_64_linux.bottle.1.tar.gz",
                  "3b982f5cc4b4cc390130beb10842939088c5023dd1d6d8ebbf97c7f3248380ac", "dispatched_amber_cli-2.0.19.txt", "amber_cli/*/bin/*"),
    OldBottle.new("minecart 2025.11.25.10_2 x86_64_linux", "#{RELEASES}/minecart-2025.11.25.10_2/minecart-2025.11.25.10_2.x86_64_linux.bottle.1.tar.gz",
                  "d603a467eb48e98820f46bb4c32d0463ccf144c1c41b68662a42aac31f67fadc", "dispatched_minecart-2025.11.25.10.txt", "minecart/*/libexec/minecart"),
  ],
  "aarch64" => [
    OldBottle.new("amber_cli 2.0.19 arm64_linux", "#{RELEASES}/amber_cli-2.0.19/amber_cli-2.0.19.arm64_linux.bottle.1.tar.gz",
                  "d14bea2fa1076ff2664f478a6e95de8cd9969148656c117c6f85ab1902adb49f", "dispatched_amber_cli-2.0.19.txt", "amber_cli/*/bin/*"),
    OldBottle.new("minecart 2025.11.25.10_2 arm64_linux", "#{RELEASES}/minecart-2025.11.25.10_2/minecart-2025.11.25.10_2.arm64_linux.bottle.1.tar.gz",
                  "df7c19ffe88a11f2d1a023322426942df3ddc9fbd3f8ca20e85058626c65e3ba", "dispatched_minecart-2025.11.25.10.txt", "minecart/*/libexec/minecart"),
  ],
}.freeze

objdump = "objdump"
list_of_arguments = ARGV.dup
until list_of_arguments.empty?
  argument = list_of_arguments.shift
  abort "usage: run_gate_tests.rb [--objdump OBJDUMP]" unless argument == "--objdump"
  objdump = list_of_arguments.shift
end

machine = `uname -m`.strip
floor = { "x86_64" => "x86-64", "aarch64" => "armv8.0" }.fetch(machine) { abort "no CPU floor is set for #{machine}" }
list_of_failures = []
work_directory = Dir.mktmpdir("cpu-floor-tests")

def run_gate(objdump, floor, list, binaries, reviewed: nil)
  command = [RbConfig.ruby, GATE, "--floor", floor, "--objdump", objdump, "--dispatched", list]
  command += ["--reviewed", reviewed] if reviewed
  Open3.capture2e(*command, *binaries)
end

def check(label, output, status, expected_status, list_of_expected_lines, list_of_failures)
  list_of_missing = list_of_expected_lines.reject { |pattern| output.match?(pattern) }
  is_passing = status.exitstatus == expected_status && list_of_missing.empty?
  puts "#{is_passing ? "ok  " : "FAIL"} #{label}: exit #{status.exitstatus.inspect}, expected #{expected_status}"
  puts output.lines.map { |line| "       #{line}" }.join
  list_of_missing.each { |pattern| puts "       missing from the output: #{pattern.source}" }
  list_of_failures << label unless is_passing
end

{ "x86_64" => "*.s", "aarch64" => "arm64/*.s" }.each do |architecture, pattern|
  list_of_unlisted = Dir.glob(File.join(HERE, pattern)).map { |source| File.basename(source, ".s") } - LIST_OF_FIXTURES.fetch(architecture).map(&:name)
  abort "fixtures with no expectation in run_gate_tests.rb: #{list_of_unlisted.join(", ")}" unless list_of_unlisted.empty?
end

fixture_directory = File.join(work_directory, "fixtures")
build_output, build_status = Open3.capture2e("sh", File.join(HERE, "build_fixtures.sh"), fixture_directory)
abort "build_fixtures.sh failed:\n#{build_output}" unless build_status.success?
LIST_OF_FIXTURES.fetch(machine).each do |fixture|
  output, status = run_gate(objdump, floor, File.join(HERE, "fixture_dispatched.txt"), [File.join(fixture_directory, fixture.name)], reviewed: FIXTURE_REVIEWED)
  check("fixture #{fixture.name}", output, status, fixture.expected_status, fixture.list_of_expected_lines, list_of_failures)
end
if machine == "x86_64"
  # The agent-crystal tap gates x86_64 kegs at the core2 floor, which adds only SSSE3.
  LIST_OF_FIXTURES.fetch(machine).each do |fixture|
    expected_status, list_of_expected_lines = fixture.at_core2 || [fixture.expected_status, fixture.list_of_expected_lines]
    output, status = run_gate(objdump, "core2", File.join(HERE, "fixture_dispatched.txt"), [File.join(fixture_directory, fixture.name)], reviewed: FIXTURE_REVIEWED)
    check("fixture #{fixture.name} at core2", output, status, expected_status, list_of_expected_lines, list_of_failures)
  end
else
  # On macOS the keg check runs this control at the apple-m1 floor, where only the I8MM
  # multiply is above it.
  output, status = run_gate(objdump, "apple-m1", File.join(HERE, "fixture_dispatched.txt"), [File.join(fixture_directory, "defeat_unguarded")], reviewed: FIXTURE_REVIEWED)
  check("fixture defeat_unguarded at apple-m1", output, status, 1, [/unguarded: I8MM \(v8.6\)=1 in 1 functions/], list_of_failures)
end

LIST_OF_OLD_BOTTLES.fetch(machine).each do |bottle|
  archive = File.join(work_directory, File.basename(bottle.url))
  download_output, download_status = Open3.capture2e("curl", "--fail", "--location", "--silent", "--show-error", "--retry", "3", "--output", archive, bottle.url)
  abort "download of #{bottle.url} failed:\n#{download_output}" unless download_status.success?
  digest = Digest::SHA256.file(archive).hexdigest
  abort "#{bottle.label}: sha256 #{digest}, pinned #{bottle.sha256}" unless digest == bottle.sha256

  keg_directory = File.join(work_directory, File.basename(bottle.url, ".tar.gz"))
  FileUtils.mkdir_p(keg_directory)
  abort "could not unpack #{archive}" unless system("tar", "-xzf", archive, "-C", keg_directory)
  list_of_binaries = Dir.glob(File.join(keg_directory, bottle.binary_glob)).select { |path| File.file?(path) && File.binread(path, 4) == "\x7FELF".b }
  abort "#{bottle.label}: no binary at #{bottle.binary_glob}" if list_of_binaries.empty?

  output, status = run_gate(objdump, floor, File.join(HERE, bottle.list), list_of_binaries, reviewed: REVIEWED)
  check("main's bottle from before #28, #{bottle.label} (sha256 #{bottle.sha256[0, 8]})", output.gsub(keg_directory + "/", ""), status, 1,
        [/unguarded: /], list_of_failures)
end
FileUtils.rm_rf(work_directory)

if list_of_failures.empty?
  puts "PASS: check_cpu_floor.rb passed the #{LIST_OF_FIXTURES.fetch(machine).count { |fixture| fixture.expected_status.zero? }} passing fixtures and failed every defeat fixture and old bottle on #{machine}"
else
  puts "FAIL: #{list_of_failures.join("; ")}"
  exit 1
end
