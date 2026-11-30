# From amberframework/homebrew-amber_cli#28 (merge head 0bf065e5e98c9c8c7f5e66ecd06f80252a55409b). This copy also runs the fixtures at core2.
#
# Tests scripts/check_cpu_floor.rb on this machine's architecture:
#
#   x86_64   the assembly fixtures here (build_fixtures.sh): guarded.s must pass, with
#            each rule it exercises named in the output; the defeat fixtures must fail,
#            each on the function it plants, at the x86-64 floor and at core2 (the
#            agent-crystal tap's floor). Then main's x86_64 bottles from before #28.
#   aarch64  main's arm64_linux bottles from before #28.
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
RELEASES = "https://github.com/amberframework/homebrew-amber_cli/releases/download".freeze

Fixture = Struct.new(:name, :expected_status, :list_of_expected_lines)
OldBottle = Struct.new(:label, :url, :sha256, :list, :binary_glob)

LIST_OF_FIXTURES = [
  Fixture.new("guarded", 0, [
    /behind a processor-flag branch in 1 other functions, 1 xgetbv behind the OSXSAVE check/,
    /Beryl::Crypto or BigNum assembly, check not followed: \*Beryl::Crypto::Fixture::field_multiply/,
  ]),
  Fixture.new("defeat_unguarded", 1, [/\*Evil::zero_with_avx2/, /\*Evil::rotate_with_bmi2/]),
  Fixture.new("defeat_dispatched_call", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Fixture::Kernels::sum_wide/]),
  Fixture.new("defeat_dispatched_argument", 1, [/unguarded call at 0x[0-9a-f]+ in main -> \*Fixture::Kernels::double_into/]),
].freeze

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

if machine == "x86_64"
  fixture_directory = File.join(work_directory, "fixtures")
  build_output, build_status = Open3.capture2e("sh", File.join(HERE, "build_fixtures.sh"), fixture_directory)
  abort "build_fixtures.sh failed:\n#{build_output}" unless build_status.success?
  LIST_OF_FIXTURES.each do |fixture|
    output, status = run_gate(objdump, floor, File.join(HERE, "fixture_dispatched.txt"), [File.join(fixture_directory, fixture.name)])
    check("fixture #{fixture.name}", output, status, fixture.expected_status, fixture.list_of_expected_lines, list_of_failures)
  end
  # The agent-crystal tap gates x86_64 kegs at the core2 floor, which adds only SSSE3:
  # every fixture must give the same result there.
  LIST_OF_FIXTURES.each do |fixture|
    output, status = run_gate(objdump, "core2", File.join(HERE, "fixture_dispatched.txt"), [File.join(fixture_directory, fixture.name)])
    check("fixture #{fixture.name} at core2", output, status, fixture.expected_status, fixture.list_of_expected_lines, list_of_failures)
  end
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
  puts "PASS: check_cpu_floor.rb passed the guarded fixture and failed every defeat fixture and old bottle" if machine == "x86_64"
  puts "PASS: check_cpu_floor.rb failed every old bottle" unless machine == "x86_64"
else
  puts "FAIL: #{list_of_failures.join("; ")}"
  exit 1
end
