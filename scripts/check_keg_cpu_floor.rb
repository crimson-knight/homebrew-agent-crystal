# Proves an installed agent-crystal keg runs on the oldest CPU its bottle serves, not
# only on the CPU that built it. crystal-alpha tunes a build to the CPU it runs on
# unless --mcpu names one (crimson-knight/crystal#125), so every file in the keg built
# by crystal-alpha, and the ECR seed that the post-install step builds on the pouring
# machine, must target the floor. Run it after `brew postinstall`, so the seed is there.
#
#   1. Static: every ELF or Mach-O file and static archive in the keg is disassembled by
#      check_cpu_floor.rb (from homebrew-amber_cli#30), and every instruction above the
#      floor must sit in code that picks it at run time. The run-time-dispatched
#      functions are read by list_dispatched_functions.rb from the keg's own standard
#      library and compiler source (share/agent-crystal/src), the source the compiler
#      was built from. Floors: core2 on x86_64 Linux (Homebrew's x86_64 bottle floor,
#      hardware.rb INTEL_64BIT_OLDEST_CPU = :core2), armv8.0 on arm64 Linux, apple-m1
#      on macOS. Reviewed exceptions come from scripts/cpu_floor_reviewed.txt and are
#      printed on every run. On every platform a defeat object
#      (test/cpu_floor/defeat_unguarded.s, or arm64/defeat_unguarded.s there) is
#      scanned the same way and must fail.
#   2. Run (Linux): under qemu user mode with the oldest CPU model of the architecture
#      (x86_64: core2duo; arm64: cortex-a53, Armv8.0-A without LSE, RCPC, dotprod or
#      SVE). Two controls run first, /bin/true and agent-crystal-bin --version; a
#      failing control points at qemu or the loader chain rather than at the keg. Then:
#      the compiler type-checks an ECR program, the ECR seed renders a template, and a
#      program the compiler built with the baseline --mcpu runs SHA-256 and a TLS client
#      context through the standard library's processor-dispatched code. Each command
#      must exit 0 and print its expected output; a signal always fails.
#
#
# qemu comes from Ubuntu 24.04 (noble-updates) qemu-user-static 1:8.2.2+ds-0ubuntu1.18,
# downloaded from Launchpad or the Ubuntu archive pool and checked against its sha256 before use; llvm-objdump
# comes from the llvm formula agent-crystal depends on.
#
# usage: ruby scripts/check_keg_cpu_floor.rb [--objdump OBJDUMP] [--qemu QEMU --cpu MODEL] FORMULA
require "digest"
require "fileutils"
require "find"
require "open3"
require "tmpdir"

SCRIPTS = __dir__
MAGIC_NUMBERS = [
  "\x7fELF".b,
  "\xcf\xfa\xed\xfe".b, # Mach-O 64-bit
  "\xca\xfe\xba\xbe".b, # universal Mach-O
  "!<arch>\n".b,        # static archive
].freeze
QEMU_DEB = "qemu-user-static_8.2.2+ds-0ubuntu1.18_%s.deb".freeze
QEMU_BY_MACHINE = {
  "x86_64"  => {"deb_arch" => "amd64", "pool" => "http://archive.ubuntu.com/ubuntu/pool/universe/q/qemu/", "sha256" => "5bb397f66063efa349f6fd5cb3b68cd96f29edd0994e4ba5115cf0859a716bf0",
                "binary" => "qemu-x86_64-static", "cpu" => "core2duo"},
  "aarch64" => {"deb_arch" => "arm64", "pool" => "http://ports.ubuntu.com/ubuntu-ports/pool/universe/q/qemu/", "sha256" => "0565144632acc09b92da93e5ef9a2f44fa092797c5b0949744351b184ad948a8",
                "binary" => "qemu-aarch64-static", "cpu" => "cortex-a53"},
}.freeze

# Downloads the pinned qemu-user-static package into *directory* (Launchpad first, then
# the Ubuntu archive pool, each with retries), checks its sha256 and returns the path
# of the emulator it holds. The sha256 check makes the source irrelevant to trust.
def fetch_qemu(machine, directory)
  pin = QEMU_BY_MACHINE.fetch(machine) { abort "no qemu is pinned for #{machine}" }
  deb = File.join(directory, "qemu-user-static.deb")
  file_name = format(QEMU_DEB, pin["deb_arch"])
  list_of_urls = ["https://launchpad.net/ubuntu/+archive/primary/+files/#{file_name}", pin["pool"] + file_name]
  is_downloaded = list_of_urls.any? do |url|
    system("curl", "-fsSL", "--retry", "5", "--retry-all-errors", "--retry-delay", "10", "-o", deb, url)
  end
  abort "could not download qemu-user-static from #{list_of_urls.join(" or ")}" unless is_downloaded
  actual = Digest::SHA256.file(deb).hexdigest
  abort "qemu-user-static sha256 is #{actual}, expected #{pin["sha256"]}" unless actual == pin["sha256"]
  abort "could not unpack qemu-user-static" unless system("dpkg-deb", "-x", deb, File.join(directory, "qemu"))
  File.join(directory, "qemu", "usr", "bin", pin["binary"])
end

objdump = nil
qemu = nil
cpu_model = nil
list_of_arguments = ARGV.dup
until list_of_arguments.empty?
  argument = list_of_arguments.shift
  case argument
  when "--objdump" then objdump = list_of_arguments.shift
  when "--qemu" then qemu = list_of_arguments.shift
  when "--cpu" then cpu_model = list_of_arguments.shift
  else break list_of_arguments.unshift(argument)
  end
end
formula = list_of_arguments.first
abort "usage: check_keg_cpu_floor.rb [--objdump OBJDUMP] [--qemu QEMU --cpu MODEL] FORMULA" unless formula
is_macos = RUBY_PLATFORM.include?("darwin")
machine = `uname -m`.strip.sub("arm64", "aarch64")
keg = File.realpath(`brew --prefix #{formula}`.strip)
abort "no keg at #{keg}" unless File.directory?(keg)
unless objdump
  llvm = `brew deps #{formula}`.lines.map(&:strip).find { |name| name.match?(/\Allvm(@\d+)?\z/) }
  abort "#{formula} depends on no llvm formula" unless llvm
  objdump = File.join(`brew --prefix #{llvm}`.strip, "bin", "llvm-objdump")
end
qemu_directory = Dir.mktmpdir("keg-cpu-floor-qemu")
at_exit { FileUtils.rm_rf(qemu_directory) }
floor, baseline_cpu = if is_macos
                        ["apple-m1", "apple-m1"]
                      elsif machine == "x86_64"
                        ["core2", "x86-64"]
                      elsif machine == "aarch64"
                        ["armv8.0", "generic"]
                      else
                        abort "no CPU floor is set for #{machine}"
                      end

compiler = File.join(keg, "libexec", "agent-crystal-bin")
stdlib = File.join(keg, "share", "agent-crystal", "src")
seed = File.join(keg, "share", "agent-crystal", "macro_run_seed", "ecr-process.cr", "macro_run")
list_of_problems = []
list_of_problems << "no ECR seed at #{seed}: run brew postinstall first" unless File.exist?(seed)

list_of_binaries = []
Find.find(keg) do |path|
  next if File.symlink?(path) || !File.file?(path)

  head = File.open(path, "rb") { |file| file.read(8) }.to_s
  list_of_binaries << path if MAGIC_NUMBERS.any? { |magic| head.start_with?(magic) }
end
abort "found no binaries in #{keg}" if list_of_binaries.empty?
puts "static  #{list_of_binaries.size} binaries in #{keg}:"
list_of_binaries.each { |path| puts "          #{path.delete_prefix("#{keg}/")}" }

Dir.mktmpdir("keg-cpu-floor") do |directory|
  dispatched = File.join(directory, "dispatched.txt")
  list_output, status = Open3.capture2e(RbConfig.ruby, File.join(SCRIPTS, "list_dispatched_functions.rb"), stdlib)
  abort "list_dispatched_functions.rb failed:\n#{list_output}" unless status.success?
  File.write(dispatched, list_output)
  puts "static  #{list_output.lines.size} run-time-dispatched functions listed from #{stdlib}"

  floor_output, status = Open3.capture2e(RbConfig.ruby, File.join(SCRIPTS, "check_cpu_floor.rb"), "--floor", floor,
    "--objdump", objdump, "--dispatched", dispatched, "--reviewed", File.join(SCRIPTS, "cpu_floor_reviewed.txt"), *list_of_binaries)
  puts floor_output.gsub("#{keg}/", "")
  list_of_problems << "an instruction above the #{floor} floor sits outside dispatched code" unless status.success?

  # A must-fail control with the same objdump and floor on every platform: the review
  # defeat binary as an object, assembled by the clang of the llvm formula
  # agent-crystal depends on. x86_64: test/cpu_floor/defeat_unguarded.s (unguarded AVX2
  # and BMI2 outside Beryl); arm64: arm64/defeat_unguarded.s (an LSE atomic and an I8MM
  # multiply). A control that cannot be built or that passes fails the check.
  clang = File.join(File.dirname(objdump), "clang")
  defeat_source, defeat_target = if machine == "x86_64"
                                   ["defeat_unguarded.s", ["--target=x86_64-linux-gnu"]]
                                 else
                                   ["arm64/defeat_unguarded.s", ["--target=aarch64-linux-gnu", "-march=armv8.6-a+i8mm"]]
                                 end
  defeat = File.join(directory, "defeat.o")
  fixture_directory = File.join(SCRIPTS, "..", "test", "cpu_floor")
  if system(clang, *defeat_target, "-c", File.join(fixture_directory, defeat_source), "-o", defeat)
    _output, defeat_status = Open3.capture2e(RbConfig.ruby, File.join(SCRIPTS, "check_cpu_floor.rb"), "--floor", floor,
      "--objdump", objdump, "--dispatched", File.join(fixture_directory, "fixture_dispatched.txt"), defeat)
    puts "static  must-fail control #{defeat_source}: exit #{defeat_status.exitstatus.inspect}"
    list_of_problems << "the scan passed #{defeat_source}, so its pass above proves nothing" if defeat_status.success?
  else
    list_of_problems << "#{clang} could not assemble the must-fail control #{defeat_source}"
  end

  unless is_macos
    if qemu.nil?
      qemu = fetch_qemu(machine, qemu_directory)
      cpu_model ||= QEMU_BY_MACHINE.fetch(machine)["cpu"]
    end
    environment = {"CRYSTAL_PATH" => "lib:#{stdlib}", "CRYSTAL_CACHE_DIR" => File.join(directory, "cache")}
    run = lambda do |list_of_words, expected_output|
      output, status = Open3.capture2e(environment, qemu, "-cpu", cpu_model, *list_of_words, chdir: directory)
      shown = list_of_words.map { |word| word.delete_prefix("#{keg}/") }.join(" ")
      is_passing = status.exitstatus == 0 && (expected_output.nil? || output.include?(expected_output))
      signal = status.signaled? ? " (signal #{status.termsig})" : ""
      puts "qemu    #{cpu_model}: #{shown}: exit #{status.exitstatus.inspect}#{signal}"
      puts output.lines.last(10).join.gsub(/^/, "          ") unless is_passing
      is_passing
    end

    list_of_control_problems = []
    list_of_control_problems << "/bin/true" unless run.call(["/bin/true"], nil)
    list_of_control_problems << "agent-crystal-bin --version" unless run.call([compiler, "--version"], "Crystal 1.22.3")
    unless list_of_control_problems.empty?
      list_of_problems << "a control failed under #{cpu_model} (#{list_of_control_problems.join(", ")}): qemu or the loader chain, not the keg, is the cause"
    end

    File.write(File.join(directory, "page.ecr"), "<%= 6 * 7 %>\n")
    File.write(File.join(directory, "page.cr"), "require \"ecr\"\nputs ECR.render(\"page.ecr\")\n")
    File.write(File.join(directory, "probe.cr"), <<~CRYSTAL)
      require "digest/sha256"
      require "http/client"
      context = HTTP::Client::TLSClientContext.new
      puts "\#{Digest::SHA256.hexdigest("abc")[0, 16]} \#{context.class} \#{(1..10).sum}"
    CRYSTAL
    list_of_problems << "the compiler failed to type-check an ECR program under #{cpu_model}" unless run.call([compiler, "build", "--no-codegen", "page.cr"], nil)
    list_of_problems << "the ECR seed failed to render a template under #{cpu_model}" unless run.call([seed, "page.ecr", "io"], "6 * 7")

    build_output, status = Open3.capture2e(environment, File.join(keg, "bin", "crystal-alpha"), "build", "--mcpu", baseline_cpu, "probe.cr", "-o", "probe", chdir: directory)
    if status.success?
      expected = "ba7816bf8f01cfea "
      list_of_problems << "a program built with --mcpu #{baseline_cpu} failed under #{cpu_model}" unless run.call([File.join(directory, "probe")], expected)
    else
      list_of_problems << "crystal-alpha could not build the probe program:\n#{build_output.lines.last(10).join}"
    end
  end
end

if list_of_problems.empty?
  puts "PASS agent-crystal keg runs on the #{floor} floor#{is_macos ? "" : " (#{cpu_model})"}"
else
  puts "FAIL agent-crystal keg:"
  list_of_problems.each { |problem| puts "  - #{problem}" }
  exit 1
end
