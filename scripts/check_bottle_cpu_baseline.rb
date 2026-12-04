# Proves a Linux bottle runs on the oldest CPU of its architecture, not only on the CPU
# that built it. crystal-alpha tunes a build to the build machine's CPU unless --mcpu is
# given (crimson-knight/crystal#125): a bottle built on a runner with AVX-512 stopped
# with SIGILL elsewhere, and an arm64 bottle carried SVE and LSE instructions. Three
# checks, all must pass:
#
#   1. Static (check_cpu_floor.rb): every ELF file of this architecture in the keg is
#      disassembled, and every instruction above the floor (x86-64: the qemu64
#      baseline; arm64: Armv8.0-A) must sit in a dispatched function. The dispatched
#      functions are read by list_dispatched_functions.rb from the source the bottle
#      was built from: the agent-crystal standard library's Beryl and BigNum, and the
#      formula's own source with its locked shards (fetched and checked by sha256 and
#      shard.lock). On x86-64 every instruction above the floor outside those functions
#      must sit behind branches that prove the CPUID (and XCR0) bits its class needs,
#      tested directly or through a flag byte whose every store is traced to those bits,
#      and a listed function's code must pass the same proof for each of its callers.
#      scripts/cpu_floor_reviewed.txt holds the reviewed exceptions, each printed when
#      used.
#   2. Run: the formula's commands run under qemu user mode with the oldest CPU model
#      the bottle serves (x86-64: core2duo, Homebrew's own x86_64 floor, hardware.rb
#      INTEL_64BIT_OLDEST_CPU = :core2, with SSSE3 but no SSE4, POPCNT, AVX or BMI, since
#      the bottles load homebrew-core libraries such as libpq built for that floor;
#      arm64: cortex-a53, an Armv8.0-A core without LSE, RCPC, dotprod or SVE).
#      The CPU models are richer than the static floors: core2duo has SSSE3, and
#      cortex-a53 has AES, SHA1, SHA2, PMULL and CRC32, which the Raspberry Pi 3 and 4
#      cores lack. An unguarded instruction of those sets runs there without a fault, so
#      the static check is what covers them. Two controls run first: /bin/true and
#      agent-crystal-bin --version (built by upstream Crystal, loading homebrew-core's
#      llvm@21 and others). A failing control points at qemu or the loader chain rather
#      than at the bottle. Each command must exit with its expected status and print its
#      expected output; a signal always fails.
#   3. TLS probe (minecart): `minecart audit`, under the same emulator, makes a real TLS
#      1.3 handshake to a Beryl server started here in place of api.osv.dev. The server
#      offers only P-256 and a P-256 ECDSA certificate signed by an RSA-2048 CA, so the
#      client runs its HelloRetryRequest, P-256 key exchange, ECDSA verification and RSA
#      verification: Beryl's curve and RSA code, including the paths dispatched on AVX2
#      and AVX-512 IFMA, which must take their portable branch.
#      A dispatched call site without its processor check stops with SIGILL here.
#
# On macOS only the static check runs, against the apple-m1 floor (the oldest Apple
# silicon core; arm64_tahoe bottles pour only on Apple silicon). The formula test runs
# the commands natively there.
#
# usage: ruby scripts/check_bottle_cpu_baseline.rb --qemu QEMU --cpu MODEL FORMULA KEG_DIR   (Linux)
#        ruby scripts/check_bottle_cpu_baseline.rb FORMULA KEG_DIR                        (macOS)
require "fileutils"
require "open3"
require "tmpdir"

SCRIPTS = __dir__
TAP = "amberframework/amber_cli".freeze
COMPILER = "crimson-knight/agent-crystal/agent-crystal".freeze

qemu = nil
cpu_model = nil
list_of_arguments = ARGV.dup
until list_of_arguments.empty?
  argument = list_of_arguments.shift
  case argument
  when "--qemu" then qemu = list_of_arguments.shift
  when "--cpu" then cpu_model = list_of_arguments.shift
  else break list_of_arguments.unshift(argument)
  end
end
formula_name, keg_directory = list_of_arguments
is_macos = `uname -s`.strip == "Darwin"
abort "usage: check_bottle_cpu_baseline.rb [--qemu QEMU --cpu MODEL] FORMULA KEG_DIR" unless formula_name && keg_directory && (is_macos || (qemu && cpu_model))
abort "no keg at #{keg_directory}" unless File.directory?(keg_directory)

machine = `uname -m`.strip
floor, elf_machine = if is_macos
                       ["apple-m1", nil]
                     else
                       case machine
                       when "x86_64" then ["x86-64", 62]
                       when "aarch64" then ["armv8.0", 183]
                       else abort "no CPU floor is set for #{machine}"
                       end
                     end

def run!(*command, env: {}, **options)
  output, status = Open3.capture2e(env, *command, **options)
  abort "#{command.join(" ")} failed:\n#{output.lines.last(20).join}" unless status.success?
  output
end

list_of_problems = []
work_directory = Dir.mktmpdir("cpu-baseline")
compiler_prefix = `brew --prefix #{COMPILER}`.strip
crystal_alpha = File.join(compiler_prefix, "bin", "crystal-alpha")

# --- Dispatched functions, from the source the bottle was built from -----------------
# The whole standard library: its run-time dispatch sits in more than one place (Beryl,
# BigNum and, from incremental-9, the BMI2 UTF-8 validator in unicode/), as
# check_keg_cpu_floor.rb reads it for the compiler.
standard_library = File.join(compiler_prefix, "share", "agent-crystal", "src")
list_of_source_directories = [standard_library]
full_formula_name = "#{TAP}/#{formula_name}"
run!("brew", "fetch", "--quiet", "--build-from-source", full_formula_name)
source_archive = `brew --cache --build-from-source #{full_formula_name}`.strip
source_root = File.join(work_directory, "source")
FileUtils.mkdir_p(source_root)
run!("tar", "-xzf", source_archive, "-C", source_root)
list_of_entries = Dir.children(source_root)
source_root = File.join(source_root, list_of_entries.first) if list_of_entries.size == 1 && File.directory?(File.join(source_root, list_of_entries.first))
if File.exist?(File.join(source_root, "shard.lock")) && formula_name == "amber_cli"
  # The same locked, checksum-verified shards the formula builds with.
  run!(File.join(`brew --prefix #{TAP}/minecart`.strip, "bin", "minecart"), "install", "--frozen", "--production",
       "--skip-ai-docs", "--skip-postinstall", "--skip-executables",
       chdir: source_root, env: { "PWD" => source_root, "SHARDS_CACHE_PATH" => File.join(work_directory, "shards-cache") })
end
list_of_source_directories += %w[src lib].map { |name| File.join(source_root, name) }.select { |path| File.directory?(path) }
dispatched_list = File.join(work_directory, "dispatched_functions.txt")
File.write(dispatched_list, run!(RbConfig.ruby, File.join(SCRIPTS, "list_dispatched_functions.rb"), *list_of_source_directories))
list_of_dispatched = File.readlines(dispatched_list).map(&:chomp)
puts "dispatched functions: #{list_of_dispatched.size}, read from #{list_of_source_directories.map { |path| path.sub(work_directory, "<source>") }.join(", ")}"
list_of_dispatched.each { |line| puts "          #{line}" }

# --- 1. Static -------------------------------------------------------------------------
# An arm64 Mach-O file (64-bit magic, CPU type ARM64).
def arm64_mach_o?(path)
  header = File.binread(path, 8)
  header && header.bytesize == 8 && header.unpack("V2") == [0xfeedfacf, 0x0100000c]
rescue SystemCallError
  false
end

def elf_of_machine?(path, elf_machine)
  header = File.binread(path, 20)
  header && header.bytesize == 20 && header.start_with?("\x7FELF".b) && header.byteslice(18, 2).unpack1("v") == elf_machine
rescue SystemCallError
  false
end

list_of_elf_files = Dir.glob(File.join(keg_directory, "**", "*")).select { |path| File.file?(path) && !File.symlink?(path) && (is_macos ? arm64_mach_o?(path) : elf_of_machine?(path, elf_machine)) }
if list_of_elf_files.empty?
  list_of_problems << "no #{machine} binary in #{keg_directory}"
else
  output, status = Open3.capture2e(RbConfig.ruby, File.join(SCRIPTS, "check_cpu_floor.rb"), "--floor", floor,
                                   "--dispatched", dispatched_list, "--reviewed", File.join(SCRIPTS, "cpu_floor_reviewed.txt"),
                                   *list_of_elf_files)
  puts output.gsub(keg_directory + "/", "")
  list_of_problems << "an instruction above the #{floor} floor sits outside dispatched code" unless status.success?
end

def run_under_qemu(qemu, cpu_model, list_of_command_words, directory, environment)
  Open3.capture2e(environment, qemu, "-cpu", cpu_model, *list_of_command_words, chdir: directory)
end

def check_run(qemu, cpu_model, list_of_command_words, directory, environment, expected_output, list_of_exit_statuses, list_of_problems)
  output, status = run_under_qemu(qemu, cpu_model, list_of_command_words, directory, environment)
  shown = "#{File.basename(list_of_command_words.first)} #{list_of_command_words.drop(1).join(" ")}".strip
  if list_of_exit_statuses.include?(status.exitstatus) && (expected_output.nil? || output.match?(expected_output))
    puts "qemu    #{cpu_model}: #{shown}: exit #{status.exitstatus}"
    true
  else
    signal = status.signaled? ? " (signal #{status.termsig})" : ""
    puts "qemu    #{cpu_model}: #{shown}: exit #{status.exitstatus.inspect}#{signal}\n#{output.lines.last(10).join}"
    list_of_problems << "#{shown} did not run on #{cpu_model}"
    false
  end
end

# --- 2. Run ----------------------------------------------------------------------------
unless is_macos
  keg = keg_directory
  run_directory = File.join(work_directory, "run")
  FileUtils.mkdir_p(run_directory)
  path_with_compiler = "#{File.dirname(crystal_alpha)}:#{ENV.fetch("PATH")}"
  # A run passes when it exits with one of its listed statuses (0 unless listed; amber-lsp
  # --check exits 2 when it declines a file, which the formula test accepts) and prints
  # what it should.
  list_of_runs =
    case formula_name
    when "minecart"
      File.write(File.join(run_directory, "shard.yml"), "name: compiler_probe\nversion: 0.1.0\ncrystal: \">= 1.0.0\"\n")
      environment = { "CRYSTAL" => crystal_alpha, "PWD" => run_directory, "SHARDS_CACHE_PATH" => File.join(work_directory, "cache") }
      [[["#{keg}/libexec/minecart", "--version"], environment, /Minecart \d/],
       [["#{keg}/libexec/minecart", "install", "--skip-ai-docs"], environment, nil]]
    when "amber_cli"
      File.write(File.join(run_directory, "formula_check.cr"), "puts \"amber-lsp formula check\"\n")
      environment = { "PATH" => path_with_compiler, "PWD" => run_directory }
      app_environment = environment.merge("PWD" => File.join(run_directory, "brew_test_app"))
      [[["#{keg}/bin/amber", "--version"], environment, /Amber CLI v\d/],
       [["#{keg}/bin/amber-lsp", "--version"], environment, /amber-lsp \d/],
       [["#{keg}/bin/amber", "new", "brew_test_app", "--type", "web", "-y", "--no-deps"], environment, nil],
       [["#{keg}/bin/amber-lsp", "--check", File.join(run_directory, "formula_check.cr")], environment, /amber-lsp: (?:covered|declined)/, nil, [0, 2]],
       [["#{keg}/bin/amber-lsp", "lookup", "Dir.mkdir_p"], app_environment, /amber-lsp lookup: found/, "brew_test_app"]]
    else
      abort "no qemu commands are listed for #{formula_name}"
    end
  # Controls: the emulator and the loader chain on this CPU model, apart from the bottle.
  list_of_control_problems = []
  check_run(qemu, cpu_model, ["/bin/true"], run_directory, {}, nil, [0], list_of_control_problems)
  check_run(qemu, cpu_model, [File.join(compiler_prefix, "libexec", "agent-crystal-bin"), "--version"], run_directory, {},
            /Crystal \d/, [0], list_of_control_problems)
  unless list_of_control_problems.empty?
    list_of_problems << "a control failed under #{cpu_model} (#{list_of_control_problems.join("; ")}): qemu or the loader chain, not the bottle, is the cause"
  end
  list_of_runs.each do |list_of_command_words, environment, expected_output, subdirectory, list_of_exit_statuses|
    directory = subdirectory ? File.join(run_directory, subdirectory) : run_directory
    check_run(qemu, cpu_model, list_of_command_words, directory, environment, expected_output, list_of_exit_statuses || [0], list_of_problems)
  end

  # --- 3. TLS probe ------------------------------------------------------------------------
  if formula_name == "minecart"
    probe = File.join(work_directory, "tls-probe")
    FileUtils.mkdir_p(probe)
    # A throwaway RSA-2048 CA and a P-256 leaf for api.osv.dev, made for this run only: the
  # client checks the CA's RSA signature on the leaf (RSA public-key arithmetic, whose
  # AVX-512 IFMA path is chosen at key construction) and the leaf's ECDSA signature.
    ca_key, ca_certificate = File.join(probe, "ca-key.pem"), File.join(probe, "ca.pem")
    leaf_key, leaf_certificate = File.join(probe, "leaf-key.pem"), File.join(probe, "leaf.pem")
    run!("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", ca_key)
    run!("openssl", "req", "-x509", "-new", "-key", ca_key, "-sha256", "-days", "1", "-subj", "/CN=cpu-baseline probe CA",
         "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign", "-out", ca_certificate)
    run!("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", leaf_key)
    File.write(File.join(probe, "leaf.ext"), "subjectAltName=DNS:api.osv.dev\nbasicConstraints=critical,CA:FALSE\n" \
                                            "keyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n")
    run!("openssl", "req", "-new", "-key", leaf_key, "-subj", "/CN=api.osv.dev", "-out", File.join(probe, "leaf.csr"))
    run!("openssl", "x509", "-req", "-in", File.join(probe, "leaf.csr"), "-CA", ca_certificate, "-CAkey", ca_key, "-CAcreateserial",
         "-days", "1", "-sha256", "-extfile", File.join(probe, "leaf.ext"), "-out", leaf_certificate)
    chain = File.join(probe, "chain.pem")
    File.write(chain, File.read(leaf_certificate) + File.read(ca_certificate))

    # The server runs natively; only the client runs under the emulator.
    server_binary = File.join(probe, "tls_probe_server")
    run!(crystal_alpha, "build", File.join(SCRIPTS, "tls_probe_server.cr"), "-o", server_binary,
         env: { "CRYSTAL_CACHE_DIR" => File.join(work_directory, "crystal-cache"), "PWD" => SCRIPTS }, chdir: SCRIPTS)
    hosts_copy = File.join(probe, "hosts")
    FileUtils.cp("/etc/hosts", hosts_copy)
    run!("sudo", "sh", "-c", "echo '127.0.0.1 api.osv.dev' >> /etc/hosts")
    server_log = File.join(probe, "server.log")
    server_pid = Process.spawn("sudo", server_binary, chain, leaf_key, "443", out: server_log, err: [:child, :out])
    begin
      100.times do
        break if File.exist?(server_log) && File.read(server_log).include?("listening")

        sleep 0.1
      end
      project = File.join(probe, "project")
      FileUtils.mkdir_p(project)
      File.write(File.join(project, "shard.yml"), "name: tls_probe\nversion: 0.1.0\ndependencies:\n  amber:\n    github: amberframework/amber\n")
      File.write(File.join(project, "shard.lock"), "version: 2.0\nshards:\n  amber:\n    git: https://github.com/amberframework/amber.git\n    version: 2.0.0-beta.17\n")
      environment = { "PWD" => project, "SSL_CERT_FILE" => ca_certificate, "SHARDS_CACHE_PATH" => File.join(probe, "cache"), "CRYSTAL" => crystal_alpha }
      did_run = check_run(qemu, cpu_model, ["#{keg}/libexec/minecart", "audit"], project, environment, nil, [0], list_of_problems)
      answers = File.read(server_log).lines.grep(/answered POST \/v1\/querybatch for 1 package/)
      if did_run && answers.size == 1
        puts "tls     #{cpu_model}: minecart audit completed a TLS 1.3 handshake (P-256 key exchange after HelloRetryRequest, ECDSA P-256 leaf, RSA-2048 CA) and its request reached the probe server"
      else
        puts "tls     #{cpu_model}: the probe server answered #{answers.size} OSV request(s); server log:\n#{File.read(server_log).lines.last(10).join}"
        list_of_problems << "minecart audit made no TLS request that reached the probe server" if did_run
      end
    ensure
      system("sudo", "kill", server_pid.to_s, out: File::NULL, err: File::NULL)
      system("sudo", "pkill", "-f", server_binary, out: File::NULL, err: File::NULL)
      Process.wait(server_pid) rescue nil
      system("sudo", "cp", hosts_copy, "/etc/hosts")
    end
  else
    puts "tls     #{formula_name} has no command that opens a TLS connection to an address set at run time; the static check covers its Beryl code"
  end
end
FileUtils.rm_rf(work_directory)

if list_of_problems.empty?
  puts "PASS #{formula_name}: runs on the #{floor} floor#{is_macos ? "" : " (#{cpu_model})"}"
else
  puts "FAIL #{formula_name}:"
  list_of_problems.each { |problem| puts "  - #{problem}" }
  exit 1
end
