# Verifies that Formula/agent-crystal.rb pins and embeds the exact committed PGO workload
# in pgo/workload.cr and matches pgo/workload.cr.sha256, and fails closed on a mismatch.
require "digest"
require "minitest/autorun"
require "pathname"
require "tmpdir"

class PgoWorkloadFormulaTest < Minitest::Test
  ROOT = Pathname.new(__dir__).parent
  FORMULA_PATH = ROOT / "Formula/agent-crystal.rb"
  WORKLOAD_PATH = ROOT / "pgo/workload.cr"
  WORKLOAD_SHA_PATH = ROOT / "pgo/workload.cr.sha256"

  def test_formula_rejects_empty_and_failed_llvm_queries_before_using_flags
    method_source = FORMULA_PATH.read.match(/^  def read_llvm_config\(.*?\n.*?^  end\n/m)[0]
    host = Class.new do
      def odie(message)
        raise ArgumentError, message
      end
      class_eval(method_source)
    end
    commands = Module.new do
      def self.safe_popen_read(path, args:, err:)
        output = IO.popen([path.to_s, *args], err: err, &:read)
        raise "#{path} #{args.join(' ')} failed: #{output}" unless $?.success?
        output
      end
    end
    host.const_set(:Utils, commands)
    formula = host.new
    Dir.mktmpdir do |dir|
      executable = Pathname.new(dir) / "llvm-config"
      executable.write(<<~'SH')
        #!/bin/sh
        case "$1" in
          --cxxflags) printf '%s\n' -I/include -DTEST ;;
          --shared-mode) printf ' \t\n' ;;
          --targets-built) exit 0 ;;
          --ldflags) echo "partial"; exit 23 ;;
        esac
      SH
      executable.chmod(0o755)
      assert_equal "-I/include\n-DTEST", formula.read_llvm_config(executable, "--cxxflags")
      %w[--shared-mode --targets-built].each do |query|
        error = assert_raises(ArgumentError) { formula.read_llvm_config(executable, query) }
        assert_includes error.message, "llvm-config #{query} returned empty stdout"
      end
      error = assert_raises(RuntimeError) { formula.read_llvm_config(executable, "--ldflags", "--libs") }
      assert_includes error.message, "llvm-config --ldflags --libs failed: partial"
    end
  end

  def test_committed_pgo_workload_matches_its_sha256_file
    expected, filename = WORKLOAD_SHA_PATH.read.strip.split(/\s+/, 2)
    assert_equal "pgo/workload.cr", filename
    assert_match(/\A[0-9a-f]{64}\z/, expected)
    assert_equal expected, Digest::SHA256.file(WORKLOAD_PATH).hexdigest
  end

  def test_formula_pins_and_writes_the_exact_committed_pgo_workload
    source = FORMULA_PATH.read
    workload = WORKLOAD_PATH.read
    expected_sha256 = Digest::SHA256.hexdigest(workload)

    pinned = source[/^  PGO_WORKLOAD_SHA256 = "([0-9a-f]{64})"\.freeze/, 1]
    assert_equal expected_sha256, pinned

    method_source = source.match(/^  def write_and_verify_pgo_workload\(path\)\n.*?^  end\n/m)[0]
    host = Class.new do
      const_set(:PGO_WORKLOAD_SHA256, pinned)
      def odie(message)
        raise ArgumentError, message
      end
      class_eval(method_source)
    end.new

    Dir.mktmpdir("pgo-workload-formula-") do |dir|
      target = Pathname.new(dir) / "workload.cr"
      host.write_and_verify_pgo_workload(target)
      assert_equal workload, target.read
    end
  end

  def test_formula_rejects_a_pgo_workload_sha256_mismatch
    source = FORMULA_PATH.read
    method_source = source.match(/^  def write_and_verify_pgo_workload\(path\)\n.*?^  end\n/m)[0]
    host = Class.new do
      const_set(:PGO_WORKLOAD_SHA256, "0" * 64)
      def odie(message)
        raise ArgumentError, message
      end
      class_eval(method_source)
    end.new

    Dir.mktmpdir("pgo-workload-formula-bad-") do |dir|
      target = Pathname.new(dir) / "workload.cr"
      error = assert_raises(ArgumentError) { host.write_and_verify_pgo_workload(target) }
      assert_match(/PGO workload sha256 is/, error.message)
    end
  end
  def formula_method_source(name)
    FORMULA_PATH.read.match(/^  def #{name}\b.*?\n^  end\n/m)[0]
  end

  # A host whose constants stand in for Homebrew's OS, Hardware, MacOS and ENV.
  def formula_host(*method_names, mac:, arm:, bottle: true, make_jobs: 2)
    sources = method_names.map { |name| formula_method_source(name) }
    host = Class.new do
      attr_reader :calls

      def initialize(bottle)
        @bottle = bottle
        @calls = []
      end

      def build
        bottle = @bottle
        Object.new.tap { |spec| spec.define_singleton_method(:bottle?) { bottle } }
      end

      def odie(message)
        raise ArgumentError, message
      end

      def resource(name)
        calls << [:resource, name]
        Class.new { def stage; yield; end }.new
      end

      def with_env(env)
        calls << [:env, env]
        yield
      end

      def system(*command)
        calls << command
      end
    end
    host.const_set(:OS, Module.new.tap { |os| os.define_singleton_method(:mac?) { mac } })
    cpu = Module.new.tap { |m| m.define_singleton_method(:arm?) { arm } }
    host.const_set(:Hardware, Module.new.tap { |hardware| hardware.const_set(:CPU, cpu) })
    host.const_set(:MacOS, Module.new.tap { |m| m.define_singleton_method(:sdk_path) { mac ? Pathname.new("/sdk") : nil } })
    host.const_set(:ENV, Object.new.tap { |env| env.define_singleton_method(:make_jobs) { make_jobs } })
    host.const_set(:ErrorDuringExecution, Class.new(RuntimeError))
    sources.each { |source| host.class_eval(source) }
    host.new(bottle)
  end

  def test_llvm_target_flags_name_each_bottle_floor_and_none_for_a_local_build
    {
      [true, true]   => ["-mcpu=apple-m1"],
      [true, false]  => ["-march=x86-64"],
      [false, true]  => ["-mcpu=generic"],
      [false, false] => ["-march=x86-64"],
    }.each do |(mac, arm), expected|
      host = formula_host(:baseline_cpu, :llvm_target_flags, mac: mac, arm: arm)
      assert_equal expected, host.llvm_target_flags, "mac=#{mac} arm=#{arm}"
      assert_empty formula_host(:baseline_cpu, :llvm_target_flags, mac: mac, arm: arm, bottle: false).llvm_target_flags
    end
  end

  def test_build_collector_with_llvm_keeps_each_flag_one_argument_and_runs_ctest_only_when_asked
    llvm = Struct.new(:opt_bin).new(Pathname.new("/llvm/bin"))
    flags = ["-O3", "-fprofile-use=/tmp/a b/crystal.profdata", %(-DQUOTE="x"), "-DPATH=C:\\gc", "-w"]
    expected = %(-O3 "-fprofile-use=/tmp/a b/crystal.profdata" "-DQUOTE=\\"x\\"" "-DPATH=C:\\\\gc" -w)

    host = formula_host(:build_collector_with_llvm, mac: true, arm: true)
    host.build_collector_with_llvm(llvm, 16_384, Pathname.new("/out"), cflags_release: flags, run_tests: true)
    configure = host.calls.find { |call| call[0, 2] == ["cmake", "-S"] }
    assert_includes configure, "-DCMAKE_C_FLAGS_RELEASE=#{expected}"
    assert_includes configure, "-DCMAKE_CXX_FLAGS_RELEASE=#{expected}"
    assert_includes configure, "-Dbuild_tests=ON"
    assert_includes configure, "-DCMAKE_C_FLAGS=-DHBLKSIZE=16384"
    assert_includes configure, "-DCMAKE_OSX_SYSROOT=/sdk"
    assert_includes host.calls, [:env, { CC: "/llvm/bin/clang", CXX: "/llvm/bin/clang++" }]
    commands = host.calls.grep(Array).reject { |call| call.first.is_a?(Symbol) }.map(&:first)
    assert_equal %w[cmake cmake ctest cmake], commands
    ctest = host.calls.find { |call| call.first == "ctest" }
    assert_equal ["ctest", "--test-dir", "build", "--parallel", "2", "--output-on-failure", "--no-tests=error"], ctest

    host = formula_host(:build_collector_with_llvm, mac: false, arm: false)
    host.build_collector_with_llvm(llvm, 4_096, Pathname.new("/out"), cflags_release: ["-O3", "-w"])
    configure = host.calls.find { |call| call[0, 2] == ["cmake", "-S"] }
    assert_includes configure, "-DCMAKE_C_FLAGS_RELEASE=-O3 -w"
    assert_includes configure, "-Dbuild_tests=OFF"
    refute(configure.any? { |arg| arg.include?("HBLKSIZE") || arg.include?("SYSROOT") })
    refute(host.calls.any? { |call| call.first == "ctest" })
  end

  def test_run_parallel_commands_runs_every_command_and_reports_every_failure
    host = formula_host(:run_parallel_commands, mac: true, arm: true, make_jobs: 0)
    host.run_parallel_commands([])
    assert_empty host.calls

    host.run_parallel_commands([["a"], ["b"], ["c"]])
    assert_equal [["a"], ["b"], ["c"]], host.calls.sort

    host = formula_host(:run_parallel_commands, mac: true, arm: true, make_jobs: 2)
    failed = host.class.const_get(:ErrorDuringExecution)
    host.define_singleton_method(:system) do |*command|
      calls << command
      raise failed, "exit 1" if command == ["fails"]
      raise Errno::ENOENT, "missing-tool" if command == ["missing-tool"]
    end
    error = assert_raises(ArgumentError) do
      host.run_parallel_commands([["fails"], ["ok-1"], ["missing-tool"], ["ok-2"], ["ok-3"]])
    end
    assert_equal [["fails"], ["missing-tool"], ["ok-1"], ["ok-2"], ["ok-3"]], host.calls.sort
    assert_match(/\Aparallel compile failed:\n/, error.message)
    assert_includes error.message, "fails: exit 1"
    assert_includes error.message, "missing-tool: No such file or directory - missing-tool"
  end
end
