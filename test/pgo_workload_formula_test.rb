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
end
