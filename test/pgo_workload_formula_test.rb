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
