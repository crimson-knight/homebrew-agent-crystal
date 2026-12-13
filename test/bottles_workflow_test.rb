# Run the workflow's actual phase selector and patch step in a private checkout.
require "fileutils"
require "minitest/autorun"
require "open3"
require "tmpdir"
require "yaml"

class BottlesWorkflowTest < Minitest::Test
  JOBS = YAML.load_file(File.expand_path("../.github/workflows/bottles.yml", __dir__)).fetch("jobs")
  FORMULA = "Formula/agent-crystal.rb"
  SOURCE = <<~TEXT
    class AgentCrystal < Formula
      version "1.22.3-incremental-11"
      sha256 "#{"a" * 64}"
    end
  TEXT
  TAGS = %w[arm64_tahoe arm64_linux x86_64_linux].freeze
  PINS = TAGS.map { |tag| %(    sha256 cellar: :any, #{tag}: "#{"b" * 64}") }

  def setup
    @dir = Dir.mktmpdir
    Dir.mkdir(File.join(@dir, "Formula"))
    @formula = File.join(@dir, FORMULA)
    @output = File.join(@dir, "output")
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def run_step(job, id, ref = "refs/heads/main")
    step = JOBS.fetch(job).fetch("steps").find { |entry| entry["id"] == id }
    assert step, "missing #{job}.#{id}"
    Open3.capture3({"GITHUB_OUTPUT" => @output, "GITHUB_REF" => ref},
      "bash", "-eo", "pipefail", "-c", step.fetch("run"), chdir: @dir)
  end

  def pinned(pins = PINS)
    SOURCE.sub(/^end$/, "  bottle do\n#{pins.join("\n")}\n  end\nend")
  end

  def assert_phase(text, phase)
    File.write(@formula, text)
    _out, error, status = run_step("phase", "select")
    assert status.success?, error
    assert_equal "phase=#{phase}\n", File.read(@output)
  end

  def assert_refusal(text, message, ref = "refs/heads/main")
    File.write(@formula, text) if text
    _out, error, status = run_step("phase", "select", ref)
    assert_equal 1, status.exitstatus
    assert_equal "#{message}\n", error
    refute File.exist?(@output)
  end

  def test_unpinned_formula_builds
    assert_phase(SOURCE, "build")
  end

  def test_three_platforms_verify_the_dispatch_commit
    assert_phase(pinned, "verify")
    assert_equal "needs.phase.outputs.phase == 'build'", JOBS.fetch("build").fetch("if")
    assert_equal "needs.phase.outputs.phase == 'verify'", JOBS.fetch("verify").fetch("if")
    assert_equal "${{ github.sha }}", JOBS.fetch("verify").fetch("with").fetch("ref")
  end

  def test_refuses_missing_extra_duplicate_or_malformed_pins
    [[], PINS.drop(1), PINS + [PINS.first], PINS + [PINS.first.sub("arm64_tahoe", "other")],
     PINS.map { |pin| pin.sub("b" * 64, "b" * 63) }, PINS.map { |pin| pin.sub("b" * 64, "b" * 65) },
     [PINS.first, PINS.first, PINS.last]].each do |pins|
      assert_refusal(pinned(pins), "Expected one SHA-256 for each supported bottle")
    end
  end

  def test_refuses_wrong_ref_missing_formula_and_incomplete_block
    assert_refusal(nil, "Missing formula")
    assert_refusal(SOURCE, "Dispatch bottles from main", "refs/heads/dev")
    assert_refusal("", "Missing formula version or source SHA-256")
    assert_refusal(pinned.sub("  bottle do", "  bottle do "), "Malformed bottle block")
    assert_refusal(pinned.sub("  end\n", ""), "Malformed bottle block")
    assert_refusal(pinned + pinned, "Malformed bottle block")
  end

  def git(*args)
    output, status = Open3.capture2e("git", *args, chdir: @dir)
    assert status.success?, output
    output
  end

  def test_handoff_requires_a_change_and_applies_to_the_source
    git("init", "-q")
    File.write(@formula, SOURCE)
    git("add", FORMULA)
    _out, error, status = run_step("publish", "patch")
    assert_equal 1, status.exitstatus
    assert_equal "Empty bottle patch\n", error
    File.write(@formula, pinned)
    _out, error, status = run_step("publish", "patch")
    assert status.success?, error
    File.write(@formula, SOURCE)
    git("apply", "bottles.patch")
    assert_equal pinned, File.read(@formula)
  end
end
