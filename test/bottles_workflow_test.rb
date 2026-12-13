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

  def test_single_character_version_builds
    assert_phase(SOURCE.sub("1.22.3-incremental-11", "1"), "build")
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
     [PINS.first.sub("b" * 64, "b" * 63 + "g"), *PINS.drop(1)],
     [PINS.first.sub("b" * 64, ""), *PINS.drop(1)],
     [PINS.first, PINS.first, PINS.last]].each do |pins|
      assert_refusal(pinned(pins), "Expected one SHA-256 for each supported bottle")
    end
  end

  def test_refuses_wrong_ref_missing_formula_and_incomplete_block
    assert_refusal(nil, "Missing formula")
    assert_refusal(SOURCE, "Dispatch bottles from main", nil)
    assert_refusal(SOURCE, "Dispatch bottles from main", "")
    assert_refusal(SOURCE, "Dispatch bottles from main", "refs/heads/dev")
    assert_refusal("", "Missing formula version or source SHA-256")
    assert_refusal(pinned.sub("  bottle do", "  bottle do "), "Malformed bottle block")
    assert_refusal(pinned.sub("  end\n", ""), "Malformed bottle block")
    assert_refusal(pinned + pinned, "Malformed bottle block")
  end

  def test_refuses_each_invalid_source_field_independently
    error = "Missing formula version or source SHA-256"
    assert_refusal(SOURCE.sub(/^  version .*$/, ""), error)
    assert_refusal(SOURCE.sub("1.22.3-incremental-11", ""), error)
    assert_refusal(SOURCE.sub(/^  sha256 .*$/, ""), error)
    ["", "a" * 63, "a" * 65, "a" * 63 + "g"].each do |digest|
      assert_refusal(SOURCE.sub("a" * 64, digest), error)
    end
  end

  # Use the verifier's actual run blocks. The fixture reports the same receipt
  # field Homebrew emits and logs how far each refusal gets.
  def verify_bottle(fault)
    caller = JOBS.fetch("verify")
    workflow = YAML.load_file(File.expand_path("../#{caller.fetch("uses")}", __dir__))
    job = workflow.fetch("jobs").fetch("verify")
    assert_equal %w[macos-26 ubuntu-24.04 ubuntu-24.04-arm], job.dig("strategy", "matrix", "os").sort
    assert_equal "${{ matrix.os }}", job.fetch("runs-on")
    steps = job.fetch("steps")
    start = steps.index { |step| step["name"] == "Install from the bottle" }
    assert start, "Missing bottle install"
    checks = steps.drop(start)
    checks.each do |step|
      refute step["if"], step["name"]
      refute step["continue-on-error"], step["name"]
    end
    setup = <<~'SH'
      brew() {
        case "$*" in
          "install --force-bottle $FORMULA")
            echo install
            case "$FAULT" in
              missing) echo "Bottle missing" >&2; return 12 ;;
              mismatch) echo "Bottle SHA-256 mismatch" >&2; return 13 ;;
            esac ;;
          "info --json=v2 $FORMULA")
            poured=true
            if [ "$FAULT" = fallback ]; then poured=false; fi
            printf '{"formulae":[{"installed":[{"poured_from_bottle":%s}]}]}\n' "$poured" ;;
          "install pcre2 libyaml gmp openssl@3") echo libraries ;;
          "test $FORMULA")
            echo formula
            if [ "$FAULT" = formula ]; then echo "Formula failed" >&2; return 14; fi ;;
          *) echo "Unexpected brew command" >&2; return 15 ;;
        esac
      }
      acrystal() { test "$*" = "--version" && echo version; }
      crystal-alpha() {
        test "$*" = "eval puts 40 + 2" || return 16
        if [ "$FAULT" = smoke ]; then echo 41; else echo 42; fi
      }
    SH
    FileUtils.mkdir_p(File.join(@dir, "scripts"))
    File.write(File.join(@dir, "scripts/check_keg_cpu_floor.rb"), <<~'SCRIPT')
      abort "Wrong CPU input" unless ARGV == [ENV.fetch("FORMULA")]
      puts "cpu"
      abort "CPU failed" if ENV["FAULT"] == "cpu"
    SCRIPT
    env = {"FAULT" => fault, "FORMULA" => workflow.fetch("env").fetch("FORMULA")}
    commands = checks.map { |step| step.fetch("run") }.join("\n")
    out, err, status = Open3.capture3(env, "bash", "-eo", "pipefail", "-c", setup + commands, chdir: @dir)
    [status.exitstatus, out.lines.map(&:chomp), err.chomp]
  end

  def test_verifier_pours_and_stops_at_each_failure
    success = %w[install poured_from_bottle=true version libraries formula cpu]
    assert_equal [0, success, ""], verify_bottle("none")
    assert_equal [12, ["install"], "Bottle missing"], verify_bottle("missing")
    assert_equal [13, ["install"], "Bottle SHA-256 mismatch"], verify_bottle("mismatch")
    assert_equal [1, %w[install poured_from_bottle=false], ""], verify_bottle("fallback")
    assert_equal [1, success.take(3), ""], verify_bottle("smoke")
    assert_equal [14, success.take(5), "Formula failed"], verify_bottle("formula")
    assert_equal [1, success, "CPU failed"], verify_bottle("cpu")
  end

  def test_publication_creates_at_dispatch_sha_and_preserves_reviewed_assets
    step = JOBS.fetch("publish").fetch("steps").find { |item| item["name"] == "Publish the release assets" }
    fixture = <<~'SH'
      gh() {
        test "$1" = release || return 10
        action=$2
        tag=$3
        shift 3
        test "$tag" = agent-crystal-1.2.3 || return 11
        echo "$action" >> actions
        case "$action" in
          view)
            test -f notes || return 1
            cat notes ;;
          create)
            test ! -f notes || return 2
            cp "$1" published/
            shift
            while [ "$#" -gt 0 ]; do
              case "$1" in
                --target) echo "$2" > target ;;
                --notes-file) cp "$2" notes ;;
              esac
              shift 2
            done ;;
          upload)
            dest="published/${1##*/}"
            if [ -f "$dest" ] && [[ " $* " != *" --clobber "* ]]; then
              echo "Asset already exists" >&2
              return 17
            fi
            cp "$1" "$dest" ;;
          edit)
            test "$3" = --notes-file || return 3
            cp "$4" notes ;;
          *) return 4 ;;
        esac
      }
    SH
    sha = "e" * 40
    env = {"GITHUB_SHA" => sha, "GITHUB_REPOSITORY" => "owner/tap"}
    publish = lambda do
      _out, err, status = Open3.capture3(env, "bash", "-eo", "pipefail", "-c", fixture + step.fetch("run"), chdir: @dir)
      [status.exitstatus, err.chomp]
    end
    Dir.chdir(@dir) do
      FileUtils.mkdir_p(["bottles/upload", "published"])
      File.write("bottles/release_tag.txt", "agent-crystal-1.2.3")
      File.write("bottles/release_notes.md", "Original")
      File.write("bottles/upload/first", "original bytes")
      assert_equal [0, ""], publish.call
      assert_equal sha, File.read("target").chomp
      assert_equal "original bytes", File.read("published/first")
      assert_equal "Original", File.read("notes")

      File.rename("bottles/upload/first", "bottles/upload/revision")
      File.write("bottles/upload/revision", "revision bytes")
      File.write("bottles/release_notes.md", "Revision")
      assert_equal [0, ""], publish.call
      assert_equal "Original\nRevision", File.read("notes")
      assert_equal "original bytes", File.read("published/first")
      assert_equal "revision bytes", File.read("published/revision")

      File.write("bottles/upload/revision", "replacement")
      File.write("bottles/release_notes.md", "Conflicting revision")
      assert_equal [17, "Asset already exists"], publish.call
      assert_equal "revision bytes", File.read("published/revision")
      assert_equal "Original\nRevision", File.read("notes")
      assert_equal %w[view create view upload view edit view upload], File.read("actions").split
    end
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
