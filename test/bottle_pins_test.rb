# Supply GitHub's release JSON on stdin, as in verify-bottles.yml.
require "json"
require "tmpdir"
require "yaml"
require "minitest/autorun"
require_relative "../scripts/sync_downstreams"

class BottlePinsTest < Minitest::Test
  TAGS = %w[arm64_linux arm64_tahoe x86_64_linux].freeze
  FORMULA = File.read(File.expand_path("../Formula/agent-crystal.rb", __dir__))
  RELEASE = JSON.parse(STDIN.read)

  def check_pins(pins, assets = RELEASE.fetch("assets"))
    raise "Expected exactly arm64_linux, arm64_tahoe, x86_64_linux" unless pins.map(&:first).sort == TAGS

    version = FORMULA.match(/^  version "([^"]+)"$/)[1]
    revision = FORMULA[/^  revision (\d+)$/, 1].to_i
    package = revision.zero? ? version : "#{version}_#{revision}"
    block = FORMULA.match(DownstreamSync::BOTTLE_BLOCK_PATTERN)[0]
    rebuild = block[/^    rebuild (\d+)$/, 1].to_i
    suffix = rebuild.zero? ? "" : ".#{rebuild}"
    root = block.match(/^    root_url "([^"]+)"$/)[1]
    pins.each do |tag, sha256|
      url = "#{root}/agent-crystal-#{package}.#{tag}.bottle#{suffix}.tar.gz"
      asset = assets.find { |item| item.fetch("browser_download_url") == url }
      raise "Missing release bottle for #{tag}" unless asset
      raise "SHA-256 mismatch for #{tag}" unless asset.fetch("digest") == "sha256:#{sha256}"
    end
  end

  def parse_pins(text)
    block = text[DownstreamSync::BOTTLE_BLOCK_PATTERN].to_s
    pins = block.scan(DownstreamSync::BOTTLE_SHA256_PATTERN)
    raise "Malformed bottle SHA-256" unless block.scan(/^    sha256 /).length == pins.length

    pins
  end

  def setup
    @pins = parse_pins(FORMULA)
  end

  def test_malformed_digest_text
    @pins.each do |_tag, digest|
      ["", "a" * 63, "a" * 65, "g" * 64].each do |invalid|
        error = assert_raises(RuntimeError) { parse_pins(FORMULA.sub(digest, invalid)) }
        assert_equal "Malformed bottle SHA-256", error.message
      end
    end
  end

  def test_published_bottles_match_the_formula
    check_pins(@pins)
    assert_equal TAGS, @pins.map(&:first).sort
  end

  def test_missing_extra_or_duplicate_platform
    [[], *@pins.map { |pin| @pins - [pin] }, @pins + [["other", "a" * 64]], @pins + [@pins.first]].each do |pins|
      error = assert_raises(RuntimeError) { check_pins(pins) }
      assert_equal "Expected exactly arm64_linux, arm64_tahoe, x86_64_linux", error.message
    end
  end

  def test_missing_release_asset
    TAGS.each do |tag|
      remaining = RELEASE.fetch("assets").reject { |item| item.fetch("name").include?(".#{tag}.bottle") }
      error = assert_raises(RuntimeError) { check_pins(@pins, remaining) }
      assert_equal "Missing release bottle for #{tag}", error.message
    end
  end

  def test_changed_digest_on_each_platform
    @pins.each do |tag, digest|
      bad_digest = (digest.start_with?("0") ? "1" : "0") + digest[1..-1]
      changed = @pins.map { |key, value| [key, key == tag ? bad_digest : value] }
      error = assert_raises(RuntimeError) { check_pins(changed) }
      assert_equal "SHA-256 mismatch for #{tag}", error.message
    end
  end
end

# Exercise the verifier's own fetch and checkout with two local commits.
class VerifyBottleRefTest < Minitest::Test
  STEPS = YAML.load_file(File.expand_path("../.github/workflows/verify-bottles.yml", __dir__))
    .fetch("jobs").fetch("verify").fetch("steps")

  def git(*args)
    out, status = Open3.capture2e("git", *args, chdir: @dir)
    assert status.success?, out
    out.strip
  end

  def setup
    @dir = Dir.mktmpdir
    git("init", "-q")
    git("config", "user.name", "Fixture")
    git("config", "user.email", "fixture@example.com")
    tree = git("write-tree")
    @dispatch = git("commit-tree", tree, "-m", "Dispatch")
    @explicit = git("commit-tree", tree, "-p", @dispatch, "-m", "Caller")
    git("update-ref", "refs/heads/source", @explicit)
    git("remote", "add", "origin", @dir)
  end

  def teardown
    FileUtils.remove_entry(@dir)
  end

  def checkout(ref)
    selector = STEPS.find { |entry| entry["id"] == "tap" }
    initial = STEPS.find { |entry| entry["uses"].to_s.start_with?("actions/checkout@") }
    restore = STEPS.find { |entry| entry["name"] == "Put the tap at the commit under test" }
    assert_equal "${{ inputs.ref }}", selector.fetch("env").fetch("REQUESTED_REF")
    assert_equal "${{ steps.tap.outputs.ref }}", initial.fetch("with").fetch("ref")
    assert_equal "${{ steps.tap.outputs.ref }}", restore.fetch("env").fetch("COMMIT")
    output = File.join(@dir, "outputs")
    env = {"GITHUB_OUTPUT" => output, "REQUESTED_REF" => ref, "GITHUB_SHA" => @dispatch}
    _, err, status = Open3.capture3(env, "bash", "-eo", "pipefail", "-c", selector.fetch("run"), chdir: @dir)
    assert status.success?, err
    commit = File.readlines(output).last.chomp.sub(/\Aref=/, "")
    script = "brew() { pwd; }\n" + restore.fetch("run")
    Open3.capture3({"COMMIT" => commit, "LC_ALL" => "C"}, "bash", "-eo", "pipefail", "-c", script, chdir: @dir)
  end

  def test_explicit_caller_and_manual_dispatch
    [[@explicit, @explicit], [nil, @dispatch], ["", @dispatch]].each do |input, expected|
      out, err, status = checkout(input)
      assert status.success?, err
      assert_equal "tap is at #{expected}\n", out
      assert_equal expected, git("rev-parse", "HEAD")
    end
  end

  def test_unresolvable_caller_ref_stops_checkout
    out, err, status = checkout("missing-ref")
    assert_equal 128, status.exitstatus
    assert_equal "fatal: couldn't find remote ref missing-ref", err.strip
    assert_empty out
  end
end
