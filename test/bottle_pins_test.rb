# Supply GitHub's release JSON on stdin, as in verify-bottles.yml.
require "json"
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

  def setup
    block = FORMULA[DownstreamSync::BOTTLE_BLOCK_PATTERN].to_s
    @pins = block.scan(DownstreamSync::BOTTLE_SHA256_PATTERN)
    assert_equal block.scan(/^    sha256 /).length, @pins.length, "Malformed bottle SHA-256"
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
