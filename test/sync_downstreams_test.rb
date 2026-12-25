# Tests the pin detection, rewriting and formula rebuild of scripts/sync_downstreams.rb.
#   ruby test/sync_downstreams_test.rb
require "json"
require "minitest/autorun"
require "tmpdir"
require_relative "../scripts/sync_downstreams"

class SyncDownstreamsTest < Minitest::Test
  CURRENT_RELEASE = DownstreamSync::Release.new(
    version: "1.22.3-incremental-6",
    source_commit: "31372f755ad61f6fb754fe463210f268b791e17a",
    bottles_commit: "c" * 40,
    archive_sha256: "a" * 64,
    bottle_sha256_by_tag: { "arm64_tahoe" => "b" * 64 }
  )
  BOTTLED_EARLIER_RELEASE = DownstreamSync::Release.new(
    version: "1.22.3-incremental-4",
    source_commit: "b9b8ba04ec40b13e620ef1035ec4d51a24d4f287",
    bottles_commit: "e" * 40,
    archive_sha256: "d" * 64,
    bottle_sha256_by_tag: { "arm64_tahoe" => "f" * 64, "arm64_linux" => "9" * 64 }
  )
  TAGGED_EARLIER_RELEASE = DownstreamSync::Release.new(
    version: "1.21.0-incremental-1",
    source_commit: "9c1e8ec64f6be6343e90d3979bc9536c4b050292",
    bottle_sha256_by_tag: {}
  )
  FORMULA_TEXT = <<~RUBY
    class AmberCli < Formula
      url "https://example.invalid/amber_cli-2.0.18.tar.gz"
      sha256 "#{"1" * 64}"
      license "MIT"

      bottle do
        root_url "https://example.invalid/amber_cli-2.0.18"
        sha256 arm64_tahoe: "#{"2" * 64}"
      end

      depends_on "crimson-knight/agent-crystal/agent-crystal"
      depends_on "libpq"
    end
  RUBY

  def list_of_rules
    DownstreamSync.list_of_release_rules(CURRENT_RELEASE, [BOTTLED_EARLIER_RELEASE, TAGGED_EARLIER_RELEASE])
  end

  def stale_tokens(text)
    DownstreamSync.list_of_stale_pins_in("file", text, list_of_rules).map(&:old_token)
  end

  def rewrite(text)
    DownstreamSync.rewrite_pins(text, list_of_rules)
  end

  def test_releases_come_from_the_fork_tags
    ls_remote_text = <<~TEXT
      9c1e8ec64f6be6343e90d3979bc9536c4b050292\trefs/tags/v1.21.0-incremental-1
      b9dcbf3c742c632f4d0b474195809751f3a68b30\trefs/tags/v1.22.3-incremental-6
      31372f755ad61f6fb754fe463210f268b791e17a\trefs/tags/v1.22.3-incremental-6^{}
      1111111111111111111111111111111111111111\trefs/tags/v1.22.3
    TEXT
    assert_equal({ "1.21.0-incremental-1" => "9c1e8ec64f6be6343e90d3979bc9536c4b050292",
                   "1.22.3-incremental-6" => "31372f755ad61f6fb754fe463210f268b791e17a" },
      DownstreamSync.read_compiler_commit_by_version(ls_remote_text))
  end

  def test_every_hash_of_an_earlier_release_is_found_and_moved
    text = "tap: #{"e" * 40}\ncompiler: b9b8ba04ec40b13e620ef1035ec4d51a24d4f287\narchive: #{"d" * 64}\nbottle: #{"f" * 64}\n"
    assert_equal 4, stale_tokens(text).size
    assert_equal "tap: #{"c" * 40}\ncompiler: #{CURRENT_RELEASE.source_commit}\narchive: #{"a" * 64}\nbottle: #{"b" * 64}\n", rewrite(text)
    assert_empty stale_tokens(rewrite(text))
  end

  def test_short_commits_and_releases_tagged_before_bottles_are_found
    text = <<~YAML
      CRYSTAL_ALPHA_COMMIT: 9c1e8ec64f6be6343e90d3979bc9536c4b050292 # tag v1.21.0-incremental-1
      crystal --version | grep -q '^Crystal 1\\.21\\.0 \\[9c1e8ec\\]'
      build: b9b8ba04ec40 on 1.22.3-incremental-4
    YAML
    assert_equal ["9c1e8ec64f6be6343e90d3979bc9536c4b050292", "v1.21.0-incremental-1", "9c1e8ec", "b9b8ba04ec40", "1.22.3-incremental-4"],
      stale_tokens(text)
    rewritten = rewrite(text)
    assert_includes rewritten, "CRYSTAL_ALPHA_COMMIT: #{CURRENT_RELEASE.source_commit} # tag v1.22.3-incremental-6"
    assert_includes rewritten, "\\[31372f7\\]"
    assert_includes rewritten, "build: 31372f755ad6 on 1.22.3-incremental-6"
  end

  def test_versions_inside_names_and_at_sentence_ends_are_found
    text = "# whose bottles carry incremental-4.\nalpha-1.22.3-incremental-4-minecart\nagent-crystal--1.22.3-incremental-4_1.arm64_tahoe\n"
    assert_equal ["incremental-4", "1.22.3-incremental-4", "1.22.3-incremental-4"], stale_tokens(text)
    assert_equal "# whose bottles carry incremental-6.\nalpha-1.22.3-incremental-6-minecart\nagent-crystal--1.22.3-incremental-6_1.arm64_tahoe\n",
      rewrite(text)
  end

  def test_keg_folders_and_bottle_files_take_the_current_revision
    current = DownstreamSync::Release.new(version: "1.22.3-incremental-6", source_commit: CURRENT_RELEASE.source_commit,
      bottles_commit: "c" * 40, archive_sha256: "a" * 64, bottle_sha256_by_tag: {}, revision: 1)
    rules = DownstreamSync.list_of_release_rules(current, [BOTTLED_EARLIER_RELEASE])
    text = <<~TEXT
      keg: /opt/homebrew/Cellar/agent-crystal/1.22.3-incremental-4/bin
      file: agent-crystal-1.22.3-incremental-6.arm64_tahoe.bottle.1.tar.gz
      url: releases/download/agent-crystal-1.22.3-incremental-6/agent-crystal-1.22.3-incremental-6_1.arm64_tahoe.bottle.1.tar.gz
      done: Cellar/agent-crystal/1.22.3-incremental-6_1/bin
      cache: agent-crystal--1.22.3-incremental-6.arm64_tahoe.bottle.1.tar.gz
    TEXT
    stale = DownstreamSync.list_of_stale_pins_in("file", text, rules).map { |pin| [pin.line_number, pin.old_token] }
    assert_equal [[1, "1.22.3-incremental-4"], [2, "1.22.3-incremental-6"], [5, "1.22.3-incremental-6"]], stale
    rewritten = DownstreamSync.rewrite_pins(text, rules)
    assert_includes rewritten, "keg: /opt/homebrew/Cellar/agent-crystal/1.22.3-incremental-6_1/bin"
    assert_includes rewritten, "file: agent-crystal-1.22.3-incremental-6_1.arm64_tahoe.bottle.1.tar.gz"
    assert_includes rewritten, "url: releases/download/agent-crystal-1.22.3-incremental-6/agent-crystal-1.22.3-incremental-6_1.arm64_tahoe"
    assert_includes rewritten, "cache: agent-crystal--1.22.3-incremental-6_1.arm64_tahoe.bottle.1.tar.gz"
    assert_empty DownstreamSync.list_of_stale_pins_in("file", rewritten, rules)
  end

  def test_a_keg_pin_of_an_earlier_revision_reports_the_current_package_version
    current = DownstreamSync::Release.new(version: "1.22.3-incremental-6", source_commit: CURRENT_RELEASE.source_commit,
      bottles_commit: "c" * 40, archive_sha256: "a" * 64, bottle_sha256_by_tag: {}, revision: 2)
    rules = DownstreamSync.list_of_release_rules(current, [BOTTLED_EARLIER_RELEASE])
    text = "keg: Cellar/agent-crystal/1.22.3-incremental-6_1/bin\nfile: agent-crystal-1.22.3-incremental-6_1.arm64_tahoe.bottle.1.tar.gz\n"
    list_of_stale_pins = DownstreamSync.list_of_stale_pins_in("file", text, rules)
    assert_equal [["1.22.3-incremental-6_1", "1.22.3-incremental-6_2"]] * 2, list_of_stale_pins.map { |pin| [pin.old_token, pin.new_token] }
  end

  def test_a_new_revision_of_the_same_version_rebuilds_the_formula
    first_revision = DownstreamSync::Release.new(version: "1.22.3-incremental-6", source_commit: CURRENT_RELEASE.source_commit,
      bottles_commit: "e" * 40, archive_sha256: "a" * 64, bottle_sha256_by_tag: {}, revision: 1)
    second_revision = DownstreamSync::Release.new(version: "1.22.3-incremental-6", source_commit: CURRENT_RELEASE.source_commit,
      bottles_commit: "c" * 40, archive_sha256: "a" * 64, bottle_sha256_by_tag: {}, revision: 2)
    once = DownstreamSync.rebuild_formula_text(FORMULA_TEXT, first_revision)
    assert_match(/^  # Built with agent-crystal 1\.22\.3-incremental-6_1 \(tap commit e{12}\)\.$/, once)
    assert DownstreamSync.formula_names_compiler?(once, first_revision)
    refute DownstreamSync.formula_names_compiler?(once, second_revision)
    twice = DownstreamSync.rebuild_formula_text(once, second_revision)
    assert_match(/^  revision 2$/, twice)
    assert_match(/^  # Built with agent-crystal 1\.22\.3-incremental-6_2 \(tap commit c{12}\)\.$/, twice)
    assert DownstreamSync.formula_names_compiler?(twice, second_revision)
  end

  def test_each_revision_gets_its_own_sync_branch
    first_revision = DownstreamSync::Release.new(version: "1.22.3-incremental-6", revision: 1)
    second_revision = DownstreamSync::Release.new(version: "1.22.3-incremental-6", revision: 2)
    assert_equal "agent-crystal-1.22.3-incremental-6_1-sync", DownstreamSync.sync_branch_name(first_revision)
    assert_equal "agent-crystal-1.22.3-incremental-6_2-sync", DownstreamSync.sync_branch_name(second_revision)
    assert_equal "agent-crystal-1.22.3-incremental-6-sync", DownstreamSync.sync_branch_name(CURRENT_RELEASE)
  end

  def test_a_keg_pin_of_an_earlier_version_reports_the_token_the_rewrite_writes
    current = DownstreamSync::Release.new(version: "1.22.3-incremental-6", source_commit: CURRENT_RELEASE.source_commit,
      bottles_commit: "c" * 40, archive_sha256: "a" * 64, bottle_sha256_by_tag: {}, revision: 2)
    rules = DownstreamSync.list_of_release_rules(current, [BOTTLED_EARLIER_RELEASE])
    text = "keg: Cellar/agent-crystal/1.22.3-incremental-4/bin\n"
    list_of_stale_pins = DownstreamSync.list_of_stale_pins_in("file", text, rules)
    assert_equal [["1.22.3-incremental-4", "1.22.3-incremental-6_2"]], list_of_stale_pins.map { |pin| [pin.old_token, pin.new_token] }
    assert_equal "keg: Cellar/agent-crystal/1.22.3-incremental-6_2/bin\n", DownstreamSync.rewrite_pins(text, rules)
  end

  def test_revision_zero_adds_no_package_version_rules
    assert_empty DownstreamSync.list_of_package_version_rules(CURRENT_RELEASE)
  end

  def test_the_current_release_and_other_text_are_left_alone
    text = "alpha-1.22.3-incremental-6-minecart and incremental-6\nbranch: incremental-compilation\nversion 1.22.30-incremental-40\n"
    assert_empty stale_tokens(text)
    assert_equal text, rewrite(text)
  end

  def test_a_line_marked_keep_is_history
    text = "# Mica became the default in 1.21.0-incremental-1. sync-downstreams: keep\n"
    assert_empty stale_tokens(text)
    assert_equal text, rewrite(text)
  end

  def test_a_head_keg_and_a_dropped_bottle_tag_are_left_for_a_person
    text = %({"path": "/opt/homebrew/Cellar/agent-crystal/HEAD-9c1e8ec/bin"}\nlinux: #{"9" * 64}\n)
    list_of_stale_pins = DownstreamSync.list_of_stale_pins_in("pins.json", text, list_of_rules)
    assert_equal ["agent-crystal/HEAD-9c1e8ec", "9" * 64], list_of_stale_pins.map(&:old_token)
    assert(list_of_stale_pins.all? { |pin| pin.new_token.include?("pin it by hand") })
    assert_equal text, rewrite(text)
  end

  def test_problems_name_stale_pins_and_unbuilt_formulae
    downstream = { "repository" => "o/tap", "branch" => "main", "sync" => "automatic", "bottles_workflow" => "bottles.yml",
                   "list_of_pin_files" => [".github/workflows/bottles.yml"], "list_of_formulae_to_rebuild" => ["Formula/amber_cli.rb"] }
    text_by_file = { ".github/workflows/bottles.yml" => "COMPILER_TAP_COMMIT: #{"e" * 40}\n", "Formula/amber_cli.rb" => FORMULA_TEXT }
    list_of_problems = DownstreamSync.list_of_problems_for(downstream, CURRENT_RELEASE, list_of_rules, text_by_file.method(:fetch))
    assert_equal 2, list_of_problems.size
    assert_match(/bottles\.yml:1 names e{40}/, list_of_problems[0])
    assert_match(/not rebuilt on agent-crystal 1\.22\.3-incremental-6/, list_of_problems[1])

    rebuilt = DownstreamSync.rebuild_formula_text(FORMULA_TEXT, CURRENT_RELEASE)
    text_by_file = { ".github/workflows/bottles.yml" => "COMPILER_TAP_COMMIT: #{"c" * 40}\n", "Formula/amber_cli.rb" => rebuilt }
    list_of_problems = DownstreamSync.list_of_problems_for(downstream, CURRENT_RELEASE, list_of_rules, text_by_file.method(:fetch))
    assert_equal ["Formula/amber_cli.rb has no bottles yet (ruby scripts/sync_downstreams.rb bottles)"], list_of_problems

    bottled = rebuilt.sub("  revision 1\n", "  revision 1\n\n  bottle do\n    sha256 arm64_tahoe: \"#{"3" * 64}\"\n  end\n")
    text_by_file["Formula/amber_cli.rb"] = bottled
    assert_empty DownstreamSync.list_of_problems_for(downstream, CURRENT_RELEASE, list_of_rules, text_by_file.method(:fetch))
  end

  def test_rebuild_adds_a_revision_drops_the_bottles_and_names_the_compiler
    rebuilt = DownstreamSync.rebuild_formula_text(FORMULA_TEXT, CURRENT_RELEASE)
    assert_match(/^  license "MIT"\n  revision 1\n/, rebuilt)
    refute_includes rebuilt, "bottle do"
    assert_match(/^  # Built with agent-crystal 1\.22\.3-incremental-6 \(tap commit c{12}\)\.\n  # scripts\/sync_downstreams\.rb .*\n  depends_on "crimson-knight\/agent-crystal\/agent-crystal"\n/, rebuilt)
    assert DownstreamSync.formula_names_compiler?(rebuilt, CURRENT_RELEASE)
    refute DownstreamSync.formula_has_bottles?(rebuilt)
  end

  def test_rebuild_removes_a_bottle_block_with_no_blank_line_after_it
    tight = FORMULA_TEXT.sub("  end\n\n  depends_on", "  end\n  depends_on")
    rebuilt = DownstreamSync.rebuild_formula_text(tight, CURRENT_RELEASE)
    refute_includes rebuilt, "bottle do"
    refute DownstreamSync.formula_has_bottles?(rebuilt)
  end

  def test_rebuild_puts_the_revision_after_a_license_that_spans_lines
    spanning = FORMULA_TEXT.sub(%(  license "MIT"\n), %(  license any_of: [\n    "MIT",\n    "Apache-2.0",\n  ]\n))
    rebuilt = DownstreamSync.rebuild_formula_text(spanning, CURRENT_RELEASE)
    assert_match(/^  \]\n  revision 1\n/, rebuilt)
  end

  def test_rebuild_raises_an_existing_revision_and_replaces_the_compiler_comment
    with_revision = FORMULA_TEXT.sub(%(  license "MIT"\n), %(  license "MIT"\n  revision 2\n))
    once = DownstreamSync.rebuild_formula_text(with_revision, BOTTLED_EARLIER_RELEASE.dup.tap { |release| release.bottles_commit = "e" * 40 })
    twice = DownstreamSync.rebuild_formula_text(once, CURRENT_RELEASE)
    assert_match(/^  revision 4$/, twice)
    assert_equal 1, twice.scan("# Built with agent-crystal").size
    assert DownstreamSync.formula_names_compiler?(twice, CURRENT_RELEASE)
    refute DownstreamSync.formula_names_compiler?(twice, BOTTLED_EARLIER_RELEASE)
  end

  def test_rebuild_refuses_a_formula_that_does_not_build_with_the_compiler
    assert_raises(DownstreamSync::SyncRefused) do
      DownstreamSync.rebuild_formula_text(FORMULA_TEXT.sub("crimson-knight/agent-crystal/agent-crystal", "crystal"), CURRENT_RELEASE)
    end
  end

  def test_rebuild_refuses_a_formula_it_would_leave_unparsable
    broken = FORMULA_TEXT.sub("  depends_on \"libpq\"\n", "  depends_on \"libpq\" do\n")
    assert_raises(DownstreamSync::SyncRefused) { DownstreamSync.rebuild_formula_text(broken, CURRENT_RELEASE) }
  end

  TAP_DOWNSTREAM = {
    "repository" => "example/homebrew-tap", "branch" => "main", "bottles_workflow" => "bottles.yml",
    "list_of_formulae_to_rebuild" => ["Formula/amber_cli.rb"]
  }.freeze

  def sync_change
    DownstreamSync::SyncChange.new(file: ".github/workflows/bottles.yml", line_number: 33, summary: "old -> new",
      proving_workflow: ".github/workflows/bottles.yml")
  end

  def test_the_description_has_every_heading_and_one_pending_place_per_change
    body = DownstreamSync.sync_pull_request_body(TAP_DOWNSTREAM, CURRENT_RELEASE, [sync_change])
    assert_equal ["Why", "What Changed", "Affected places", "Decision Record", "Release Impact", "Verification", "Risks And Rollback"],
      body.scan(/^## (.+)$/).flatten
    assert_includes body, ".github/workflows/bottles.yml:33 :: old -> new :: .github/workflows/bottles.yml :: pending: CI on this pull request\n```\n"
    assert_includes body, "pushes their pins to `automation/bottles`"
    assert_includes body, "Formula behavior changed: `yes`"
  end

  def test_the_description_of_a_repository_without_bottles_promises_none
    body = DownstreamSync.sync_pull_request_body({ "branch" => "main" }, CURRENT_RELEASE, [sync_change])
    assert_includes body, "Formula behavior changed: `no`"
    refute_includes body, "automation/bottles"
  end

  def test_a_branch_from_an_earlier_run_asks_for_its_places
    body = DownstreamSync.sync_pull_request_body(TAP_DOWNSTREAM, CURRENT_RELEASE, [])
    assert_includes body, "List its changes here from the diff."
    assert_includes body, "PLACE :: list each changed line of the diff :: - :: pending"
  end

  def test_the_revision_line_is_the_one_the_rebuild_wrote
    rebuilt = DownstreamSync.rebuild_formula_text(FORMULA_TEXT, CURRENT_RELEASE)
    assert_equal "  revision 1\n", rebuilt.lines[DownstreamSync.revision_line_number(rebuilt) - 1]
  end

  def test_published_bottles_wait_for_their_merge
    main_text = DownstreamSync.rebuild_formula_text(FORMULA_TEXT, CURRENT_RELEASE)
    bottle_block = FORMULA_TEXT[DownstreamSync::BOTTLE_BLOCK_PATTERN]
    branch_text = main_text.sub("  # Built with", "#{bottle_block}  # Built with")
    assert DownstreamSync.bottles_wait_for_their_merge?([main_text], [branch_text])
    refute DownstreamSync.bottles_wait_for_their_merge?([main_text], [main_text]), "the branch has no bottles"
    refute DownstreamSync.bottles_wait_for_their_merge?([main_text, main_text], [branch_text, main_text]), "one formula has none"
    newer_main_text = main_text.sub("amber_cli-2.0.18", "amber_cli-2.0.19")
    refute DownstreamSync.bottles_wait_for_their_merge?([newer_main_text], [branch_text]), "main moved past the branch"
  end

  def test_a_workflow_that_no_pull_request_runs_is_not_promised_a_result
    [
      "name: CI\non:\n  push:\n  pull_request:\n    branches: [main]\n", "on: [push, pull_request]\n",
      "on: [push,\n     pull_request]\n", "on:\n  - push\n  - pull_request\n", "on: pull_request\n",
      "\"on\":\n  \"pull_request\":\n", "on:\n  pull_request_target:\n"
    ].each { |text| assert DownstreamSync.runs_on_pull_requests?(text), text }
    [
      "on:\n  workflow_dispatch:\n  workflow_call:\n# pull_request: is not listed\n", "on: push\n", "on:\n  - push\n",
      "on:\n  workflow_dispatch:\n    inputs:\n      pull_request:\n        type: string\n"
    ].each { |text| refute DownstreamSync.runs_on_pull_requests?(text), text }
    ["{\"compiler\": \"1.22.3\"}", "COMPILER=1.22.3\n", "a: [b\n", ""].each do |text|
      assert DownstreamSync.runs_on_pull_requests?(text), "waits for a person: #{text}"
    end
  end

  def test_only_a_repository_with_rebuilt_formulae_reverts_its_bottles_first
    assert_includes DownstreamSync.sync_pull_request_body(TAP_DOWNSTREAM, CURRENT_RELEASE, [sync_change]),
      "Rollback plan: revert the bottle pull request first if it has merged, then this one."
    assert_includes DownstreamSync.sync_pull_request_body({ "branch" => "main" }, CURRENT_RELEASE, [sync_change]),
      "Rollback plan: revert this pull request."
  end

  def test_only_the_amber_cli_tap_names_the_commit_that_amber_cli_moves
    amber_cli_tap = TAP_DOWNSTREAM.merge("repository" => DownstreamSync::AMBER_CLI_TAP)
    assert_includes DownstreamSync.sync_pull_request_body(amber_cli_tap, CURRENT_RELEASE, [sync_change]), "`AMBER_CLI_TAP_COMMIT`"
    refute_includes DownstreamSync.sync_pull_request_body(TAP_DOWNSTREAM, CURRENT_RELEASE, [sync_change]), "`AMBER_CLI_TAP_COMMIT`"
  end

  # Runs the block with some of the module's methods replaced, and puts them back.
  def with_replaced(replacement_by_name)
    original_by_name = replacement_by_name.keys.to_h { |name| [name, DownstreamSync.method(name)] }
    replacement_by_name.each { |name, replacement| DownstreamSync.define_singleton_method(name, &replacement) }
    yield
  ensure
    original_by_name.each { |name, original| DownstreamSync.define_singleton_method(name, original) }
  end

  # What `bottles` prints for one tap, and whether it started the workflow.
  def bottles_outcome(main_text:, branch_text:, list_of_runs:)
    list_of_commands = []
    printed, = capture_io do
      with_replaced(
        read_remote_file: ->(_repository, _file, ref) { ref == DownstreamSync::BOTTLES_BRANCH ? branch_text : main_text },
        remote_branch_exists?: ->(_repository, _branch) { !branch_text.nil? },
        run_command: lambda do |*command, **_options|
          list_of_commands << command
          command[0, 3] == %w[gh run list] ? JSON.generate(list_of_runs) : ""
        end
      ) { DownstreamSync.start_bottles([TAP_DOWNSTREAM], CURRENT_RELEASE) }
    end
    [printed.split.first, list_of_commands.any? { |command| command[0, 3] == %w[gh workflow run] }, printed]
  end

  def test_bottles_starts_the_workflow_only_when_no_finished_bottles_wait
    main_text = DownstreamSync.rebuild_formula_text(FORMULA_TEXT, CURRENT_RELEASE)
    branch_text = main_text.sub("  # Built with", "#{FORMULA_TEXT[DownstreamSync::BOTTLE_BLOCK_PATTERN]}  # Built with")
    stale_branch_text = branch_text.sub("amber_cli-2.0.18", "amber_cli-2.0.17")
    success = { "status" => "completed", "conclusion" => "success", "url" => "https://example.invalid/run/1" }
    failure = success.merge("conclusion" => "failure")
    running = { "status" => "in_progress", "conclusion" => "", "url" => "https://example.invalid/run/2" }

    assert_equal ["WAIT", false], bottles_outcome(main_text: FORMULA_TEXT, branch_text: nil, list_of_runs: []).first(2)
    assert_equal ["OK", false], bottles_outcome(main_text: branch_text, branch_text: branch_text, list_of_runs: [success]).first(2)
    assert_equal ["STARTED", true], bottles_outcome(main_text: main_text, branch_text: nil, list_of_runs: []).first(2)
    assert_equal ["STARTED", true], bottles_outcome(main_text: main_text, branch_text: stale_branch_text, list_of_runs: [success]).first(2)
    assert_equal ["RUNNING", false], bottles_outcome(main_text: main_text, branch_text: branch_text, list_of_runs: [running, success]).first(2)
    assert_equal ["MERGE", false], bottles_outcome(main_text: main_text, branch_text: branch_text, list_of_runs: [success, failure]).first(2)

    word, started, printed = bottles_outcome(main_text: main_text, branch_text: branch_text, list_of_runs: [failure, success])
    assert_equal ["CHECK", false], [word, started]
    assert_includes printed, "ended as failure (https://example.invalid/run/1)"
    assert_equal ["CHECK", false], bottles_outcome(main_text: main_text, branch_text: branch_text, list_of_runs: []).first(2)
  end

  # The description that `sync` hands to `gh pr create` for a tap with these files.
  def created_description(branch_exists:, text_by_file: {})
    body = nil
    downstream = TAP_DOWNSTREAM.merge("list_of_pin_files" => text_by_file.keys - ["Formula/amber_cli.rb"])
    Dir.mktmpdir do |work_directory|
      run_command = lambda do |*command, **_options|
        case command[0, 3]
        when %w[gh pr list] then next "[]"
        when %w[gh pr create] then body = command[command.index("--body") + 1]
        when %w[git clone --quiet]
          text_by_file.each do |file, text|
            FileUtils.mkdir_p(File.dirname(File.join(command.last, file)))
            File.write(File.join(command.last, file), text)
          end
        end
        ""
      end
      capture_io do
        with_replaced(run_command: run_command, remote_branch_exists?: ->(_repository, _branch) { branch_exists }) do
          DownstreamSync.open_sync_pull_request(downstream, CURRENT_RELEASE, list_of_rules, work_directory)
        end
      end
    end
    body
  end

  def test_sync_opens_an_earlier_branch_with_the_description_that_asks_for_its_places
    assert_equal DownstreamSync.sync_pull_request_body(TAP_DOWNSTREAM, CURRENT_RELEASE, []), created_description(branch_exists: true)
  end

  def test_sync_describes_every_change_and_what_proves_it
    pin = "  TAP_COMMIT: #{BOTTLED_EARLIER_RELEASE.bottles_commit}\n"
    body = created_description(branch_exists: false, text_by_file: {
      ".github/workflows/bottles.yml" => "on:\n  pull_request:\nenv:\n#{pin}",
      ".github/workflows/verify-bottles.yml" => "on:\n  workflow_call:\nenv:\n#{pin}",
      "Formula/amber_cli.rb" => FORMULA_TEXT
    })
    moved = "#{BOTTLED_EARLIER_RELEASE.bottles_commit} -> #{CURRENT_RELEASE.bottles_commit}"
    list_of_places = body[/^```places\n(.*?)^```/m, 1].lines.drop(1)
    assert_equal ".github/workflows/bottles.yml:4 :: #{moved} :: .github/workflows/bottles.yml :: pending: CI on this pull request\n", list_of_places[0]
    assert_equal ".github/workflows/verify-bottles.yml:4 :: #{moved} :: - :: unaffected: this workflow runs after the merge, never on a pull request\n", list_of_places[1]
    assert_match(%r{\AFormula/amber_cli\.rb:\d+ :: revision raised, .* :: \.github/workflows/bottles\.yml :: pending: CI on this pull request\n\z}, list_of_places[2])
    assert_equal 3, list_of_places.size
  end

  def test_the_manifest_lists_pin_files_for_every_downstream
    list_of_downstreams = JSON.parse(File.read(DownstreamSync::MANIFEST_PATH)).fetch("list_of_downstreams")
    refute_empty list_of_downstreams
    list_of_downstreams.each do |downstream|
      assert_includes %w[automatic by_hand], downstream.fetch("sync")
      refute_empty downstream.fetch("list_of_pin_files")
      assert downstream["how_to_sync"], "#{downstream["repository"]} says how to sync it by hand" if downstream["sync"] == "by_hand"
    end
  end
end
