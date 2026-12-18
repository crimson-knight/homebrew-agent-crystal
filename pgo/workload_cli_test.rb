# Run against the actual release-mode workload executable.
require "minitest/autorun"
require "open3"
require "tmpdir"

class WorkloadCliTest < Minitest::Test
  WORKLOAD = ENV.fetch("WORKLOAD_BIN")
  MIN_SEED = 0
  MAX_SEED = 2**64 - 1 - 80

  def capture_workload(binary, *arguments, env: {})
    Open3.popen3(env, [binary, binary], *arguments) do |input, output, errors, child|
      input.close
      stdout = Thread.new { output.read }
      stderr = Thread.new { errors.read }
      unless child.join(5)
        begin
          Process.kill("KILL", child.pid)
        rescue Errno::ESRCH
          # The process exited between the deadline and the signal.
        end
        flunk "Workload exceeded 5 seconds (#{env.inspect}): #{stderr.value}"
      end
      [stdout.value, stderr.value, child.value]
    end
  end

  def run_workload(*arguments)
    stdout, stderr, status = capture_workload(WORKLOAD, *arguments)
    assert status.success?, stderr
    assert_empty stderr
    assert_match(/:1:1:1:1:1:.*:36:259\n\z/, stdout)
    stdout
  end

  # Inject at the computation sites in a temporary copy. The CLI, scheduling and
  # completion paths stay intact, and the shipped workload has no test switches.
  def test_either_failed_worker_terminates_the_workload_with_its_original_error
    source = File.read(File.join(__dir__, "workload.cr"))
    workers = {"csv" => "Digest::SHA256.hexdigest(csv_text)", "uri" => "Base64.strict_encode(uri.to_s)"}
    workers.each do |worker, expression|
      assert_equal 1, source.scan(expression).size, "expected one #{worker} computation"
      source.sub!(expression) do
        %((ENV["FAIL_WORKER"]? == "#{worker}" || ENV["FAIL_WORKER"]? == "both" ? raise("injected #{worker} error") : #{expression}))
      end
    end
    Dir.mktmpdir do |dir|
      fixture = File.join(dir, "workload.cr")
      binary = File.join(dir, "workload")
      File.write(fixture, source)
      compiler = ENV.fetch("WORKLOAD_COMPILER", "crystal-alpha")
      # BSD time reports the build's peak memory on macOS; GNU time on Linux has no -l.
      timer = RUBY_PLATFORM.include?("darwin") ? ["/usr/bin/time", "-l"] : []
      assert system(*timer, compiler, "build", fixture, "--no-debug", "-o", binary)
      control, errors, status = capture_workload(binary, env: {"FAIL_WORKER" => nil})
      assert status.success?, errors
      assert_empty errors
      assert_equal run_workload, control
      %w[csv uri both].each do |worker|
        stdout, stderr, status = capture_workload(binary, env: {"FAIL_WORKER" => worker})
        assert_equal 1, status.exitstatus, stderr
        assert_empty stdout
        expected = worker == "both" ? /csv|uri/ : Regexp.escape(worker)
        assert_match(/\AUnhandled exception: injected #{expected} error \(Exception\)/, stderr)
      end
    end
  end

  def test_default_seed_and_both_endpoints
    assert_equal run_workload("--seed=42"), run_workload
    refute_equal run_workload("-s", MIN_SEED.to_s), run_workload("--seed=#{MAX_SEED}")
  end

  [[MAX_SEED + 1], [2**64], [MIN_SEED - 1], ["abc"], ["42.0"], [""], []].each_with_index do |values, index|
    define_method("test_refuses_invalid_or_missing_seed_#{index}") do
      stdout, stderr, status = capture_workload(WORKLOAD, "--seed", *values.map(&:to_s))
      assert_equal 2, status.exitstatus, "#{values.inspect}: #{stderr}"
      assert_empty stdout
      assert_equal "Seed must be an integer from #{MIN_SEED} through #{MAX_SEED}.\n", stderr
    end
  end
end
