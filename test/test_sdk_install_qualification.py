import hashlib
import copy
import importlib.util
import io
import json
import pathlib
import tarfile
import tempfile
import unittest
import contextlib
from types import SimpleNamespace
from unittest import mock


MODULE_PATH = pathlib.Path(__file__).with_name("sdk_install_qualification.py")
SPEC = importlib.util.spec_from_file_location("sdk_install_qualification", MODULE_PATH)
SDK = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(SDK)


class SpecResultTest(unittest.TestCase):
    def test_accepts_actual_passing_and_regression_shapes(self):
        SDK.verify_spec_result("39 examples, 0 failures, 0 errors, 0 pending\n", "", 39)
        SDK.verify_spec_result("construct_record: crystal_allocation_calls crystal_requested_bytes\n1 example, 1 failure, 0 errors, 0 pending\n", "", 1, 1)

    def test_rejects_wrong_counts_pending_errors_warnings_and_conflicting_summaries(self):
        observations = [
            ("38 examples, 0 failures, 0 errors\n", ""),
            ("39 examples, 0 failures, 0 errors, 1 pending\n", ""),
            ("39 examples, 0 failures, 1 error\n", ""),
            ("39 examples, 0 failures, 0 errors\nWarning: unsupported counter\n", ""),
            ("39 examples, 0 failures, 0 errors\n", "loader problem"),
            ("39 examples, 0 failures, 0 errors\n1 example, 1 failure, 0 errors\n", ""),
        ]
        for output, errors in observations:
            with self.subTest(output=output, errors=errors), self.assertRaises(SDK.QualificationError):
                SDK.verify_spec_result(output, errors, 39)

    def test_regression_requires_allocation_failure(self):
        with self.assertRaises(SDK.QualificationError):
            SDK.verify_spec_result("1 example, 1 failure, 0 errors\n", "", 1, 1)


class SourceArchiveTest(unittest.TestCase):
    def make_archive(self, root, names=("src/example.cr",), contents=b"source\n"):
        archive_path = root / "source.tar.gz"
        rows = []
        with tarfile.open(archive_path, "w:gz") as archive:
            for relative in names:
                member = tarfile.TarInfo("memory_budget-" + "a" * 40 + "/" + relative)
                member.size = len(contents)
                member.mode = 0o644
                archive.addfile(member, io.BytesIO(contents))
                rows.append({"file": relative, "bytes": len(contents), "mode": "100644",
                             "sha256": hashlib.sha256(contents).hexdigest(),
                             "git_blob": hashlib.sha1(b"blob " + str(len(contents)).encode() + b"\0" + contents).hexdigest()})
        return archive_path, {"commit": "a" * 40, "archive_sha256": SDK.sha256(archive_path),
                              "archive_bytes": archive_path.stat().st_size, "files": rows}

    def test_extracts_exact_source_and_detects_later_source_damage(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            archive, lock = self.make_archive(root)
            SDK.extract_sdk(archive, root / "output", lock)
            SDK.verify_source(root / "output", lock["files"])
            (root / "output/src/example.cr").write_text("changed\n")
            with self.assertRaises(SDK.QualificationError):
                SDK.verify_source(root / "output", lock["files"])

    def test_rejects_escape_duplicate_hash_and_mode_changes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            for names in (("../escape",), ("src/example.cr", "src/example.cr")):
                archive, lock = self.make_archive(root, names)
                with self.subTest(names=names), self.assertRaises(SDK.QualificationError):
                    SDK.extract_sdk(archive, root / "output", lock)
            for key, changed in (("sha256", "0" * 64), ("git_blob", "0" * 40), ("mode", "100755")):
                archive, lock = self.make_archive(root)
                lock["files"][0][key] = changed
                with self.subTest(key=key), self.assertRaises(SDK.QualificationError):
                    SDK.extract_sdk(archive, root / "output", lock)
            self.assertFalse((root.parent / "escape").exists())

    def test_member_size_digest_and_blob_must_match_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            archive, lock = self.make_archive(root)
            SDK.extract_sdk(archive, root / "accepted", lock)
            row = lock["files"][0]
            cases = [("bytes", row["bytes"] - 1, "^SDK source size mismatch$"),
                     ("bytes", row["bytes"] + 1, "^SDK source size mismatch$"),
                     ("sha256", row["sha256"][:-1] + ("0" if row["sha256"][-1] != "0" else "1"), "^SDK source SHA-256 mismatch$"),
                     ("git_blob", row["git_blob"][:-1] + ("0" if row["git_blob"][-1] != "0" else "1"), "^SDK source Git object mismatch$")]
            for index, (key, value, message) in enumerate(cases):
                changed = copy.deepcopy(lock)
                changed["files"][0][key] = value
                with self.subTest(key=key, value=value), self.assertRaisesRegex(SDK.QualificationError, message):
                    SDK.extract_sdk(archive, root / ("output%d" % index), changed)

    def test_sdk_commit_must_match_the_archive_prefix(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            archive, lock = self.make_archive(root)
            changed = dict(lock, commit="a" * 39 + "b")
            with self.assertRaisesRegex(SDK.QualificationError, "^SDK archive prefix mismatch$"):
                SDK.extract_sdk(archive, root / "output", changed)

    def test_archive_digest_must_match_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            archive, lock = self.make_archive(root)
            digest = lock["archive_sha256"]
            changed = dict(lock, archive_sha256=digest[:-1] + ("0" if digest[-1] != "0" else "1"))
            with self.assertRaisesRegex(SDK.QualificationError, "^SDK archive SHA-256 mismatch$"):
                SDK.extract_sdk(archive, root / "output", changed)

    def test_archive_size_must_match_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            archive, lock = self.make_archive(root)
            SDK.extract_sdk(archive, root / "exact", lock)
            for step in (-1, 1):
                changed = dict(lock, archive_bytes=lock["archive_bytes"] + step)
                with self.subTest(step=step), self.assertRaisesRegex(SDK.QualificationError, "^SDK archive size mismatch$"):
                    SDK.extract_sdk(archive, root / ("output%d" % step), changed)


class StandardLibraryTest(unittest.TestCase):
    def test_internal_alias_damage_is_detected_separately_from_file_digest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "linux").mkdir()
            (root / "darwin").mkdir()
            (root / "linux/file.cr").write_text("linux\n")
            (root / "darwin/file.cr").write_text("darwin\n")
            (root / "selected").symlink_to("linux", target_is_directory=True)
            original = SDK.tree_identity(root)
            expected = {"stdlib_sha256": original["sha256"], "stdlib_file_count": len(original["files"]),
                        "stdlib_directory_aliases": original["directory_aliases"]}
            SDK.verify_stdlib(original, expected)
            (root / "selected").unlink()
            (root / "selected").symlink_to("darwin", target_is_directory=True)
            damaged = SDK.tree_identity(root)
            self.assertEqual(original["sha256"], damaged["sha256"])
            with self.assertRaises(SDK.QualificationError):
                SDK.verify_stdlib(damaged, expected)

    def test_stdlib_digest_must_match_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "first.cr").write_text("first\n")
            identity = SDK.tree_identity(root)
            digest = identity["sha256"]
            expected = {"stdlib_sha256": digest[:-1] + ("0" if digest[-1] != "0" else "1"), "stdlib_file_count": 1,
                        "stdlib_directory_aliases": {}}
            with self.assertRaisesRegex(SDK.QualificationError, "^Installed standard library differs from the pinned Alpha source archive$"):
                SDK.verify_stdlib(identity, expected)

    def test_file_count_must_match_exactly(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "first.cr").write_text("first\n")
            (root / "second.cr").write_text("second\n")
            identity = SDK.tree_identity(root)
            expected = {"stdlib_sha256": identity["sha256"], "stdlib_file_count": 2, "stdlib_directory_aliases": {}}
            SDK.verify_stdlib(identity, expected)
            for count in (1, 3):
                with self.subTest(count=count), self.assertRaisesRegex(SDK.QualificationError, "^Installed standard-library file count differs$"):
                    SDK.verify_stdlib(identity, dict(expected, stdlib_file_count=count))

    def test_external_alias_requires_review(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary) / "stdlib"
            root.mkdir()
            (root / "external").symlink_to(root.parent, target_is_directory=True)
            with self.assertRaises(SDK.QualificationError):
                SDK.tree_identity(root)


class FormulaReceiptTest(unittest.TestCase):
    def test_requires_exact_source_and_one_actual_source_build(self):
        expected = {"source_version": "1.22.3-incremental-4", "formula_revision": 1,
                    "installed_package_version": "1.22.3-incremental-4_1", "source_archive_sha256": "a" * 64}
        receipt = [{"versions": {"stable": expected["source_version"]}, "revision": 1,
                    "urls": {"stable": {"checksum": expected["source_archive_sha256"]}},
                    "installed": [{"version": expected["installed_package_version"], "poured_from_bottle": False}]}]
        SDK.verify_formula_receipt(receipt, expected)
        mutations = []
        changed = copy.deepcopy(receipt)
        changed[0]["versions"]["stable"] = "1.21.0-incremental-10"
        mutations.append(changed)
        changed = copy.deepcopy(receipt)
        changed[0]["revision"] = 0
        mutations.append(changed)
        changed = copy.deepcopy(receipt)
        changed[0]["installed"][0]["version"] = expected["source_version"]
        mutations.append(changed)
        changed = copy.deepcopy(receipt)
        changed[0]["urls"]["stable"]["checksum"] = "b" * 64
        mutations.append(changed)
        changed = copy.deepcopy(receipt)
        changed[0]["installed"][0]["poured_from_bottle"] = True
        mutations.append(changed)
        changed = copy.deepcopy(receipt)
        changed[0]["installed"] = []
        mutations.append(changed)
        changed = copy.deepcopy(receipt)
        changed[0]["installed"] *= 2
        mutations.append(changed)
        for changed in mutations:
            with self.subTest(changed=changed), self.assertRaises(SDK.QualificationError):
                SDK.verify_formula_receipt(changed, expected)


    def test_source_and_installed_versions_must_match_exactly(self):
        expected = {"source_version": "1.22.3-incremental-11", "formula_revision": 0,
                    "installed_package_version": "1.22.3-incremental-11", "source_archive_sha256": "a" * 64}
        def receipt(source, installed):
            return [{"versions": {"stable": source}, "revision": 0,
                     "urls": {"stable": {"checksum": "a" * 64}},
                     "installed": [{"version": installed, "poured_from_bottle": False}]}]
        SDK.verify_formula_receipt(receipt("1.22.3-incremental-11", "1.22.3-incremental-11"), expected)
        for other in ("1.22.3-incremental-10", "1.22.3-incremental-12"):
            with self.subTest(source=other), self.assertRaisesRegex(SDK.QualificationError, "^Alpha formula source version differs$"):
                SDK.verify_formula_receipt(receipt(other, "1.22.3-incremental-11"), expected)
            with self.subTest(installed=other), self.assertRaisesRegex(SDK.QualificationError, "^Exact pinned Alpha package installation is required$"):
                SDK.verify_formula_receipt(receipt("1.22.3-incremental-11", other), expected)

    def test_source_checksum_must_match_exactly(self):
        expected = {"source_version": "1.22.3-incremental-11", "formula_revision": 0,
                    "installed_package_version": "1.22.3-incremental-11", "source_archive_sha256": "a" * 64}
        receipt = [{"versions": {"stable": expected["source_version"]}, "revision": 0,
                    "urls": {"stable": {"checksum": "a" * 63 + "b"}},
                    "installed": [{"version": expected["installed_package_version"], "poured_from_bottle": False}]}]
        with self.assertRaisesRegex(SDK.QualificationError, "^Alpha formula source checksum differs$"):
            SDK.verify_formula_receipt(receipt, expected)

    def test_formula_digest_changes_with_one_character_outside_the_bottle_block(self):
        formula = "class AgentCrystal < Formula\n  version \"1.22.3-incremental-11\"\n\n  bottle do\n    rebuild 1\n  end\n\n  depends_on \"pkgconf\"\nend\n"
        with tempfile.TemporaryDirectory() as temporary:
            path = pathlib.Path(temporary) / "agent-crystal.rb"
            path.write_text(formula)
            accepted = SDK.formula_sha256(path)
            path.write_text(formula.replace("rebuild 1", "rebuild 2"))
            self.assertEqual(SDK.formula_sha256(path), accepted)
            path.write_text(formula.replace("incremental-11", "incremental-12"))
            self.assertNotEqual(SDK.formula_sha256(path), accepted)


class FormulaSourceTest(unittest.TestCase):
    FORMULA = "class AgentCrystal < Formula\n  version \"1.22.3-incremental-11\"\n\n  bottle do\n    rebuild 1\n  end\n\n  depends_on \"pkgconf\"\nend\n"

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.temporary.name)
        self.repository = root / "checkout"
        self.prefix = root / "keg"
        self.checkout_formula = self.repository / "Formula/agent-crystal.rb"
        self.installed_formula = self.prefix / ".brew/agent-crystal.rb"
        for path in (self.checkout_formula, self.installed_formula):
            path.parent.mkdir(parents=True)
            path.write_text(self.FORMULA)
        self.expected = {"formula_sha256": SDK.formula_sha256(self.checkout_formula)}

    def tearDown(self):
        self.temporary.cleanup()

    def test_checkout_formula_accepts_exact_source_and_bottle_only_change(self):
        SDK.verify_checkout_formula(self.repository, self.expected)
        self.checkout_formula.write_text(self.FORMULA.replace("rebuild 1", "rebuild 2"))
        SDK.verify_checkout_formula(self.repository, self.expected)

    def test_checkout_formula_refuses_one_character_change(self):
        self.checkout_formula.write_text(self.FORMULA.replace("incremental-11", "incremental-12"))
        with self.assertRaisesRegex(SDK.QualificationError, "^Alpha formula differs from its accepted source$"):
            SDK.verify_checkout_formula(self.repository, self.expected)
        SDK.verify_installed_formula(self.prefix, self.expected)

    def test_installed_formula_accepts_exact_source_and_bottle_only_change(self):
        SDK.verify_installed_formula(self.prefix, self.expected)
        self.installed_formula.write_text(self.FORMULA.replace("rebuild 1", "rebuild 2"))
        SDK.verify_installed_formula(self.prefix, self.expected)

    def test_installed_formula_refuses_one_character_change(self):
        self.installed_formula.write_text(self.FORMULA.replace("incremental-11", "incremental-12"))
        with self.assertRaisesRegex(SDK.QualificationError, "^Installed formula source differs$"):
            SDK.verify_installed_formula(self.prefix, self.expected)
        SDK.verify_checkout_formula(self.repository, self.expected)


class CompilerWrapperTest(unittest.TestCase):
    def test_accepts_actual_homebrew_environment_assignments_before_exec(self):
        prefix = pathlib.Path("/home/linuxbrew/.linuxbrew")
        install = prefix / "Cellar/agent-crystal/1.21.0-incremental-1"
        compiler = install / "libexec/agent-crystal-bin"
        stdlib = install / "share/agent-crystal/src"
        wrapper = '#!/bin/bash\nCRYSTAL_PATH="lib:' + str(stdlib) + '" LD_RUN_PATH="${LD_RUN_PATH:+${LD_RUN_PATH}:}' + str(prefix / "lib") + '" exec "' + str(compiler) + '"  "$@"\n'
        SDK.verify_wrapper(wrapper, compiler, stdlib, prefix, "Linux")
        for changed in (wrapper.replace(str(compiler), "/other/compiler"),
                        wrapper.replace("CRYSTAL_PATH=", "OTHER_PATH="),
                        wrapper.replace("LD_RUN_PATH=", "OTHER_LOADER="),
                        wrapper.replace('"$@"', "'$@'"),
                        wrapper.replace('"$@"', '$@'),
                        wrapper.replace('#!/bin/bash', '#!/bin/false'),
                        wrapper + "printf unexpected\\n\n"):
            with self.subTest(changed=changed), self.assertRaises(SDK.QualificationError):
                SDK.verify_wrapper(changed, compiler, stdlib, prefix, "Linux")

    def test_linux_keg_from_revision2_of_incremental8_requires_the_darwin_template(self):
        prefix = pathlib.Path("/home/linuxbrew/.linuxbrew")
        install = prefix / "Cellar/agent-crystal/1.22.3-incremental-8_2"
        compiler = install / "libexec/agent-crystal-bin"
        stdlib = install / "share/agent-crystal/src"
        runtime_identity = {"library_paths": [str(prefix / "lib")]}
        wrapper = '#!/bin/bash\nCRYSTAL_PATH="lib:' + str(stdlib) + '" exec "' + str(compiler) + '"  "$@"\n'
        with mock.patch.object(SDK, "verify_runtime_dependency_identity"):
            SDK.verify_wrapper(wrapper, compiler, stdlib, prefix, "Linux", runtime_identity)
            with_run_path = wrapper.replace('" exec', '" LD_RUN_PATH="${LD_RUN_PATH:+${LD_RUN_PATH}:}' + str(prefix / "lib") + '" exec')
            with self.assertRaises(SDK.QualificationError):
                SDK.verify_wrapper(with_run_path, compiler, stdlib, prefix, "Linux", runtime_identity)

    def test_accepts_static_darwin_wrapper_with_spaces(self):
        prefix = pathlib.Path("/ordinary prefix with spaces")
        compiler = prefix / "Cellar/agent-crystal/1.22.3-incremental-4/libexec/agent-crystal-bin"
        stdlib = compiler.parent.parent / "share/agent-crystal/src"
        wrapper = '#!/bin/bash\nCRYSTAL_PATH="lib:' + str(stdlib) + '" exec "' + str(compiler) + '" "$@"\n'
        SDK.verify_wrapper(wrapper, compiler, stdlib, prefix, "Darwin")
        whole_assignment = "#!/bin/bash\n'CRYSTAL_PATH=lib:" + str(stdlib) + "' exec \"" + str(compiler) + '\" "$@"\n'
        with self.assertRaises(SDK.QualificationError):
            SDK.verify_wrapper(whole_assignment, compiler, stdlib, prefix, "Darwin")


class OwnedGroupObservationTest(unittest.TestCase):
    class Clock:
        def __init__(self):
            self.now = 100.0

        def monotonic(self):
            return self.now

        def sleep(self, seconds):
            self.now += seconds

    def observe(self, observation_error, seconds=300, should_pass=False, return_delay=0):
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary)
            clock = self.Clock()
            def returned(timeout):
                clock.now += return_delay
                return 0
            process = SimpleNamespace(pid=765432, poll=lambda: 0, wait=returned)
            with mock.patch.object(SDK.subprocess, "Popen", return_value=process), \
                    mock.patch.object(SDK.os, "killpg", side_effect=observation_error) as signal_group, \
                    mock.patch.object(SDK.time, "monotonic", side_effect=clock.monotonic), \
                    mock.patch.object(SDK.time, "sleep", side_effect=clock.sleep), \
                    mock.patch.object(SDK.Runner, "group_diagnostics", return_value={"group": 765432, "scope": "mocked metadata"}):
                runner = SDK.Runner(output)
                if should_pass:
                    self.assertEqual(runner.run("modeled-command", ["metadata-only"], cwd=output, seconds=seconds), ("", ""))
                else:
                    with self.assertRaises(SDK.QualificationError):
                        runner.run("modeled-command", ["metadata-only"], cwd=output, seconds=seconds)
                self.assertTrue(all(call == mock.call(process.pid, 0) for call in signal_group.call_args_list))
                return runner, json.loads((output / "COMMANDS.json").read_text())[0], signal_group.call_count

    def test_absent_group_accepts_stable_output_after_direct_exit(self):
        runner, record, samples = self.observe(ProcessLookupError("modeled absent group"), should_pass=True)
        self.assertTrue(runner.writers_confirmed_retired)
        self.assertEqual(record["terminal_group_observation"]["status"], "absent")
        self.assertEqual(record["stdout_sha256"], hashlib.sha256(b"").hexdigest())
        self.assertEqual(samples, 1)

    def test_briefly_present_group_earns_hashes_after_observed_absence(self):
        runner, record, samples = self.observe([None, ProcessLookupError("modeled retirement")], should_pass=True)
        observation = record["terminal_group_observation"]
        self.assertEqual(samples, 2)
        self.assertEqual(observation["initial_sample"]["status"], "present")
        self.assertEqual(observation["terminal_sample"]["status"], "absent")
        self.assertGreater(observation["elapsed_seconds"], 0)
        self.assertTrue(runner.writers_confirmed_retired)
        self.assertIsNotNone(record["stdout_sha256"])

    def test_present_group_keeps_output_unqualified(self):
        runner, record, samples = self.observe(None)
        self.assertFalse(runner.writers_confirmed_retired)
        self.assertEqual(record["terminal_group_observation"]["status"], "present")
        self.assertIsNone(record["stdout_sha256"])
        self.assertIsNone(record["stderr_sha256"])
        self.assertTrue(2 <= samples <= 128)
        self.assertLessEqual(record["terminal_group_observation"]["elapsed_seconds"], 5.0 + 0.00001)

    def test_drain_uses_original_one_second_command_deadline(self):
        runner, record, samples = self.observe(None, seconds=1)
        observation = record["terminal_group_observation"]
        self.assertLessEqual(observation["elapsed_seconds"], 1.0 + 0.00001)
        self.assertEqual(observation["drain_deadline"], observation["original_command_deadline"])
        self.assertFalse(runner.writers_confirmed_retired)

    def test_observer_has_a_finite_sample_cap_with_static_mocked_clock(self):
        with tempfile.TemporaryDirectory() as temporary:
            runner = SDK.Runner(pathlib.Path(temporary))
            with mock.patch.object(SDK.os, "killpg"), mock.patch.object(SDK.time, "monotonic", return_value=0), \
                 mock.patch.object(SDK.time, "sleep"):
                result = runner.observe_group(765432, 10)
        self.assertEqual(len(result["samples"]), 128)
        self.assertEqual(result["status"], "present")

    def test_raw_output_limit_still_stops_a_live_group_drain(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary)
            stdout, stderr = output / "stdout", output / "stderr"
            stdout.write_bytes(b"x" * (4 * 1024 * 1024 + 1))
            stderr.write_bytes(b"")
            runner = SDK.Runner(output)
            with mock.patch.object(SDK.os, "killpg"), mock.patch.object(SDK.time, "monotonic", return_value=0), \
                 mock.patch.object(SDK.time, "sleep") as sleep:
                result = runner.observe_group(765432, 10, (stdout, stderr))
            self.assertTrue(result["raw_output_budget_exceeded"])
            self.assertEqual(len(result["samples"]), 1)
            self.assertEqual(result["status"], "present")
            sleep.assert_not_called()

    def test_already_expired_completed_command_refuses_even_with_absent_group(self):
        runner, record, samples = self.observe(ProcessLookupError("modeled absent"), seconds=1, return_delay=1.1)
        self.assertEqual(samples, 1)
        self.assertIn("time budget", record["refusal"])
        self.assertTrue(runner.writers_confirmed_retired)

    def test_unverifiable_group_keeps_output_unqualified(self):
        runner, record, samples = self.observe(PermissionError("modeled group observation refusal"))
        self.assertFalse(runner.writers_confirmed_retired)
        self.assertEqual(record["terminal_group_observation"]["status"], "unverifiable")
        self.assertIsNone(record["stdout_sha256"])
        self.assertIn("PermissionError", record["terminal_group_observation"]["error"])
        self.assertEqual(samples, 1)

    def test_diagnostics_retain_finite_identity_and_state_fields(self):
        fields = [b"S", b"10", b"765432", b"765432"] + [b"0"] * 15 + [b"12345"]
        raw = b"42 (process-name-sentinel) " + b" ".join(fields) + b"\n"
        entries = mock.MagicMock()
        entries.__enter__.return_value = iter([SimpleNamespace(name="42")])
        with tempfile.TemporaryDirectory() as temporary:
            runner = SDK.Runner(pathlib.Path(temporary))
            with mock.patch.object(SDK.platform, "system", return_value="Linux"), \
                 mock.patch.object(SDK.time, "monotonic", return_value=0), \
                 mock.patch.object(SDK.os, "scandir", return_value=entries), \
                 mock.patch.object(SDK.pathlib.Path, "open", return_value=io.BytesIO(raw)), \
                 mock.patch.object(SDK.pathlib.Path, "stat", return_value=SimpleNamespace(st_uid=501)):
                result = runner.group_diagnostics(765432, 0, {"status": "present"}, 1)
        self.assertEqual(result["member_rows"], [{"pid": 42, "ppid": 10, "pgid": 765432,
            "sid": 765432, "uid": 501, "state": "S", "start_ticks": 12345}])
        self.assertNotIn("process-name-sentinel", json.dumps(result))

    def test_original_timeout_and_unresolved_group_errors_both_survive(self):
        with tempfile.TemporaryDirectory() as temporary:
            output = pathlib.Path(temporary)
            clock = self.Clock()
            def running():
                clock.now += 2
                return None
            process = SimpleNamespace(pid=765432, poll=running, wait=lambda timeout: -9)
            with mock.patch.object(SDK.subprocess, "Popen", return_value=process), \
                 mock.patch.object(SDK.os, "killpg"), \
                 mock.patch.object(SDK.time, "monotonic", side_effect=clock.monotonic), \
                 mock.patch.object(SDK.time, "sleep", side_effect=clock.sleep), \
                 mock.patch.object(SDK.Runner, "group_diagnostics", return_value={"group": process.pid}):
                runner = SDK.Runner(output)
                with self.assertRaises(SDK.QualificationError):
                    runner.run("deadline", ["metadata-only"], cwd=output, seconds=1)
            record = runner.records[0]
            self.assertIn("Command exceeded its time budget", record["refusal"])
            self.assertIn("Original owned process group is present", record["refusal"])
            self.assertIsNone(record["stdout_sha256"])


class CleanupEvidenceTest(unittest.TestCase):
    def setup_failure(self, should_fail_cleanup, writers_retired=True):
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            private = root / "private"
            private.mkdir()
            output = root / "output"
            lock = {"scope": "Controlled source-only exception path", "sdk": {"commit": "a" * 40},
                    "alpha": {"full_versions": {"Linux": "metadata"}}}
            created_runner = SDK.Runner(output)
            created_runner.writers_confirmed_retired = writers_retired
            remove = SDK.shutil.rmtree
            cleanup = PermissionError("controlled cleanup failure") if should_fail_cleanup else remove
            with mock.patch.object(SDK, "Runner", return_value=created_runner), \
                    mock.patch.object(SDK.platform, "system", return_value="Linux"), \
                    mock.patch.object(SDK.shutil, "disk_usage", return_value=SimpleNamespace(free=14 * 1024**3)), \
                    mock.patch.object(SDK.tempfile, "mkdtemp", return_value=str(private)), \
                    mock.patch.object(SDK.shutil, "copyfile", side_effect=SDK.QualificationError("controlled setup stop")), \
                    mock.patch.object(SDK.shutil, "rmtree", side_effect=cleanup), \
                    mock.patch.object(SDK.subprocess, "Popen", side_effect=AssertionError("Process creation belongs to hosted execution")) as process:
                with contextlib.redirect_stdout(io.StringIO()):
                    exit_code = SDK.qualify(output, lock)
            self.assertEqual(exit_code, 1)
            self.assertEqual(process.call_count, 0)
            result = json.loads((output / "READINESS_RESULT.json").read_text())
            self.assertFalse(result["passed"])
            self.assertIn("controlled setup stop", result["error"])
            self.assertEqual(result["private_directory"], str(private))
            return result, private.exists()

    def test_unretired_writers_preserve_private_cache(self):
        result, remains = self.setup_failure(False, writers_retired=False)
        self.assertFalse(result["private_cache_removed"])
        self.assertTrue(result["private_cache_preserved"])
        self.assertFalse(result["writers_confirmed_retired"])
        self.assertTrue(remains)

    def test_setup_failure_retains_result_and_successful_cleanup(self):
        result, remains = self.setup_failure(False)
        self.assertTrue(result["private_cache_removed"])
        self.assertFalse(remains)

    def test_cleanup_failure_retains_both_errors_and_private_directory(self):
        result, remains = self.setup_failure(True)
        self.assertFalse(result["private_cache_removed"])
        self.assertIn("controlled cleanup failure", result["cleanup_error"])
        self.assertTrue(remains)


if __name__ == "__main__":
    unittest.main()
