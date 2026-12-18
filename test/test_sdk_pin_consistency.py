"""Every pinned file's sha256 is the one its pin sites name.

scripts/repin_formula.rb moves a pin from a file's committed sha256 to its current one,
so a pin that was already stale when committed is invisible to it. This test reads the
real files and fails on any such pin."""
import contextlib
import hashlib
import importlib.util
import json
import os
import sys
import tempfile
import textwrap
import types
from unittest import mock
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent


def sha256(relative_path):
    return hashlib.sha256((ROOT / relative_path).read_bytes()).hexdigest()


def formula_sha256():
    text = (ROOT / 'Formula/agent-crystal.rb').read_text()
    return hashlib.sha256(re.sub(r'(?ms)^  bottle do\n.*?^  end\n\n', '', text, count=1).encode()).hexdigest()


class PinConsistency(unittest.TestCase):
    def test_lock_names_the_formula_without_its_bottle_block(self):
        lock = json.loads((ROOT / 'test/sdk_source_lock.json').read_text())
        self.assertEqual(lock['alpha']['formula_sha256'], formula_sha256())

    def test_cpu_diagnostic_names_the_current_lock(self):
        source = (ROOT / 'test/sdk_cpu_diagnostic.py').read_text()
        self.assertEqual(re.search(r'^LOCK_SHA256 = "([0-9a-f]{64})"', source, re.M).group(1), sha256('test/sdk_source_lock.json'))

    def test_every_hash_formula_ci_gives_a_pinned_file_is_current(self):
        workflow = (ROOT / '.github/workflows/formula-ci.yml').read_text()
        named = set(re.findall(r'\b[0-9a-f]{64}\b', workflow))
        for relative_path in ('test/sdk_install_qualification.py', 'test/sdk_cpu_diagnostic.py',
                              'test/sdk_source_lock.json', 'test/sdk_owned_group_controls.py'):
            with self.subTest(file=relative_path):
                self.assertIn(sha256(relative_path), named)



def load_module(relative_path, name):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative_path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def neighbor(digest):
    """The same SHA-256 with its last hex digit changed: the closest refused value."""
    return digest[:-1] + ('1' if digest[-1] == '0' else '0')


def workflow_source_check(source_path, message):
    """The workflow's inline Python up to and including the source check that raises message."""
    workflow = (ROOT / '.github/workflows/formula-ci.yml').read_text()
    for block in re.findall(r"<<'PYTHON'\n(.*?)\n *PYTHON\n", workflow, re.S):
        if f'pathlib.Path("{source_path}")' in block and f'raise SystemExit("{message}")' in block:
            text = textwrap.dedent(block)
            return text[:text.index(f'raise SystemExit("{message}")')] + f'raise SystemExit("{message}")\n'
    raise AssertionError(f'formula-ci.yml has no inline check of {source_path}')


def workflow_argument(source_path, flag):
    """The value formula-ci.yml passes for flag in the one inline step that runs source_path."""
    workflow = (ROOT / '.github/workflows/formula-ci.yml').read_text()
    blocks = [match.group(2) for match in re.finditer(r"<<'(PY|PYTHON)'\n(.*?)\n *\1\n", workflow, re.S)
              if f'pathlib.Path("{source_path}")' in match.group(2)]
    if len(blocks) != 1:
        raise AssertionError(f'formula-ci.yml must run {source_path} in exactly one inline step, found {len(blocks)}')
    values = re.findall(rf'"{re.escape(flag)}", "([0-9a-f]{{64}})"', blocks[0])
    if len(values) != 1:
        raise AssertionError(f'The {source_path} step must pass {flag} exactly once, found {len(values)}')
    return values[0]


class PinRefusal(unittest.TestCase):
    """Each changed digest pin accepts its file and refuses the neighboring digest with its exact error."""

    def run_workflow_check(self, code):
        previous = os.getcwd()
        os.chdir(ROOT)
        try:
            exec(compile(code, 'formula-ci.yml', 'exec'), {})
        finally:
            os.chdir(previous)

    def test_workflow_cpu_diagnostic_source_check(self):
        message = 'CPU diagnostic source SHA-256 mismatch'
        code = workflow_source_check('test/sdk_cpu_diagnostic.py', message)
        expected = re.search(r'expected = "([0-9a-f]{64})"', code).group(1)
        self.assertEqual(expected, sha256('test/sdk_cpu_diagnostic.py'))
        self.run_workflow_check(code)
        with self.assertRaises(SystemExit) as refused:
            self.run_workflow_check(code.replace(expected, neighbor(expected)))
        self.assertEqual(str(refused.exception), message)

    def test_native_projection_source_lock_check(self):
        pinned = workflow_argument('test/linux_native_projection.py', '--source-lock-sha256')
        projection = load_module('test/linux_native_projection.py', 'native_projection_pin_refusal')
        lock = ROOT / 'test/sdk_source_lock.json'
        projection.pin(lock, pinned)
        with self.assertRaises(RuntimeError) as refused:
            projection.pin(lock, neighbor(pinned))
        self.assertEqual(str(refused.exception), 'Source/provider SHA-256 mismatch: ' + str(lock))

    def test_cpu_diagnostic_source_lock_check(self):
        diagnostic = load_module('test/sdk_cpu_diagnostic.py', 'cpu_diagnostic_pin_refusal')

        class DriverReached(Exception):
            pass

        with tempfile.TemporaryDirectory() as temporary:
            repository = Path(temporary) / 'checkout'
            (repository / 'test').mkdir(parents=True)
            (repository / 'test/sdk_source_lock.json').write_bytes((ROOT / 'test/sdk_source_lock.json').read_bytes())
            arguments = types.SimpleNamespace(repository=repository, output=Path(temporary) / 'output',
                source_sha256=diagnostic.digest(diagnostic.__file__),
                python_sha256=diagnostic.digest(Path(sys.executable).resolve()))

            def qualify(lock_sha256):
                with mock.patch.dict(diagnostic.os.environ, {'GITHUB_ACTIONS': 'true'}), \
                     mock.patch.object(diagnostic.platform, 'system', return_value='Linux'), \
                     mock.patch.object(diagnostic, 'LOCK_SHA256', lock_sha256), \
                     mock.patch.object(diagnostic, 'load_driver', side_effect=DriverReached):
                    diagnostic.qualify(arguments)

            with self.assertRaises(DriverReached):
                qualify(diagnostic.LOCK_SHA256)
            with self.assertRaises(RuntimeError) as refused:
                qualify(neighbor(diagnostic.LOCK_SHA256))
            self.assertEqual(str(refused.exception), 'Reviewed source lock SHA-256 mismatch')

    def test_native_projection_driver_check(self):
        pinned = workflow_argument('test/linux_native_projection.py', '--driver-sha256')
        projection = load_module('test/linux_native_projection.py', 'native_projection_driver_refusal')
        driver = ROOT / 'test/sdk_install_qualification.py'
        projection.pin(driver, pinned)
        with self.assertRaises(RuntimeError) as refused:
            projection.pin(driver, neighbor(pinned))
        self.assertEqual(str(refused.exception), 'Source/provider SHA-256 mismatch: ' + str(driver))

    def test_hosted_control_driver_check(self):
        pinned = workflow_argument('test/sdk_owned_group_controls.py', '--driver-sha256')
        controls = load_module('test/sdk_owned_group_controls.py', 'hosted_control_driver_refusal')

        class DriverAccepted(Exception):
            pass

        with tempfile.TemporaryDirectory() as temporary:
            def execute(driver_sha256):
                arguments = types.SimpleNamespace(driver=ROOT / 'test/sdk_install_qualification.py', driver_sha256=driver_sha256,
                    source_sha256=sha256('test/sdk_owned_group_controls.py'),
                    python_sha256=hashlib.sha256(Path(sys.executable).resolve().read_bytes()).hexdigest(),
                    python_version=controls.platform.python_version(), output=Path(temporary) / 'output')
                with mock.patch.dict(controls.os.environ, {'GITHUB_ACTIONS': 'true', 'RUNNER_ENVIRONMENT': 'github-hosted'}), \
                     mock.patch.object(controls, 'runner_source_sha256', side_effect=DriverAccepted):
                    controls.execute(arguments)

            with self.assertRaises(DriverAccepted):
                execute(pinned)
            with self.assertRaises(controls.ControlError) as refused:
                execute(neighbor(pinned))
            self.assertEqual(str(refused.exception), 'Exact hosted control and reviewed driver source required')

    def test_cpu_diagnostic_driver_check(self):
        diagnostic = load_module('test/sdk_cpu_diagnostic.py', 'cpu_diagnostic_driver_refusal')
        driver = ROOT / 'test/sdk_install_qualification.py'
        self.assertTrue(hasattr(diagnostic.load_driver(driver), 'verify_formula_receipt'))
        with mock.patch.object(diagnostic, 'DRIVER_SHA256', neighbor(diagnostic.DRIVER_SHA256)):
            with self.assertRaises(RuntimeError) as refused:
                diagnostic.load_driver(driver)
        self.assertEqual(str(refused.exception), 'Reviewed original-group runner SHA-256 required')

if __name__ == '__main__':
    unittest.main()
