"""Every pinned file's sha256 is the one its pin sites name.

scripts/repin_formula.rb moves a pin from a file's committed sha256 to its current one,
so a pin that was already stale when committed is invisible to it. This test reads the
real files and fails on any such pin."""
import hashlib
import json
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


if __name__ == '__main__':
    unittest.main()
