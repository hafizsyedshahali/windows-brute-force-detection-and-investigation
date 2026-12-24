"""Run the unmodified laboratory scripts and their 18 tests in a temporary copy."""

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "evidence/original-reports"


class OriginalPipeline(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lab = Path(tmp.name)
        shutil.copytree(ROOT / "scripts/original", self.lab / "scripts")
        shutil.copytree(ROOT / "tests/original", self.lab / "tests")
        shutil.copytree(ROOT / "evidence/sanitized/wazuh", self.lab / "evidence")
        shutil.copytree(REPORTS, self.lab / "reports")

    def run_python(self, *args):
        return subprocess.run(
            [sys.executable, *args], cwd=self.lab, capture_output=True, text=True, check=False
        )

    def assert_18_pass(self):
        result = self.run_python("tests/test_investigation.py")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stderr, r"Ran 18 tests")

    def test_original_tests_pass_on_published_and_regenerated_reports(self):
        self.assert_18_pass()
        for name in ("investigate.py", "reconstruct_incident.py", "generate_report.py"):
            result = self.run_python(f"scripts/{name}")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_18_pass()
        for name in ("evidence-summary.json", "normalized-events.json",
                     "incident-SOC-P02-001.json", "incident-timeline.csv", "incident-report.md"):  # fmt: skip
            with self.subTest(name):
                texts = [(d / name).read_text("utf-8") for d in (REPORTS, self.lab / "reports")]
                texts = [re.sub(r"\*\*Generated UTC:\*\* .*", "", t) for t in texts]
                self.assertEqual(*texts)

    def test_first_version_still_shows_the_documented_keyerror(self):
        result = self.run_python("scripts/reconstruct_incident.v1.py")
        self.assertEqual(result.returncode, 1)
        self.assertIn("KeyError: 'system'", result.stderr)


if __name__ == "__main__":
    unittest.main()
