"""Regression tests against the published, sanitized laboratory evidence."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from bruteforce_investigator import cli

ROOT = Path(__file__).resolve().parent.parent


class PublishedEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.out = Path(tmp.name) / "reports"
        with contextlib.redirect_stdout(io.StringIO()):
            cls.code = cli.main(
                ["--evidence-dir", str(ROOT / "evidence/sanitized"), "--output-dir", str(cls.out),
                 "--config", str(ROOT / "config/scenarios.json")]
            )  # fmt: skip
        cls.summary = json.loads((cls.out / "evidence-summary.json").read_text(encoding="utf-8"))
        cls.incident = json.loads((cls.out / "incident-SOC-P02-001.json").read_text(encoding="utf-8"))

    def test_dataset(self):
        self.assertEqual(self.code, cli.EXIT_OK)
        expected = {
            "unique_events": 22, "failed_logins": 21, "successful_logins": 1, "custom_alerts": 1,
            "duplicates": 0, "native_windows_records": 22, "issues": [],
            "rules": {"100100": 1, "60118": 1, "60122": 20},
        }  # fmt: skip
        self.assertEqual({k: self.summary[k] for k in expected}, expected)

    def test_incident(self):
        i = self.incident
        self.assertEqual(i["record_ids"], ["102970", "103056", "103060", "103061", "103062"])
        self.assertEqual(i["source_event_duration_seconds"], 13.895)
        self.assertEqual(i["manager_alert_duration_seconds"], 13.892)
        self.assertEqual([e["rule_id"] for e in i["timeline"]], ["60122"] * 4 + ["100100"])
        self.assertEqual({e["status"] for e in i["timeline"]}, {"0xc000006d"})
        self.assertEqual({e["substatus"] for e in i["timeline"]}, {"0xc000006a"})
        self.assertEqual(i["mitre"]["id"], ["T1110.001"])
        self.assertEqual(len(i["validation"]), 6)
        self.assertTrue(all(i["validation"].values()))

    def test_scenarios(self):
        self.assertEqual(
            [(s["peak_failures_in_window"], s["custom_alerts"]) for s in self.summary["scenarios"]],
            [(4, 0), (5, 1), (2, 0), (3, 0), (3, 0)],
        )

    def test_unverified_scenario_is_flagged_in_the_report(self):
        self.assertIn("probably not loaded", (self.out / "evidence-report.md").read_text("utf-8"))

    def test_committed_reports_are_current(self):
        for path in self.out.iterdir():
            with self.subTest(path.name):
                self.assertEqual(path.read_bytes(), (ROOT / "reports" / path.name).read_bytes())

    def test_baseline_aggregate(self):
        base = json.loads((ROOT / "evidence/derived/authentication-baseline-summary.json").read_text("utf-8"))
        self.assertEqual(base["records"], 531)
        self.assertEqual(base["by_event_id"], {"4624": 270, "4625": 0, "4672": 261})
        self.assertEqual(base["successful_logons_by_logon_type"]["5"], 254)


class DetectionRules(unittest.TestCase):
    """Checks rule text only. Wazuh is not executed."""

    def test_recommended_rule_fixes_only_the_correlation_source(self):
        rules = ROOT / "detections/wazuh"
        original = (rules / "historical/DO-NOT-DEPLOY-100100-original.xml").read_text("utf-8")
        recommended = (rules / "100100-windows-password-guessing.xml").read_text("utf-8")
        body = recommended.split("-->\n", 1)[1]
        bad = "<if_matched_sid>60122</if_matched_sid>"
        good = "<if_matched_group>authentication_failed</if_matched_group>"
        self.assertNotIn(bad, body)
        self.assertEqual(original.replace(bad, good), body)


if __name__ == "__main__":
    unittest.main()
