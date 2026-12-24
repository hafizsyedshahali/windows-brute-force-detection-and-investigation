import csv
import json
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
REPORTS = BASE / "reports"


class TestInvestigation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads(
            (REPORTS / "evidence-summary.json").read_text()
        )
        cls.events = json.loads(
            (REPORTS / "normalized-events.json").read_text()
        )
        cls.incident = json.loads(
            (REPORTS / "incident-SOC-P02-001.json").read_text()
        )

    def test_total_events(self):
        self.assertEqual(len(self.events), 22)

    def test_failed_logins(self):
        self.assertEqual(self.summary["failed_logins"], 21)

    def test_successful_logins(self):
        self.assertEqual(self.summary["successful_logins"], 1)

    def test_no_duplicates(self):
        self.assertEqual(self.summary["duplicates"], 0)

    def test_no_parsing_errors(self):
        self.assertEqual(self.summary["errors"], [])

    def test_unique_record_ids(self):
        keys = {
            (e["agent_id"], e["channel"], e["record_id"])
            for e in self.events
        }
        self.assertEqual(len(keys), 22)

    def test_custom_alert_count(self):
        self.assertEqual(self.summary["custom_alerts"], 1)

    def test_custom_rule(self):
        self.assertEqual(self.incident["rule_id"], "100100")

    def test_alert_severity(self):
        self.assertEqual(self.incident["wazuh_severity"], 10)

    def test_mitre_mapping(self):
        self.assertIn("T1110.001", self.incident["mitre"]["id"])

    def test_correlated_failures(self):
        self.assertEqual(self.incident["correlated_failures"], 5)

    def test_correlation_timeframe(self):
        self.assertLessEqual(
            self.incident["duration_seconds"], 60
        )

    def test_expected_record_ids(self):
        self.assertEqual(
            set(self.incident["record_ids"]),
            {"102970", "103056", "103060", "103061", "103062"}
        )

    def test_validation_checks(self):
        self.assertEqual(len(self.incident["validation"]), 6)
        self.assertTrue(all(self.incident["validation"].values()))

    def test_negative_scenarios(self):
        for scenario, expected in [
            ("negative-test-recovery.json", 3),
            ("timeframe-isolation-test.json", 5),
            ("username-isolation-test.json", 5),
        ]:
            with self.subTest(scenario=scenario):
                events = [
                    e for e in self.events
                    if e["scenario"] == scenario
                ]
                self.assertEqual(len(events), expected)
                self.assertFalse(any(
                    e["rule_id"] == "100100" for e in events
                ))

    def test_username_isolation(self):
        events = [
            e for e in self.events
            if e["scenario"] == "username-isolation-test.json"
        ]
        self.assertEqual(
            sum(e["username"] == "SOC-Lab-Test" for e in events),
            3
        )
        self.assertEqual(
            sum(e["username"] == "SOC-Lab-Test02" for e in events),
            2
        )

    def test_csv_timeline(self):
        with (REPORTS / "incident-timeline.csv").open() as f:
            rows = list(csv.DictReader(f))
        self.assertEqual(len(rows), 5)
        self.assertEqual(rows[-1]["rule_id"], "100100")

    def test_markdown_report(self):
        report = (REPORTS / "incident-report.md").read_text()
        self.assertIn("SOC-P02-001", report)
        self.assertIn("T1110.001", report)
        self.assertIn("PASS", report)
        self.assertIn("## 9. Limitations", report)


if __name__ == "__main__":
    unittest.main()
