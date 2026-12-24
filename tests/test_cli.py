"""End-to-end CLI behaviour: exit codes, outputs and determinism (synthetic input)."""

import contextlib
import csv
import io
import json
import unittest

from bruteforce_investigator import cli

from .fixtures.synthetic import burst, config
from .test_events import TempDirCase


class Cli(TempDirCase):
    def run_cli(self, alerts, conf=None, out="out", extra=()):
        evidence = self.dir / "evidence"
        evidence.mkdir(exist_ok=True)
        if alerts is not None:
            text = alerts if isinstance(alerts, str) else "\n".join(map(json.dumps, alerts))
            (evidence / "alerts.json").write_text(text, encoding="utf-8")
        conf_path = self.dir / "config.json"
        conf = conf if conf is not None else config(5, 1)
        conf_path.write_text(conf if isinstance(conf, str) else json.dumps(conf), encoding="utf-8")
        argv = ["--evidence-dir", str(evidence), "--config", str(conf_path)]
        argv += ["--output-dir", str(self.dir / out), *extra]
        self.err = io.StringIO()
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(self.err):
            return cli.main(argv)

    def read(self, name, out="out"):
        return (self.dir / out / name).read_text(encoding="utf-8")

    def test_success_writes_all_reports(self):
        self.assertEqual(self.run_cli(burst()), cli.EXIT_OK)
        self.assertEqual(
            {p.name for p in (self.dir / "out").iterdir()},
            {"evidence-summary.json", "normalized-events.json", "incident-timeline.csv",
             "evidence-report.md", "incident-SYN-001.json"},
        )  # fmt: skip
        self.assertIn("SYN-001: PASS", self.read("evidence-report.md"))
        rows = list(csv.DictReader(io.StringIO(self.read("incident-timeline.csv"))))
        self.assertEqual([r["severity"] for r in rows], ["5", "5", "5", "5", "10"])

    def test_multiple_custom_alerts_become_separate_incidents(self):
        alerts = [*burst(11, 100), *burst(1, 0)]
        self.assertEqual(self.run_cli(alerts, config(10, 2)), cli.EXIT_OK)
        self.assertEqual(json.loads(self.read("incident-SYN-001.json"))["record_ids"][0], "1")
        self.assertEqual(json.loads(self.read("incident-SYN-002.json"))["record_ids"][0], "11")

    def test_failed_checks_exit_1(self):
        broken = burst()
        broken[-1]["previous_output"] = ""
        cases = {
            "unexpected count": (burst(), config(4, 1)),
            "unexpected alerts": (burst(), config(5, 0)),
            "bad line": (json.dumps(burst()[0]) + "\n{", config(1, 0)),
            "empty": ("", config(0, 0)),
            "incident check": (broken, config(5, 1)),
        }
        for name, (alerts, conf) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.run_cli(alerts, conf), cli.EXIT_FAILED)
                self.assertNotEqual(self.err.getvalue(), "")

    def test_bad_configuration_exits_2(self):
        traversal = config(5, 1) | {"incident_prefix": "../x"}
        for conf in ("{", {}, config("5", 1), traversal, config(5, 1) | {"windows_utc_offset": "5"}):
            with self.subTest(conf):
                self.assertEqual(self.run_cli(burst(), conf), cli.EXIT_USAGE)

    def test_missing_arguments_exit_2(self):
        with self.assertRaises(SystemExit) as caught, contextlib.redirect_stderr(io.StringIO()):
            cli.main([])
        self.assertEqual(caught.exception.code, cli.EXIT_USAGE)

    def test_output_inside_evidence_is_refused(self):
        self.assertEqual(self.run_cli(burst(), out="evidence/out"), cli.EXIT_USAGE)
        self.assertFalse((self.dir / "evidence/out").exists())

    def test_missing_evidence_exits_3_and_writes_nothing(self):
        self.assertEqual(self.run_cli(None), cli.EXIT_INPUT)
        self.assertFalse((self.dir / "out").exists())

    def test_output_is_deterministic_and_input_is_untouched(self):
        self.run_cli(burst(), out="one")
        before = (self.dir / "evidence/alerts.json").read_bytes()
        self.run_cli(burst(), out="two")
        self.assertEqual((self.dir / "evidence/alerts.json").read_bytes(), before)
        for path in (self.dir / "one").iterdir():
            self.assertEqual(path.read_bytes(), (self.dir / "two" / path.name).read_bytes())

    def test_generated_at_is_opt_in(self):
        self.run_cli(burst(), extra=["--generated-at", "2030-01-01"])
        self.assertIn("Generated at: 2030-01-01", self.read("evidence-report.md"))

    def test_untrusted_values_cannot_break_the_report_table(self):
        self.run_cli(burst(user="x|<img src=y>\n# z"))
        report = self.read("evidence-report.md")
        self.assertNotIn("|<img", report)
        self.assertNotIn("\n# z", report)


if __name__ == "__main__":
    unittest.main()
