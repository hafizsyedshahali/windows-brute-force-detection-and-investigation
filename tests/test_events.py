"""Parsing and normalization, on synthetic input."""

import json
import tempfile
import unittest
from datetime import timedelta
from pathlib import Path

from bruteforce_investigator.events import (
    EvidenceError,
    load_alerts,
    load_native_records,
    normalize_alert,
    parse_timestamp,
    reconcile_native,
    sort_events,
    unwrap_windows_event,
)

from .fixtures.synthetic import alert, win


class TempDirCase(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)

    def load(self, text, seen=None):
        path = self.dir / "a.json"
        path.write_text(text, encoding="utf-8")
        return load_alerts(path, "synthetic", set() if seen is None else seen)


class LoadAlerts(TempDirCase):
    def test_valid_jsonl_with_blank_lines(self):
        result = self.load(json.dumps(alert(1)) + "\n\n" + json.dumps(alert(2)) + "\n")
        self.assertEqual([e.record_id for e in result.events], ["1", "2"])
        self.assertEqual(result.issues, [])

    def test_invalid_json_is_reported_with_line_and_does_not_stop_loading(self):
        result = self.load("{broken\n" + json.dumps(alert(2)))
        self.assertEqual(len(result.events), 1)
        self.assertEqual((result.issues[0].kind, result.issues[0].line), ("invalid_json", 1))

    def test_json_that_is_not_an_object(self):
        for text in ("[]", "null", "3", '"x"'):
            with self.subTest(text):
                self.assertEqual(self.load(text).issues[0].kind, "invalid_record")

    def test_empty_file(self):
        self.assertEqual(self.load("\n \n").issues[0].kind, "empty_file")

    def test_missing_file(self):
        with self.assertRaises(EvidenceError):
            load_alerts(self.dir / "absent.json", "x", set())

    def test_undecodable_file(self):
        path = self.dir / "bad.json"
        path.write_bytes(b"\xff\xfe\x00")
        with self.assertRaises(EvidenceError):
            load_alerts(path, "x", set())

    def test_unicode_line_separator_inside_a_string_does_not_split_the_record(self):
        record = alert(1, user="a\u2028b")
        self.assertEqual(len(self.load(json.dumps(record, ensure_ascii=False)).events), 1)

    def test_duplicate_is_counted_once_as_event(self):
        line = json.dumps(alert(1))
        result = self.load(f"{line}\n{line}")
        self.assertEqual((len(result.events), result.duplicates, result.records), (1, 1, 2))
        self.assertEqual(result.issues[0].kind, "duplicate_record")

    def test_duplicate_across_files(self):
        seen = set()
        self.load(json.dumps(alert(1)), seen)
        self.assertEqual(self.load(json.dumps(alert(1)), seen).duplicates, 1)

    def test_same_record_id_from_two_agents_is_not_a_duplicate(self):
        result = self.load(json.dumps(alert(1, agent="1")) + "\n" + json.dumps(alert(1, agent="2")))
        self.assertEqual((len(result.events), result.duplicates), (2, 0))


class Normalize(unittest.TestCase):
    def test_required_fields(self):
        paths = [
            ("timestamp",), ("agent", "id"), ("agent", "name"), ("rule", "id"), ("rule", "level"),
            ("data", "win", "system", "eventRecordID"), ("data", "win", "system", "eventID"),
            ("data", "win", "system", "channel"), ("data", "win", "system", "systemTime"),
            ("data", "win", "eventdata", "targetUserName"),
        ]  # fmt: skip
        for path in paths:
            with self.subTest(".".join(path)):
                record = alert(1)
                parent = record
                for part in path[:-1]:
                    parent = parent[part]
                del parent[path[-1]]
                with self.assertRaisesRegex(ValueError, path[-1]):
                    normalize_alert(record, "s")

    def test_non_integer_level(self):
        record = alert(1)
        record["rule"]["level"] = "high"
        with self.assertRaisesRegex(ValueError, "level"):
            normalize_alert(record, "s")

    def test_optional_fields_may_be_absent(self):
        record = alert(1)
        del record["data"]["win"]["eventdata"]["ipAddress"]
        self.assertIsNone(normalize_alert(record, "s").source_ip)

    def test_all_three_event_shapes(self):
        event = win(1)
        for shape in (event, {"win": event}, {"data": {"win": event}}):
            self.assertIs(unwrap_windows_event(shape), event)

    def test_unrecognized_shape(self):
        for shape in ({}, None, [], {"win": None}, {"win": {"system": {}}}):
            with self.subTest(shape), self.assertRaises(ValueError):
                unwrap_windows_event(shape)


class Timestamps(unittest.TestCase):
    def test_observed_formats(self):
        a = parse_timestamp("2026-12-24T14:39:53.852+0500")
        b = parse_timestamp("2026-12-24T09:39:52.8296775Z")
        self.assertEqual((a - b), timedelta(microseconds=1022323))

    def test_invalid_or_naive(self):
        for value in ("yesterday", "2030-13-01T00:00:00Z", "2030-01-01T00:00:00", None, 5):
            with self.subTest(value), self.assertRaises(ValueError):
                parse_timestamp(value)

    def test_mixed_offsets_sort_by_instant_not_by_text(self):
        early, late = alert(1), alert(2)
        early["data"]["win"]["system"]["systemTime"] = "2030-01-01T14:00:00+05:00"
        late["data"]["win"]["system"]["systemTime"] = "2030-01-01T10:00:00+00:00"
        events = [normalize_alert(a, "s") for a in (late, early)]
        self.assertEqual([e.record_id for e in sort_events(events)], ["1", "2"])


class NativeCsv(TempDirCase):
    MESSAGE = (
        "Logon Type:\t2\nAccount For Which Logon Failed:\n Account Name:\tsynthetic-user\n"
        " Account Domain:\tSYNTH\nSource Network Address:\t127.0.0.1\n"
    )

    def write(self, record="1", time="1/1/2030 5:00:00 PM", message=MESSAGE):
        path = self.dir / "n.csv"
        path.write_text(
            f'"TimeCreated","Id","RecordId","Message"\n"{time}","4625","{record}","{message}"\n',
            encoding="utf-8",
        )
        return load_native_records(path)

    def reconcile(self, native, hours=5):
        events = [normalize_alert(alert(1), "s")]
        return [i.message for i in reconcile_native(events, native, "s", timedelta(hours=hours))]

    def test_match(self):
        self.assertEqual(self.reconcile(self.write()), [])

    def test_differences_are_named(self):
        self.assertEqual(len(self.reconcile(self.write(record="2"))), 2)
        self.assertIn("time", self.reconcile(self.write(), hours=0)[0])
        changed = self.write(message=self.MESSAGE.replace("synthetic-user", "someone"))
        self.assertIn("username", self.reconcile(changed)[0])

    def test_unexpected_row(self):
        with self.assertRaises(EvidenceError):
            self.write(time="not a time")


if __name__ == "__main__":
    unittest.main()
