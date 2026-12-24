"""Incident reconstruction and the offline threshold model, on synthetic input."""

import unittest

from bruteforce_investigator.correlation import RulePolicy, peak_failures, reconstruct
from bruteforce_investigator.events import normalize_alert

from .fixtures.synthetic import alert, burst, win

POLICY = RulePolicy()


def rebuild(alerts, extra=()):
    events = [normalize_alert(a, "s") for a in [*alerts, *extra]]
    return reconstruct(alerts[-1], events[len(alerts) - 1], events, "SYN-001", POLICY)


def failed(incident):
    return {name for name, ok in incident.checks.items() if not ok}


class Reconstruct(unittest.TestCase):
    def test_wrapped_and_unwrapped_previous_events_give_the_same_incident(self):
        for wrapped in (True, False):
            with self.subTest(wrapped=wrapped):
                incident = rebuild(burst(wrapped=wrapped))
                self.assertTrue(incident.passed)
                self.assertEqual([m["record_id"] for m in incident.correlated], list("12345"))
                self.assertEqual(incident.source_duration, 8.0)

    def test_missing_previous_output_fails_without_crashing(self):
        for value in (None, "", 7):
            with self.subTest(value):
                alerts = burst()
                alerts[-1]["previous_output"] = value
                incident = rebuild(alerts)
                self.assertFalse(incident.passed)
                self.assertEqual(incident.issues[0].kind, "missing_previous_output")

    def test_malformed_previous_output(self):
        for junk in ("{oops", "{}", '{"win": {"system": {}, "eventdata": {}}}'):
            with self.subTest(junk):
                alerts = burst()
                alerts[-1]["previous_output"] += "\n" + junk
                incident = rebuild(alerts)
                self.assertEqual(incident.issues[0].kind, "invalid_previous_output")
                self.assertFalse(incident.passed)

    def _with_previous(self, *changed):
        alerts = burst()
        kept = [{"win": win(i, (i - 1) * 2)} for i in range(1, 5 - len(changed))]
        previous = [*kept, *({"win": c} for c in changed)]
        final = alert(5, 8, "100100", 10, previous=previous)
        return rebuild([*alerts[:4], final])

    def test_wrong_account(self):
        self.assertEqual(failed(self._with_previous(win(4, 6, user="other"))), {"same_account_and_domain"})

    def test_wrong_domain(self):
        self.assertEqual(failed(self._with_previous(win(4, 6, domain="OTHER"))), {"same_account_and_domain"})

    def test_success_among_failures(self):
        self.assertEqual(
            failed(self._with_previous(win(4, 6, event_id="4624"))), {"all_failed_authentications"}
        )

    def test_event_outside_timeframe(self):
        self.assertEqual(failed(self._with_previous(win(4, -60))), {"within_timeframe"})

    def test_too_few_events(self):
        alerts = burst()
        alerts[-1] = alert(5, 8, "100100", 10, previous=[{"win": win(4, 6)}])
        self.assertEqual(failed(rebuild(alerts)), {"expected_event_count"})

    def test_repeated_record(self):
        self.assertEqual(failed(self._with_previous(win(3, 4))), {"unique_record_ids"})

    def test_correlated_event_without_its_own_alert(self):
        alerts = burst()
        self.assertEqual(failed(rebuild(alerts[1:])), {"all_records_reconciled"})

    def test_same_record_id_on_another_agent_is_ignored(self):
        incident = rebuild(burst(), extra=[alert(1, agent="901")])
        self.assertTrue(incident.passed)
        self.assertEqual(len(incident.timeline), 5)


class PeakFailures(unittest.TestCase):
    def peak(self, *alerts):
        return peak_failures([normalize_alert(a, "s") for a in alerts], POLICY)

    def test_window_boundary(self):
        self.assertEqual(self.peak(alert(1, 0), alert(2, 60)), 2)
        self.assertEqual(self.peak(alert(1, 0), alert(2, 60.001)), 1)

    def test_groups_are_separate(self):
        base = alert(1)
        self.assertEqual(self.peak(base, alert(2, user="other")), 1)
        self.assertEqual(self.peak(base, alert(2, domain="OTHER")), 1)
        self.assertEqual(self.peak(base, alert(2, agent="901")), 1)

    def test_success_is_not_counted_and_does_not_clear_the_model(self):
        self.assertEqual(self.peak(alert(1), alert(2, 1, event_id="4624"), alert(3, 2)), 2)

    def test_no_events(self):
        self.assertEqual(self.peak(), 0)


if __name__ == "__main__":
    unittest.main()
