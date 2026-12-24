"""Rebuild incidents from correlated alerts and model the rule threshold offline."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .events import AuthEvent, Issue, format_utc, parse_timestamp, sort_events, unwrap_windows_event


@dataclass(frozen=True)
class RulePolicy:
    """The parts of the custom rule needed to check an incident."""

    rule_id: str = "100100"
    event_id: str = "4625"
    frequency: int = 5
    timeframe_seconds: int = 60


@dataclass
class Incident:
    incident_id: str
    trigger: AuthEvent
    correlated: list[dict[str, Any]]
    timeline: list[AuthEvent]
    checks: dict[str, bool]
    source_duration: float
    issues: list[Issue] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return all(self.checks.values()) and not self.issues

    @property
    def alert_duration(self) -> float | None:
        if not self.timeline:
            return None
        times = [e.alert_time for e in self.timeline]
        return round((max(times) - min(times)).total_seconds(), 3)

    def as_dict(self) -> dict[str, Any]:
        t = self.trigger
        return {
            "incident_id": self.incident_id,
            "classification": "Potential Password Guessing",
            "endpoint": t.endpoint,
            "agent_id": t.agent_id,
            "username": t.username,
            "domain": t.domain,
            "source_ip": t.source_ip,
            "logon_type": t.logon_type,
            "rule_id": t.rule_id,
            "wazuh_severity": t.severity,
            "mitre": t.mitre,
            "correlated_failures": len(self.correlated),
            "record_ids": [r["record_id"] for r in self.correlated],
            "source_event_duration_seconds": self.source_duration,
            "manager_alert_duration_seconds": self.alert_duration,
            "validation": self.checks,
            "result": "PASS" if self.passed else "FAIL",
            "issues": [i.as_dict() for i in self.issues],
            "timeline": [e.as_dict() for e in self.timeline],
        }


def _summary(payload: Any) -> dict[str, Any]:
    win = unwrap_windows_event(payload)
    system, data = win["system"], win["eventdata"]
    try:
        return {
            "record_id": str(system["eventRecordID"]),
            "event_id": str(system["eventID"]),
            "channel": system["channel"],
            "time": parse_timestamp(system["systemTime"]),
            "username": data["targetUserName"],
            "domain": data.get("targetDomainName"),
        }
    except KeyError as exc:
        raise ValueError(f"missing required field {exc}") from exc


def reconstruct(
    alert: dict[str, Any],
    trigger: AuthEvent,
    events: list[AuthEvent],
    incident_id: str,
    policy: RulePolicy,
) -> Incident:
    """Rebuild one incident from the alert's own event plus ``previous_output``."""
    issues: list[Issue] = []
    members = [_summary(alert)]
    previous = alert.get("previous_output")
    if not isinstance(previous, str) or not previous.strip():
        issues.append(Issue(incident_id, "missing_previous_output", "no correlated events in alert"))
        previous = ""
    for number, line in enumerate(previous.split("\n"), 1):
        if not line.strip():
            continue
        try:
            members.append(_summary(json.loads(line)))
        except ValueError as exc:
            issues.append(Issue(incident_id, "invalid_previous_output", str(exc), number))
    members.sort(key=lambda m: (m["time"], m["record_id"]))

    ids = {m["record_id"] for m in members}
    timeline = sort_events(
        e
        for e in events
        if e.agent_id == trigger.agent_id and e.channel == trigger.channel and e.record_id in ids
    )
    duration = round((members[-1]["time"] - members[0]["time"]).total_seconds(), 3)
    checks = {
        "expected_event_count": len(members) == policy.frequency,
        "unique_record_ids": len(ids) == len(members),
        "all_records_reconciled": {e.record_id for e in timeline} == ids,
        "same_account_and_domain": all(
            (m["username"], m["domain"]) == (trigger.username, trigger.domain) for m in members
        ),
        "all_failed_authentications": all(m["event_id"] == policy.event_id for m in members),
        "within_timeframe": duration <= policy.timeframe_seconds,
    }
    for member in members:
        member["time"] = format_utc(member["time"])
    return Incident(incident_id, trigger, members, timeline, checks, duration, issues)


def peak_failures(events: list[AuthEvent], policy: RulePolicy) -> int:
    """Highest number of same-account failures inside any one timeframe.

    An offline model of the rule's intent, grouped by agent, account and domain
    and measured on manager alert time. It does not execute Wazuh's engine.
    """
    groups: dict[tuple[str, str, str | None], list[datetime]] = {}
    for event in events:
        if event.event_id == policy.event_id:
            groups.setdefault((event.agent_id, event.username, event.domain), []).append(event.alert_time)
    peak = 0
    for times in groups.values():
        times.sort()
        start = 0
        for end, current in enumerate(times):
            while (current - times[start]).total_seconds() > policy.timeframe_seconds:
                start += 1
            peak = max(peak, end - start + 1)
    return peak
