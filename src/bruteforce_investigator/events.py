"""Load and normalize evidence. Nothing in this module writes to disk."""

from __future__ import annotations

import csv
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any


class EvidenceError(Exception):
    """An evidence file is missing or cannot be read at all."""


@dataclass(frozen=True)
class Issue:
    """One problem found in the evidence, with enough context to locate it."""

    source: str
    kind: str
    message: str
    line: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "line": self.line,
            "kind": self.kind,
            "message": self.message,
        }


@dataclass(frozen=True)
class AuthEvent:
    """One Windows authentication event as alerted on by Wazuh."""

    scenario: str
    record_id: str
    event_id: str
    channel: str
    agent_id: str
    endpoint: str
    username: str
    domain: str | None
    source_ip: str | None
    logon_type: str | None
    status: str | None
    substatus: str | None
    event_time: datetime
    alert_time: datetime
    rule_id: str
    severity: int
    description: str
    mitre: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> tuple[str, str, str]:
        """Record IDs are only unique within one channel on one agent."""
        return (self.agent_id, self.channel, self.record_id)

    @property
    def latency_seconds(self) -> float:
        return round((self.alert_time - self.event_time).total_seconds(), 3)

    def as_dict(self) -> dict[str, Any]:
        return {
            "scenario": self.scenario,
            "record_id": self.record_id,
            "event_id": self.event_id,
            "channel": self.channel,
            "agent_id": self.agent_id,
            "endpoint": self.endpoint,
            "username": self.username,
            "domain": self.domain,
            "source_ip": self.source_ip,
            "logon_type": self.logon_type,
            "status": self.status,
            "substatus": self.substatus,
            "event_time_utc": format_utc(self.event_time),
            "alert_time_utc": format_utc(self.alert_time),
            "latency_seconds": self.latency_seconds,
            "rule_id": self.rule_id,
            "severity": self.severity,
            "description": self.description,
            "mitre": self.mitre,
        }


@dataclass
class LoadResult:
    events: list[AuthEvent] = field(default_factory=list)
    alerts: list[dict[str, Any]] = field(default_factory=list)
    issues: list[Issue] = field(default_factory=list)
    duplicates: int = 0
    records: int = 0


def parse_timestamp(value: Any) -> datetime:
    """Parse ISO 8601 and return UTC. Timestamps without an offset are rejected.

    Windows emits seven fractional digits; Python keeps six and drops the rest.
    """
    if not isinstance(value, str):
        raise ValueError(f"timestamp is not a string: {value!r}")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError(f"timestamp has no UTC offset: {value!r}")
    return parsed.astimezone(UTC)


def format_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def unwrap_windows_event(payload: Any) -> dict[str, Any]:
    """Return the object holding ``system`` and ``eventdata``.

    Wazuh nests the current event under ``data.win``. Entries in
    ``previous_output`` carry the raw log, whose root key is ``win``.
    """
    candidate = payload
    if isinstance(candidate, dict) and isinstance(candidate.get("data"), dict):
        candidate = candidate["data"]
    if isinstance(candidate, dict) and "win" in candidate:
        candidate = candidate["win"]
    if (
        not isinstance(candidate, dict)
        or not isinstance(candidate.get("system"), dict)
        or not isinstance(candidate.get("eventdata"), dict)
    ):
        raise ValueError("no Windows event with 'system' and 'eventdata' found")
    return candidate


def _require(mapping: Any, name: str, where: str) -> Any:
    if not isinstance(mapping, dict) or mapping.get(name) in (None, ""):
        raise ValueError(f"missing required field {where}.{name}")
    return mapping[name]


def normalize_alert(alert: Any, scenario: str) -> AuthEvent:
    if not isinstance(alert, dict):
        raise ValueError("record is not a JSON object")
    win = unwrap_windows_event(alert)
    system, data = win["system"], win["eventdata"]
    agent, rule = alert.get("agent"), alert.get("rule")
    level = _require(rule, "level", "rule")
    if isinstance(level, bool) or not isinstance(level, int):
        raise ValueError(f"rule.level is not an integer: {level!r}")
    return AuthEvent(
        scenario=scenario,
        record_id=str(_require(system, "eventRecordID", "system")),
        event_id=str(_require(system, "eventID", "system")),
        channel=_require(system, "channel", "system"),
        agent_id=str(_require(agent, "id", "agent")),
        endpoint=_require(agent, "name", "agent"),
        username=_require(data, "targetUserName", "eventdata"),
        domain=data.get("targetDomainName"),
        source_ip=data.get("ipAddress"),
        logon_type=data.get("logonType"),
        status=data.get("status"),
        substatus=data.get("subStatus"),
        event_time=parse_timestamp(_require(system, "systemTime", "system")),
        alert_time=parse_timestamp(_require(alert, "timestamp", "alert")),
        rule_id=str(_require(rule, "id", "rule")),
        severity=level,
        description=rule.get("description", ""),
        mitre=rule.get("mitre", {}),
    )


def load_alerts(path: Path, scenario: str, seen: set[tuple[str, str, str]]) -> LoadResult:
    """Read a Wazuh JSON Lines export. Bad lines become issues, not crashes."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise EvidenceError(f"cannot read {path.name}: {exc}") from exc

    result = LoadResult()
    # Split on \n only: str.splitlines() also breaks on characters JSON allows in strings.
    for number, line in enumerate(text.split("\n"), 1):
        if not line.strip():
            continue
        try:
            alert = json.loads(line)
        except ValueError as exc:
            result.issues.append(Issue(path.name, "invalid_json", str(exc), number))
            continue
        try:
            event = normalize_alert(alert, scenario)
        except ValueError as exc:
            result.issues.append(Issue(path.name, "invalid_record", str(exc), number))
            continue
        result.records += 1
        if event.key in seen:
            result.duplicates += 1
            result.issues.append(Issue(path.name, "duplicate_record", f"record {event.record_id}", number))
            continue
        seen.add(event.key)
        result.events.append(event)
        result.alerts.append(alert)
    if not result.records and not result.issues:
        result.issues.append(Issue(path.name, "empty_file", "no records found"))
    return result


def sort_events(events: Iterable[AuthEvent]) -> list[AuthEvent]:
    """Order by source event time, with the unique key as a stable tie-breaker."""
    return sorted(events, key=lambda e: (e.event_time, e.key))


# --- Native Windows export -------------------------------------------------

_CSV_TIME = "%m/%d/%Y %I:%M:%S %p"
_MESSAGE_FIELDS = {
    "logon_type": re.compile(r"Logon Type:\s*(\d+)"),
    "status": re.compile(r"^\s*Status:\s*(0x[0-9A-Fa-f]+)", re.M),
    "substatus": re.compile(r"Sub Status:\s*(0x[0-9A-Fa-f]+)"),
    "source_ip": re.compile(r"Source Network Address:\s*(\S+)"),
}
_TARGET = re.compile(
    r"(?:Account For Which Logon Failed|New Logon):.*?Account Name:\s*(\S+)"
    r".*?Account Domain:\s*(\S+)",
    re.S,
)


@dataclass(frozen=True)
class NativeRecord:
    """One row of a ``Get-WinEvent`` CSV export (local time, whole seconds)."""

    record_id: str
    event_id: str
    local_time: datetime
    fields: dict[str, str]


def load_native_records(path: Path) -> list[NativeRecord]:
    try:
        with path.open(encoding="utf-8-sig", newline="") as handle:
            rows = list(csv.DictReader(handle))
    except (OSError, UnicodeDecodeError) as exc:
        raise EvidenceError(f"cannot read {path.name}: {exc}") from exc
    records = []
    for row in rows:
        try:
            message = row["Message"]
            fields = {k: m[1].lower() for k, p in _MESSAGE_FIELDS.items() if (m := p.search(message))}
            if target := _TARGET.search(message):
                fields["username"], fields["domain"] = target[1], target[2]
            records.append(
                NativeRecord(
                    row["RecordId"], row["Id"], datetime.strptime(row["TimeCreated"], _CSV_TIME), fields
                )
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError(f"unexpected row in {path.name}: {exc!r}") from exc
    return records


def reconcile_native(
    events: list[AuthEvent], native: list[NativeRecord], source: str, utc_offset: timedelta
) -> list[Issue]:
    """Compare Wazuh alerts with the endpoint's own log, record by record."""
    issues = []
    by_id = {r.record_id: r for r in native}
    if len(by_id) != len(native):
        issues.append(Issue(source, "native_mismatch", "duplicate record IDs in native export"))
    wazuh_ids = {e.record_id for e in events}
    for record_id in sorted(wazuh_ids ^ set(by_id)):
        side = "Windows export" if record_id in wazuh_ids else "Wazuh alerts"
        issues.append(Issue(source, "native_mismatch", f"record {record_id} missing from {side}"))
    for event in events:
        record = by_id.get(event.record_id)
        if record is None:
            continue
        local = (event.event_time + utc_offset).replace(tzinfo=None, microsecond=0)
        pairs = {"event_id": (event.event_id, record.event_id), "time": (local, record.local_time)}
        for name in ("username", "domain", "logon_type", "status", "substatus", "source_ip"):
            pairs[name] = (getattr(event, name), record.fields.get(name))
        for name, (left, right) in pairs.items():
            if left != right:
                issues.append(
                    Issue(
                        source,
                        "native_mismatch",
                        f"record {event.record_id} {name}: Wazuh {left}, Windows {right}",
                    )
                )
    return issues
