#!/usr/bin/env python3

import json
import csv
from pathlib import Path
from datetime import datetime

BASE = Path(__file__).resolve().parent.parent
REPORTS = BASE / "reports"

events = json.loads(
    (REPORTS / "normalized-events.json").read_text()
)

source = BASE / "evidence/live-correlation-alerts.json"

alerts = [
    json.loads(line)
    for line in source.read_text().splitlines()
    if line.strip()
]

custom = [
    a for a in alerts
    if str(a["rule"]["id"]) == "100100"
]

if len(custom) != 1:
    raise SystemExit("Expected exactly one custom alert")

alert = custom[0]
win = alert["data"]["win"]
data = win["eventdata"]

previous = [
    json.loads(line)
    for line in alert["previous_output"].splitlines()
    if line.strip()
]

normalized_previous = [
    event["win"] if "win" in event else event
    for event in previous
]

correlated = normalized_previous + [win]

record_ids = [
    str(e["system"]["eventRecordID"])
    for e in correlated
]

timeline = [
    e for e in events
    if e["record_id"] in record_ids
    and e["agent_id"] == alert["agent"]["id"]
    and e["channel"] == win["system"]["channel"]
]

timeline.sort(key=lambda e: e["timestamp"])

def parse_time(value):
    return datetime.fromisoformat(value)

source_times = sorted(
    parse_time(e["system"]["systemTime"])
    for e in correlated
)

duration = (
    source_times[-1] - source_times[0]
).total_seconds()

same_account = all(
    e["eventdata"]["targetUserName"]
    == data["targetUserName"]
    and e["eventdata"]["targetDomainName"]
    == data["targetDomainName"]
    for e in correlated
)

all_failures = all(
    str(e["system"]["eventID"]) == "4625"
    for e in correlated
)

checks = {
    "five_correlated_events": len(correlated) == 5,
    "unique_record_ids": len(set(record_ids)) == 5,
    "all_records_reconciled": (
        len(timeline) == 5
        and {e["record_id"] for e in timeline}
        == set(record_ids)
    ),
    "same_account_and_domain": same_account,
    "all_failed_authentications": all_failures,
    "within_60_seconds": duration <= 60,
}

incident = {
    "incident_id": "SOC-P02-001",
    "classification": "Potential Password Guessing",
    "environment": "Authorized SOC lab simulation",
    "endpoint": alert["agent"]["name"],
    "agent_id": alert["agent"]["id"],
    "username": data["targetUserName"],
    "domain": data["targetDomainName"],
    "source_ip": data.get("ipAddress"),
    "logon_type": data.get("logonType"),
    "rule_id": alert["rule"]["id"],
    "wazuh_severity": alert["rule"]["level"],
    "mitre": alert["rule"].get("mitre", {}),
    "correlated_failures": len(correlated),
    "duration_seconds": round(duration, 3),
    "record_ids": record_ids,
    "validation": checks,
    "result": "PASS" if all(checks.values()) else "FAIL",
    "timeline": timeline,
}

(REPORTS / "incident-SOC-P02-001.json").write_text(
    json.dumps(incident, indent=2)
)

fields = [
    "timestamp", "endpoint", "username",
    "source_ip", "event_id", "record_id",
    "rule_id", "severity"
]

with (REPORTS / "incident-timeline.csv").open(
    "w", newline=""
) as out:
    writer = csv.DictWriter(
        out, fieldnames=fields, extrasaction="ignore"
    )
    writer.writeheader()
    writer.writerows(timeline)

print(json.dumps(
    {k: v for k, v in incident.items() if k != "timeline"},
    indent=2
))

if incident["result"] != "PASS":
    raise SystemExit(1)
