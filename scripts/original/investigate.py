#!/usr/bin/env python3

import json
from pathlib import Path
from collections import Counter

BASE = Path(__file__).resolve().parent.parent
EVIDENCE = BASE / "evidence"
REPORTS = BASE / "reports"

FILES = {
    "initial-failed-login-alerts.json": 4,
    "live-correlation-alerts.json": 5,
    "negative-test-recovery.json": 3,
    "timeframe-isolation-test.json": 5,
    "username-isolation-test.json": 5,
}

events = []
seen = set()
errors = []
duplicates = 0

for filename, expected in FILES.items():
    path = EVIDENCE / filename
    count = 0

    with path.open(encoding="utf-8") as source:
        for line_number, line in enumerate(source, 1):
            if not line.strip():
                continue

            try:
                alert = json.loads(line)

                agent = alert["agent"]
                rule = alert["rule"]
                win = alert["data"]["win"]
                system = win["system"]
                data = win["eventdata"]

                event = {
                    "timestamp": alert["timestamp"],
                    "agent_id": agent["id"],
                    "endpoint": agent["name"],
                    "channel": system["channel"],
                    "event_id": str(system["eventID"]),
                    "record_id": str(system["eventRecordID"]),
                    "username": data["targetUserName"],
                    "domain": data.get("targetDomainName"),
                    "source_ip": data.get("ipAddress"),
                    "logon_type": data.get("logonType"),
                    "status": data.get("status"),
                    "substatus": data.get("subStatus"),
                    "rule_id": str(rule["id"]),
                    "severity": rule["level"],
                    "description": rule["description"],
                    "mitre": rule.get("mitre", {}),
                    "scenario": filename,
                }

                count += 1

                key = (
                    event["agent_id"],
                    event["channel"],
                    event["record_id"],
                )

                if key in seen:
                    duplicates += 1
                    continue

                seen.add(key)
                events.append(event)

            except (ValueError, KeyError, TypeError) as exc:
                errors.append({
                    "file": filename,
                    "line": line_number,
                    "error": str(exc),
                })

    print(f"{filename}: {count}/{expected}")

    if count != expected:
        errors.append({
            "file": filename,
            "error": "Unexpected record count",
        })

events.sort(key=lambda item: item["timestamp"])

summary = {
    "total_unique_events": len(events),
    "failed_logins": sum(
        e["event_id"] == "4625" for e in events
    ),
    "successful_logins": sum(
        e["event_id"] == "4624" for e in events
    ),
    "custom_alerts": sum(
        e["rule_id"] == "100100" for e in events
    ),
    "duplicates": duplicates,
    "errors": errors,
    "rules": dict(Counter(e["rule_id"] for e in events)),
    "usernames": dict(Counter(e["username"] for e in events)),
}

REPORTS.mkdir(exist_ok=True)

with (REPORTS / "normalized-events.json").open("w") as out:
    json.dump(events, out, indent=2)

with (REPORTS / "evidence-summary.json").open("w") as out:
    json.dump(summary, out, indent=2)

print("\n=== EVIDENCE SUMMARY ===")
print(json.dumps(summary, indent=2))

if errors or duplicates:
    raise SystemExit(1)
