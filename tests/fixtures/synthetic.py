"""SYNTHETIC test data. Not laboratory evidence."""

import json
from datetime import UTC, datetime, timedelta

START = datetime(2030, 1, 1, 12, 0, 0, tzinfo=UTC)


def win(record, seconds=0.0, user="synthetic-user", domain="SYNTH", event_id="4625"):
    return {
        "system": {
            "eventRecordID": str(record),
            "eventID": event_id,
            "channel": "Security",
            "systemTime": (START + timedelta(seconds=seconds)).isoformat(),
        },
        "eventdata": {
            "targetUserName": user,
            "targetDomainName": domain,
            "ipAddress": "127.0.0.1",
            "logonType": "2",
        },
    }


def alert(record, seconds=0.0, rule="60122", level=5, agent="900", previous=None, **kwargs):
    result = {
        "timestamp": (START + timedelta(seconds=seconds + 1)).isoformat(),
        "agent": {"id": agent, "name": "synthetic-host"},
        "rule": {"id": rule, "level": level, "description": "synthetic"},
        "data": {"win": win(record, seconds, **kwargs)},
    }
    if previous is not None:
        result["previous_output"] = "\n".join(json.dumps(p) for p in previous)
    return result


def burst(first_record=1, start=0.0, step=2.0, wrapped=True, agent="900", **kwargs):
    """Four level 5 alerts and a fifth correlated level 10 alert."""
    singles = [alert(first_record + i, start + i * step, agent=agent, **kwargs) for i in range(4)]
    previous = [win(first_record + i, start + i * step, **kwargs) for i in range(4)]
    if wrapped:
        previous = [{"win": p} for p in previous]
    final = alert(first_record + 4, start + 4 * step, "100100", 10, agent, previous[::-1], **kwargs)
    return [*singles, final]


def config(records, custom, alerts="alerts.json"):
    return {
        "incident_prefix": "SYN",
        "rule": {"rule_id": "100100", "event_id": "4625", "frequency": 5, "timeframe_seconds": 60},
        "scenarios": [
            {
                "title": "Synthetic",
                "alerts": alerts,
                "expected_records": records,
                "expected_custom_alerts": custom,
            }
        ],
    }
