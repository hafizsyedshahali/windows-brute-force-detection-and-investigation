"""Command line entry point.

Exit codes: 0 all checks passed, 1 a check failed or evidence had issues,
2 bad command line or configuration, 3 evidence missing or unreadable.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Sequence
from datetime import timedelta
from pathlib import Path
from typing import Any

from . import __version__, report
from .correlation import RulePolicy, peak_failures, reconstruct
from .events import (
    AuthEvent,
    EvidenceError,
    Issue,
    load_alerts,
    load_native_records,
    reconcile_native,
    sort_events,
)

EXIT_OK, EXIT_FAILED, EXIT_USAGE, EXIT_INPUT = 0, 1, 2, 3


class ConfigError(Exception):
    pass


def parse_offset(value: str) -> timedelta:
    match = re.fullmatch(r"([+-])(\d{2}):([0-5]\d)", value)
    if not match or int(match[2]) > 14:
        raise ConfigError(f"invalid UTC offset {value!r}, expected a form like +05:00")
    delta = timedelta(hours=int(match[2]), minutes=int(match[3]))
    return -delta if match[1] == "-" else delta


def load_config(path: Path) -> dict[str, Any]:
    try:
        config = json.loads(path.read_text(encoding="utf-8"))
        for scenario in config["scenarios"]:
            for name, kind in (
                ("title", str),
                ("alerts", str),
                ("expected_records", int),
                ("expected_custom_alerts", int),
            ):
                if not isinstance(scenario[name], kind):
                    raise ConfigError(f"scenario field {name!r} must be {kind.__name__}")
        config["policy"] = RulePolicy(**config["rule"])
        config["offset"] = parse_offset(config.get("windows_utc_offset", "+00:00"))
        prefix = config["incident_prefix"]
        if not re.fullmatch(r"[A-Za-z0-9-]+", prefix):
            raise ConfigError("incident_prefix may contain only letters, digits and hyphens")
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise ConfigError(f"cannot use configuration {path}: {exc!r}") from exc
    return config


def analyze(evidence: Path, config: dict[str, Any]) -> tuple[dict, list[dict], list[AuthEvent]]:
    policy: RulePolicy = config["policy"]
    seen: set[tuple[str, str, str]] = set()
    events: list[AuthEvent] = []
    triggers: list[tuple[AuthEvent, dict[str, Any]]] = []
    issues: list[Issue] = []
    scenarios = []
    duplicates = native_total = 0

    for scenario in config["scenarios"]:
        path = evidence / scenario["alerts"]
        loaded = load_alerts(path, path.name, seen)
        found = list(loaded.issues)
        if loaded.records != scenario["expected_records"]:
            found.append(
                Issue(
                    path.name,
                    "unexpected_count",
                    f"expected {scenario['expected_records']} records, found {loaded.records}",
                )
            )
        custom = [
            (e, a) for e, a in zip(loaded.events, loaded.alerts, strict=True) if e.rule_id == policy.rule_id
        ]
        if len(custom) != scenario["expected_custom_alerts"]:
            found.append(
                Issue(
                    path.name,
                    "unexpected_custom_alerts",
                    f"expected {scenario['expected_custom_alerts']}, found {len(custom)}",
                )
            )
        if scenario.get("windows_csv"):
            native = load_native_records(evidence / scenario["windows_csv"])
            native_total += len(native)
            found += reconcile_native(loaded.events, native, path.name, config["offset"])
        scenarios.append(
            {
                "title": scenario["title"],
                "source": path.name,
                "events": len(loaded.events),
                "peak_failures_in_window": peak_failures(loaded.events, policy),
                "custom_alerts": len(custom),
                "expected_custom_alerts": scenario["expected_custom_alerts"],
                "result": "FAIL" if found else "PASS",
                "note": scenario.get("note"),
            }
        )
        events += loaded.events
        triggers += custom
        issues += found
        duplicates += loaded.duplicates

    events = sort_events(events)
    triggers.sort(key=lambda pair: (pair[0].event_time, pair[0].key))
    incidents = [
        reconstruct(alert, trigger, events, f"{config['incident_prefix']}-{n:03d}", policy)
        for n, (trigger, alert) in enumerate(triggers, 1)
    ]
    summary = {
        "result": "PASS" if not issues and all(i.passed for i in incidents) else "FAIL",
        "unique_events": len(events),
        "failed_logins": sum(e.event_id == "4625" for e in events),
        "successful_logins": sum(e.event_id == "4624" for e in events),
        "custom_alerts": len(triggers),
        "duplicates": duplicates,
        "native_windows_records": native_total,
        "rules": dict(sorted(Counter(e.rule_id for e in events).items())),
        "usernames": dict(sorted(Counter(e.username for e in events).items())),
        "scenarios": scenarios,
        "issues": [i.as_dict() for i in issues],
    }
    return summary, [i.as_dict() for i in incidents], events


def write_reports(
    out: Path,
    summary: dict[str, Any],
    incidents: list[dict[str, Any]],
    events: list[AuthEvent],
    generated_at: str | None,
) -> None:
    files = {
        "evidence-summary.json": report.to_json(summary),
        "normalized-events.json": report.to_json([e.as_dict() for e in events]),
        "incident-timeline.csv": report.timeline_csv(incidents),
        "evidence-report.md": report.markdown(summary, incidents, generated_at),
    }
    files |= {f"incident-{i['incident_id']}.json": report.to_json(i) for i in incidents}
    out.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (out / name).write_text(text, encoding="utf-8", newline="\n")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bruteforce-investigator",
        description="Reconstruct password-guessing incidents from exported Wazuh alerts (read-only).",
        epilog="Exit codes: 0 passed, 1 checks failed, 2 usage or configuration, 3 evidence unreadable.",
    )
    parser.add_argument("--evidence-dir", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True, help="scenario definition (JSON)")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--generated-at", help="timestamp to print in the report (default: none)")
    parser.add_argument("--version", action="version", version=__version__)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    evidence, output = args.evidence_dir.resolve(), args.output_dir.resolve()
    if output == evidence or evidence in output.parents:
        print("error: --output-dir must be outside --evidence-dir", file=sys.stderr)
        return EXIT_USAGE
    try:
        config = load_config(args.config)
        summary, incidents, events = analyze(evidence, config)
    except ConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_USAGE
    except EvidenceError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_INPUT
    write_reports(output, summary, incidents, events, args.generated_at)

    for s in summary["scenarios"]:
        print(f"{s['result']}  {s['title']}: {s['events']} events, {s['custom_alerts']} custom alert(s)")
    for i in incidents:
        print(f"{i['result']}  {i['incident_id']}: {i['correlated_failures']} correlated failures")
        for issue in i["issues"]:
            print(f"  {issue['kind']}: {issue['message']}", file=sys.stderr)
    for issue in summary["issues"]:
        print(
            f"  {issue['source']}:{issue['line'] or '-'} {issue['kind']}: {issue['message']}", file=sys.stderr
        )
    print(f"Overall: {summary['result']}. Reports written to {args.output_dir}")
    return EXIT_OK if summary["result"] == "PASS" else EXIT_FAILED
