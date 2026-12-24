#!/usr/bin/env python3
"""Draw the SVG charts from reports/*.json. Same input, same bytes."""

import json
from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "assets/charts"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
INK, MUTED, GRID = "#191919", "#666666", "#e4e4e4"


def text(x, y, value, anchor="start", size=13, fill=INK, weight=400):
    return (
        f'<text x="{x:.1f}" y="{y:.1f}" text-anchor="{anchor}" font-size="{size}" '
        f'fill="{fill}" font-weight="{weight}">{escape(str(value))}</text>'
    )


def line(x1, y1, x2, y2, stroke=GRID, width=1):
    return (
        f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
        f'stroke="{stroke}" stroke-width="{width}"/>'
    )


def dot(x, y, fill, r=6):
    return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{fill}" stroke="#fff" stroke-width="2"/>'


def diamond(x, y, fill, r=9):
    points = f"{x:.1f},{y - r:.1f} {x + r:.1f},{y:.1f} {x:.1f},{y + r:.1f} {x - r:.1f},{y:.1f}"
    return f'<polygon points="{points}" fill="{fill}" stroke="#fff" stroke-width="2"/>'


def ring(x, y):
    return f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="#fff" stroke="{INK}" stroke-width="2"/>'


def save(name, width, height, title, body):
    svg = (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" width="{width}" '
        f'height="{height}" role="img" aria-label="{escape(title)}" '
        f'font-family="system-ui, -apple-system, Segoe UI, Helvetica, Arial, sans-serif">\n'
        f'<rect width="{width}" height="{height}" fill="#fff"/>\n'
        + text(24, 32, title, size=17, weight=600)
        + "\n"
        + "\n".join(body)
        + "\n</svg>\n"
    )
    (OUT / name).write_text(svg, encoding="utf-8", newline="\n")


def when(event, field="event_time_utc"):
    return datetime.fromisoformat(event[field])


def incident_timeline(incident):
    events = incident["timeline"]
    start = when(events[0])
    px = lambda t: 150 + (t - start).total_seconds() / 16 * 700  # noqa: E731
    top, bottom = 110, 210
    body = [text(24, 54, "Seconds since the first failed logon. Labels are Windows record IDs.", fill=MUTED)]
    for second in range(0, 17, 2):
        x = 150 + second / 16 * 700
        body += [line(x, 84, x, 236), text(x, 254, f"{second} s", "middle", 12, MUTED)]
    body += [text(24, top + 4, "Windows event"), text(24, bottom + 4, "Wazuh alert")]
    for event in events:
        a, b = px(when(event)), px(when(event, "alert_time_utc"))
        custom = event["rule_id"] == "100100"
        body.append(line(a, top, b, bottom, "#b5b5b5", 1.5))
        body.append(dot(a, top, BLUE))
        body.append(diamond(b, bottom, ORANGE) if custom else dot(b, bottom, BLUE))
        body.append(text(a, top - 14, event["record_id"], "middle", 12))
    body += [
        dot(156, 284, BLUE), text(170, 288, "Failed logon, rule 60122 (level 5)"),
        diamond(420, 284, ORANGE), text(436, 288, "Custom rule 100100 (level 10)"),
        text(24, 316, f"Source events span {incident['source_event_duration_seconds']} s; "
             f"manager alerts span {incident['manager_alert_duration_seconds']} s. "
             "Sloped lines show ingestion latency.", fill=MUTED),
    ]  # fmt: skip
    save("incident-timeline.svg", 880, 336, "SOC-P02-001: five failures, one correlated alert", body)


def severity(incident):
    py = lambda level: 250 - level * 16  # noqa: E731
    body = [text(24, 54, "Wazuh alert level for each consecutive failed logon", fill=MUTED)]
    for level in (0, 5, 10):
        body += [line(80, py(level), 640, py(level)), text(68, py(level) + 4, level, "end", 12, MUTED)]
    for n, event in enumerate(incident["timeline"], 1):
        x, y = 40 + n * 105, py(event["severity"])
        custom = event["rule_id"] == "100100"
        fill = ORANGE if custom else BLUE
        body.append(f'<path d="M{x - 12} {py(0)}V{y + 4}q0 -4 4 -4h16q4 0 4 4V{py(0)}z" fill="{fill}"/>')
        body += [
            text(x, y - 8, event["severity"], "middle", weight=600),
            text(x, 270, f"Failure {n}", "middle", 12),
            text(x, 287, f"rule {event['rule_id']}", "middle", 12, MUTED),
        ]
    save("severity-transition.svg", 680, 308, "The fifth failure raises the level from 5 to 10", body)


def matrix(events, summary):
    scenarios = summary["scenarios"]
    height = 128 + 56 * len(scenarios) + 60
    px = lambda s: 290 + s / 160 * 450  # noqa: E731
    body = [
        text(24, 54, "Seconds since each scenario's first event", fill=MUTED),
        text(770, 84, "Peak in 60 s", size=12, fill=MUTED),
        text(866, 84, "Custom alert", size=12, fill=MUTED),
    ]
    floor = 100 + 56 * len(scenarios)
    for second in range(0, 161, 20):
        body += [
            line(px(second), 92, px(second), floor),
            text(px(second), floor + 18, second, "middle", 12, MUTED),
        ]
    for row, scenario in enumerate(scenarios):
        y = 124 + 56 * row
        mine = [e for e in events if e["scenario"] == scenario["source"]]
        start, first_user = when(mine[0]), mine[0]["username"]
        body += [text(24, y + 4, scenario["title"]), line(px(0), y, px(160), y, "#cfcfcf")]
        for event in mine:
            x = px((when(event) - start).total_seconds())
            if event["event_id"] == "4624":
                body.append(ring(x, y))
            elif event["rule_id"] == "100100":
                body.append(diamond(x, y, ORANGE, 8))
            else:
                body.append(dot(x, y, BLUE if event["username"] == first_user else AQUA, 4.5))
        body += [
            text(800, y + 4, scenario["peak_failures_in_window"], "middle"),
            text(900, y + 4, "Yes" if scenario["custom_alerts"] else "No", "middle", weight=600),
        ]
    y = height - 24
    x = 24
    for mark, label, step in (
        (dot(x + 6, y, BLUE), "Failure, first account", 190),
        (dot(x + 196, y, AQUA), "Failure, second account", 200),
        (ring(x + 396, y), "Successful logon", 160),
        (diamond(x + 558, y, ORANGE), "Failure that triggered rule 100100", 0),
    ):
        body += [mark, text(x + 20, y + 4, label, size=12)]
        x += step
    save("detection-test-matrix.svg", 960, height, "Five scenarios: only one meets the custom rule", body)


def main():
    load = lambda name: json.loads((ROOT / "reports" / name).read_text(encoding="utf-8"))  # noqa: E731
    OUT.mkdir(parents=True, exist_ok=True)
    incident = load("incident-SOC-P02-001.json")
    incident_timeline(incident)
    severity(incident)
    matrix(load("normalized-events.json"), load("evidence-summary.json"))


if __name__ == "__main__":
    main()
