#!/usr/bin/env python3

import json
from pathlib import Path
from datetime import datetime, timezone

BASE = Path(__file__).resolve().parent.parent
REPORTS = BASE / "reports"

incident = json.loads(
    (REPORTS / "incident-SOC-P02-001.json").read_text()
)

summary = json.loads(
    (REPORTS / "evidence-summary.json").read_text()
)

mitre = incident["mitre"]

lines = [
    "# SOC Incident Investigation Report",
    "",
    f"**Incident ID:** {incident['incident_id']}",
    f"**Generated UTC:** {datetime.now(timezone.utc).isoformat()}",
    f"**Classification:** {incident['classification']}",
    f"**Environment:** {incident['environment']}",
    "",
    "## 1. Executive Summary",
    "",
    f"Detected {incident['correlated_failures']} failed "
    f"authentication attempts within "
    f"{incident['duration_seconds']} seconds.",
    "",
    f"Custom Wazuh rule {incident['rule_id']} generated "
    f"a level {incident['wazuh_severity']} alert.",
    "",
    "## 2. Affected Assets",
    "",
    f"- Endpoint: {incident['endpoint']}",
    f"- Agent ID: {incident['agent_id']}",
    f"- Account: {incident['username']}",
    f"- Domain: {incident['domain']}",
    f"- Source IP: {incident['source_ip']}",
    f"- Logon type: {incident['logon_type']}",
    "",
    "## 3. MITRE ATT&CK Mapping",
    "",
    f"- Technique ID: {', '.join(mitre.get('id', []))}",
    f"- Tactic: {', '.join(mitre.get('tactic', []))}",
    f"- Technique: {', '.join(mitre.get('technique', []))}",
    "",
    "## 4. Incident Timeline",
    "",
    "| Timestamp | Record ID | Event ID | Rule | Level |",
    "|---|---|---|---|---|",
]

for event in incident["timeline"]:
    lines.append(
        f"| {event['timestamp']} | {event['record_id']} | "
        f"{event['event_id']} | {event['rule_id']} | "
        f"{event['severity']} |"
    )

lines.extend([
    "",
    "## 5. Evidence Validation",
    "",
])

for name, passed in incident["validation"].items():
    status = "PASS" if passed else "FAIL"
    lines.append(f"- {name.replace('_', ' ').title()}: {status}")

lines.extend([
    "",
    "## 6. Test Dataset Summary",
    "",
    f"- Unique events: {summary['total_unique_events']}",
    f"- Failed logins: {summary['failed_logins']}",
    f"- Successful logins: {summary['successful_logins']}",
    f"- Custom alerts: {summary['custom_alerts']}",
    f"- Duplicate records: {summary['duplicates']}",
    f"- Parsing errors: {len(summary['errors'])}",
    "",
    "## 7. Investigation Assessment",
    "",
    "The alert represents a controlled local password "
    "guessing simulation. The loopback source address "
    "and interactive logon type do not establish "
    "a remote attack or account compromise.",
    "",
    "## 8. Recommended Analyst Actions",
    "",
    "- Verify the account owner and authentication context.",
    "- Review subsequent successful authentication events.",
    "- Investigate related process and endpoint activity.",
    "- Check account lockout and authentication policies.",
    "- Escalate according to organizational incident policy.",
    "",
    "## 9. Limitations",
    "",
    "- Controlled standalone Windows workstation lab.",
    "- Domain isolation was not independently tested.",
    "- Overall production false-positive rate is unknown.",
    "- Selected evidence is not the complete event stream.",
    "- No automated containment actions were executed.",
    "",
    "## 10. Final Disposition",
    "",
    "Authorized lab activity; detection validation completed.",
    "",
    f"**Evidence validation result:** {incident['result']}",
])

output = REPORTS / "incident-report.md"
output.write_text("\n".join(lines) + "\n", encoding="utf-8")

print(f"Report generated: {output}")
print(f"Validation result: {incident['result']}")
print(f"Report sections: 10")
