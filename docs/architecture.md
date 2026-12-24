# Architecture

## Telemetry pipeline

```mermaid
flowchart LR
    U["Failed logon at<br/>the Windows console"] --> L["Security log<br/>Event ID 4625"]
    L --> A["Wazuh agent<br/>EventChannel"]
    A --> D["Manager decoder<br/>windows_eventchannel"]
    D --> R["Rule engine"]
    R --> J[("alerts.json")]
    L -. "CSV export" .-> E["Windows evidence"]
    J -. "JSON Lines export" .-> F["Wazuh evidence"]
    E --> X["Reconciled by<br/>record ID"]
    F --> X
```

The two exports leave the pipeline at different points, which makes the comparison useful. It checks what Wazuh recorded against what Windows logged.

## Investigation automation

```mermaid
flowchart TD
    CFG["config/scenarios.json<br/>expected counts, rule threshold"] --> CLI["cli.py<br/>orchestration, exit codes"]
    AL["Wazuh alerts"] --> EV["events.py<br/>parse, normalize, deduplicate"]
    WIN["Windows CSV"] --> EV
    EV --> CLI
    CLI --> CO["correlation.py<br/>rebuild incident, run checks"]
    CO --> RE["report.py<br/>JSON, CSV, Markdown"]
    RE --> OUT["reports/"]
    OUT --> CH["make_charts.py"] --> SVG["assets/charts/"]
```

The package uses only the standard library and needs Python 3.11 or later, because earlier versions of `datetime.fromisoformat()` reject the timestamp formats in this evidence.

| Exit code | Meaning |
|---|---|
| 0 | All checks passed |
| 1 | A check failed, or the evidence had issues |
| 2 | Bad command line or configuration |
| 3 | Evidence missing or unreadable |

## Possible SOAR integration

Not implemented. The exit codes and JSON output would let a playbook run the tool on an exported alert and attach the report to a case. Blocking an account should stay a human decision: automatic lockout on failed logons lets an attacker lock out real users on purpose.
