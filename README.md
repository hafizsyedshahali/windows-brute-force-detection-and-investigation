# Windows Brute Force Detection & Automated SOC Incident Investigation

A home-lab project that detects password guessing against a Windows account with a custom Wazuh rule, then rebuilds and verifies the incident with Python.

**Author:** Hafiz Syed Shah Ali · [shahali.dev](https://shahali.dev) · [GitHub](https://github.com/hafizsyedshahali) · 24 December 2026

## Summary

Windows logs every failed logon, but one failure says little. I wrote a Wazuh rule that raises a high-severity alert when the same account fails five times within 60 seconds. I tested it live, along with cases that should not trigger it, and checked every alert against the endpoint's own log.

| Result | Value |
|---|---|
| Five failures on one account | Level 10 alert on the fifth, 13.895 s after the first |
| Valid negative tests | 3, with no custom alert. A fourth probably ran before the rule was loaded |
| Wazuh alerts matched to native Windows records | 22 of 22 |
| Original evidence files verified by SHA-256 | 33 of 33 |

> This was an authorized simulation on one lab workstation, using local console logons. It is not a real attack, a remote brute-force test or production experience. See [limitations](docs/limitations.md).

![The fifth failed logon raises the alert level from 5 to 10](assets/charts/severity-transition.svg)

## Problem and objectives

Wazuh's built-in brute-force rule for Windows groups failures by source IP address. That helps little when attempts come from several addresses, or from the console, where the address is always loopback. The project set out to:

1. Detect repeated failures against one **account**.
2. Show where the rule fires and where it does not.
3. Automate the investigation without changing any evidence.
4. Make every published number reproducible.

## Architecture

```mermaid
flowchart LR
    subgraph W["Windows workstation"]
        S["Security log<br/>4624, 4625"] --> A["Wazuh agent"]
    end
    subgraph M["Wazuh manager"]
        B["Built-in rule 60122<br/>level 5"] --> C["Custom rule 100100<br/>level 10"]
    end
    subgraph P["Offline analysis"]
        I["bruteforce_investigator"] --> R["Incident report<br/>and timeline"]
    end
    A --> B
    B -- "alerts" --> I
    C -- "alert + previous_output" --> I
    S -- "CSV export" --> I
```

**Stack:** Windows Security log, Wazuh, Python 3.11+ (standard library only), GitHub Actions. More in [architecture](docs/architecture.md) and [lab setup](docs/lab-setup.md).

## Detection

```xml
<rule id="100100" level="10" frequency="5" timeframe="60">
  <if_matched_group>authentication_failed</if_matched_group>
  <field name="win.system.eventID">^4625$</field>
  <same_field>win.eventdata.targetUserName</same_field>
  <same_field>win.eventdata.targetDomainName</same_field>
  ...
```

It maps to MITRE ATT&CK [T1110.001, Password Guessing](https://attack.mitre.org/techniques/T1110/001/), under Credential Access. Full rule: [`detections/wazuh/`](detections/wazuh/100100-windows-password-guessing.xml).

### A regression found and corrected

The rule I tested live used `if_matched_sid` with rule 60122. That stops built-in rule 60204 from counting ordinary logon failures, so slow guessing and password spraying from one address raise nothing above level 5. The version above fixes this by changing one line.

| Status | |
|---|---|
| Regression | Confirmed offline with Wazuh 4.14.11 engine code |
| Corrected rule | Works in the same offline tests |
| Live A/B/C test on the manager | **Pending** |

All live results below come from the original rule, which is [kept as evidence and must not be deployed](detections/wazuh/README.md). The cause and the test results are in [detection engineering](docs/detection-engineering.md#interaction-with-rule-60204).

## Test results

![Five scenarios on a time axis; only the one with five failures on one account triggers rule 100100](assets/charts/detection-test-matrix.svg)

The four-failure test probably ran before the custom rule was loaded. [Testing and validation](docs/testing-and-validation.md) explains why, and what supports the threshold instead.

## Investigation

![Five failed logons on the endpoint and the matching Wazuh alerts](assets/charts/incident-timeline.svg)

The tool parses the exported alerts, reconciles them with the Windows log, rebuilds the incident from the correlated alert and runs six checks. The [case study](reports/SOC-P02-001-case-study.md) covers triage, response and disposition; the [methodology](docs/investigation-methodology.md) covers the steps.

## Run it

No lab and no dependencies needed, only Python 3.11 or later:

```bash
git clone https://github.com/hafizsyedshahali/windows-brute-force-detection-and-investigation.git
cd windows-brute-force-detection-and-investigation

# Rebuild the incident from the published evidence
PYTHONPATH=src python3 -m bruteforce_investigator \
  --evidence-dir evidence/sanitized --config config/scenarios.json --output-dir build/reports

# Run all tests, then verify the evidence hashes
python3 -m unittest discover -s tests -t .
python3 scripts/verify_evidence.py
```

On Windows PowerShell, set `$env:PYTHONPATH = "src"` first, use `python`, and put the command on one line.

## Repository

| Path | Content |
|---|---|
| `detections/wazuh/` | The recommended rule, and the original lab rule as historical evidence |
| `src/bruteforce_investigator/` | Investigation package |
| `scripts/` | Evidence, documentation and chart tools; unmodified lab scripts in `original/` |
| `tests/` | Synthetic, evidence and original regression tests |
| `evidence/` | [Sanitized evidence, provenance and hashes](evidence/README.md) |
| `reports/` | Generated reports and the case study |
| `docs/` | Architecture, detection, methodology, testing, troubleshooting, limitations |

## Evidence and privacy

The original files stay private and unmodified. Published copies use fixed pseudonyms for hostnames, the endpoint address, the account SID, the Wazuh agent ID and one logon session ID, so events still correlate. The 24-hour logon baseline is published only as counts. CI verifies the public hashes and scans the full history for secrets, email addresses, private IP addresses and account SIDs.

## Lessons learned

- **One alert can hold the same data in two shapes.** Wazuh nests the current event differently from the correlated ones, which broke my first script. See [troubleshooting](docs/troubleshooting.md).
- **A new rule can affect old ones.** Testing only the rule I had written would not have shown the effect on 60204.
- **A quiet negative test may prove nothing.** Check that the rule was loaded when the test ran.
- **Save the tool output, not just the conclusion.** My offline replay logs turned out to be blank lines.

## Next steps

1. Run the live A/B/C test: stock rules, original rule, corrected rule.
2. Repeat the four-failure test with the rule loaded.
3. Test remote logons, a second agent and accounts in a domain.
4. Add a separate rule for password spraying.

## License

[MIT](LICENSE) for the code, rule and documentation in this repository. Wazuh and its ruleset are licensed separately under GPLv2 and are not included.
