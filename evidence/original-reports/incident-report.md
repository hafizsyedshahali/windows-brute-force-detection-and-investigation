# SOC Incident Investigation Report

**Incident ID:** SOC-P02-001
**Generated UTC:** 2026-12-24T13:15:32.197004+00:00
**Classification:** Potential Password Guessing
**Environment:** Authorized SOC lab simulation

## 1. Executive Summary

Detected 5 failed authentication attempts within 13.895 seconds.

Custom Wazuh rule 100100 generated a level 10 alert.

## 2. Affected Assets

- Endpoint: lab-win-01
- Agent ID: windows-agent
- Account: SOC-Lab-Test
- Domain: LAB-WIN-01
- Source IP: 127.0.0.1
- Logon type: 2

## 3. MITRE ATT&CK Mapping

- Technique ID: T1110.001
- Tactic: Credential Access
- Technique: Password Guessing

## 4. Incident Timeline

| Timestamp | Record ID | Event ID | Rule | Level |
|---|---|---|---|---|
| 2026-12-24T14:39:53.852+0500 | 102970 | 4625 | 60122 | 5 |
| 2026-12-24T14:39:59.516+0500 | 103056 | 4625 | 60122 | 5 |
| 2026-12-24T14:40:01.498+0500 | 103060 | 4625 | 60122 | 5 |
| 2026-12-24T14:40:05.087+0500 | 103061 | 4625 | 60122 | 5 |
| 2026-12-24T14:40:07.744+0500 | 103062 | 4625 | 100100 | 10 |

## 5. Evidence Validation

- Five Correlated Events: PASS
- Unique Record Ids: PASS
- All Records Reconciled: PASS
- Same Account And Domain: PASS
- All Failed Authentications: PASS
- Within 60 Seconds: PASS

## 6. Test Dataset Summary

- Unique events: 22
- Failed logins: 21
- Successful logins: 1
- Custom alerts: 1
- Duplicate records: 0
- Parsing errors: 0

## 7. Investigation Assessment

The alert represents a controlled local password guessing simulation. The loopback source address and interactive logon type do not establish a remote attack or account compromise.

## 8. Recommended Analyst Actions

- Verify the account owner and authentication context.
- Review subsequent successful authentication events.
- Investigate related process and endpoint activity.
- Check account lockout and authentication policies.
- Escalate according to organizational incident policy.

## 9. Limitations

- Controlled standalone Windows workstation lab.
- Domain isolation was not independently tested.
- Overall production false-positive rate is unknown.
- Selected evidence is not the complete event stream.
- No automated containment actions were executed.

## 10. Final Disposition

Authorized lab activity; detection validation completed.

**Evidence validation result:** PASS
