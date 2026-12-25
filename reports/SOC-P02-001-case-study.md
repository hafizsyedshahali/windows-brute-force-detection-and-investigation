# Case study: SOC-P02-001

| | |
|---|---|
| **Classification** | Potential password guessing |
| **Disposition** | Authorized laboratory simulation. Closed, no compromise |
| **Detection** | Wazuh rule 100100, level 10 |
| **Date** | 24 December 2026, 09:39:52 to 09:40:06 UTC |
| **Asset** | `lab-win-01`, Wazuh agent `windows-agent`, standalone Windows workstation |
| **Account** | `LAB-WIN-01\SOC-Lab-Test`, a local test account |
| **ATT&CK** | T1110.001 Password Guessing, Credential Access |

## Summary

Five interactive logons failed for one local account in 13.895 seconds. Wazuh raised a level 5 alert for each of the first four, and a level 10 correlation alert on the fifth. All five alerts match the endpoint's own Security log. The activity was a planned test by the lab owner.

## Timeline

![Five failed logons on the endpoint and the matching Wazuh alerts](../assets/charts/incident-timeline.svg)

| Event time (UTC) | Alert time (UTC) | Record | Rule | Level |
|---|---|---:|---:|---:|
| 09:39:52.829 | 09:39:53.852 | 102970 | 60122 | 5 |
| 09:39:58.135 | 09:39:59.516 | 103056 | 60122 | 5 |
| 09:40:01.039 | 09:40:01.498 | 103060 | 60122 | 5 |
| 09:40:04.017 | 09:40:05.087 | 103061 | 60122 | 5 |
| 09:40:06.724 | 09:40:07.744 | 103062 | **100100** | **10** |

## Event analysis

| Field | Value | Meaning |
|---|---|---|
| Event ID | 4625 | An account failed to log on |
| Status | `0xC000006D` | Bad user name or authentication information |
| SubStatus | `0xC000006A` | The account exists; the password was wrong |
| Logon type | 2 | Interactive |
| Source address | 127.0.0.1 | Local, no remote source |
| Logon process | User32, called by `svchost.exe` | Consistent with the Windows sign-in screen |

## Correlation and reconciliation

The alert's own event and the four in `previous_output` give five distinct records. Six checks passed: event count, unique records, every record found as its own alert, same user and domain, all failures, and within 60 seconds. The Windows export agrees with Wazuh on every compared field.

## Triage

| Question | Finding |
|---|---|
| Is the alert accurate? | Yes. Five failures, one account, under 60 seconds |
| One account or many? | One, so guessing and not spraying |
| Remote? | No sign of it. Logon type 2 from loopback |
| Did a guess succeed? | No success appears within the burst. The next selected events are two failures and a success about five minutes later, which were the recovery test |
| Normal for this host? | No. The 24-hour baseline export contains no failed logons |
| Malicious? | No. It was a planned test |

In production, a success five minutes after this alert would be the most important lead, and a reason to escalate until the user confirmed it.

## Negative tests

Three valid negative tests did not raise rule 100100. A fourth scenario, with four failures, probably ran before the rule was loaded. Details are in [testing and validation](../docs/testing-and-validation.md).

## Response

**Done:** evidence exported, hashed, reconciled and documented. No containment was needed or carried out.

**Recommended if this were production:**

1. Contact the account owner through a known channel.
2. Look for a successful logon (4624) or lockout (4740) for the account after the failures.
3. Find who was at the console, or which process made the attempts.
4. Search for the same account on other hosts.
5. If a guess succeeded: isolate the host, reset the password, end sessions and escalate to incident response.
6. If the cause is a stored old password: fix it and record the false positive.

## Limits of this conclusion

The alert came from the original version of rule 100100, which has since been [replaced](../detections/wazuh/README.md).
The evidence is a selection from a single-host lab. It does not demonstrate a remote attack or a compromise. See [limitations](../docs/limitations.md).
