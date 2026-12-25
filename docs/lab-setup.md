# Lab setup

| Component | Role |
|---|---|
| Windows workstation, not domain-joined (`lab-win-01`) | Endpoint with a Wazuh agent (`windows-agent`) reading the Security log |
| Wazuh manager (`lab-siem-01`) | Decoding, rules, alert storage |
| `SOC-Lab-Test`, `SOC-Lab-Test02` | Local accounts used only for the tests |

The evidence does not record software versions. The [companion project](https://github.com/hafizsyedshahali/sysmon-telemetry-optimization), run a day earlier in the same home lab, documents Wazuh 4.14.11.

## Reproducing the test

The exact commands used in the lab were not kept. These steps are a guide for your own authorized lab.

1. Run `net accounts` and check the lockout threshold. The tests need at least five consecutive failures.
2. Confirm that failed logons are audited: `auditpol /get /subcategory:"Logon"`.
3. Copy the rule from [`detections/wazuh/`](../detections/wazuh/100100-windows-password-guessing.xml) to `/var/ossec/etc/rules/` on the manager. Make sure ID 100100 is free, and that no other rule uses `if_matched_sid` with 60122. The lab itself used the [original rule](../detections/wazuh/README.md), which should not be deployed.
4. Check the configuration with `/var/ossec/bin/wazuh-analysisd -t`, then restart the manager.
5. At the Windows sign-in screen, enter a wrong password five times within 60 seconds for the test account.
6. Export the events on the endpoint:

   ```powershell
   Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4625; StartTime = (Get-Date).AddMinutes(-10) } |
     Select-Object TimeCreated, Id, RecordId, Message |
     Export-Csv live.csv -NoTypeInformation -Encoding utf8
   ```

7. Export the matching lines from `/var/ossec/logs/alerts/alerts.json`, adjust `config/scenarios.json` (including `windows_utc_offset`), and run the tool.

Repeat with the negative scenarios, and with the live check of 60204 described in [detection engineering](detection-engineering.md#interaction-with-rule-60204).
