# Evidence

All evidence comes from one authorized home-lab session on 24 December 2026.

| Folder | Class | Content |
|---|---|---|
| `sanitized/wazuh/` | Sanitized | Selected Wazuh alerts in JSON Lines, and the offline replay input |
| `sanitized/windows/` | Sanitized | The same events exported from the Windows Security log |
| `derived/` | Derived | Baseline counts and two extracts made during the lab |
| `original-reports/` | Derived | Output of the original lab scripts |
| `provenance/` | Metadata | Provenance map and public hash manifest |

The original lab rule is in `detections/wazuh/historical/`. The recommended rule was written afterwards and is not evidence.

Synthetic test input is kept apart, in `tests/fixtures/`.

## Provenance and verification

```mermaid
flowchart LR
    O["33 original files<br/>(private, read-only)"] --> V{"Hashes match the<br/>original manifests?"}
    V -- "33 of 33" --> C["Classify each file"]
    C --> B["9 published<br/>byte for byte"]
    C --> S["16 published<br/>sanitized"]
    C --> W["8 withheld"]
    W -. "counts from 2 files" .-> D["Baseline summary"]
    B --> M["Provenance map and<br/>public SHA-256 manifest"]
    S --> M
    D --> M
    M --> CI["Checked in CI"]
```

The original manifests cover 25 server files and 8 Windows files. [provenance-map.csv](provenance/provenance-map.csv) lists all 33 with their original hash, public hash, status and the reason for withholding. A byte-identical file has the same hash in both columns. A sanitized file cannot, so its original hash is a record that outsiders cannot check.

```bash
python3 scripts/verify_evidence.py
```

The hashes show that files have not changed since the manifests were made. The manifests were created after the tests and are unsigned, so they do not prove who collected the evidence or when.

## Sanitization

Each value was replaced everywhere with one fixed pseudonym, so events still correlate.

| Item | Published value |
|---|---|
| Endpoint hostname (both letter cases) | `lab-win-01`, `LAB-WIN-01` |
| Manager hostname | `lab-siem-01` |
| Endpoint IP address | `192.0.2.10` (documentation range) |
| Test account SID prefix | `S-1-5-21-1111111111-2222222222-3333333333` |
| Wazuh agent ID | `windows-agent` |
| Logon session ID of the test account | `0x1111111` |

Unchanged: test account names (`SOC-Lab-Test`, `SOC-Lab-Test02`), record IDs, timestamps, status codes, logon types and the loopback source address. Running the original scripts on the sanitized alerts gives the same reports as the originals, apart from the pseudonyms and the generation time.
