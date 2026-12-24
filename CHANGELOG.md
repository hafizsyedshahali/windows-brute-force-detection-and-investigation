# Changelog

## 1.0.0 - 2026-12-24

First public version.

- Custom Wazuh rule 100100, corrected after an offline regression test. Live validation is pending.
- The original lab rule, kept byte for byte as historical evidence. Do not deploy it.
- Sanitized evidence with a provenance map and public SHA-256 manifest.
- `bruteforce_investigator` package, a rewrite of the three lab scripts. The originals are kept unmodified in `scripts/original/`.
- The original rule suppresses built-in rule 60204. See [detection engineering](docs/detection-engineering.md#interaction-with-rule-60204).
- Tests on synthetic input, on the published evidence, and of the original pipeline.

### Changed from the lab scripts

| Lab scripts | Package |
|---|---|
| Events sorted by timestamp text, which is wrong when UTC offsets differ | Parsed to UTC, sorted by source event time, unique key as tie-breaker |
| A missing file ended in a traceback | Clear message, exit code 3 |
| Exactly one custom alert supported | Any number, one incident each |
| Missing `previous_output` raised `KeyError` | Recorded as an issue; the incident fails validation |
| `record_ids` listed in `previous_output` order | Listed chronologically |
| Report contained the current time | Same input gives the same bytes; a timestamp is optional |
| Wazuh alerts checked only against themselves | Also reconciled field by field with the native Windows export |

The lab scripts' own fix for the `KeyError: 'system'` failure is described in [troubleshooting](docs/troubleshooting.md).
