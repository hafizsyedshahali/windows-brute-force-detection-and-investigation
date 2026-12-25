# Security

## Reporting

If you find a vulnerability in the code, or sensitive data that should not be here, please do not open a public issue. Use GitHub's private vulnerability reporting for this repository, or the contact details at [shahali.dev](https://shahali.dev).

## Using this repository safely

- The Python tool only reads evidence. It refuses to write inside the evidence directory, opens no network connections and takes no response actions.
- Evidence is treated as untrusted input. Field values are escaped before they reach the Markdown report. The CSV output is not hardened against spreadsheet formulas, so import it as text if your evidence comes from an untrusted source.
- Generate failed logons only on systems you own or are authorized to test. Check the account lockout policy first.
- Do not deploy the original rule in `detections/wazuh/historical/`. In offline tests it stops built-in rule 60204 from detecting slow guessing and spraying; see [detection engineering](docs/detection-engineering.md#interaction-with-rule-60204).
- The recommended rule has only been checked offline. Test it in your own lab before you rely on it.

## Data left out

- The 24-hour logon baseline rows, which contained a personal account identifier. Only counts are published.
- The real hostnames, endpoint IP address, account SID, Wazuh agent ID and logon session ID, which are replaced with fixed pseudonyms.
- Wazuh configuration, credentials and enrollment keys, which were never part of the evidence set.

The [evidence guide](evidence/README.md) lists every published and withheld file.
