# Limitations

**The environment**

- One standalone Windows workstation in a home lab.
- Local, interactive password guessing by the lab owner. No remote brute-force attack was demonstrated.
- No account was compromised. The one successful logon was part of a test.
- No containment action was taken, automatic or manual.

**The detection**

- Whether the rule separates two domains with the same user name was not tested.
- Separation between agents and between source addresses was not tested.
- False-positive and false-negative rates in production are unknown.
- The original rule 100100 stops built-in rule 60204 from counting these failures. This was [reproduced offline](detection-engineering.md#interaction-with-rule-60204) with Wazuh's engine code, not on the live manager.
- The recommended rule has never run on a live manager. All live results come from the original rule.
- The four-failure test probably ran before the rule was loaded.
- Offline replay with `wazuh-logtest` did not reproduce the Windows decoding chain.

**The evidence**

- The files are a selection, not the full event stream.
- The original manifests are unsigned and were made after the tests.
- Wazuh version, lockout policy, clock synchronization and the export queries were not recorded.
- No dashboard screenshots were taken, so none are shown.

**The code**

- The original 18 tests mainly check evidence and reports, not program logic.
- The rewritten package has only been run on exported evidence. It has not been deployed in the lab.
- The peak-failure figure models what the rule is meant to do. It does not run Wazuh's engine.
