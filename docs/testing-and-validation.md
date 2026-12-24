# Testing and validation

All live results on this page come from the original lab rule. See [Wazuh rule 100100](../detections/wazuh/README.md) for the recommended version.

## Detection scenarios

![Five scenarios on a time axis; only the one with five failures on one account triggers rule 100100](../assets/charts/detection-test-matrix.svg)

| Scenario | Events | Most failures on one account in 60 s | Rule 100100 |
|---|---:|---:|---|
| Four failures, initial detection test | 4 | 4 | No alert |
| Five failures, one account | 5 | 5 | **Alert on the fifth** |
| Two failures, then a success | 3 | 2 | No alert |
| Three failures, 146 s gap, two failures | 5 | 3 | No alert |
| Five failures across two accounts | 5 | 3 | No alert |

In the scenarios without a custom alert, each failed-logon record has its own alert, and that alert is 60122. This is stronger than an empty search result.

**The four-failure test probably ran before the custom rule was loaded.** The `firedtimes` counter for 60122 reached 4 at 14:21 and was back at 1 by 14:39. Wazuh clears it when the hour changes or the manager restarts, and the hour had not changed. A restart to load the new rule is the likely reason. The better evidence for "four is not enough" is the positive test, where the first four failures stayed at level 5.

## Automated tests

| Suite | Input | What it shows |
|---|---|---|
| `test_events.py`, `test_correlation.py`, `test_cli.py` | Synthetic | The code handles good and bad input correctly |
| `test_evidence.py` | Published evidence | The published figures can be recalculated |
| `test_original_regression.py` | Lab scripts and evidence | The original pipeline and its 18 tests still give the original results |

```bash
python3 -m unittest discover -s tests -t .
```

The original 18 tests read finished report files. They catch changes in the results, but would still pass if the scripts were broken. The new suites run the code itself.

None of these tests runs Wazuh, and none could have found the [effect on rule 60204](detection-engineering.md#interaction-with-rule-60204). The live alert is the evidence that the original rule works. The recommended rule has been checked offline only. CI checks that the rule file is well-formed XML, nothing more.
