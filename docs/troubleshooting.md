# Troubleshooting

## `KeyError: 'system'` while rebuilding the incident

**Symptom.** The first version of `reconstruct_incident.py` stopped with:

```text
    str(e["system"]["eventRecordID"])
KeyError: 'system'
```

**Cause.** One Wazuh alert contains the same kind of event in two shapes. The current event is parsed, and sits under `data.win`. The earlier events in `previous_output` are raw log lines, and each has `win` as its root key. The script joined the two lists as if they were alike.

**Fix.** Unwrap the root key when it is there:

```python
normalized_previous = [event["win"] if "win" in event else event for event in previous]
```

The package does this in one function, `unwrap_windows_event()`, which also rejects anything that is not a Windows event. Both lab versions are kept in [`scripts/original/`](../scripts/original), and a test confirms that the first still fails this way.

**Lesson.** Check the shape of data at the point where two sources are joined, even when both come from the same alert.

## Offline replay with `wazuh-logtest`

I tried to replay the failures offline before the live test. It did not work: as noted during the lab, the input was decoded as generic JSON, so the Windows rules never ran. Rule 60000 requires the `windows_eventchannel` decoder, which normally handles events arriving from an agent's EventChannel collector.

The saved evidence is thin:

| File | Content |
|---|---|
| `logtest-input.jsonl` (published) | Four events, each with a `win` root key |
| Three output files (withheld) | 2, 5 and 6 newline characters, nothing else |

The outputs contain no decoder trace. The "generic JSON" result is therefore my lab observation, not something the evidence proves, and the number of blank lines means nothing. The live test on the endpoint is the evidence for the rule.
