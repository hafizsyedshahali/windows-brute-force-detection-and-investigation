# Investigation methodology

1. **Verify integrity.** Check all 33 original files against their manifests before reading them.
2. **Establish the baseline.** Count logons in the 24 hours before the tests.
3. **Normalize.** Parse each alert, convert times to UTC and remove duplicates by agent, channel and record ID.
4. **Reconcile with the source.** Compare every alert with the native Windows record: event ID, time, user, domain, logon type, status, substatus and source address.
5. **Rebuild the incident.** Combine the alert's own event with the four in `previous_output`, then find each one among the individual alerts.
6. **Check the detection.** Same account, all failures, right count, within 60 seconds.
7. **Test the alternatives.** Run the same analysis on the negative scenarios.
8. **Decide.** Classify the activity and state what the evidence cannot show.

## Baseline

| Measure | Value |
|---|---:|
| Records | 531 |
| Successful logons (4624) | 270 |
| Special privileges assigned (4672) | 261 |
| Failed logons (4625) | 0 |
| Successful logons of type 5 (service) | 254 of 270 (94%) |

The export ends 13 minutes before the first test. It contains no 4625 rows, but the query that produced it was not kept, so the zero depends on that query having included 4625.

## Three kinds of time

| Measure | Value | Source |
|---|---:|---|
| Source event duration | 13.895 s | Windows `systemTime`, first to fifth failure |
| Manager alert duration | 13.892 s | Wazuh `timestamp`, first to fifth alert |
| Latency per alert, incident | 0.458 to 1.380 s | Difference between the two |
| Latency per alert, all 22 | 0.170 to 1.380 s | Difference between the two |

The two durations are nearly equal because the first and last alerts had almost the same delay. Latency compares two machines' clocks, and clock synchronization was not recorded, so treat it as approximate.

## An independent completeness check

Wazuh numbers each rule's alerts in `firedtimes`. For 60122, the counter runs from 1 to 11 without a gap across the positive, recovery and timeframe tests. No other 60122 alert was therefore left out of the selection between 14:39 and 14:55 local time.
