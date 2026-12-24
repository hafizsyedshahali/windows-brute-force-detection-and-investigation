# Detection engineering

## Rule chain

```mermaid
flowchart TD
    A["60000 → 60001<br/>Windows event, Security channel"] --> B["60104<br/>audit failure"]
    B --> C["60105<br/>logon failure"]
    C --> D["60122, level 5<br/>Event ID 4625"]
    D --> E{"5 within 60 s,<br/>same user and domain?"}
    E -- "yes" --> F["100100, level 10<br/>T1110.001"]
    E -- "no" --> G["Stays at level 5"]
```

The lab evidence holds copies of 60000, 60001, 60122 and 60204. Rules 60104 and 60105 come from the [Wazuh 4.14.11 ruleset](https://github.com/wazuh/wazuh/blob/v4.14.11/ruleset/rules/0580-win-security_rules.xml). Wazuh's rules are GPLv2 and are referenced here, not redistributed.

## Why correlate on the account

| | Built-in 60204 | Custom 100100 |
|---|---|---|
| Counts | Group `authentication_failed` | Rule 60122 |
| Threshold | 8 in 240 s | 5 in 60 s |
| Same | Source IP address | Target user name and domain |
| Level | 10 | 10 |
| ATT&CK | T1110 Brute Force | T1110.001 Password Guessing |

Grouping by IP address misses guessing that is spread over several sources, and says little for console logons, where the address is always loopback. Grouping by account answers a different question: is one identity under pressure?

## Behaviour seen in the lab

- The first four failures raised 60122. The fifth raised 100100, with the previous four in `previous_output`.
- Five failures split three and two between accounts did not raise 100100, although they fell within about nine seconds.
- Three failures, a 146-second gap, then two more did not raise it either.

## Behaviour inferred from source code

These points come from reading the Wazuh 4.14.11 analysis engine ([`eventinfo.c`](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/eventinfo.c), [`analysisd.c`](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/analysisd.c), [`rules_list.c`](https://github.com/wazuh/wazuh/blob/v4.14.11/src/analysisd/rules_list.c)). **None was tested in the lab.**

- **Correlation is per agent.** Events from other agents are skipped unless `global_frequency` is set. Guessing one domain account across many hosts would not add up.
- **The window uses manager time.** Events delayed in the agent queue and delivered together could look like a burst. The companion project measured a backlog of 244.6 seconds.
- **A success does not reset the count.** The search only looks at earlier 60122 events. The "two failures, then a success" test never came near the threshold, so it does not show this either way.
- **Repeat alerts need new events.** After an alert, four more failures would stay at level 5 and the next would alert again.
- **Matching is case-sensitive.** `Admin` and `admin` count as two accounts.

### Interaction with rule 60204

The intention was to add account-based correlation beside the built-in IP-based rule. The source suggests that **loading 100100 may stop 60204 from counting ordinary failed logons**:

1. `if_matched_sid` in rule 100100 gives rule 60122 its own event list (`OS_MarkID`). No stock 4.14.11 rule does this for 60122.
2. When an alert is stored, the engine adds it to the rule's own list, *else if* there is none, to its group lists. 60122 events would then no longer reach the group list that 60204 reads.

If so, a slow attack, such as eight failures in 200 seconds from one address, would raise 60204 on a stock manager but nothing above level 5 with 100100 loaded.

**To check:** in the lab, make eight failures 20 seconds apart, once without rule 100100 and once with it. No 60-second window holds five failures, so only 60204 should be able to fire. Confirm that the account lockout threshold allows eight failures.

**Possible fix, also untested:** use `<if_matched_group>authentication_failed</if_matched_group>` in 100100 instead of `if_matched_sid`, so both rules read group lists. The published rule stays as it was in the lab.

## ATT&CK mapping

Wazuh maps 60122 to T1531, Account Access Removal, under Impact. 100100 maps to T1110.001, under Credential Access. A single failed logon has many causes, and T1531 is one reading of it, for example a user who has been locked out. Repeated wrong passwords for one existing account fit password guessing better. The difference reflects what each rule can see, and is not an error in the built-in ruleset.

## False positives and false negatives

Production rates are unknown. Likely cases:

| Case | Effect |
|---|---|
| Service, scheduled task or phone with an old password | False positive, often at regular intervals |
| User mistyping after a password change | False positive |
| Four or fewer failures per minute | Missed by 100100, and possibly by 60204 as described above |
| Password spraying, a few guesses on many accounts | Missed by design; needs distinct accounts counted per source |
| Many sources, one account, one host | Should be detected; not tested |
| Attempts on accounts that do not exist | Counted too, because 60122 matches every 4625. SubStatus `0xC0000064` tells them apart |

**Lockout:** if the account locks after fewer than five failures, further attempts are still logged as 4625 but with a different status, and the lockout itself is Event ID 4740. The lab's lockout policy was not recorded.

**Local and remote:** every test logon was type 2, interactive, from 127.0.0.1. Remote attempts normally appear as type 3 (network) or type 10 (RemoteInteractive). The rule does not filter on logon type, so they should match, but this was not tested.
