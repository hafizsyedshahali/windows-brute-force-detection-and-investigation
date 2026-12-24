# Wazuh rule 100100

| File | Status |
|---|---|
| [100100-windows-password-guessing.xml](100100-windows-password-guessing.xml) | **Recommended.** Checked offline; live validation pending |
| [historical/DO-NOT-DEPLOY-100100-original.xml](historical/DO-NOT-DEPLOY-100100-original.xml) | **Do not deploy.** The rule used in the lab, kept byte for byte as evidence |

The original stops built-in rule 60204 from detecting slow guessing and password spraying. The recommended version changes one line:

```diff
-    <if_matched_sid>60122</if_matched_sid>
+    <if_matched_group>authentication_failed</if_matched_group>
```

Load only one of them. With both loaded, the problem remains. All live results in this repository come from the original rule. The cause and the offline results are in [detection engineering](../../docs/detection-engineering.md#interaction-with-rule-60204).
