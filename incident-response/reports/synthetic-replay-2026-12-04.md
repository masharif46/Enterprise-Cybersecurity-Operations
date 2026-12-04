# Synthetic replay triage report — 2026-12-04

- Exercise date (UTC): 2026-12-04
- Scope: authorized local Wazuh lab; synthetic events only
- Classification: authorized synthetic exercise, not a real incident
- Run ID: `d3dcd0d0fcf844d3a012276002747437`
- Evidence: [manager replay summary](../../evidence/published/replay-summary.json), [indexer summary](../../evidence/published/indexer-summary.json), [correlation summary](../../evidence/published/incident-review-summary.json)
- Review completed: 2026-12-04 10:18 UTC

## Timeline

| UTC | Event / analyst action | Source |
| --- | --- | --- |
| 09:47:31 | Manager replay report recorded for four synthetic cases. | Replay report |
| 10:09:58 | Indexer query recorded for the same run ID and four cases. | Indexer report |
| 10:10:03 | Automated correlation check confirmed matching run ID and expected cases. | Correlation report |
| 10:18 | Manual review compared expected and observed rules, benign control, unexpected event list, and scope limitations; classified and closed this exercise. | This review |

## Analysis

The manager observed the expected rules for `auth-failure` (100101), `policy-violation` (100102), and `integrity-notice` (100103). The benign heartbeat had no observed rule, and the replay report listed no unexpected event IDs. The indexer returned the same four expected case outcomes under the matching run ID. The measured upper bound for the three synthetic detections was 3.771 seconds; the indexer query took 0.262 seconds.

The exercise behaved as expected within this fixture and observation window. No real host compromise, external attack, or production impact was investigated. Containment and recovery actions were not required and were not performed. These results do not establish coverage beyond the named fixtures.

## Closure

**Result:** Closed as a successful synthetic detection and correlation exercise. No real incident was opened. **Follow-up:** retain this scope and fixture limitation in portfolio claims; use the approved organization process for any real event. No remediation was performed.
