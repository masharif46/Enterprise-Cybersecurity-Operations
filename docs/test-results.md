# Execution checklist — v2 and v3 follow-up

Recorded execution evidence dated 2026-12-04, including the subsequent v3 screenshot manifests. “Complete” means the stated evidence exists; it does not mean every endpoint control passed. Details and allowlisted aggregate reports: [published evidence](published-evidence.md). Raw exports remain private and are not committed.

| Checklist item | Status | Evidence / remaining work |
| --- | --- | --- |
| Upload v2 to GitHub | Complete | `security-v2`, commit `490408b`; pushed to origin. |
| Pass Security CI | Complete for recorded commit; refresh for latest | Run [47311151401](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions/runs/47311151401), 5/5 jobs successful. |
| Deploy Wazuh | Complete | Local manager, indexer, dashboard running in the lab. |
| Verify dashboard and login | Complete for recorded lab | CA/hostname-verified HTTPS and later authenticated browser rendering are recorded in the [core capture manifest](../evidence/published/dashboard-browser-summary.json). |
| Validate detection rules | Complete | 4/4 synthetic logtest controls passed. |
| Verify synthetic alert ingestion | Complete | Replay: 4/4 controls, benign control quiet, no unexpected events. |
| Verify indexed alerts | Complete | Matching replay run ID; 4/4 controls found in the indexer. |
| Test native FIM | Complete | File-added event observed, rule 554. |
| Execute Ansible idempotence | Complete | Staging ran twice; second-run changes 0. No live system hardening claimed. |
| Pass vulnerability and secret scans | Complete for CI scope | Trivy filesystem and secrets scan CI jobs succeeded. This does not imply endpoint baseline compliance. |
| Verify Suricata and YARA | Complete for offline fixtures | Synthetic offline PCAP and harmless marker/benign fixture checks passed. |
| Complete native endpoint assessment | Partial; findings open | Active agent rescanned after selected fixes. SCA now has 127 passed, 118 failed, 34 not applicable. A targeted USG rescan passed 15 selected controls; full profile remediation and audit remain outstanding. See [endpoint remediation report](endpoint-remediation.md). |
| Complete incident investigation | Complete for synthetic exercise | Matching replay/indexer evidence reviewed and documented in [exercise report](../incident-response/reports/synthetic-replay-2026-12-04.md). No real incident occurred. |
| Capture real dashboard screenshots | Complete | Six reviewed PNGs are referenced by the [core manifest](../evidence/published/dashboard-browser-summary.json) and [supplemental manifest](../evidence/published/dashboard-security-views-summary.json). Overview shows initialization checks. |
| Publish case study and evidence | Complete | [Case study](case-study.md), generated [evidence index](published-evidence.md), and published aggregate summaries. |

## Endpoint assessment findings

- Wazuh SCA policy `cis_ubuntu24-04` baseline: 116 passed, 128 failed, 35 not applicable (279 total); latest rescan: 127 passed, 118 failed, 34 not applicable.
- OpenSCAP CIS Ubuntu 24.04 Level 1 Server full-profile baseline: 219 passed, 127 failed, 61 not applicable, 235 not selected (642 results). Targeted post-remediation audit: 15 selected rules passed; 627 were not selected.

These are actual assessment results, not pipeline failures or clean compliance assertions. Eleven Wazuh checks moved to pass after selected remediation; 118 failures remain. Review the [endpoint remediation report](endpoint-remediation.md) for what changed, residual categories, and why the full scan/reboot remain outstanding.

## Scope notes

Dashboard HTTPS validation alone is not a login test; the subsequent authenticated browser manifests are separate evidence. Security CI is distinct from live lab checks. Suricata/YARA results cover their fixtures only. AWS posture was not part of this run. Raw evidence and credentials are excluded from Git; published summaries contain allowlisted aggregate fields.
