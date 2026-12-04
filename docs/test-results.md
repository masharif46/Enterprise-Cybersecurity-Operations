# Version 2 completion checklist

Evidence checked on 2026-12-04. “Complete” means the stated evidence exists; it does not mean every endpoint control passed. Details and allowlisted aggregate reports: [published evidence](published-evidence.md). Raw exports remain private and are not committed.

| Checklist item | Status | Evidence / remaining work |
| --- | --- | --- |
| Upload v2 to GitHub | Complete | `security-v2`, commit `490408b`; pushed to origin. |
| Pass Security CI | Complete | Run [47311151401](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions/runs/47311151401), 5/5 jobs successful. |
| Deploy Wazuh | Complete | Local manager, indexer, dashboard running in the lab. |
| Verify dashboard and login | Partial | CA/hostname-verified HTTPS evidence exists; actual interactive login/UI rendering remains unverified because browser access was unavailable. |
| Validate detection rules | Complete | 4/4 synthetic logtest controls passed. |
| Verify synthetic alert ingestion | Complete | Replay: 4/4 controls, benign control quiet, no unexpected events. |
| Verify indexed alerts | Complete | Matching replay run ID; 4/4 controls found in the indexer. |
| Test native FIM | Complete | File-added event observed, rule 554. |
| Execute Ansible idempotence | Complete | Staging ran twice; second-run changes 0. No live system hardening claimed. |
| Pass vulnerability and secret scans | Complete for CI scope | Trivy filesystem and secrets scan CI jobs succeeded. This does not imply endpoint baseline compliance. |
| Verify Suricata and YARA | Complete for offline fixtures | Synthetic offline PCAP and harmless marker/benign fixture checks passed. |
| Complete native endpoint assessment | Assessment complete; findings open | Agent active/export validated. SCA and OpenSCAP reports are captured; see counts below. Human triage/remediation and clean rescans remain outstanding. |
| Complete incident investigation | Complete for synthetic exercise | Matching replay/indexer evidence reviewed and documented in [exercise report](../incident-response/reports/synthetic-replay-2026-12-04.md). No real incident occurred. |
| Capture real dashboard screenshots | Blocked | Browser host unavailable; no screenshots fabricated. Capture after interactive access is restored. |
| Publish case study and evidence | Complete | [Case study](case-study.md), generated [evidence index](published-evidence.md), and published aggregate summaries. |

## Endpoint assessment findings

- Wazuh SCA policy `cis_ubuntu24-04`: 116 passed, 128 failed, 35 invalid (279 total).
- OpenSCAP CIS Ubuntu 24.04 Level 1 Server profile: 219 passed, 127 failed, 61 not applicable, 235 not selected (642 results).

These are actual assessment results, not pipeline failures or clean compliance assertions. Review failed/invalid rules against the host's intended role, document approved remediation, and rescan before claiming control compliance. No potentially disruptive remediation was applied automatically.

## Scope notes

Dashboard HTTPS validation is not a login test. Security CI is distinct from live lab checks. Suricata/YARA results cover their fixtures only. AWS posture was not part of this run. Raw evidence and credentials are excluded from Git; published summaries contain allowlisted aggregate fields.
