# Enterprise Cybersecurity Operations — case study (v2 with v3 follow-up)

**Project type:** Independent engineering portfolio / authorized defensive lab
**Role:** Linux and infrastructure security engineering
**Evidence date:** 2026-12-04
**Repository branch:** `security-v2`

## Objective and architecture

Demonstrate reproducible monitoring, detection validation, scoped Linux baseline automation, and incident-response reasoning without production systems or real attack traffic. The local lab uses Wazuh manager, indexer, and dashboard. Dashboard/agent interfaces are loopback-only; active response is disabled. See the [architecture](architecture.svg), [deployment guide](deployment-guide.md), and [detection catalog](detection-catalog.md).

## Observed results

| Area | Result |
| --- | --- |
| Security CI | 5/5 jobs succeeded on commit `490408b`; includes static/unit, Ansible staging idempotence, secrets, Trivy filesystem, and offline detection engine jobs |
| Wazuh rule tests | 4/4 synthetic controls matched expected outcomes |
| Manager replay and indexer | 4/4 synthetic controls observed by manager and indexer under the same run ID; benign heartbeat produced no alert; max measured detection upper bound 3.771 s |
| Native FIM | File-added event observed, Wazuh rule 554 |
| Ansible | Staged baseline executed twice; second-run changes: 0; this is staging, not host hardening |
| Suricata / YARA | Offline synthetic PCAP and harmless marker/benign controls passed; these do not establish general malware or network-threat coverage |
| Endpoint assessment | Active Wazuh agent. After selected remediation: SCA 127 pass, 118 fail, 34 not applicable; targeted USG follow-up passed 15 selected controls. The earlier full OpenSCAP profile had 219 pass and 127 fail. Remaining findings are open. |
| Dashboard (v2) | Local HTTPS response had CA and hostname verification. Browser login and rendered UI were not verified at that stage; see the v3 follow-up below. |

Detailed aggregate reports are in [published evidence](published-evidence.md). Evidence means the specific check passed; it is not a compliance certification or production assurance.

## Synthetic incident exercise

The matching replay and indexer records show three expected synthetic detections and one benign control with no unexpected events. The [exercise report](../incident-response/reports/synthetic-replay-2026-12-04.md) documents scope, triage, and limits. It is not a real compromise or customer incident.

## V3 dashboard evidence — December 4, 2026

The earlier browser-access blocker was resolved with headless Chromium. Two passing, operator-published manifests record authenticated rendering over verified HTTPS: [four core views](../evidence/published/dashboard-browser-summary.json) at 18:31 UTC and [two supplemental security views](../evidence/published/dashboard-security-views-summary.json) at 18:51 UTC. The six retained PNGs are Threat Hunting, Overview (API/index initialization), File Integrity Monitoring, Configuration Assessment, Vulnerability Detection and MITRE ATT&CK. The [README dashboard gallery](../README.md#live-wazuh-dashboard) links all six. They are evidence of rendered views, not proof that every chart or security control passed.

## Limitations and remaining work

The browser blocker described in v2 is historical; actual sign-in and reviewed screenshot evidence are now published. The [endpoint remediation report](endpoint-remediation.md) documents selected controls and remaining findings. A full post-change CIS audit, reboot, and further remediation remain outstanding in the supplied records. The CI result above is for the recorded commit, not a new verification of the latest release. AWS posture was not assessed. These limitations are explicitly retained in the [execution checklist](test-results.md).

## Engineering trade-offs

Single-node rather than production HA; private loopback rather than public exposure; safe synthetic events rather than attack activity; staged baseline rather than automated SSH/firewall changes. No production SLA, client results, clean endpoint assertion, or compliance certification is claimed.
