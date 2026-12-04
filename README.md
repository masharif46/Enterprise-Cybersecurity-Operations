# Enterprise Cybersecurity Operations

**Independent defensive engineering project by Mostafa Al-Amin**

[![Security CI](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions/workflows/security-ci.yml/badge.svg)](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions/workflows/security-ci.yml)

I built a reproducible security operations lab to test the path from a Linux event to an indexed alert and a triage decision. It combines Wazuh SIEM/XDR, custom detection rules, endpoint assessment, and security checks in GitHub Actions.

[Case study](docs/case-study.md) · [Triage report](incident-response/reports/synthetic-replay-2026-12-04.md) · [Evidence index](docs/published-evidence.md) · [Run the lab](#quick-start)

## Verified results

| Area | Observed result | Evidence |
| --- | --- | --- |
| Detection and alert indexing | Three synthetic events triggered the expected rules. A benign heartbeat stayed quiet. All four case outcomes matched across the Wazuh manager and indexer using the same run ID. | [Rule test](evidence/published/rule-test-summary.json) · [Replay](evidence/published/replay-summary.json) · [Indexer](evidence/published/indexer-summary.json) |
| File integrity monitoring | Wazuh reported a file addition in the manager’s monitored test directory under rule 554. | [FIM report](evidence/published/fim-summary.json) |
| Endpoint assessment | Enrolled a native Ubuntu agent, documented CIS findings, and verified 15 selected controls in a targeted OpenSCAP rescan. | [Agent report](evidence/published/agent-summary.json) · [Remediation notes](docs/endpoint-remediation.md) · [Targeted rescan](evidence/published/openscap-followup-summary.json) |
| Automation and CI | The staged Ansible baseline reported zero changes on its second run. The recorded Security CI run on commit `490408b` passed all five jobs, including Trivy and Gitleaks scans. This is historical execution evidence; rerun CI for later commits. | [Ansible report](evidence/published/ansible-summary.json) · [Recorded CI run](evidence/published/ci-summary.json) |
| Offline detection | Suricata produced the expected alert from a synthetic PCAP. YARA matched the harmless marker and left the benign fixture unmatched. | [Suricata report](evidence/published/suricata-summary.json) · [YARA report](evidence/published/yara-summary.json) |

## Live Wazuh dashboard

### Threat Hunting

![Wazuh Threat Hunting dashboard showing alert totals, authentication activity, and alert trends](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/threat-hunting.png)

The six views in this section were captured after signing in to the local Wazuh 4.14.11 lab over verified HTTPS. See the [original capture report](evidence/published/dashboard-browser-summary.json) and the [supplemental capture report](evidence/published/dashboard-security-views-summary.json).

### Overview

The overview capture records the API and index-pattern initialization checks, rather than a fully loaded monitoring overview.

![Wazuh overview showing API and index pattern checks](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/overview.png)

### File Integrity Monitoring

![Wazuh File Integrity Monitoring dashboard showing file creation and deletion alerts](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/file-integrity.png)

### Configuration Assessment

The December 4 post-remediation assessment for `soc-lab-endpoint` recorded 127 passed checks, 118 failed checks, and 34 that did not apply under the CIS Ubuntu 24.04 benchmark. Wazuh displayed a 51% score. [Reviewed SCA report](evidence/published/sca-summary.json)

![Wazuh Configuration Assessment dashboard showing the selected lab endpoint and its CIS benchmark results](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/configuration-assessment.png)

### Vulnerability Detection

Wazuh groups findings by severity and shows which findings are pending evaluation. Endpoint inventory details are redacted.

![Wazuh Vulnerability Detection showing severity totals and trends, with endpoint inventory details redacted](evidence/published/screenshots/dashboard-capture-c142093d1cda406e8a8d5fc079e7bdef/vulnerability-detection.png)

### MITRE ATT&CK

![Wazuh MITRE ATT&CK dashboard showing alert trends and breakdowns by tactic and technique](evidence/published/screenshots/dashboard-capture-c142093d1cda406e8a8d5fc079e7bdef/mitre-attack.png)

## Architecture and scope

![Lab architecture showing a Linux agent and synthetic events feeding the Wazuh manager, indexer, and dashboard](docs/architecture.svg)

The lab runs a single Wazuh manager, indexer, and dashboard with Docker Compose. The dashboard and agent ports bind to loopback, and active response is disabled. A native Linux agent provides endpoint inventory and assessment data. Python scripts correlate detections across the manager and indexer and verify dashboard sign-in with Playwright.

The detection exercise used synthetic events. Endpoint assessment figures reflect the recorded lab scans, and residual CIS findings and a full post-remediation audit remain open. See the [deployment guide](docs/deployment-guide.md), [detection catalog](docs/detection-catalog.md), and [threat model](docs/threat-model.md).

## Quick start

Use a dedicated Linux VM with at least **4 vCPUs, 8 GB RAM, and 50 GB free disk**, plus Docker Engine, Compose v2, Python 3.11+, Git, and Make. The offline checks can run without Docker.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
make test validate
```

On the dedicated VM, set the indexer’s kernel requirement, start the stack, and check dashboard readiness.

```bash
sudo sysctl -w vm.max_map_count=262144
CONFIRM_LAB=YES make prepare lab-up
make lab-status
make dashboard-check
```

Preparation downloads the Wazuh version pinned in [wazuh/version.txt](wazuh/version.txt) and creates private credentials and certificates under `.lab/`. Keep this directory with the persistent volumes. Use the [deployment guide](docs/deployment-guide.md) for dashboard access and TLS setup or the [browser capture guide](docs/browser-capture.md) for headless sign-in and screenshots.

### Reproduce the detection exercise

```bash
make rule-test
CONFIRM_LAB=YES make replay
CONFIRM_LAB=YES make fim
```

Wait for the manager’s initial syscheck scan before running FIM. Copy the exact passing replay report path printed by `make replay` into `REPORT` for `make indexer-check REPORT=...`. Use the replay run ID in the dashboard’s `data.run_id` filter to review the matching alerts.

### Additional checks

```bash
python -m pip install -r requirements-ansible.txt
make ansible-stage
# Optional offline engines for Debian/Ubuntu
sudo apt-get install -y suricata yara
make suricata yara
```

Run `CONFIRM_LAB=YES make lab-down` to stop the stack and retain volumes and credentials. See the [cleanup guide](docs/deployment-guide.md#cleanup) for teardown options.

## Project documentation

| Guide | What it covers |
| --- | --- |
| [Linux baseline](docs/security-baseline.md) · [Endpoint setup](docs/endpoint-guide.md) | Ansible staging, agent enrollment, and assessment collection |
| [Triage runbook](incident-response/runbooks/triage.md) · [Vulnerability management](docs/vulnerability-management.md) | How to investigate detections and review findings |
| [Evidence publishing](docs/evidence-workflow.md) · [V3 follow-up](docs/v3-completion.md) | How to reproduce and review results, including the remaining CIS audit |
| [V2 upgrade notes](docs/next-version.md) · [Execution checklist](docs/test-results.md) | Historical milestones and current evidence status |
| [Enterprise DevOps Infrastructure](https://github.com/masharif46/Enterprise-DevOps-Infrastructure) | Companion infrastructure portfolio project |

## License

Original lab code is [MIT licensed](LICENSE). Upstream tools retain their own licenses. [References](docs/references.md) · [Security policy](SECURITY.md)
