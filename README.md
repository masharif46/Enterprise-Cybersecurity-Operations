# Enterprise Cybersecurity Operations

**Independent defensive engineering portfolio | Mostafa Al-Amin**

[![Security CI](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions/workflows/security-ci.yml/badge.svg)](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions/workflows/security-ci.yml)

Linux infrastructure defense, detection engineering, SIEM/XDR, security automation, and incident-response evidence. A companion to [Enterprise DevOps Infrastructure](https://github.com/masharif46/Enterprise-Devops-Infrastructure).

This repository is a runnable lab starter, not a claim of completed SOC operations, production deployment, or compliance certification. It is intended for systems you own or have explicit permission to monitor. All injected detection events are synthetic; no malicious code or real attack traffic is used.

![Proposed lab architecture](docs/architecture.svg)

## Live Wazuh dashboard

Captured after signing in to the local Wazuh 4.14.11 lab over verified HTTPS. See the [capture report](evidence/published/dashboard-browser-summary.json) and [published evidence index](docs/published-evidence.md).

### Overview

![Wazuh overview showing API and index pattern checks](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/overview.png)

### Threat Hunting

![Threat Hunting dashboard with alert totals, authentication activity, and alert trends](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/threat-hunting.png)

### File Integrity Monitoring

![File Integrity Monitoring dashboard showing file creation and deletion alerts](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/file-integrity.png)

### Configuration Assessment

The December 4 baseline for `soc-lab-endpoint` recorded 127 passed checks, 118 failed checks, and 34 that did not apply under the CIS Ubuntu 24.04 benchmark. Wazuh displayed a 51% score. See the [reviewed SCA report](evidence/published/sca-summary.json).

![Configuration Assessment dashboard showing the lab endpoint’s CIS benchmark results](evidence/published/screenshots/dashboard-capture-1f90b08c44ab4834b66049f0a9c8e9a7/configuration-assessment.png)

### Vulnerability Detection

Wazuh groups detected findings by severity and shows which findings are pending evaluation. Endpoint inventory details are redacted in this capture.

![Wazuh Vulnerability Detection showing severity totals and trends, with endpoint inventory details redacted](evidence/published/screenshots/dashboard-capture-c142093d1cda406e8a8d5fc079e7bdef/vulnerability-detection.png)

### MITRE ATT&CK

Wazuh groups alerts by ATT&CK tactic and technique and shows how those alerts change over time. Both new images are listed in the [supplemental capture report](evidence/published/dashboard-security-views-summary.json).

![Wazuh MITRE ATT&CK dashboard showing alert trends and breakdowns by tactic and technique](evidence/published/screenshots/dashboard-capture-c142093d1cda406e8a8d5fc079e7bdef/mitre-attack.png)

## Version 3 — headless browser and audit completion

The v2 evidence includes 14 reviewed aggregate reports, the incident exercise, and the targeted remediation results. V3 adds six authenticated dashboard captures. The full post-remediation CIS audit and residual endpoint findings are still open. See the [v3 completion guide](docs/v3-completion.md) and [headless browser capture guide](docs/browser-capture.md).

## Version 2 — historical live validation and evidence

Start with the [v2 upgrade and remaining execution guide](docs/next-version.md). This version preserves the uploaded CI and dependency updates and adds a manually dispatched live Wazuh workflow, TLS-verified dashboard readiness, native endpoint and assessment evidence import, synthetic incident correlation, and a [generated evidence index](docs/published-evidence.md). These are runnable tools, not pre-recorded security results. At v2, actual dashboard screenshots were blocked; v3 adds a headless capture tool and still requires human review.

## What is implemented

| Capability | Implementation | Live verification |
| --- | --- | --- |
| SIEM / XDR | Wazuh manager, indexer and dashboard, pinned upstream Compose stack | `make lab-up`, dashboard login |
| Detection engineering | Custom JSON rules, positive and negative controls | `make rule-test`, `make replay` |
| Indexed security events | TLS-verified indexer query, matched run ID | `make indexer-check REPORT=...` |
| Native file integrity monitoring | Create a harmless file in the dedicated manager directory | `make fim` |
| Linux baseline | Ansible restricted file permissions, candidate SSH policy, scoped auditd rule | `make ansible-stage`, optional `make ansible-vm` |
| Network detection | Suricata offline PCAP with one marker and one benign packet | `make suricata` |
| File detection | YARA harmless marker with negative control | `make yara` |
| Detection portability | Sigma example and contextual ATT&CK mapping | Static reference; no Sigma backend conversion claimed |
| Vulnerability and secret scanning | Trivy and Gitleaks | `make scan`, `make secrets`, optional `make image-scan` |
| Endpoint assessment | Native Wazuh agent, SCA and package inventory lab guide | Manual, on authorized endpoint |
| Incident response | Triage/remediation runbooks and report templates | Manual simulated incident exercise |
| Cloud posture | Read-only check of one approved S3 bucket | Optional `make aws-audit`; no provisioning |
| DevSecOps | Five independent GitHub Actions jobs; optional GitLab CI | Actual workflow run required |
| Evidence | Summary reports and review-gated publication | `make publish`, `make ci-evidence` |

Zeek, Falco, cloud log ingestion and production-grade multi-node SOC architecture are optional future extensions, not deployed components in this release. OpenSCAP and real endpoint vulnerability review have guided steps, not pre-recorded results.

## Quick start (Linux disposable VM)

For the Wazuh single-node stack use **at least 4 vCPUs, 8 GB RAM, 50 GB free disk**; extra capacity is useful. Use Linux with Docker Engine, recent Docker Compose v2, Python 3.11+, Git and Make. Docker privileges are root-equivalent. Do not use a production or shared VM. The offline tests can run without Docker.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
make test validate
```

Set the required indexer kernel setting on the disposable Docker host, then prepare and start:

```bash
sudo sysctl -w vm.max_map_count=262144
CONFIRM_LAB=YES make prepare lab-up
make lab-status
```

`make prepare` downloads the official version specified in `wazuh/version.txt`, generates private passwords, adjusts Compose port bindings and configures the test log and monitored directory. The generated stack, secrets and certificates live in `.lab/` (gitignored). It does not include pre-downloaded Wazuh images. First boot requires network access. Keep `.lab` alongside persistent volumes; do not re-generate passwords over existing state.

Open the dashboard using the verified certificate hostname as documented, or use the [headless browser capture](docs/browser-capture.md) on the lab host. Username: `admin`. Read the generated admin password privately from `.lab/credentials.json`; do not paste it into a screenshot or log. Verify the local self-signed certificate against the generated lab CA. See [deployment guide](docs/deployment-guide.md) for an SSH tunnel, certificate instructions, readiness and troubleshooting.

```bash
make rule-test
CONFIRM_LAB=YES make replay
CONFIRM_LAB=YES make fim
```

Each test prints the exact `evidence/raw/...json` path. Use the passing replay report for indexer verification:

```bash
make indexer-check REPORT=evidence/raw/ACTUAL_REPLAY_REPORT.json
```

Replace ACTUAL_REPLAY_REPORT.json with the exact printed filename. Review the dashboard's synthetic events using the run ID from the replay report, and use the v3 capture workflow for real reviewed screenshots.

### Additional checks

```bash
python -m pip install -r requirements-ansible.txt
make ansible-stage
# On Debian/Ubuntu lab VM, optional offline engines:
sudo apt-get install -y suricata yara
make suricata yara
```

For real endpoint enrollment, scoped VM baseline, vulnerability scans, and optional cloud audit, follow [Linux baseline](docs/security-baseline.md), [endpoint guide](docs/endpoint-guide.md), and [vulnerability management](docs/vulnerability-management.md). No SSH configuration is activated automatically.

### Stop without deleting evidence or data

```bash
CONFIRM_LAB=YES make lab-down
```

This preserves volumes and credentials. See [cleanup](docs/deployment-guide.md#cleanup) for intentional deletion on a disposable lab only.

## Evidence and case study

- [V3 completion guide](docs/v3-completion.md)
- [V2 upgrade and remaining tests](docs/next-version.md)
- [Published evidence index](docs/published-evidence.md) (`make evidence-summary`)

- [Historical v2 case study](docs/case-study.md)
- [Detection catalog](docs/detection-catalog.md)
- [Threat model](docs/threat-model.md)
- [Incident-response runbook](incident-response/runbooks/triage.md)
- [Test results and status](docs/test-results.md)
- [Evidence publishing guide](docs/evidence-workflow.md)
- [Published evidence](evidence/published/)

The CI badge reflects GitHub's actual workflow state after upload. The five jobs do not run the full Wazuh stack or provision AWS. Ansible CI runs on a temporary staging tree, not a hardened production host. Live lab results must be generated locally.

## Source and licensing

Original lab code is MIT licensed. Wazuh and other upstream tools retain their own licenses. This project does not bundle Wazuh binaries, images, or upstream configuration. See [references](docs/references.md). Review the security policy and verify dependency releases before running. Contributions should preserve least privilege, safe defaults and honest evidence.
