# Execution status

This repository is delivered without live environment results. Fill in the status, actual execution date, versions and evidence link after each test. Packaging unit tests exercise the code and fixtures, not external security engines.

| Check | Status | Evidence |
| --- | --- | --- |
| Python unit/static validation | See packaging-checks.txt | Packaging only |
| Wazuh stack / dashboard login | Pending lab execution | |
| Wazuh logtest rule matching | Pending lab execution | |
| Manager synthetic replay and benign control | Pending lab execution | |
| Indexer query | Pending lab execution | |
| Native FIM canary | Pending lab execution | |
| Ansible staging idempotence | Pending runner/lab execution | |
| Authorized VM audit baseline | Optional / pending | |
| YARA positive and negative controls | Pending runner/lab execution | |
| Suricata offline PCAP | Pending runner/lab execution | |
| Trivy / Gitleaks | Pending runner/lab execution | |
| GitHub Actions five jobs | Pending upload | |
| Endpoint enrollment, SCA and vulnerability remediation | Optional / pending | |
| Incident exercise report | Pending lab execution | |
| AWS read-only posture | Optional / pending | |
| Dashboard screenshots and evidence publication | Pending review | |

Do not copy metrics from the companion DevOps project into this cybersecurity project.

## Version 2 additions

| Check | Status |
| --- | --- |
| Dashboard CA/hostname-verified HTTPS | Pending live lab |
| Manual live Wazuh workflow | Pending actual run |
| Endpoint active export | Pending live agent |
| SCA/OpenSCAP result extraction | Pending actual scan |
| Synthetic incident correlation | Pending matching live reports |
| Published evidence index | Generated; no live results supplied |

See [published evidence](published-evidence.md) and [v2 guide](next-version.md).
