# Published execution evidence

Generated from reviewed summaries. Missing or invalid reports remain pending. A passing evidence extraction is not a security/compliance certification.

| Capability | Evidence status | Observed results | Report |
| --- | --- | --- | --- |
| Wazuh rule matching | Reviewed report present | 4/4 controls passed | [rule-test-summary.json](../evidence/published/rule-test-summary.json) |
| Manager synthetic replay | Reviewed report present | 4/4 controls passed; maximum observed detection upper bound 3.771 s | [replay-summary.json](../evidence/published/replay-summary.json) |
| Indexed synthetic alerts | Reviewed report present | 4/4 controls passed | [indexer-summary.json](../evidence/published/indexer-summary.json) |
| Manager native FIM | Reviewed report present | Native file-added event observed | [fim-summary.json](../evidence/published/fim-summary.json) |
| Dashboard HTTPS check | Reviewed report present | CA and hostname verified (no login assertion) | [dashboard-summary.json](../evidence/published/dashboard-summary.json) |
| Authenticated dashboard screenshots | Reviewed report present | 4 reviewed screenshot view(s); authenticated UI | [dashboard-browser-summary.json](../evidence/published/dashboard-browser-summary.json) |
| Supplemental security dashboard screenshots | Reviewed report present | 2 reviewed screenshot view(s); authenticated UI | [dashboard-security-views-summary.json](../evidence/published/dashboard-security-views-summary.json) |
| Ansible execution and idempotence | Reviewed report present | stage mode: second-run changes 0 | [ansible-summary.json](../evidence/published/ansible-summary.json) |
| Suricata offline detection | Reviewed report present | See report for scope and results | [suricata-summary.json](../evidence/published/suricata-summary.json) |
| YARA marker detection | Reviewed report present | See report for scope and results | [yara-summary.json](../evidence/published/yara-summary.json) |
| GitHub Security CI | Reviewed report present | 5/5 jobs successful | [ci-summary.json](../evidence/published/ci-summary.json) |
| Read-only S3 posture | Pending / no valid published report | - | - |
| Native endpoint active (export) | Reviewed report present | See report for scope and results | [agent-summary.json](../evidence/published/agent-summary.json) |
| SCA result export | Reviewed report present | 1 policies; 127 passed, 118 failed, 34 other/invalid checks (as exported) | [sca-summary.json](../evidence/published/sca-summary.json) |
| OpenSCAP result export | Reviewed report present | 219 passed; 127 failed; 0 errors | [openscap-summary.json](../evidence/published/openscap-summary.json) |
| Targeted OpenSCAP remediation follow-up | Reviewed report present | 15 passed; 0 failed; 0 errors | [openscap-followup-summary.json](../evidence/published/openscap-followup-summary.json) |
| Full-profile OpenSCAP post-audit | Pending / no valid published report | - | - |
| Synthetic incident correlation | Reviewed report present | Replay/indexer correlation verified; analyst exercise review documented separately | [incident-review-summary.json](../evidence/published/incident-review-summary.json) |

**Dashboard gallery:** 6 distinct authenticated screenshot view(s) with matching published hashes. The [README gallery](../README.md#live-wazuh-dashboard) presents the retained views.

Review the scopes and exact measurements in each report. The dashboard check does not prove login; SCA/OpenSCAP imports can contain failing controls. Synthetic correlation is distinct from real incident response; the human review for this exercise is documented in [the triage report](../incident-response/reports/synthetic-replay-2026-12-04.md). See the [endpoint remediation report](endpoint-remediation.md) for the targeted follow-up scope and residual findings.

For headless browser capture, reviewed screenshots, and a full-profile post-audit, see [v3 completion guide](v3-completion.md). Screenshots are separate from HTTPS readiness and must be reviewed before publication.
