# Version 3 — close the remaining evidence gaps

Base: the operator's December 4, 2026 repository. The 14 historical JSON reports and two later browser manifests are retained. These are operator-provided results, not runtime results rerun during cleanup. See the [case study](case-study.md) and [execution checklist](test-results.md).

| Remaining task | V3 implementation | Actual status |
| --- | --- | --- |
| Authenticate and render Wazuh dashboard | [Headless Chromium](browser-capture.md) | Complete for recorded lab; both capture manifests passed |
| Publish actual screenshots | Private capture + hash-checked, explicit review | Six retained PNGs verified against two manifests |
| Full post-change CIS audit | Read-only audit guide + profile/scope validation | Pending maintenance and full audit |
| Remaining SCA controls | Review residual risks and retest selected changes | 118 failures in uploaded latest assessment |
| Reboot after approved remediation | Maintenance checklist | Pending; no reboot automated |
| Optional AWS posture | Existing read-only S3 audit | Optional, not executed |
| Fresh CI for latest commit | Existing five CI jobs + optional live browser step | Refresh the recorded CI report after the new commit passes |

## 1. Upgrade without disrupting the current lab

Extract v3 in a separate directory. On your existing branch, ensure a clean worktree, fetch latest changes and create an upgrade branch from the actual working branch (`security-v2` was recorded in the supplied case study). If your current branch is newer, use that branch instead. Back up private `.lab` state and raw evidence securely outside Git. Do **not** recreate the stack, remove volumes, regenerate certificates/passwords or overwrite local raw evidence.

```bash
git status
git switch -c security-v3
# Review and copy files from the extracted v3 root into this repository.
# Substitute the actual extraction path. No --delete.
rsync -av --exclude=.git --exclude=.lab --exclude=.venv --exclude=evidence/raw /path/to/Enterprise-Cybersecurity-Operations/ ./
git diff --stat
source .venv/bin/activate
make test validate
make lab-status
```

Verify historical evidence before committing; don't overwrite a newer locally generated report with an older copy. For browser install/capture/publication follow [browser capture](browser-capture.md).

## 2. Full CIS follow-up and residual remediation

The baseline full OpenSCAP audit was 219 pass, 127 fail, 61 not applicable, 235 not selected (642 results). The targeted follow-up was 15 pass, 627 not selected. Comparing those two as full profiles is invalid. The latest SCA totals were 127 pass, 118 fail, 34 other/invalid (279). Counts alone cannot identify which individual controls changed. Preserve the historical evidence.

The supplied [endpoint remediation report](endpoint-remediation.md) notes Docker/WireGuard/SSH dependency risks, a stopped full audit and a pending reboot. Schedule a maintenance window, verify console recovery and backups, test changes in a disposable clone, confirm network/SSH and Docker connectivity after each batch, and only then reboot if required. This version deliberately makes no unattended changes to firewalls, SSH, PAM, storage or kernel settings. On Ubuntu 24.04 with USG already installed and authorized, run an **audit only** on the intended endpoint, not a global fix:

```bash
sudo usg audit cis_level1_server
```

Allow sufficient time and disk space; the earlier scan stopped while traversing Docker data. Do not kill it merely because it takes longer than five minutes. Avoid concurrent resource-heavy jobs, review resource usage, and stop only if necessary to protect service availability. Do not publish HTML/XML exports. USG saves reports in `/var/lib/usg/`. Identify the completed XML by timestamp, then copy it privately to `evidence/raw/full-post-audit.xml` (use appropriate permissions; do not loosen report access). Verify the profile is the unmodified `cis_level1_server` profile; different profiles or tailored rule sets must be reported separately. If USG is unavailable, follow the existing OpenSCAP guide for the exact matching data stream/profile.

With actual raw baseline XML available:

```bash
CONFIRM_SAME_ENDPOINT=YES make full-audit-compare \
  BASELINE=evidence/raw/full-baseline.xml REPORT=evidence/raw/full-post-audit.xml
```

Without raw baseline XML, compare only against the preserved historical aggregate (same profile, total and selected counts required):

```bash
CONFIRM_SAME_ENDPOINT=YES make full-audit-evidence REPORT=evidence/raw/full-post-audit.xml
```

The operator must confirm same authorized endpoint, benchmark version/configuration and chronological order; the comparator cannot prove endpoint identity from the published baseline. If rule IDs or scope differ, do not force comparison. Raw comparison checks the same rule universe and selection and reports transitions; historical aggregate comparison reports only counts, not individual transitions. A passing parser means evidence was extracted, not that all controls passed. Residual failures stay visible. Use the exact printed report path and review it before publishing:

```bash
CONFIRM_PUBLICATION=YES make publish REPORT=evidence/raw/ACTUAL_OPENSCAP_POST_REPORT.json
make evidence-summary
```

Refresh actual agent/SCA exports with the existing [agent and SCA guide](agent-sca-evidence.md); review the old report before replacing its summary. Keep historical values in the v2 case study. For each remaining failed control, record control ID, risk, service dependencies, intended fix or exception, maintenance/rollback plan, and before/after validation. The included [residual risk register template](residual-risk-register.md) is deliberately unpopulated; use actual check exports, not guessed IDs or pass counts.

## 3. Final release

Commit only reviewed evidence and documentation. Do not commit `.lab`, `.venv`, raw reports, browser session data, secrets or private screenshots. Run the new version's CI and optionally the live workflow. Refresh CI evidence with the actual run ID, not the historical successful run. See [published evidence](published-evidence.md) for current status. The [case study](case-study.md) now includes the dated v3 browser follow-up while retaining the v2 results. Full post-change audit and residual findings remain open.

Reference: [Ubuntu USG CIS auditing](https://documentation.ubuntu.com/security/compliance/usg/cis-audit/).
