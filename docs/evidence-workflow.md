# Evidence collection and publication

1. Execute the lab checks and use their printed `evidence/raw/...json` filenames. List `find evidence/raw -type f | sort`. Open and review the specific reports. A generated file alone does not prove success; read its status and contents. Keep all raw artifacts private.
2. For passing supported JSON reports, publish one at a time after review: `CONFIRM_PUBLICATION=YES make publish REPORT="evidence/raw/ACTUAL_REPORT.json"`. The helper copies selected aggregate fields to `evidence/published/<kind>-summary.json`, replacing the previous summary of that type; it refuses failed or unsupported reports. Review nested data too. For AWS or raw scanner output prepare a manually reviewed aggregate summary. The helper is not a general-purpose secret scrubber.
3. Capture real dashboard screenshots: filter the Wazuh UI by `data.run_id` from the passing replay report; show the three relevant rules and time range. Capture native FIM, agent SCA/vulnerability or CI results only if actually observed. Use the review-gated [browser capture and publication guide](browser-capture.md) to retain manifest-backed screenshots. Hide usernames, keys, private hostnames/IPs and unrelated logs. The existing six images are operator-published lab captures, not illustrative samples.
4. Obtain GitHub CI evidence: `gh auth login` (if needed), `gh run list --workflow security-ci.yml`. Select your actual successful run. `make ci-evidence CI_RUN_ID=YOUR_ACTUAL_RUN_ID` verifies all required named jobs and writes a report with commit SHA and run URL. A skipped job is not a pass. The default repository is `masharif46/Enterprise-Cybersecurity-Operations`; for a different owner/name use `python scripts/ci_evidence.py RUN_ID --repo OWNER/REPO`.
5. Update `docs/test-results.md` and `docs/case-study.md` with exact observed results and links, not placeholders marked successful. Record tool versions and test conditions. A positive synthetic test does not establish coverage, a clean endpoint, or production availability.
6. Check for accidental secrets before publication:

```bash
git status --short
git add docs/case-study.md docs/test-results.md evidence/published/
git diff --cached --stat
git diff --cached
```

Review binary screenshots separately. Do not stage `.lab`, `.venv`, Terraform state, native agent configuration or `evidence/raw`. Commit and push to a review branch, verify CI, then merge.

Suggested evidence: rule-test summary, replay summary, indexer summary, native FIM summary, Ansible staging/VM summary, Suricata and YARA summary, CI summary, actual screenshot and incident exercise report. For native endpoint vulnerability and SCA, include profile/feed versions and aggregate before/after counts only after verification.

## V2

See [next-version.md](next-version.md) for dashboard HTTPS, endpoint/SCA/OpenSCAP export, synthetic correlation and manual screenshot instructions. Run `make evidence-summary` after review-gated publication. The index is generated from existing published summaries and does not certify their provenance.
