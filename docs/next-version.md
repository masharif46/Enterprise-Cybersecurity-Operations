# Version 2 — live validation and portfolio evidence

> Historical v2 upgrade notes. The current release includes successful headless dashboard captures; see [v3 completion](v3-completion.md) and [browser capture](browser-capture.md).

This update starts from the repository snapshot uploaded by the owner (commit `dec64f67ed1c393da3cd57a1f9480b428f4fef02`). The five changed files in that snapshot are retained: Security CI workflow, both requirements files, `scripts/common.py`, and the manager readiness logic in `scripts/lab.py`. No existing lab data or reports are included in that snapshot. Do not replace an existing `.lab` or reset volumes during this upgrade.

## 1. Upgrade the working tree

Extract the ZIP separately. From your cloned repository, check `git status`, preserve local changes, create a review branch, and copy the extracted files (including `.github`) over the repository. Do not copy over `.git`, `.lab`, `.venv`, or your `evidence/raw` directory. Commit after review. The base workflow and scanner gates are unchanged.

## 2. Resume local verification

Use the existing disposable lab rather than redeploying a working stack. Activate the existing virtual environment and install the preserved dependency requirements if needed. If this is a fresh lab, follow [deployment-guide.md](deployment-guide.md).

```bash
make test validate
make lab-status
make dashboard-check
make rule-test
CONFIRM_LAB=YES make replay
```

Copy the exact passing replay filename printed by `make replay`. Set `REPLAY` to that path, then execute:

```bash
make indexer-check REPORT="$REPLAY"
CONFIRM_LAB=YES make fim
```

Set `INDEXER` to the actual passing indexer report path. The correlation command verifies all expected positive and negative controls in both reports and verifies the same run ID:

```bash
make incident-review REPLAY="$REPLAY" INDEXER="$INDEXER"
```

Complete actual analyst triage in the [incident report template](../incident-response/report-templates/incident-report.md). Correlation alone is not completed incident response. The HTTPS check trusts the generated CA and verifies the service hostname; it does not log in or check dashboard rendering. If it fails, inspect certificates and dashboard logs rather than bypassing verification.

## 3. Optional real Wazuh GitHub Actions run

After merging the workflow to the default branch, open Actions > Live Wazuh lab (manual) > Run workflow. Enter `RUN-LAB` as confirmation. The workflow uses a fresh GitHub-hosted Ubuntu VM, creates private local credentials, tests Wazuh rule matching, HTTPS, replay, indexer, correlation and native FIM, then stops the containers. It uploads only aggregate JSON reports, never Docker configuration, credentials, raw alerts or logs. It does not use AWS, self-hosted runners or secrets. This is an experimental short-run workflow, not a recommended persistent SOC installation. Hosted runners have limited disk space; if preflight, image pulls, initialization or feed downloads fail, use a sufficiently sized local VM. A skipped or failed run is not evidence of success.

The existing five-job `Security CI` is separate; use its actual successful run ID with `make ci-evidence`. Download the live workflow's evidence artifact through GitHub only after inspecting its result. Store downloaded reports under `evidence/raw/` and review them individually before publication. GitHub workflow status and local tests are different scopes.

## 4. Endpoint assessment and OpenSCAP

For detailed install, enrollment, export, and scan steps, see [Wazuh endpoint and SCA evidence](agent-sca-evidence.md) and [OpenSCAP result evidence](openscap-evidence.md).

Follow [endpoint-guide.md](endpoint-guide.md) to enroll an authorized native agent. In the Wazuh dashboard API console, use read-only queries (substitute the actual non-manager agent ID):

```text
GET /agents/001
GET /sca/001?limit=500
```

Save the complete response JSON files privately as `evidence/raw/agent-export.json` and `evidence/raw/sca-export.json`. Do not include tokens, request headers or unrelated endpoints. Check that the agent is active and that the SCA scan has completed. The parser accepts the current API response shape with `data.affected_items`, `total_affected_items`, `total_failed_items`, and `error`. An incomplete or empty response is rejected. Record the endpoint and profile identity privately for comparisons.

```bash
make agent-evidence REPORT=evidence/raw/agent-export.json
make sca-evidence REPORT=evidence/raw/sca-export.json
```

For an optional OpenSCAP assessment, use the read-only procedure in [security-baseline.md](security-baseline.md), saving actual XCCDF 1.2 results under `evidence/raw/openscap-results.xml`:

```bash
make openscap-evidence REPORT=evidence/raw/openscap-results.xml
```

A passing import means the report was parsed, NOT that the host passed security assessment. Inspect the pass, fail and invalid outcomes. For before/after comparisons, use the same endpoint, policy/profile, benchmark revision and scope; record actual remediation and reassessment in the case study. No system changes are made by these evidence parsers. Vulnerability detection still requires confirming live inventory/feed readiness and manually reviewing and documenting remediation using [vulnerability-management.md](vulnerability-management.md).

## 5. Capture actual Wazuh dashboard screenshots

Use the dashboard with the lab CA trusted (see deployment guide). Filter security events by the actual `data.run_id` from the passing replay. Inspect the three positive synthetic event IDs and expected rules, and verify the benign control did not alert in the observation window. Capture the actual filtered panel, native FIM and endpoint SCA/vulnerability panels as available. Avoid sensitive information and unrelated alerts. Save manually reviewed PNG files in `evidence/published/`. Screenshot automation was not included in v2; the later [headless capture guide](browser-capture.md) supports authenticated rendering. Manual review remains required. A locally generated architecture diagram is not a dashboard screenshot.

## 6. Publish measured results

Use the existing publisher for each reviewed passing report, including the new dashboard, agent, SCA, OpenSCAP, incident correlation and optional AWS posture summaries. For instance, substitute the exact printed report path:

```bash
CONFIRM_PUBLICATION=YES make publish REPORT="$REPLAY"
CONFIRM_PUBLICATION=YES make publish REPORT="$INDEXER"
make evidence-summary
```

Repeat for the other reviewed reports. `docs/published-evidence.md` is a generated index and can be safely regenerated. It does not edit the existing case-study narrative or validate the provenance of a report. Complete [case-study.md](case-study.md) and [test-results.md](test-results.md) with the actual measurements, limitations and results. Keep raw logs and export files private, review all screenshots and JSON fields, then commit the case study and published reports. No results are supplied by this release.

## Remaining optional extensions

Zeek, Falco, CloudTrail/GuardDuty ingestion, production HA, automated endpoint enrollment, and automated vulnerability remediation remain future extensions. Do not describe them as implemented. The read-only S3 check does not deploy or monitor AWS services. All testing is limited to authorized, isolated infrastructure.

Official references: [Wazuh Docker](https://documentation.wazuh.com/current/deployment-options/docker/wazuh-container.html), [Wazuh API reference](https://documentation.wazuh.com/current/user-manual/api/reference.html), [SCA operation](https://documentation.wazuh.com/current/user-manual/capabilities/sec-config-assessment/how-it-works.html), [GitHub-hosted runner specifications](https://docs.github.com/en/actions/reference/runners/github-hosted-runners).
