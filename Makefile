SHELL := /bin/bash
PYTHON ?= python3
.PHONY: help test validate prepare lab-up lab-status lab-logs lab-down rule-test replay fim indexer-check ansible-stage ansible-vm secrets scan image-scan suricata yara ci-evidence aws-audit publish
help:
	@printf '%s\n' 'make test validate            Offline checks' 'CONFIRM_LAB=YES make prepare lab-up  Provision local Wazuh lab' 'make lab-status | lab-logs' 'make rule-test                Wazuh sandbox rule tests' 'CONFIRM_LAB=YES make replay fim       Real manager ingestion and FIM' 'make indexer-check REPORT=evidence/raw/replay-...json' 'make ansible-stage            Real staged Ansible execution twice' 'CONFIRM_LAB=YES make ansible-vm INVENTORY=ansible/inventory/hosts.yml' 'make secrets scan             Scan committed tree' 'make image-scan IMAGE=registry/name:tag' 'make suricata yara             Offline detection engines' 'make ci-evidence CI_RUN_ID=<actual-run-id>' 'make aws-audit BUCKET=<owned-bucket> ACCOUNT=<account-id>' 'CONFIRM_PUBLICATION=YES make publish REPORT=<reviewed-json>' 'CONFIRM_LAB=YES make lab-down (retain volumes)' 'make dashboard-check' 'make agent-evidence | sca-evidence | openscap-evidence REPORT=<actual-export>' 'make incident-review REPLAY=<raw-replay> INDEXER=<raw-indexer>' 'make evidence-summary' 'make browser-install' 'make browser-doctor' 'CONFIRM_LAB=YES make browser-capture' 'CONFIRM_SCREENSHOT_REVIEW=YES make publish-screenshots REPORT=<manifest>' 'CONFIRM_SAME_ENDPOINT=YES make full-audit-evidence REPORT=<xml>'
test:
	$(PYTHON) -m unittest discover -s tests -v
validate:
	$(PYTHON) scripts/validate.py
prepare:
	$(PYTHON) scripts/prepare.py
lab-up:
	$(PYTHON) scripts/lab.py up
lab-status:
	$(PYTHON) scripts/lab.py status
lab-logs:
	$(PYTHON) scripts/lab.py logs
lab-down:
	$(PYTHON) scripts/lab.py down
rule-test:
	$(PYTHON) scripts/detection.py rule-test
replay:
	$(PYTHON) scripts/detection.py replay
fim:
	$(PYTHON) scripts/detection.py fim
indexer-check:
	@test -n "$(REPORT)" || (echo 'Set REPORT to the exact passing replay report path printed by make replay'; exit 2)
	$(PYTHON) scripts/indexer_check.py "$(REPORT)"
ansible-stage:
	$(PYTHON) scripts/ansible_check.py
ansible-vm:
	@test -n "$(INVENTORY)" || (echo 'Set INVENTORY'; exit 2)
	$(PYTHON) scripts/ansible_check.py --inventory "$(INVENTORY)"
secrets:
	bash scripts/scan.sh secrets
scan:
	bash scripts/scan.sh filesystem
image-scan:
	bash scripts/scan_image.sh "$(IMAGE)"
suricata:
	$(PYTHON) scripts/offline_network.py
yara:
	$(PYTHON) scripts/yara_test.py
ci-evidence:
	$(PYTHON) scripts/ci_evidence.py "$(CI_RUN_ID)"
aws-audit:
	$(PYTHON) scripts/aws_audit.py --bucket "$(BUCKET)" --account "$(ACCOUNT)"
publish:
	$(PYTHON) scripts/publish.py "$(REPORT)"

.PHONY: dashboard-check agent-evidence sca-evidence openscap-evidence openscap-followup-evidence incident-review evidence-summary
dashboard-check:
	$(PYTHON) scripts/dashboard_check.py
agent-evidence:
	$(PYTHON) scripts/assessment.py agent "$(REPORT)"
sca-evidence:
	$(PYTHON) scripts/assessment.py sca "$(REPORT)"
openscap-evidence:
	$(PYTHON) scripts/assessment.py openscap "$(REPORT)"
openscap-followup-evidence:
	$(PYTHON) scripts/assessment.py openscap-followup "$(REPORT)"
incident-review:
	$(PYTHON) scripts/incident_review.py "$(REPLAY)" "$(INDEXER)"
evidence-summary:
	$(PYTHON) scripts/evidence_summary.py

.PHONY: browser-install browser-capture publish-screenshots full-audit-evidence full-audit-compare
browser-install:
	$(PYTHON) -m pip install -r requirements-browser.txt
	$(PYTHON) -m playwright install chromium
browser-capture:
	$(PYTHON) scripts/dashboard_capture.py --views $(or $(VIEWS),overview) $(if $(filter YES,$(SYSTEM_CHROMIUM)),--system-chromium,)
publish-screenshots:
	$(PYTHON) scripts/publish_screenshots.py "$(REPORT)" --slot $(or $(SCREENSHOT_SLOT),core)
full-audit-evidence:
	$(PYTHON) scripts/audit_compare.py "$(REPORT)" --historical-baseline
full-audit-compare:
	$(PYTHON) scripts/audit_compare.py "$(REPORT)" --before "$(BASELINE)"

.PHONY: browser-doctor
browser-doctor:
	$(PYTHON) scripts/browser_doctor.py $(if $(filter YES,$(SYSTEM_CHROMIUM)),--system-chromium,)
