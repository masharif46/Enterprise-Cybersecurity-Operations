# Enterprise Cybersecurity Operations & Infrastructure Defense

**Project type:** Independent engineering portfolio / authorized defensive lab  
**Role:** Linux & Infrastructure Engineer — cybersecurity portfolio  
**Status:** Implementation starter; live execution evidence pending

## Objective

Demonstrate reproducible security monitoring, Linux baseline automation, detection validation and incident-response reasoning without exposing a production system or using real attack traffic.

## Architecture and approach

See [architecture](architecture.svg). The repository implements a local Wazuh stack deployment wrapper, synthetic rule tests, real manager and indexer alert verification, native FIM test, scoped Ansible baseline, offline Suricata and YARA exercises, security scanners and CI. Each validation has its own scope and evidence. Dashboard and agent ports are loopback-only by design; active response is disabled.

## Results — populate after execution

| Metric | Observed result |
| --- | --- |
| Wazuh rules matched / tested | Pending |
| Expected synthetic alerts / observed | Pending |
| Benign controls alerted | Pending |
| Detection latency upper bound | Pending |
| Indexed expected events | Pending |
| Native FIM event and rule | Pending |
| Ansible second-run changes | Pending |
| Suricata/YARA control results | Pending |
| CI job outcomes | Pending |
| Endpoint security assessment / remediation | Optional, pending |

## Incident exercise

Use the [runbook](../incident-response/runbooks/triage.md) and [report template](../incident-response/report-templates/incident-report.md). Describe the actual triage, evidence, decisions, remediation (if performed) and closure.

## Engineering trade-offs

Single-node instead of production HA; private loopback rather than public exposure; safe synthetic events instead of real attack activity; scoped baseline rather than automated SSH/firewall changes; optional cloud audit rather than billable provisioning. No detection coverage, production SLA, compliance or actual client results are claimed.

## Evidence

[Execution status](test-results.md) · [Reviewed evidence](../evidence/published/) · [Detection catalog](detection-catalog.md) · [GitHub Actions](https://github.com/masharif46/Enterprise-Cybersecurity-Operations/actions)

Add actual passing report links and screenshots after executing and reviewing them. Keep this case study distinct from the companion DevOps reliability case study.

## Version 2 evidence

See the [generated published evidence index](published-evidence.md). A valid SCA or OpenSCAP export can contain failing controls; manual triage and remediation must be documented separately. The live Wazuh workflow and the offline Security CI are separate scopes.
