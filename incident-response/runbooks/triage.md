# Simulated incident triage runbook

**Scope:** only the authorized local lab and deliberately labeled `portfolio_lab` test events. Do not initiate an actual attack or disable real user accounts.

1. Identify the alert in Wazuh; record UTC timestamp, rule ID, severity and synthetic run ID. Confirm the expected test case in the detection catalog.
2. Classify the event as an exercise, not an actual incident. Identify the source (manager log or enrolled lab endpoint), check related events and correlate the timestamps with the test report.
3. Assess impact and scope. Determine whether the benign control remained unalerted; check whether the expected events reached the indexer. Note any gaps in telemetry.
4. Simulate containment decision-making in the report: describe what would require approval in a real environment. Do not automatically block hosts, change passwords or terminate production services. For the native FIM exercise remove only the test canary after recording evidence.
5. Validate recovery/closure: verify expected configuration and service availability, document any required correction, rerun the relevant test and record the results.
6. Conduct lessons learned: detection latency upper bound, false positives, rule limitations, runbook improvements, owner and follow-up. Distinguish simulated decisions from actions actually taken.

Use [incident report template](../report-templates/incident-report.md). Do not publish raw logs, personal data, hostnames or credentials. For a real incident follow your organization's incident response policy and authorized escalation channels.
