# Detection catalog

| Case | Expected Wazuh result | Meaning |
| --- | --- | --- |
| auth-failure | 100101, level 7 | Synthetic authentication failure label |
| policy-violation | 100102, level 8 | Synthetic policy violation label |
| integrity-notice | 100103, level 7 | Synthetic integrity event; not native FIM |
| benign-heartbeat | 100100, level 0 | Parent rule, no alert expected |

The custom rules require the JSON decoder and `portfolio_lab=synthetic-v1`. They deliberately detect synthetic markers, not real-world brute force or malicious behavior. Built-in Wazuh detection capabilities are separate and depend on real endpoint telemetry and configuration. No network login attempts or attack execution are used.

`make rule-test` executes Wazuh's sandbox `-U` assertions. `make replay` sends the same four fixtures through a monitored local file and correlates only the generated run ID and case IDs; checks exact expected rule IDs, unexpected cases and a benign grace period. Poll elapsed time is an upper bound on observed detection time including processing and polling, not exact mean time to detect (MTTD). It is valid for this small test only. `make indexer-check` verifies that matched events are searchable. `make fim` checks a real native FIM added-file alert in the manager container. See [ATT&CK context](../detection/mitre-attack/mapping.md).

## Additional detection engines

- `make yara`: one harmless marker, one benign file, actual YARA invocation. It is not a malware test.
- `make suricata`: two generated offline Ethernet/IPv4/UDP frames using documentation-only addresses; custom rule should alert once. No network traffic is transmitted. Uses the installed Suricata default YAML and EVE JSON. Some distro packages start a background sensor during installation; use a disposable VM and stop that service if only offline analysis is intended. If your distro disables EVE output, enable it for the lab config first; preserve output privately.
- Sigma is an experimental example rule for a labeled fixture; no backend converter or live SIEM mapping is claimed.
- Zeek and Falco are suggested extensions: review upstream local PCAP analysis or runtime policy testing in an isolated lab; they are not automatically installed, and no pass status is implied.
