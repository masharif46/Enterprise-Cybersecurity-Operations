# Security policy

This is an independent defensive lab, not a production SOC or a penetration-testing tool.
Use only disposable Linux VMs and systems that you own or have explicit permission to monitor.
All generated events are clearly labeled synthetic; no real password attacks, exploitation,
malware, internet scanning, or automatic blocking is included. Do not import client, employer,
military, or personal logs. Never publish credentials or raw evidence.

Keep Docker and Wazuh patched; review upstream advisories before deployment. Docker access is
root-equivalent. The single-node stack is bound to IPv4 loopback; never expose it directly to
the internet. The default Wazuh API account other than the configured integration account may
need separate rotation; see the upstream password guide. Use a dedicated VM, not a shared host.
Do not use self-hosted runners for untrusted public pull requests.

Report project issues privately using GitHub's vulnerability reporting feature if enabled.
Do not include secrets or real incident evidence in public issues. Third-party tools retain
 their own licenses; upstream Wazuh files are downloaded locally and not redistributed here.
