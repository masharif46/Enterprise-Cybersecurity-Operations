# Threat model and boundaries

Assets: lab credentials, Wazuh index, manager configuration, test fixtures, evidence, repository history. Trust boundaries: workstation/SSH tunnel, Docker host, Compose network, optional native agent, GitHub Actions and public evidence. Assumptions: one authorized disposable VM, local loopback endpoints, current patched Docker, no real client data, no hostile co-tenants.

| Risk | Control | Residual limitation |
| --- | --- | --- |
| Exposed dashboard or API | Bind only dashboard and agent ports to loopback; no published indexer/API | Local users and Docker administrators remain trusted |
| Default credentials | Fresh generated hashes/integration password in ignored private directory | Review/rotate other built-in API accounts per upstream docs |
| Unintended blocking | Disable active response in manager lab config | Manual operator action still requires review |
| Host compromise via tooling | Disposable VM, no Docker socket mount in scanners, no production use | Docker privileges are root-equivalent; upstream images require trust |
| Evidence leakage | Raw directory ignored, explicit review, aggregate publishing helper | Human review needed for screenshots and nested data |
| False assurance | Positive/negative controls, distinct test scopes, explicit pending status | Small synthetic sample is not real threat coverage |
| Supply-chain compromise | Versioned upstream release, read-only CI permissions, dependency review | Tags are not immutable digests; verify release origin and pin digests/SHAs for stronger assurance |
| Unexpected cloud charges | Read-only one-bucket audit; no cloud provisioning | CLI/API charges may apply; account owner controls usage |

Security objectives: private telemetry, reproducible safe test events, auditable configuration, truthful reporting. Out of scope: offensive testing, live malware, production SOC, HA SIEM, compliance certification, guaranteed MTTD/MTTR.
