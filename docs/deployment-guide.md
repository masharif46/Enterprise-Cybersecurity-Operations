# Local SOC deployment guide

## Requirements

A fresh dedicated Linux VM: 4+ vCPU, 8+ GiB RAM, 50+ GB free disk, recent Docker Engine and Compose v2, Python 3.11+, Git, Make. Use more memory if also running Kubernetes. No cloud resources are created. The Wazuh version is pinned in `wazuh/version.txt` based on the official Docker guide. Review upstream advisories and version compatibility before changing it. Commands assume a rootful local Docker daemon, not Docker Desktop or a remote context. On Linux, run `docker context show` and confirm the context is the disposable VM; Docker Desktop and rootless installations are not validated here.

1. Create a Python virtualenv; `python -m pip install -r requirements.txt`. For Ansible checks, also install `python -m pip install -r requirements-ansible.txt`; the requirements select an ansible-core release compatible with the active Python version.
2. `make test validate`.
3. Check `free -h`, `df -h`, `docker info` and `docker compose version`. Set `sudo sysctl -w vm.max_map_count=262144` only on the disposable VM. Record the prior value for restoration if keeping the VM.
4. `CONFIRM_LAB=YES make prepare lab-up`. The scripts clone `wazuh/wazuh-docker` at the pinned tag, configure fresh indexer password hashes and API integration credentials, constrain all host port bindings, generate certificates, then start the stack and install a local rule file. This is a fresh deployment only, not a password-rotation procedure for existing volumes. The directory `.lab` is private and ignored by Git. Any other built-in API account should be rotated using the official Wazuh instructions before broader usage. The API is not exposed on the host.
5. `make lab-status`. Check `docker compose` service status and manager readiness. Wait for the indexer and dashboard to initialize (this can take several minutes). `make lab-logs` displays PRIVATE diagnostics; do not publish.
6. Access `https://localhost:8443`; admin password is the `admin` value in `.lab/credentials.json`. The generated certificate is self-signed; confirm fingerprint and trust only the lab CA on a disposable browser/profile. To inspect it on the lab host: `openssl x509 -in .lab/upstream/single-node/config/wazuh_indexer_ssl_certs/wazuh.dashboard.pem -noout -subject -issuer -fingerprint -sha256`. Verify the browser certificate matches; if hostname verification fails because the cert names the service, use a local lab DNS/hosts mapping for that name rather than making the service publicly accessible. Remove any temporary trust entry when finished.

If your lab is on a remote VM, establish an SSH tunnel from your workstation to the authorized VM: `ssh -N -L 8443:127.0.0.1:8443 youruser@YOUR_LAB_VM`. Never change the dashboard binding to `0.0.0.0` or expose port 9200/55000. The agent ports 1514 and 1515 also bind only to localhost; use a native agent on the same dedicated VM. For a remote lab endpoint, intentionally design a separate private network, enrollment authentication, certificate verification and firewall policy; this repository does not automatically expose those ports.

## Verification

Run `make rule-test` first. It invokes the actual Wazuh `wazuh-logtest` engine for 3 alert rules and a level-0 benign control. `CONFIRM_LAB=YES make replay` appends four harmless labeled JSON events to the manager's own monitored file. The test requires exact expected alert IDs and no alert for the benign event during the grace window. Use the reported run ID in the dashboard filter `data.run_id` and inspect the three synthetic alerts. `make indexer-check REPORT=...` verifies the events in the indexer via TLS using the lab CA. The indexer test is a separate search snapshot; no production ingestion SLA is implied.

Native FIM: after the initial syscheck scan finishes, run `CONFIRM_LAB=YES make fim`. It creates and removes one harmless file only in `/var/ossec/portfolio-fim` inside the manager container and searches for the built-in `added` event. Do not confuse the native FIM result with the synthetic `integrity_notice` rule. Real-time FIM on Linux uses inotify. If the test reports an inotify initialization error, increase the disposable lab host's per-user instance limit with `sudo sysctl -w fs.inotify.max_user_instances=1024`, restart the manager with `docker compose -p portfolio-soc -f .lab/upstream/single-node/docker-compose.yml restart wazuh.manager`, then rerun the test. This is a runtime host setting; record the previous value if you plan to restore it. A failed test is not silently marked successful.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Clone or image pull fails | Network access, tag availability, Docker Hub limits; do not silently switch to latest. |
| `.lab` incomplete | Preserve diagnostics; inspect and remove only the incomplete fresh setup, never existing persistent data. |
| Indexer fails | Kernel `max_map_count`, available memory/disk, generated certificates, logs. |
| Login fails | Ensure initial indexer state is fresh and generated password hashes were applied; consult official password/securityadmin procedure. Do not reset volumes just to fix an unknown error. |
| Rule mismatch | Inspect `make rule-test` output, manager rules and analysisd status. |
| No replay alerts | Verify manager logcollector is running, test file permissions, rule load, wait after manager restart. |
| No FIM alerts with inotify error | Increase `fs.inotify.max_user_instances` on the disposable lab host, restart the manager and rerun `make fim`. |
| Indexer search fails | Check Filebeat/indexer logs and the dashboard, local CA path, time range; no TLS verification bypass in the checker. |
| Port in use | Stop the conflicting local service or deliberately change the private mapping, keeping loopback. |

The script validates expected upstream service names and environment entries and fails closed if they change. Docker startup and full live verification have not been executed by the package author in the packaging environment. See upstream docs for configuration details.

## Cleanup

`CONFIRM_LAB=YES make lab-down` stops services and keeps volumes. For intentional **permanent data deletion**, back up reviewed evidence, verify the Docker context and project name, then run:

```bash
docker compose -p portfolio-soc -f .lab/upstream/single-node/docker-compose.yml down --volumes
```

This destroys this project's named volumes, including indexed security events. Only after confirming no data is needed, delete `.lab` manually. Retain the private credentials with any backup volumes. Restore the prior `vm.max_map_count` only if appropriate for the lab host. Never delete another project's volumes. For native agent cleanup see endpoint guide.
