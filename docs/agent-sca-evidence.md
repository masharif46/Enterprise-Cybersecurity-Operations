# Wazuh endpoint and SCA evidence

This guide enrolls one real Linux endpoint and saves its actual Wazuh agent and Security Configuration Assessment (SCA) API responses for the repository's evidence parsers. It does not create sample or synthetic endpoint evidence.

## Before you start

- Use a disposable lab VM that you are authorized to change. Installing an agent adds a host package and enables a system service.
- The simple setup below is for a Linux endpoint on the same VM as this repository's Docker lab. The manager ports 1514 and 1515 are bound to `127.0.0.1`; do not expose them publicly. Remote endpoints need a separately designed private network and firewall policy.
- Check the manager version in `wazuh/version.txt`. The agent version must not be newer than the manager. For the current lab snapshot, the version is `4.14.11`.

Wazuh provides signed APT packages and deployment variables for setting the manager address and agent name during installation. See the [official Linux agent installation guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html) and [Linux deployment variables](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/deployment-variables/deployment-variables-linux.html).

## Install and enroll the agent on Ubuntu/Debian

Add the official Wazuh APT signing key and repository:

```bash
sudo apt-get update
sudo apt-get install -y gnupg apt-transport-https

curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH |
  sudo gpg --no-default-keyring \
    --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import
sudo chmod 644 /usr/share/keyrings/wazuh.gpg

echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" |
  sudo tee /etc/apt/sources.list.d/wazuh.list

sudo apt-get update
apt-cache madison wazuh-agent
```

Choose a package version matching the manager shown in `wazuh/version.txt`. For example, when the manager is `4.14.11` and APT lists `4.14.11-1`:

```bash
sudo env WAZUH_MANAGER=127.0.0.1 \
  WAZUH_REGISTRATION_SERVER=127.0.0.1 \
  WAZUH_AGENT_NAME=soc-lab-endpoint \
  apt-get install wazuh-agent=4.14.11-1

sudo systemctl enable --now wazuh-agent
systemctl status wazuh-agent --no-pager
```

If the matching package version is not listed, stop and check the version-matched Wazuh package instructions rather than installing an agent newer than the manager. Keep the Wazuh repository from unexpectedly upgrading this lab agent; Wazuh documents disabling the repository or holding the installed package in its [agent installation guide](https://documentation.wazuh.com/current/installation-guide/wazuh-agent/wazuh-agent-package-linux.html).

In the dashboard at `https://localhost:8443`, open **Agents management → Summary** and confirm the new endpoint is **Active**. Agent enrollment requires the manager to be running and the endpoint to reach TCP ports 1514 and 1515; see [Wazuh enrollment requirements](https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/requirements.html).

## Export the actual API responses

Open the dashboard's **API Console**. Requests made there use the signed-in dashboard session, so do not copy or publish authentication tokens. See [Wazuh API getting started](https://documentation.wazuh.com/current/user-manual/api/getting-started.html).

1. Run `GET /agents?limit=1000` and find the endpoint's ID and `active` status. Use the non-manager ID, never `000`.
2. Run `GET /agents/<AGENT_ID>`. Copy the complete JSON response into `evidence/raw/agent-export.json`.
3. Run `GET /sca/<AGENT_ID>?limit=500`. Copy the complete JSON response into `evidence/raw/sca-export.json`.

The agent response must describe one active non-manager agent. For SCA, the response must contain completed, nonempty scan data. SCA runs on startup by default and then on its configured interval; wait for its first scan if the API response is empty or has no completed scan time. See [Wazuh SCA configuration](https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/sca.html).

Keep the exports private. They contain endpoint and configuration details. Do not edit the API response to make it pass validation.

Run the evidence parsers using the exact saved paths:

```bash
make agent-evidence REPORT=evidence/raw/agent-export.json
make sca-evidence REPORT=evidence/raw/sca-export.json
```

A passing parser result means the export was structurally complete and summarized. It does not mean the endpoint passed its security checks; inspect and document the SCA pass, fail, invalid, and total counts.

## If enrollment or export fails

- Confirm `wazuh-agent` is active with `systemctl status wazuh-agent --no-pager`.
- Confirm the Wazuh manager containers are running with `make lab-status`.
- Confirm the endpoint is active in the dashboard and the ID is not `000`.
- If SCA has not completed, wait for the startup scan and query `GET /sca/<AGENT_ID>?limit=500` again.
- Do not substitute the manager's own record, a screenshot, or a Suricata/YARA report for an agent or SCA API export.
