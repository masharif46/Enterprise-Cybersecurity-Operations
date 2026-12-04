# Scoped Linux security baseline

For producing an actual XCCDF result accepted by `make openscap-evidence`, see [OpenSCAP result evidence](openscap-evidence.md).

The Ansible role is deliberately conservative. `make ansible-stage` executes the role twice on a disposable local `/tmp/soc-baseline-*` tree and checks the second recap has zero changes. This proves staging idempotence, not a full CIS-hardened host. No host packages, services, firewalls or SSH settings are changed by staging.

## Authorized VM mode

Take a VM snapshot, ensure console access, and create `ansible/inventory/hosts.yml` from the example. Set a private host address and correct SSH user; authorize only that VM. Confirm key-based login and host-key verification. With `ansible_become: true`, supply become authentication using your usual secure method (passwordless sudo on an isolated lab, or adjust command to prompt; never commit a password).

```bash
python -m pip install -r requirements-ansible.txt
CONFIRM_LAB=YES make ansible-vm INVENTORY=ansible/inventory/hosts.yml
```

VM mode creates `/var/lib/portfolio-soc` with restricted permissions, installs the distribution's auditd package, and installs a scoped audit rule for the lab-owned monitored directory. It stages an SSH policy candidate, but DOES NOT activate it or disable password login. Audit rule activation is manual: on the authorized VM inspect `/etc/audit/rules.d/90-portfolio-soc.rules`, ensure auditd is running, then `sudo augenrules --load` (may fail if kernel auditing is locked), and verify with `sudo auditctl -l`. Create a harmless change under the monitored directory and use `sudo ausearch -k portfolio_soc -i` to inspect only the corresponding audit record. Keep raw audit output private. Package installation and audit configuration require a snapshot and review.

## Manual security assessment

- Check SSH effective settings: `sudo sshd -T`; review the staged candidate `/var/lib/portfolio-soc/config/sshd-portfolio.conf`. Do not apply until you verify key access, effective Include ordering, console access, and test syntax with `sshd -t`. Record before/after only if you make a reviewed change.
- Review `getenforce` on SELinux distributions (do not disable it); review `sudo firewall-cmd --list-all` if firewalld exists, or the applicable firewall tool. No firewall changes are automated.
- Review package updates and permissions using native tools, then apply approved security updates to the lab VM and recheck.
- Optional OpenSCAP: install the distribution's OpenSCAP scanner and matching SCAP Security Guide content. `oscap info /path/to/distribution-datastream.xml` lists available profiles. Select the applicable profile and run `sudo oscap xccdf eval --profile PROFILE_ID --results results.xml --report report.html /path/to/distribution-datastream.xml`. This is assessment only; no auto-remediation. A nonzero exit code can indicate failed rules. Do not share reports before sanitization. Compare the same profile and version before/after. Do not imply CIS certification.
- Fail2ban can be reviewed on an authorized endpoint; do not activate automatic bans as part of this exercise. The lab is observation-only.

## Rollback

Use the VM snapshot for host changes. If retaining the VM, remove only the added audit rule after review, reload audit rules as applicable, and retain/review any relevant lab files. Do not purge system packages used by other services.
