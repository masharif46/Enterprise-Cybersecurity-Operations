# Endpoint remediation and follow-up scan

**Date:** 2026-12-04
**Target:** authorized Ubuntu 24.04 endpoint enrolled as Wazuh agent `001`
**Baseline:** CIS Ubuntu 24.04 Level 1 Server profile and Wazuh `cis_ubuntu24-04` SCA policy

## Changes applied

The host runs Docker and WireGuard, with active lab and development services. I tailored USG to 15 lower-risk controls rather than applying the entire server profile. The profile's firewall, packet forwarding, SSH behavior, PAM/account lockout, package removal, partitioning, AppArmor enforcement, and bootloader changes were excluded because they can interrupt network access, container networking, user access, or installed services.

The selected controls were sudo command logging; system and root umasks; core dump restrictions; ASLR; permissions on cron files/directories; and SSH server configuration file permissions. The SCA root-umask check also required both `/root/.bash_profile` and `/root/.bashrc`. I created `.bash_profile` to source the existing `.profile`, then set `umask 0027`; both root startup files now set the CIS-required value.

A root-only configuration backup was saved locally outside the repository. `visudo -c` and `sshd -t` passed after the changes; Docker, SSH, and the Wazuh agent remained active.

## Rescan results

| Assessment | Before | After |
| --- | --- | --- |
| Wazuh SCA (`cis_ubuntu24-04`) | 116 passed, 128 failed, 35 not applicable | 127 passed, 118 failed, 34 not applicable (279 total; scan completed 2026-12-04 11:21:43 UTC) |
| Targeted USG follow-up | Not run | 15 selected controls passed; 627 benchmark rules were not selected |

The Wazuh scan improved by 11 passed checks and reduced failed checks by 10. The full CIS profile still has findings. The [targeted OpenSCAP summary](../evidence/published/openscap-followup-summary.json) describes only those 15 selected controls; it is not a full-profile compliance result. The earlier full-profile baseline remains in the [published evidence index](published-evidence.md).

## Findings left open

Wazuh SCA still reports 118 failed checks. They include partition and mount layout; firewall and network behavior; SSH and PAM/account policy; AppArmor and boot integrity; package/service choices; and logging, auditing, and integrity tooling. Many require host-specific decisions. In particular, changing firewall or forwarding policy on this Docker/WireGuard host could disconnect access or break containers. No blanket fix was applied.

The full post-change USG audit was started but stopped after nearly five minutes while scanning the host's large Docker data tree. The targeted scan completed successfully. USG also reported that a reboot is required to complete its fix workflow; a reboot was not performed because it would stop active services. A maintenance window is needed before rebooting and running the full CIS audit again.

## Dashboard browser check

The computer-use browser host reported no available apps or browsers, including on an attempt to open a fresh in-app browser. Dashboard login and real screenshots were therefore unverified at that stage. The existing CA/hostname-verified HTTPS check is not a login test.

**Later update (2026-12-04):** Headless browser access resolved this blocker. The [core dashboard capture](../evidence/published/dashboard-browser-summary.json) and [supplemental capture](../evidence/published/dashboard-security-views-summary.json) record authenticated rendering over verified HTTPS. Six reviewed images are retained in the [README gallery](../README.md#live-wazuh-dashboard). This does not change the outstanding full-profile audit or endpoint findings.
