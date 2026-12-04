# Clean portfolio release

This maintenance release is based on the supplied `Enterprise-Cybersecurity-Operations-main(2).zip`. It retains all 16 published JSON reports, the six referenced dashboard PNGs and the original CI workflow files. The historical evidence is unchanged. The README and case study now reflect the subsequent successful dashboard captures, and the generated evidence index validates both manifests. New private raw report files are created with mode 0600, and the raw directory is restricted to 0700. Browser capture supports a separate supplemental publication slot. No additional security tooling or live remediation is required for this cleanup.

## Upgrade your existing repository

Back up your local work first and extract the clean ZIP separately. From your existing Git checkout, copy the extracted repository contents into the checkout, including dotfiles, without deleting private `.lab`, `.venv`, `evidence/raw`, `.git`, local inventories, or Docker volumes. For example, on Linux, substitute the actual extracted path:

```bash
rsync -av --exclude=.git --exclude=.lab --exclude=.venv --exclude=evidence/raw --exclude=ansible/inventory/hosts.yml /path/to/Enterprise-Cybersecurity-Operations-main/ ./
```

A normal copy does not remove old tracked files. The following **two superseded capture directories only** contained five images absent from both current manifests and not linked by the documentation. After confirming your Git working tree and backing up anything you want to retain, remove those two directories from the public repository if still tracked:

```bash
git rm -r --ignore-unmatch -- evidence/published/screenshots/dashboard-capture-aed7f948d4e140bfbadbd6bfef8b73cc evidence/published/screenshots/dashboard-capture-d5da190ff997402c8bd1aef7e85bca26
make test validate evidence-summary
git status
git diff --stat
git add -A
git diff --cached --stat
```

Review staged files, especially images and any local changes, before committing and pushing. Do not publish raw reports or credentials. The six retained images are the core and supplemental captures referenced in the [README gallery](../README.md#live-wazuh-dashboard). The Overview image intentionally shows initialization checks; a new capture is optional, not a release requirement.

## Verification and open items

The cleanup was checked with 52 offline unit tests, static syntax validation and relative Markdown file-link checks. Both published screenshot manifests and all 16 published reports were preserved byte-for-byte, with six matching image SHA-256 digests. Docker/Wazuh, external scanners and GitHub Actions were not rerun during cleanup. The previously successful CI report refers to commit `490408b`; refresh it after the current GitHub run passes. The 118 remaining SCA findings, outstanding full post-remediation audit and maintenance/reboot requirements are retained in the [case study](case-study.md) and [execution checklist](test-results.md). No additional successful runtime or compliance results are claimed.
