# Headless Wazuh dashboard capture (v3)

The v2 HTTPS check succeeded, but the remote computer-use browser was unavailable. This workflow runs Chromium **on the Linux Docker lab host** with Playwright. No graphical desktop, remote browser service, X11, public port, or browser extension is required. The lab must be running and its original generated credentials and CA must still exist.

## Install once

Run from the repository root, as a non-root lab user with Docker access, using the existing virtual environment. For Debian/Ubuntu, on the authorized lab VM:

```bash
source .venv/bin/activate
sudo apt-get update
sudo apt-get install -y libnss3-tools
python -m pip install -r requirements-browser.txt
python -m playwright install --with-deps chromium
make browser-doctor
make dashboard-check
```

Playwright installs its browser and supporting libraries. The optional browser dependency is pinned separately from the original working CI dependencies. The command may require sudo to install system libraries. If using an up-to-date distro Chromium already installed as `chromium`, you may instead run `SYSTEM_CHROMIUM=YES` with the capture target below (compatibility is not guaranteed). Do not run capture with sudo. Run as the non-root owner of the existing private `.lab` directory; if your lab was created by root, use a dedicated non-root-owned disposable lab or a carefully planned migration, not world-readable credentials. If Chromium reports sandbox/user namespace restrictions, use a compatible disposable Ubuntu VM or the manual CI workflow; do not disable the browser sandbox or host security controls.

## Capture the live dashboard

```bash
CONFIRM_LAB=YES make browser-capture
```

Default: overview. To attempt additional views once the overview works (these six views are represented in the published gallery):

```bash
CONFIRM_LAB=YES make browser-capture VIEWS="overview threat-hunting configuration-assessment file-integrity vulnerability-detection mitre-attack"
```

The browser uses a temporary home/profile and NSS trust database with the generated lab CA. TLS errors are not ignored. The fixed hostname `wazuh.dashboard` is mapped to loopback within Chromium; the existing Docker binding check is mandatory. No global `/etc/hosts` or certificate-store edits are made. The generated admin password is read from `.lab/credentials.json` into memory; it is not displayed or passed as a command-line argument. No login image, session export, trace, video or raw page dump is recorded.

The script requires a successful login response, a matching Wazuh `/api/setup` version response using the browser session, and visible application content. A version-specific UI change can require selector adjustment. A screenshot proves that a view rendered, not that all charts contain data, a specific incident is visible, or the endpoint is compliant. Extra views use visible navigation; if a requested view is missing the overall report fails. Retry just `overview` to isolate the issue. For alerts, validate the corresponding run ID in the existing indexer report; do not interpret an unfiltered screenshot as proof of that exact run.

Outputs are private under `evidence/raw/dashboard-capture-<id>/` and a JSON manifest `evidence/raw/dashboard-browser-<timestamp>-<id>.json`. All files are ignored by Git. Six operator-published screenshots from later successful v3 captures are retained in this release; no screenshot is generated on a successful HTTPS probe alone.

## Troubleshooting

- **Browser executable missing:** install the Playwright browser in the same non-root user's environment. `python -m playwright install chromium` is separate from pip installation.
- **Missing shared libraries:** install dependencies with `python -m playwright install --with-deps chromium` on supported Linux.
- **TLS errors:** first check `make dashboard-check`, certificate validity/hostname and generated CA. Check that the CA and certificate are the original matching pair; regenerate certificates only with a deliberate backup/maintenance plan. Never use `-k`, `ignore_https_errors=True`, or an all-certificate-error bypass.
- **Login/version/UI failed:** confirm the existing lab credentials are correct, stack resources and `make lab-status`. Review dashboard logs privately (may contain sensitive configuration). Check that the Wazuh dashboard matches `wazuh/version.txt`. The browser failure stage is recorded; detailed Playwright exceptions are deliberately suppressed because they can include typed passwords. If the app changes its login button, `/api/setup` response or route, review the current Wazuh documentation/source before editing the selector.
- **Browser sandbox unavailable:** use an appropriately configured disposable VM; do not disable AppArmor or weaken a production host to run the capture.
- **Remote VM:** capture on that VM and retrieve only the images using your existing authenticated SSH/SCP connection. No dashboard exposure needed.

## Review and publish

Open the resulting PNGs using an image viewer on your workstation (no live browser needed); copy them privately from the VM if required. Check every pixel for hostnames, addresses, usernames, paths, secrets, customer information and any other sensitive data. The publication tool only copies exact, reviewed captures matching their recorded SHA-256 digest; it does not sanitize images or prove their authenticity against an operator who fabricates evidence. If an image contains sensitive data, do not publish it. Recreate a clean disposable lab or keep the screenshot private. Do not use raw production/client images.

```bash
# Replace with the exact passing manifest printed by browser-capture.
CONFIRM_SCREENSHOT_REVIEW=YES make publish-screenshots REPORT=evidence/raw/ACTUAL_BROWSER_REPORT.json
make evidence-summary
```

This copies the reviewed images into `evidence/published/screenshots/<capture-id>/` and writes `dashboard-browser-summary.json`. For a separate supplemental capture, use `SCREENSHOT_SLOT=supplemental` with the same publication command to write `dashboard-security-views-summary.json`. Before replacing either manifest, archive the old reviewed evidence as needed and update the README image links to match the new manifest. Review the new files before committing. The evidence index verifies the hashes of linked images; it will not mark screenshots complete if the images are missing. Do not use generic `make publish` on a browser manifest.

## Manual GitHub workflow

The existing **Live Wazuh lab (manual)** workflow accepts `RUN-LAB` and an optional `browser` input (default true). On a fresh runner, it attempts a headless overview check. Only the aggregate browser manifest is uploaded, not PNGs, credentials, private logs or the session. This is a separate disposable lab, not your existing endpoint. The runner may lack sufficient resources or compatible sandbox support. Actual portfolio images must still be captured and reviewed locally. A CI report cannot replace the image publication check.

References: [Playwright browser installation](https://playwright.dev/python/docs/browsers), [Chromium Linux certificate management](https://chromium.googlesource.com/chromium/src.git/+/master/docs/linux/cert_management.md), [Wazuh dashboard navigation](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/navigating-the-wazuh-dashboard.html), [Wazuh dashboard troubleshooting](https://documentation.wazuh.com/current/user-manual/wazuh-dashboard/troubleshooting.html).
