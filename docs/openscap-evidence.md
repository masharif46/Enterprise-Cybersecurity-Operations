# OpenSCAP result evidence

This guide creates a real, read-only OpenSCAP assessment result and imports it with `make openscap-evidence`. The importer requires an actual XCCDF 1.2 `TestResult` XML file; it does not run scans or generate placeholder data.

## Use a matching scan target and profile

Run the assessment on an authorized disposable VM or endpoint. Snapshot the VM first if you need rollback. Select SCAP content that matches the exact operating system and release. A scan against the wrong release can produce misleading results.

For Ubuntu 24.04, Canonical's Ubuntu Security Guide (USG) supports CIS audit profiles, including `cis_level1_server`. USG requires an Ubuntu Pro subscription and writes XML and HTML audit reports under `/var/lib/usg/`. See [Ubuntu's USG overview](https://documentation.ubuntu.com/security/compliance/usg/), [USG installation](https://documentation.ubuntu.com/security/compliance/usg/install-usg/), and [Ubuntu 24.04 supported profiles](https://documentation.ubuntu.com/security/compliance/usg/).

## Run a read-only Ubuntu USG audit

Install the Pro client, attach this disposable VM to an Ubuntu Pro subscription, then enable USG. `pro status` currently reports this host as unattached, so `pro enable usg` cannot work until attachment is complete. `pro attach` may display a one-time URL and code; enter it on Ubuntu's site and keep the code private.

```bash
sudo apt update
sudo apt install ubuntu-advantage-tools
sudo pro attach
sudo pro status --all
sudo pro enable usg
sudo apt install usg
```

Then run an audit profile. `usg audit` assesses the host; do not use `usg fix` for evidence collection. If you do not have an Ubuntu Pro subscription, skip the USG path and use OpenSCAP with a matching Ubuntu 24.04 SCAP data stream as described below; do not use a 22.04 data stream for this host.

```bash
sudo usg audit cis_level1_server
```

USG creates both XML and HTML files in `/var/lib/usg/`. The command below finds the newest USG result and copies it without requiring you to type a placeholder filename:

```bash
usg_result=$(find /var/lib/usg -type f -name 'usg-results-*.xml' -printf '%T@ %p\n' |
  sort -nr | head -n 1 | cut -d' ' -f2-)
test -n "$usg_result" || { echo 'No USG result XML found under /var/lib/usg' >&2; exit 1; }
printf 'Copying actual result: %s\n' "$usg_result"
install -d -m 700 evidence/raw
sudo install -o "$(id -un)" -g "$(id -gn)" -m 600 \
  "$usg_result" evidence/raw/openscap-results.xml
```

Validate the file with the repository parser:

```bash
make openscap-evidence REPORT=evidence/raw/openscap-results.xml
```

The parser checks that the XML contains one XCCDF 1.2 `TestResult` and summarizes rule outcomes. A passing import means the result was parsed; it does **not** mean the host passed the benchmark. Review the XML and HTML report, record the profile and content version, and document failed or not-applicable controls. Do not publish raw reports without reviewing them for host details.

## Using OpenSCAP directly

Use this route only when a matching data stream is already installed. On Ubuntu 24.04, the file must be named `ssg-ubuntu2404-ds.xml`; do not substitute a 22.04 file. Check for the matching file and inspect the actual profiles before scanning:

```bash
scap_file=$(find /usr/share/xml/scap/ssg/content -maxdepth 1 -type f \
  -name 'ssg-ubuntu2404-ds.xml' -print -quit 2>/dev/null)
if [ -z "$scap_file" ]; then
  echo 'No Ubuntu 24.04 SCAP data stream installed. Use the USG path above or install matching Ubuntu 24.04 content.' >&2
  exit 1
fi
oscap info "$scap_file"
```

If `oscap info` lists the `cis_level1_server` profile, run this read-only evaluation:

```bash
scap_file=$(find /usr/share/xml/scap/ssg/content -maxdepth 1 -type f \
  -name 'ssg-ubuntu2404-ds.xml' -print -quit 2>/dev/null)
test -n "$scap_file" || { echo 'No Ubuntu 24.04 SCAP data stream installed' >&2; exit 1; }
sudo oscap xccdf eval \
  --profile cis_level1_server \
  --results /tmp/openscap-results.xml \
  "$scap_file"
sudo install -o "$(id -un)" -g "$(id -gn)" -m 600 \
  /tmp/openscap-results.xml evidence/raw/openscap-results.xml
make openscap-evidence REPORT=evidence/raw/openscap-results.xml
```

For other operating systems, use that distribution's exact data stream and a profile listed by `oscap info`. OpenSCAP's [user manual](https://static.open-scap.org/openscap-1.3/oscap_user_manual.html) documents XCCDF evaluation and `--results` output. This command is assessment only; do not add `--remediate`.
