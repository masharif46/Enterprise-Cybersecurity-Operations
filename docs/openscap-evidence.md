# OpenSCAP result evidence

This guide creates a real, read-only OpenSCAP assessment result and imports it with `make openscap-evidence`. The importer requires an actual XCCDF 1.2 `TestResult` XML file; it does not run scans or generate placeholder data.

## Use a matching scan target and profile

Run the assessment on an authorized disposable VM or endpoint. Snapshot the VM first if you need rollback. Select SCAP content that matches the exact operating system and release. A scan against the wrong release can produce misleading results.

For Ubuntu 24.04, Canonical's Ubuntu Security Guide (USG) supports CIS audit profiles, including `cis_level1_server`. USG requires an Ubuntu Pro subscription and writes XML and HTML audit reports under `/var/lib/usg/`. See [Ubuntu's USG overview](https://documentation.ubuntu.com/security/compliance/usg/), [USG installation](https://documentation.ubuntu.com/security/compliance/usg/install-usg/), and [Ubuntu 24.04 supported profiles](https://documentation.ubuntu.com/security/compliance/usg/).

## Run a read-only Ubuntu USG audit

Check your Pro subscription status and enable USG:

```bash
sudo pro status
sudo apt update
sudo apt install ubuntu-advantage-tools
sudo pro enable usg
sudo apt install usg
```

If prompted to attach Ubuntu Pro, complete that in accordance with your organization's account policy. Then run an audit profile. `usg audit` assesses the host; do not use `usg fix` for evidence collection.

```bash
sudo usg audit cis_level1_server
```

USG creates both XML and HTML files in `/var/lib/usg/`. Identify the newest XML result:

```bash
sudo find /var/lib/usg -type f -name '*.xml' -printf '%T@ %p\n' |
  sort -nr | head
```

Copy the actual result file into the ignored, private evidence directory. Replace the placeholder with the path shown by `find`:

```bash
install -d -m 700 evidence/raw
sudo install -o "$(id -un)" -g "$(id -gn)" -m 600 \
  /var/lib/usg/<actual-result>.xml evidence/raw/openscap-results.xml
```

Validate the file with the repository parser:

```bash
make openscap-evidence REPORT=evidence/raw/openscap-results.xml
```

The parser checks that the XML contains one XCCDF 1.2 `TestResult` and summarizes rule outcomes. A passing import means the result was parsed; it does **not** mean the host passed the benchmark. Review the XML and HTML report, record the profile and content version, and document failed or not-applicable controls. Do not publish raw reports without reviewing them for host details.

## Using OpenSCAP directly

For another supported Linux distribution, install OpenSCAP and the distribution's matching SCAP content. List the content's profiles with `oscap info`, then run an evaluation without remediation:

```bash
oscap info /path/to/matching-datastream.xml
sudo oscap xccdf eval \
  --profile PROFILE_ID \
  --results /tmp/openscap-results.xml \
  /path/to/matching-datastream.xml
sudo install -o "$(id -un)" -g "$(id -gn)" -m 600 \
  /tmp/openscap-results.xml evidence/raw/openscap-results.xml
make openscap-evidence REPORT=evidence/raw/openscap-results.xml
```

Choose `PROFILE_ID` and the data stream from `oscap info`. Do not use a 22.04 data stream to assess Ubuntu 24.04. OpenSCAP's [user manual](https://static.open-scap.org/openscap-1.3/oscap_user_manual.html) documents XCCDF evaluation and `--results` output. This command is assessment only; do not add `--remediate`.
