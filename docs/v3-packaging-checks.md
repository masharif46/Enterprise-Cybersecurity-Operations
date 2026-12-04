# V3 packaging verification

- Input: operator-provided `Enterprise-Cybersecurity-Operations-main(1).zip`.
- The 14 published JSON summaries, v2 case study, endpoint remediation and incident report remain byte-for-byte unchanged. The original automatic Security CI workflow is unchanged; manual live workflow adds an optional browser check.
- 47 Python unit tests passed (36 pre-existing, 11 added). Static validation passed for Python, YAML, JSON, XML/SVG and Bash. The screenshot publication tests use generated synthetic PNG fixtures solely to exercise integrity checks; they are not included in evidence.
- A real Chromium launch was attempted against an isolated HTTPS login fixture. The packaging environment returned `ERR_BLOCKED_BY_ADMINISTRATOR` for navigation; therefore authenticated browser rendering, actual screenshot capture and live Wazuh compatibility were not validated. An earlier standard-library TLS hostname/CA probe of the fixture succeeded; the final curl-based preflight could not be validated against the fixture in this environment. The final tool reuses the established v2 CA/hostname curl method. Local Playwright 1.57.0 and system Chromium 144 were available; the pinned Playwright 1.65.3 release could not be installed/run here. Install it on the authorized lab using the guide.
- Docker/Wazuh, GitHub Actions, the endpoint reboot and full post-remediation audit were not executed in this packaging environment. No new passing runtime reports, screenshots or security compliance claims were added. The original historical results are operator-provided evidence.

## Subsequent operator results

The original packaging limitation above is historical. The later repository includes passing authenticated browser manifests and six reviewed PNGs dated 2026-12-04. See the [case study](case-study.md) and [published evidence](published-evidence.md). This does not retroactively change the earlier packaging test outcome.
