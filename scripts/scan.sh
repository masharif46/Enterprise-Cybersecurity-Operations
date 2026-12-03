#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
mode=${1:?Use secrets or filesystem}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src" evidence/raw
# Scan committed content only, never local credentials, state, or raw logs.
git archive HEAD | tar -x -C "$work/src"
case "$mode" in
  secrets)
    docker run --rm -v "$work/src:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1 dir /repo --redact=100 --no-banner
    ;;
  filesystem)
    docker run --rm -v "$work/src:/repo:ro" aquasec/trivy:0.76.2 fs --scanners vuln,misconfig,secret --severity HIGH,CRITICAL --exit-code 1 --format table /repo
    ;;
  *) echo "Unknown scan" >&2; exit 2;;
esac
