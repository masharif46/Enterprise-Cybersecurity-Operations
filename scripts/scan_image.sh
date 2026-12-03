#!/usr/bin/env bash
set -euo pipefail
# Scan a user-selected, explicitly tagged image from the local/approved registry.
image=${1:?Specify IMAGE=registry/name:tag}
[[ "$image" =~ ^[a-zA-Z0-9._/@:-]+$ && "$image" == *:* && "$image" != *:latest ]] || { echo 'Use a specific image tag or digest'; exit 2; }
mkdir -p evidence/raw
out="evidence/raw/image-scan-$(date -u +%Y%m%dT%H%M%SZ).txt"
# Uses registry access, not the host Docker socket; private registries need separate authorized setup.
docker run --rm aquasec/trivy:0.76.2 image --image-src remote --severity HIGH,CRITICAL --exit-code 1 --format table "$image" | tee "$out"
