#!/usr/bin/env bash
#
# check-release-size.sh [CHART_DIR]
#
# Fails if the Secret Helm would store for the operator-crds release is above
# 90% of the 1 MiB Kubernetes Secret limit. Helm stores the release as
# base64(gzip(release JSON)). This script measures the dry-run JSON compressed
# with the system gzip, which comes out a few KB smaller than the real Secret:
# Helm adds release metadata on install and compresses with Go's gzip. The
# calibration covers both. Checked against real installs, it over-estimates
# by 0.1-0.5%, so the check errs on the safe side.
set -euo pipefail

LIMIT=1048576
MAX=$((LIMIT * 90 / 100))
CALIBRATION=7100
chart="${1:-$(cd "$(dirname "$0")/.." && pwd)}"

measured=$(helm install toolhive-operator-crds "$chart" --dry-run=client -o json | gzip -9 | base64 | tr -d '\n' | wc -c | tr -d ' ')
stored=$((measured + CALIBRATION))
echo "operator-crds release: ~${stored} bytes stored (${stored}/${LIMIT}, fail above ${MAX})"
if ((stored > MAX)); then
    echo "Error: the operator-crds Helm release is above 90% of the 1 MiB Secret limit." >&2
    echo "Helm install/upgrade fails when it reaches the limit. Reduce CRD size." >&2
    exit 1
fi
