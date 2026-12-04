#!/usr/bin/env bash
# Generate SBOMs with pinned syft. Read-only; no network publishing.
# Usage: scripts/sbom.sh [OUT_DIR]
set -euo pipefail

SYFT_VERSION="${SYFT_VERSION:-v1.18.0}"   # relay pins syft; keep in sync with CI.
OUT_DIR="${1:-sbom}"

mkdir -p "${OUT_DIR}"

if ! command -v syft >/dev/null 2>&1; then
  echo "Installing pinned syft ${SYFT_VERSION}" >&2
  go install "github.com/anchore/syft/cmd/syft@${SYFT_VERSION}"
  PATH="$(go env GOPATH)/bin:${PATH}"
fi

syft dir:. --quiet --output "spdx-json=${OUT_DIR}/sbom.spdx.json"
syft dir:. --quiet --output "cyclonedx-json=${OUT_DIR}/sbom.cdx.json"

test -s "${OUT_DIR}/sbom.spdx.json"
test -s "${OUT_DIR}/sbom.cdx.json"
echo "Wrote ${OUT_DIR}/sbom.spdx.json and ${OUT_DIR}/sbom.cdx.json"
