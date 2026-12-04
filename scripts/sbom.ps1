# Generate SBOMs with pinned syft. Read-only; no network publishing.
# Usage: scripts/sbom.ps1 [-OutDir sbom]
[CmdletBinding()]
param(
  [string]$OutDir = "sbom"
)

$ErrorActionPreference = "Stop"
$SyftVersion = if ($env:SYFT_VERSION) { $env:SYFT_VERSION } else { "v1.18.0" }  # relay pins syft; keep in sync with CI.

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$syft = (Get-Command syft -ErrorAction SilentlyContinue)?.Source
if (-not $syft) {
  Write-Host "Installing pinned syft $SyftVersion"
  go install "github.com/anchore/syft/cmd/syft@$SyftVersion"
  $syft = Join-Path (go env GOPATH) "bin/syft.exe"
}

& $syft dir:. --quiet --output "spdx-json=$OutDir/sbom.spdx.json"
& $syft dir:. --quiet --output "cyclonedx-json=$OutDir/sbom.cdx.json"

if (-not (Test-Path "$OutDir/sbom.spdx.json") -or (Get-Item "$OutDir/sbom.spdx.json").Length -eq 0) { throw "sbom.spdx.json missing/empty" }
if (-not (Test-Path "$OutDir/sbom.cdx.json") -or (Get-Item "$OutDir/sbom.cdx.json").Length -eq 0) { throw "sbom.cdx.json missing/empty" }
Write-Host "Wrote $OutDir/sbom.spdx.json and $OutDir/sbom.cdx.json"
