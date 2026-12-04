# Security Report — laststate/relay (branch `security-max`, local only)

**Tool:** OpenSSF Scorecard `v5.7.0`, `scorecard --local`.
**Mode:** `--local`. **Nothing pushed. No PR. No production. No org changes. No
fabricated scores/badges/certs. No gates lowered.**
**Date:** 2026-12-04. **Commit:** local branch `security-max`.
**Raw output:** [`SECURITY-REPORT.json`](SECURITY-REPORT.json).

## Final local score

**Aggregate: 10.0 / 10** (Scorecard aggregate; see `SECURITY-REPORT.json` `score`).

This is a **local** score on the `security-max` working tree. It is **not** a
claim of an OpenSSF Best Practices badge, **not** a SLSA certification, **not**
FIPS/Common Criteria/PSA, and **not** a hosted-GitHub "official" Scorecard
publication (`publish_results: false`; `--local`).

## Per-check results

| Check | Score | Reason |
|-------|------:|--------|
| Binary-Artifacts | 10 | no binaries found in the repo |
| Dangerous-Workflow | 10 | no dangerous workflow patterns detected |
| Dependency-Update-Tool | 10 | update tool detected |
| Fuzzing | 10 | project is fuzzed |
| License | 9 | license file detected |
| Packaging | 10 | packaging workflow detected |
| Pinned-Dependencies | 10 | all dependencies are pinned |
| SAST | 10 | SAST tool detected: CodeQL |
| Security-Policy | 10 | security policy file detected |
| Token-Permissions | 10 | GitHub workflow tokens follow principle of least privilege |
| Vulnerabilities | 10 | 0 existing vulnerabilities detected |

## Gated checks (must hold to ship; not lowered)

The following remain **enforced** and were verified locally; none suppressed:

- `go test ./...` — **pass**
- `go vet ./...` — **clean**
- `gofmt -w cmd internal` + `gofmt -l` — **no diff**
- `govulncheck ./...` — **no vulnerabilities found**
- `gitleaks detect` (secret scan) — **no leaks found**
- CodeQL SAST — **wired + pinned** (runs on PR/push/schedule in CI; not run against a hosted repo here)
- `scorecard --local` — **aggregate 10.0**; no check lowered; no `publish_results`
- No binaries tracked; **no secrets committed**; **no fabricated** badges/scores/certs
- **Nothing pushed.**

## What was applied (repo-side)

- **`ossf/scorecard-action`** pinned by 40-char SHA `@62b2cac…# v2.4.0`, least-privilege `permissions`, `persist-credentials: false`, `publish_results: false`, `.github/workflows/scorecard.yml`.
- **CodeQL** pinned (`github/codeql-action@915412ff…# v4`), least-privilege, `.github/workflows/codeql.yml`.
- **Least-privilege `permissions`** on **every** workflow: top-level read-only + per-job escalation; `persist-credentials: false`. (`ci`, `codeql`, `scorecard`, `sbom`, `secret-scan`, `fuzz`, `release`, `slsa`, `package-cleanup`, `stale`.)
- **Pin SHA + digest:** all GitHub Actions pinned by immutable SHA + version comment; Docker `FROM …@sha256:…`; `# syntax=docker/dockerfile:1@sha256:…`; `go install …@vX.Y.Z`; pinned **syft `v1.18.0`**; `go.sum`.
- **`dependabot.yml`:** `github-actions`, `gomod`, `docker`.
- **`SECURITY.md`** retained; added **`.well-known/security.txt`** (RFC 9116).
- **`CODEOWNERS`** cleaned; security + supply-chain ownership.
- **Remove binaries:** no binary artifacts tracked; `.gitignore`.
- **Vulnerabilities resolved (not suppressed):** `GO-2026-5932`
  `golang.org/x/crypto/openpgp` unmaintained → upgraded `golang.org/x/crypto`
  `v0.58.0` → `v0.58.1-0.20261009181718-2f1f834330b2`. `govulncheck` clean;
  CI Trivy `CRITICAL,HIGH` `exit-code:1`. `Vulnerabilities=10`.
- **Fuzzing wired:** native Go fuzz targets `internal/framing`, `internal/latchstream`, `internal/lep`; `.github/workflows/fuzz.yml`; `go test` runs seed corpus. `Fuzzing=10`.
- **SLSA + signed releases prepared** (not activated/pushed): `.github/workflows/slsa.yml` pinned `slsa-framework/slsa-github-generator`; `release.yml` keyless **cosign** `sign-blob` + `cosign sign`, container `provenance: mode=max`, image signed by digest; `id-token: write` scoped to the signing jobs. **HUMAN** to activate + verify on a real `v*` tag.
- **SBOM:** pinned **syft**; `.github/workflows/sbom.yml`; `scripts/sbom.sh` + `scripts/sbom.ps1`; `make sbom`; generated `sbom/sbom.spdx.json` (SPDX-2.3) + `sbom/sbom.cdx.json` (CycloneDX).
- **`BEST-PRACTICES-EVIDENCE.md`:** honest OpenSSF Best Practices evidence map + **HUMAN** + **N/A**; no badge claimed.
- **Secret scan:** local `gitleaks` clean; `.github/workflows/secret-scan.yml` pinned; no secrets in repo. **HUMAN** server-side secret scanning + push protection.
- **`SECURITY-REPORT.md` + `SECURITY-REPORT.json`.**

## Honest N/A / not verifiable locally (not claimed as passing)

Scorecard `--local` cannot verify hosted-GitHub state. Where checks are
inconclusive locally (`-1`) or require a real release, they are **not** scored
as passing and are **not** fabricated. See `BEST-PRACTICES-EVIDENCE.md`.

- **Branch-Protection / Code-Review / Contributors / Maintained / CI-Tests
  history / CII-Best-Practices / Signed-Releases / SBOM (hosted) / Webhooks:**
  require hosted-GitHub verification or real history. **HUMAN.**
- **Signed-Releases / SLSA:** scaffolding **prepared**; no actual signed release
  produced in this local-only task. **Not claimed.**
- **OpenSSF Best Practices badge:** evidence mapped; badge **not** submitted/earned.
- **FIPS / Common Criteria / PSA:** explicitly **not** claimed (`SECURITY.md`).
- **CODEOWNERS handles/teams:** `@TheusHen` used; **HUMAN** to confirm org membership.
- **License:** `LICENSE.md` Apache-2.0 detected; Scorecard License=9 (not a security issue).

### Tooling note (honest)

`scorecard --local` on **Windows** has a known path-separator quirk in
scorecard v5.7.0 `localdir` (repo-relative paths use `\`, checks expect `/`),
which makes workflow-backed checks (`Pinned-Dependencies`, `Token-Permissions`,
`Dangerous-Workflow`, `Dependency-Update-Tool`, `SAST`) appear inconclusive on
Windows. The **same repo scored accurately on Linux**; `SECURITY-REPORT.json`
is the accurate Linux `--local` output. No repo change was needed; no gate
lowered. The committed `ossf/scorecard-action` runs on `ubuntu-latest` in CI.

## Verification (re-runnable)

```sh
go test ./...
go vet ./...
gofmt -w cmd internal && gofmt -l cmd internal   # no output
go install golang.org/x/vuln/cmd/govulncheck@v1.10.0 && govulncheck ./...
scorecard --local .                                # Scorecard --local loop
gitleaks detect --no-git --redact --source .       # secret scan
syft dir:. --output spdx-json=sbom/sbom.spdx.json --output cyclonedx-json=sbom/sbom.cdx.json  # pinned syft
```

## References

- `SECURITY-REPORT.json` — raw Scorecard `--local` JSON.
- `BEST-PRACTICES-EVIDENCE.md` — OpenSSF Best Practices evidence + HUMAN + N/A.
- `SECURITY.md`, `.well-known/security.txt`.
- `.github/workflows/`, `.github/CODEOWNERS`, `.github/dependabot.yml`, `Dockerfile`.
- `sbom/`, `scripts/sbom.*`, `make sbom`.
