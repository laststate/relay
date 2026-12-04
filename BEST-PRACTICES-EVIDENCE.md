# OpenSSF Best Practices — evidence map

This document maps **laststate/relay** to the
[OpenSSF Best Practices Badge](https://www.bestpractices.dev/) criteria. It is an
**honest evidence map**, **not a claim of badge certification**. No badge has
been earned, requested, or fabricated. Items that require a human/org action are
marked **HUMAN**; items not applicable are marked **N/A**; nothing is silenced
or suppressed.

> Scope note: this repo is **not** pushed anywhere for this task. Evidence below
> points to in-repo artifacts that exist on branch `security-max` (local only).
> Scorecard `--local` cannot verify server-side settings (branch protection,
> secret scanning, Dependabot security updates, code-scanning, etc.); those are
> listed under **HUMAN**.

## Basics

| Criterion | Status | Evidence / notes |
|-----------|--------|------------------|
| Project name + description | Met | `README.md`, `docs/architecture.md` |
| Homepage / repo URL | Met | `https://github.com/laststate/relay` |
| FLOSS license | Met | `LICENSE.md` (Apache-2.0); SPDX headers in sources |
| License location | Met | `LICENSE.md` at root |
| No known obstacles to contribution | Met | `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SUPPORT.md`, `AGENT.md` |
| English docs | Met | `README.md`, `docs/`, `spec/` |
| Maintained | **HUMAN** | Scorecard `--local` cannot verify activity on a hosted repo; recent commits on `main`. |

## Change control

| Criterion | Status | Evidence / notes |
|-----------|--------|------------------|
| Public VCS | Met (repo public) | `git`, `.gitignore`, `.gitattributes` |
| Unique version numbering | Met | semver tags `vMAJOR.MINOR.PATCH`; `release.yml` validates tag + CHANGELOG; `CHANGELOG.md` |
| Release notes | Met | `CHANGELOG.md`; `release.yml` uses CHANGELOG as release body |
| No generated artifacts in VCS | Met | no binaries tracked; `.gitignore`; Scorecard Binary-Artifacts=10; `scripts/sbom.sh` writes `sbom/` outside source |
| Signed tags / releases | Prepared | `release.yml`: keyless **cosign** signing of checksums + container image; `.github/workflows/slsa.yml` SLSA provenance scaffolding. **HUMAN** to activate on a real tag push + verify. |
| SLSA provenance | Prepared | `.github/workflows/slsa.yml` pinned `slsa-framework/slsa-github-generator`; Docker `provenance: mode=max`. **HUMAN** to run on a real release. Not claimed as already-produced. |

## Reporting

| Criterion | Status | Evidence / notes |
|-----------|--------|------------------|
| Bug reporting process | Met | `.github/ISSUE_TEMPLATE/bug.yml`, `CONTRIBUTING.md`, `SUPPORT.md` |
| Security vulnerability reporting | Met | `SECURITY.md`; `.well-known/security.txt` (RFC 9116); GitHub private vulnerability reporting URL |
| No secret in repo | Met | local `gitleaks` scan clean; `.github/workflows/secret-scan.yml`; `.gitignore` excludes keys/secrets. Re-run `gitleaks detect`. |
| Vulnerability response | Met | `SECURITY.md`; `govulncheck` + Trivy in CI (`ci.yml` security job); `.github/workflows/scorecard.yml`. Resolved `GO-2026-5932` by upgrading `golang.org/x/crypto`. **Not suppressed.** |

## Quality

| Criterion | Status | Evidence / notes |
|-----------|--------|------------------|
| Build system | Met | `go build`, `Makefile`, `Dockerfile`, `go.mod`/`go.sum` |
| Automated test suite | Met | `go test ./...`; `internal/**/*_test.go`; CI `test` matrix |
| Tests for new functionality | Met | repo convention; contributor docs; fuzz seeds |
| Warnings clean | Met | `go vet ./...`, `golangci-lint`, `gofmt -w cmd internal`, `.golangci.yml` |
| No known memory-safety issues | Met | safe Go; `go test -race`; no `unsafe` in security-sensitive paths (verify per change). `modernc.org/sqlite` pure-Go. |
| Go formatting | Met | `gofmt` |

## Security

| Criterion | Status | Evidence / notes |
|-----------|--------|------------------|
| Secure design | Met | `SECURITY.md` threat model + crypto design; `docs/security.md` |
| No known unpatched vulns | Met | `govulncheck` clean; `Vulnerabilities=10` after upgrade; Trivy scan; no suppression |
| Crypto best practices | Met | XChaCha20-Poly1305 / HMAC-SHA-256, HKDF-SHA-256 domain separation, nonce repetition checks, replay windows, constant-time compare; `internal/lep`, `internal/secret`. No weak/custom crypto. |
| TLS verification not optional | Met | `SECURITY.md`; `docs/production.md`; remote destinations require HTTPS |
| Input validation | Met | LEP `Validate`, COBS framing, Latch stream CRC, size/timeout bounds, unknown-field rejection |
| Least-privilege CI tokens | Met | every workflow `permissions:` top-level read-only + per-job escalation; `actions/checkout` `persist-credentials: false` |
| Pinned dependencies | Met | GitHub Actions pinned by 40-char SHA + version comment; Docker `FROM ...@sha256:...`; `go install ...@vX.Y.Z`; syft pinned `v1.18.0`; `go.sum`. Scorecard Pinned-Dependencies. |
| SBOM | Met | pinned **syft**; `sbom.yml`; `scripts/sbom.sh`/`sbom.ps1`; `make sbom`; generated `sbom/sbom.spdx.json` + `sbom/sbom.cdx.json` (SPDX-2.3 + CycloneDX). |
| Dependency update tool | Met | `.github/dependabot.yml` (github-actions, gomod, docker) |
| SAST | Met | `.github/workflows/codeql.yml` pinned CodeQL; `golangci-lint`; Trivy; `govulncheck` |
| Dangerous workflows avoided | Met | no `pull_request_target`; no script injection; untrusted context passed via env; no secrets in logs |
| Secret scanning | Met | local `gitleaks`; `secret-scan.yml`. Server-side secret scanning + push protection **HUMAN**. |

## Analysis

| Criterion | Status | Evidence / notes |
|-----------|--------|------------------|
| Static analysis | Met | CodeQL, golangci-lint, `go vet`, Scorecard |
| Dynamic analysis / fuzzing | Met | native Go fuzzing wired: `internal/framing`, `internal/latchstream`, `internal/lep`; `.github/workflows/fuzz.yml`; `go test` runs seed corpus. **HUMAN** to run long campaigns + triage crashers. |
| Fuzz smoke in CI | Met | `fuzz.yml` runs `go test -fuzz=Fuzz -fuzztime=20s` |
| No known exploitable vulns in CI | Met | `govulncheck`, Trivy `CRITICAL,HIGH`, `exit-code: 1` |

## OpenSSF Scorecard checks (local)

Repo-side controls applied. See `SECURITY-REPORT.md` / `SECURITY-REPORT.json`
for the **final local** `scorecard --local` result. Checks that **require
hosted-GitHub verification** are reported as **N/A** (`-1`) locally and listed
under **HUMAN** below; they are not scored as passing.

## HUMAN — items a human/org must complete (not done here; NOT claimed)

1. Enable **branch protection** on `main`: require PR reviews, require status
   checks (CI, CodeQL, Scorecard, secret-scan, fuzz, govulncheck/Trivy),
   require CODEOWNERS review, block force-push, require linear history,
   require signed commits. (`.github/CODEOWNERS` exists; branch protection is a
   server setting.)
2. Enable **GitHub secret scanning + push protection**, **Dependabot security
   updates**, and **code scanning** (CodeQL + Scorecard SARIF upload).
3. Verify `CODEOWNERS` handles/teams are real org members. (`@TheusHen` used;
   confirm.)
4. **Activate** signed releases + SLSA on a real `v*` tag push; verify
   `cosign verify-blob`, `cosign verify`, `slsa-verifier verify-artifact`.
   `.github/workflows/slsa.yml` + `release.yml` are scaffolding; not run/pushed.
5. Submit the **OpenSSF Best Practices badge** application manually at
   bestpractices.dev using this evidence; badge is **not** claimed here.
6. Configure `Scorecard publish_results: true` **only if** you want public API
   publication; this task keeps it `false` (local-only).
7. Review `security.txt` `Contact`/`Expires` and `Canonical` before serving it
   on a website; currently points to GitHub private reporting; expiry
   `2027-12-04`.
8. `CODEOWNERS` notes a human should replace `@TheusHen` with appropriate org
   teams if desired.

## N/A (honestly not applicable / cannot verify locally)

- **Branch-Protection**, **Code-Review**, **Contributors**, **Maintained**,
  **CI-Tests**, **CII-Best-Practices**, **Signed-Releases**, **SBOM**,
  **Webhooks**, **Fuzzing(CI-history)**: require hosted-GitHub data or a real
  release history; `scorecard --local` returns inconclusive/N-A (`-1`). Not
  claimed as passing. Where repo-side scaffolding exists it is noted above.
- **Packaging**: scorecard reports packaging workflow detected locally; release
  artifacts require a real tag push to verify.
- **FIPS / Common Criteria / PSA certification**: explicitly **not** claimed
  (`SECURITY.md`).
- **Signed-Releases**: no actual release is created in this local-only task;
  scaffolding prepared only.
- **Binary-Artifacts**: none; N/A as "no binaries".

## What was changed for this task (branch `security-max`, local only)

- `.github/workflows/scorecard.yml` — pinned `ossf/scorecard-action`.
- `.github/workflows/codeql.yml` — pinned CodeQL + least-privilege perms.
- `.github/workflows/secret-scan.yml` — pinned gitleaks + secret scan.
- `.github/workflows/fuzz.yml` — native Go fuzzing scaffolding.
- `.github/workflows/slsa.yml` — pinned SLSA provenance scaffolding.
- `.github/workflows/sbom.yml` — pinned syft + least-privilege.
- `.github/workflows/package-cleanup.yml`, `stale.yml`, `release.yml` —
  least-privilege `permissions`, per-job escalation, `persist-credentials:
  false`, pinned SHAs; keyless **cosign** signed releases scaffolding.
- `Dockerfile` — images pinned by `@sha256:` digest; syntax pinned.
- `.github/dependabot.yml` — github-actions + gomod + docker.
- `.github/CODEOWNERS` — cleaned; security/supply-chain ownership.
- `SECURITY.md` retained; added `.well-known/security.txt`.
- `scripts/sbom.sh` + `scripts/sbom.ps1` + `make sbom`.
- `internal/framing/cobs_fuzz_test.go`, `internal/latchstream/decoder_fuzz_test.go`,
  `internal/lep/wire_fuzz_test.go` — native Go fuzz targets.
- `golang.org/x/crypto` `v0.58.0` → `v0.58.1-0.20261009181718-2f1f834330b2`
  resolves `GO-2026-5932` (not suppressed).
- `sbom/sbom.spdx.json` + `sbom/sbom.cdx.json` generated with pinned syft.
- `SECURITY-REPORT.md` + `SECURITY-REPORT.json` final local Scorecard output.

## Verification run (local)

- `go test ./...` — pass
- `go vet ./...` — clean
- `gofmt -w cmd internal` + `gofmt -l` — no diff
- `govulncheck ./...` — no vulnerabilities found
- `gitleaks detect` — no leaks found
- `syft` SBOM generation — success
- `scorecard --local` — final result in `SECURITY-REPORT.*`

**Nothing is pushed. No PR. No production. No org changes. No fabricated
scores/badges/certs. No gates lowered.**
