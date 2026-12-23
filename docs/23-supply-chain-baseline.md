# Supply-Chain & OpenSSF Scorecard Baseline (post-v2.0.0)

This document records the free supply-chain trust improvements added around the `v2.0.0` release. The `v2.0.0` tag (`7d8c478`) and its GitHub Release notes remain the immutable release snapshot; this page tracks follow-up state on `main`.

## Workflows added for v2.0.0

- **OpenSSF Scorecard** — `.github/workflows/scorecard.yml`
  - Triggers: push to `main` + weekly schedule (Saturday 01:30 UTC).
  - Actions are pinned by commit SHA; `publish_results: true` publishes signed results via OIDC; SARIF is uploaded to GitHub code scanning.
  - First verified run on `main` (`7d8c478`): **success** — https://github.com/chucloudqi-cmyk/OmniREStudio/actions/runs/51310161511
  - Published baseline result at 2026-12-23T10:51:58Z: **4.8 / 10** (before post-release branch protection and Dependabot):
    - 10/10: Pinned-Dependencies, Token-Permissions, Security-Policy, Binary-Artifacts, Dangerous-Workflow, License
    - 7/10: Vulnerabilities — the 3 OSV entries are the same 3 allowed unmaintained advisories reported by `cargo audit` (chrono `RUSTSEC-2026-0543`, paste `RUSTSEC-2024-0436`, ttf-parser `RUSTSEC-2026-0192`; no fixed upgrade available at the time)
    - 0: Branch-Protection (now addressed), Dependency-Update-Tool (now addressed), Code-Review, SAST, CII-Best-Practices, Fuzzing, Contributors, CI-Tests, Maintained (repo age <90 days)
    - -1 (not applicable / not detected): Packaging, Signed-Releases (source-only release at scan time)

- **SLSA build provenance** — `.github/workflows/slsa-provenance.yml`
  - Triggers: `v*` tags and `workflow_dispatch`.
  - Builds `studio-app`, `uia-test-app`, `render-test-app`, `behavior-test-app` on `windows-latest`, writes `SHA256SUMS.txt`, generates GitHub/Sigstore SLSA build provenance with `actions/attest-build-provenance@v4.2.2`, and uploads `release-binaries-slsa-provenance` as a workflow artifact (not a GitHub Release asset).
  - Verified runs: manual dispatch on `main` **success** (`51310251351`); `v2.0.0` tag **success** (`51311493031`, artifact `17653103269`, 6,776,303 B, attestation step success).
  - Verify a downloaded artifact: `gh attestation verify OmniREStudio.exe --repo chucloudqi-cmyk/OmniREStudio`

- **SECURITY.md** — private vulnerability reporting via GitHub Security Advisories; isolation and release-asset policy.

## Post-release improvements on `main`

1. **Branch protection on `main`** (classic protection, enabled 2026-12-23):
   - required status check: `test` (GitHub Actions `ci` job; app id 15368)
   - required linear history: enabled
   - force pushes: disallowed
   - deletions: disallowed
   - required conversation resolution: enabled
   - `enforce_admins`: false (admin bypass retained; enabling it is a future tightening)
   - required PR reviews: not enabled (single-maintainer repository; review/approval-score improvement needs a second reviewer or a PR workflow)
2. **Dependabot** — `.github/dependabot.yml` with weekly updates for Cargo (`/`) and GitHub Actions (`/`).
3. **Scorecard badge** added to `README.md`.

## Remaining Scorecard gaps (honest)

- **Code-Review / CI-Tests** — need pull requests and approved changesets; current flow pushes directly to `main`.
- **Vulnerabilities 7/10** — 3 unmaintained advisories (`chrono`, `paste`, `ttf-parser`) with no fixed upgrade; `cargo audit` treats them as allowed warnings, OSV/Scorecard counts them as vulnerabilities. Re-evaluate when upstream fixes land; Dependabot will surface upgrades.
- **SAST** — Rust is not supported by CodeQL; adding a Rust-capable SAST action (e.g. Semgrep/`cargo-geiger`/audit workflow as available) is a future improvement, not yet integrated as a blocking gate.
- **CII-Best-Practices / Fuzzing / Maintained / Contributors** — organizational/age/process items; no fuzzing harness yet; project is a new single-maintainer repository.
- **Packaging / Signed-Releases** — releases are intentionally source-only with no uploaded assets; SLSA provenance is uploaded as a workflow artifact rather than a release asset. Adding a signed release asset/provenance bundle would change the source-only release policy.
- **Reproducible builds** — `cargo build` is not certified reproducible; feature unification can change `OmniREStudio.exe` bytes/size between build commands (documented in `docs/releases/v2.0.0.md`).
- **Branch protection `enforce_admins`** — currently false so the maintainer can push directly; a PR-based workflow with a second reviewer would be needed for a stronger score.
