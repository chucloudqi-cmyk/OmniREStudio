# Supply-Chain & OpenSSF Scorecard Baseline (post-v2.0.0)

This document records the free supply-chain trust improvements added around the `v2.0.0` release. The `v2.0.0` tag (`7d8c478`) and its GitHub Release notes remain the immutable release snapshot; this page tracks follow-up state on `main`.

## Workflows added for v2.0.0

- **OpenSSF Scorecard** — `.github/workflows/scorecard.yml`
  - Triggers: push to `main` + weekly schedule (Saturday 01:30 UTC).
  - Actions are pinned by commit SHA; `publish_results: true` publishes signed results via OIDC; SARIF is uploaded to GitHub code scanning.
  - First verified run on `main` (`7d8c478`): **success** — https://github.com/chucloudqi-cmyk/OmniREStudio/actions/runs/51310161511
  - Published baseline result at 2026-12-23T10:51:58Z: **4.8 / 10**, improving to **6.1 / 10** at 2026-12-23T10:54:57Z after Dependabot was added (both before the repository ruleset replaced classic protection):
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

1. **Repository ruleset on `main`** (`main-protection`, ruleset id `30313587`, active):
   - target: default branch (`~DEFAULT_BRANCH`)
   - rules: `deletion` (block branch deletion), `non_fast_forward` (block force push), `required_linear_history`, `required_status_checks`
   - required status checks (GitHub Actions app `15368`): `Clippy`, `Test`, `Build`, `audit`, `deny` (the five parallel jobs in `.github/workflows/ci.yml`)
   - bypass actor: repository admin role (`actor_id: 5`, `bypass_mode: always`) so the single maintainer can still push directly; tightening to enforce rules for admins requires moving to a PR-based flow with a second reviewer
   - classic branch protection was removed because the Scorecard default token returned `internal error: some github tokens can't read classic branch protection`; repository rulesets are readable by the workflow's default OIDC token (as recommended by OSSF Scorecard)
2. **Dependabot** — `.github/dependabot.yml` with weekly updates for Cargo (`/`) and GitHub Actions (`/`). It immediately opened 7 PRs (6 Cargo major-version candidates: `windows`, `windows-sys`, `egui`, `eframe`, `sha2`, `goblin`; 1 GitHub Actions patch: `github/codeql-action/upload-sarif` 4.39.5 → 4.39.7). They are deliberately left for individual review/CI, not auto-merged.
3. **CI hardening (commit `508a911`)** — `.github/workflows/ci.yml` split into five parallel jobs (`Clippy`, `Test`, `Build`, `audit`, `deny`), `permissions: contents: read` at workflow level, and all actions pinned by commit SHA (`actions/checkout@v7.0.1`, `dtolnay/rust-toolchain` pinned master, `actions/upload-artifact@v7.0.2`, `taiki-e/install-action@v2.91.7`). `slsa-provenance.yml` was also SHA-pinned. OpenSSF Scorecard reports **Pinned-Dependencies 10/10** and **Token-Permissions 10/10**.
4. **Scorecard badge** added to `README.md`.
5. **Supply-chain state after Dependabot**: published OpenSSF Scorecard score improved from **4.8 → 6.1** (2026-12-23T10:54:57Z), with Dependency-Update-Tool now **10/10**. The classic-protection internal error was then resolved by moving to the repository ruleset above; the next scorecard run after the ruleset commit reflects Branch-Protection from the ruleset.

## Remaining Scorecard gaps (honest)

- **Code-Review / CI-Tests** — need pull requests and approved changesets; current flow pushes directly to `main`.
- **Vulnerabilities 7/10** — 3 unmaintained advisories (`chrono`, `paste`, `ttf-parser`) with no fixed upgrade; `cargo audit` treats them as allowed warnings, OSV/Scorecard counts them as vulnerabilities. Re-evaluate when upstream fixes land; Dependabot will surface upgrades.
- **SAST** — Rust is not supported by CodeQL; adding a Rust-capable SAST action (e.g. Semgrep/`cargo-geiger`/audit workflow as available) is a future improvement, not yet integrated as a blocking gate.
- **CII-Best-Practices / Fuzzing / Maintained / Contributors** — organizational/age/process items; no fuzzing harness yet; project is a new single-maintainer repository.
- **Packaging / Signed-Releases** — releases are intentionally source-only with no uploaded assets; SLSA provenance is uploaded as a workflow artifact rather than a release asset. Adding a signed release asset/provenance bundle would change the source-only release policy.
- **Reproducible builds** — `cargo build` is not certified reproducible; feature unification can change `OmniREStudio.exe` bytes/size between build commands (documented in `docs/releases/v2.0.0.md`).
- **Branch protection `enforce_admins`** — currently false so the maintainer can push directly; a PR-based workflow with a second reviewer would be needed for a stronger score.
