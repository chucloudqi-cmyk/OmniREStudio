# Supply-Chain & OpenSSF Scorecard Baseline (post-v2.0.0)

This document records the free supply-chain trust improvements added around the `v2.0.0` release. The `v2.0.0` tag (`7d8c478`) and its GitHub Release notes remain the immutable release snapshot; this page tracks follow-up state on `main`.

## Workflows added for v2.0.0

- **OpenSSF Scorecard** — `.github/workflows/scorecard.yml`
  - Triggers: push to `main` + weekly schedule (Saturday 01:30 UTC).
  - Actions are pinned by commit SHA; `publish_results: true` publishes signed results via OIDC; SARIF is uploaded to GitHub code scanning.
  - First verified run on `main` (`7d8c478`): **success** — https://github.com/chucloudqi-cmyk/OmniREStudio/actions/runs/51310161511
  - Published baseline result at 2026-12-23T10:51:58Z: **4.8 / 10**, improving to **6.1 / 10** at 2026-12-23T10:54:57Z after Dependabot was added (both before the repository ruleset replaced classic protection):
    - 10/10: Pinned-Dependencies, Token-Permissions, Security-Policy, Binary-Artifacts, Dangerous-Workflow, License
    - 7/10: Vulnerabilities — the 3 OSV entries are the same 3 allowed unmaintained advisories reported by `cargo audit` (chrono `RUSTSEC-2026-0543`, paste `RUSTSEC-2024-0436`, ttf-parser `RUSTSEC-2026-0192`; no fixed upgrade available at the time) — **M3 update:** `chrono` was removed at source; only `paste` and `ttf-parser` remain (see below).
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
   - target branches: `main` (`refs/heads/main`, the repository default branch)
   - rules: `deletion` (block branch deletion), `non_fast_forward` (block force push), `required_linear_history`, `required_status_checks` (with `strict_required_status_checks_policy: true`, i.e. PR branches must be up to date)
   - required status checks (GitHub Actions app `15368`): `Clippy`, `Test`, `Build`, `audit`, `deny` (the five parallel jobs in `.github/workflows/ci.yml`)
   - bypass actor: repository admin role (`actor_id: 5`, `bypass_mode: always`) so the single maintainer can still push directly; tightening to enforce rules for admins requires moving to a PR-based flow with a second reviewer
   - classic branch protection was removed because the Scorecard default token returned `internal error: some github tokens can't read classic branch protection`; repository rulesets are readable by the workflow's default OIDC token (as recommended by OSSF Scorecard)
2. **Dependabot** — `.github/dependabot.yml` with weekly updates for Cargo (`/`) and GitHub Actions (`/`). It immediately opened 7 PRs. The safe patch PR #1 (`github/codeql-action/upload-sarif` 4.39.5 → 4.39.7) was reviewed/approved by the maintainer, passed all five required CI checks (`Clippy`, `Test`, `Build`, `audit`, `deny`) and was squash-merged as commit `0b16b2d`; the remaining 6 major Cargo candidates (`windows`, `windows-sys`, `egui`, `eframe`, `sha2`, `goblin`) stay open for individual compatibility review and are not auto-merged.
3. **CI hardening (commit `508a911`)** — `.github/workflows/ci.yml` split into five parallel jobs (`Clippy`, `Test`, `Build`, `audit`, `deny`), `permissions: contents: read` at workflow level, and all actions pinned by commit SHA (`actions/checkout@v7.0.1`, `dtolnay/rust-toolchain` pinned master, `actions/upload-artifact@v7.0.2`, `taiki-e/install-action@v2.91.7`). `slsa-provenance.yml` was also SHA-pinned. OpenSSF Scorecard reports **Pinned-Dependencies 10/10** and **Token-Permissions 10/10**.
4. **Scorecard badge** added to `README.md`.
5. **Supply-chain state (observed Scorecard progression)**:
   - `2026-12-23T10:51:58Z`: **4.8 / 10** (initial baseline)
   - `2026-12-23T10:54:57Z`: **6.1 / 10** — Dependency-Update-Tool **10/10** after Dependabot
   - `2026-12-23T10:57:26Z`: **5.8 / 10** — Branch-Protection **3/10** from the repository ruleset (no longer an internal error; overall average shifts because an unknown check becomes a low-scoring one)
   - `2026-12-23T11:00:38Z`: **5.9 / 10** — CI-Tests **10/10** after approved/merged PR #1; Branch-Protection 3/10, Pinned-Dependencies 10/10, Token-Permissions 10/10, Security-Policy 10/10, Binary-Artifacts 10/10, Dangerous-Workflow 10/10, License 10/10, Dependency-Update-Tool 10/10
   - After the 5.9 scan, `strict_required_status_checks_policy` was set to `true` on the ruleset; the next run reflects the up-to-date-branch rule.

## M3 dependency advisory closeout (2026-12-23)

- **`chrono` (`RUSTSEC-2026-0543`) — removed from the dependency graph:** `crates/studio-core` now builds `fatfs 0.3.6` with `default-features = false, features = ["std", "alloc"]`. `fatfs`'s only `chrono` dependency is behind its default `chrono` feature, which the product does not use (sample FAT image timestamps are not consumed). `cargo tree -i chrono` reports no such package; `deny.toml` no longer ignores `RUSTSEC-2026-0543`. Do not re-enable `fatfs`'s default/`chrono` feature.
- **`paste` (`RUSTSEC-2024-0436`) — explicit ignore:** compile-time proc-macro reached only via `wgpu-hal 22.0.0 → metal 0.29.0` on macOS (visible only with `cargo tree --target all -i paste`; absent from the Windows release graph). `paste 1.0.15` is the latest release and has no fixed version. **Recheck/remove this ignore when:** eframe/wgpu is upgraded, the optional wgpu renderer is dropped, upstream switches to `pastey`, or a fixed release appears; recheck on every RustSec DB update and before the next tagged release (v3.1).
- **`ttf-parser` (`RUSTSEC-2026-0192`) — explicit ignore:** reached via `eframe/egui 0.29.1 → epaint 0.29.1 → ab_glyph 0.2.33 → owned_ttf_parser 0.25.3 → ttf-parser 0.25.1` for egui's bundled-font rasterizer; the current UI loads no user-supplied fonts. `ttf-parser 0.25.1` is the latest release and has no fixed version. **Recheck/remove this ignore when:** egui/epaint switches to a maintained font backend, a fixed release appears, user-font loading is introduced, or before the next tagged release (v3.1); recheck on every RustSec DB update.
- **Observed gates (2026-12-23):** `cargo audit` exit 0 — **343 crate dependencies, 0 vulnerabilities, 2 allowed unmaintained warnings** (`paste`, `ttf-parser`); `cargo deny check` exit 0 (`advisories ok, bans ok, licenses ok, sources ok`; on the Windows host cargo-deny also emits non-fatal `advisory-not-detected` / unmatched-license warnings for ignore entries and allowances not exercised by the host graph). `cargo tree -i chrono` → no package; `cargo tree -i ttf-parser` → egui chain above; `cargo tree --target all -i paste` → macOS `metal` chain above. `sample_disk` tests pass without the fatfs chrono feature.
- **v3.0.0 release recheck (2026-12-23):** both `paste 1.0.15` and `ttf-parser 0.25.1` remain the latest releases with no fixed upgrade; the two explicit ignores are retained for `v3.0.0` and are mandatory recheck items for `v3.1` (or earlier if eframe/wgpu/egui is upgraded).

## Remaining Scorecard gaps (honest)

- **Code-Review** — scored 0 (`0/20 approved changesets`) even after PR #1 was approved and merged, because most recent changesets landed via direct pushes; a sustained PR + review workflow is required. **CI-Tests** is now 10/10 (`1/1 merged PR checked by CI`).
- **Vulnerabilities 7/10** — the Scorecard snapshot at scan time counted 3 unmaintained advisories (`chrono`, `paste`, `ttf-parser`). M3 removed `chrono` at source, leaving **2** (`paste`, `ttf-parser`) with no fixed upgrade; `cargo audit` treats both as allowed warnings while OSV/Scorecard counts them as vulnerabilities. Re-evaluate when upstream fixes land; Dependabot will surface upgrades.
- **SAST 0/10** — `SAST tool is not run on all commits`; Rust is not supported by CodeQL, and no Rust-capable SAST action is integrated yet.
- **CII-Best-Practices / Fuzzing / Maintained / Contributors** — organizational/age/process items; no fuzzing harness yet; project is a new single-maintainer repository.
- **Packaging / Signed-Releases** — Scorecard reports Packaging -1 and Signed-Releases -1 (`no releases found` at scan time; source-only v2.0.0 release has no uploaded signed assets). SLSA provenance is uploaded as a workflow artifact rather than a release asset; adding a signed release asset/provenance bundle would change the source-only release policy.
- **Reproducible builds** — `cargo build` is not certified reproducible; feature unification can change `OmniREStudio.exe` bytes/size between build commands (documented in `docs/releases/v2.0.0.md`).
- **Branch protection `enforce_admins`** — currently false so the maintainer can push directly; a PR-based workflow with a second reviewer would be needed for a stronger score.

## Badge URL verification

- README badge uses the standard OpenSSF Scorecard endpoint: `https://api.scorecard.dev/projects/github.com/chucloudqi-cmyk/OmniREStudio/badge` (not the legacy `api.securityscorecards.dev`), linking to `https://scorecard.dev/viewer/?uri=github.com/chucloudqi-cmyk/OmniREStudio`.
- Verified 2026-12-23: the badge endpoint redirects (302) to `img.shields.io/ossf-scorecard/github.com/chucloudqi-cmyk/OmniREStudio` and returns HTTP 200 SVG with title `openssf scorecard: 6.1`.

## v3.1 mainline upstream recheck (2026-12-24)

- **Scope:** post-v3.0.0 `main` working tree (WS9 API sequence evidence + VirtIO-serial runtime path); `Cargo.toml` version remains `3.0.0` and no dependency versions changed since the v3.0.0 lockfile.
- **crates.io API recheck (2026-12-24):**
  - `paste` — `max_version` / `newest_version` / `max_stable_version` = **1.0.15** (published 2024-05-07); no newer release or fixed upgrade.
  - `ttf-parser` — **0.25.1** (published 2024-11-29); no newer release or fixed upgrade.
  - `chrono` — latest upstream is **0.4.46** (2026-12-10); `cargo tree -i chrono` reports no matching package because `fatfs` is used with `default-features = false` (no `chrono` feature).
  - `fatfs` — **0.3.6** (published 2023-01-17); remains pinned without the `chrono` feature.
- **Observed gates (2026-12-24, v3.1 worktree):** `cargo audit` (v0.23.0, RustSec DB 1,689 advisories) exit 0 — **343 crate dependencies, 0 vulnerabilities, 2 allowed unmaintained warnings** (`paste 1.0.15` RUSTSEC-2024-0436; `ttf-parser 0.25.1` RUSTSEC-2026-0192; both "No fixed upgrade is available"); `cargo deny check` (v0.22.3) exit 0 — `advisories ok, bans ok, licenses ok, sources ok` (non-fatal host-graph unmatched ignore/license warnings only).
- **Dependency chains:** `cargo tree --target all -i paste` → `paste 1.0.15` → `metal 0.29.0` → `wgpu-hal 22.0.0` (macOS-only build graph); `cargo tree -i ttf-parser` → `ttf-parser 0.25.1` → `owned_ttf_parser 0.25.3` → `ab_glyph 0.2.33` → `epaint 0.29.1` → `egui 0.29.1` (host UI bundled-font rasterizer; no user-supplied fonts loaded).
- **Decision:** retain the two explicit `deny.toml` ignores and recheck again before any v3.1 tag, after an egui/epaint/wgpu upgrade, or when either upstream publishes a fixed/maintained release. Neither warning is a known code-execution vulnerability; both are unmaintained-crate advisories with no fixed upgrade.
