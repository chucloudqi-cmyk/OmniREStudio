# WS6 Engineering Baseline (v2.0.0)

WS6 covers the engineering, release and supply-chain baseline around the WS1–WS5 product work and the P1/P2 hardening pass.

## Repository CI (`.github/workflows/ci.yml`)
- `actions/checkout@v7`, `dtolnay/rust-toolchain@stable` (with `clippy`).
- `cargo clippy --workspace --all-targets -- -D warnings` — **0 warnings**.
- `cargo test --workspace` — **103 passed / 0 failed** on `26d1e43`.
- `cargo build --release -p studio-app -p uia-test-app -p render-test-app`.
- `cargo audit` — RustSec **349 dependencies, 0 vulnerabilities**, 3 allowed unmaintained warnings without fixed upgrades (`chrono` RUSTSEC-2026-0543, `paste` RUSTSEC-2024-0436, `ttf-parser` RUSTSEC-2026-0129).
- `cargo deny check` — advisories, bans, licenses and sources OK (`deny.toml`; SPDX allowlist + `epaint_default_fonts` LicenseRef-UFL-1.0 exception; two `advisory-not-detected` warnings for ignored IDs).
- CycloneDX SBOM via `cargo-cyclonedx 0.5.10`: **8 SBOM JSONs** (studio-app 189, studio-core 44, studio-guest 16, studio-installer 189, studio-plugins 47, behavior-test-app 0, render-test-app 4, uia-test-app 3 components), uploaded as a CI artifact.
- Latest verified CI on code baseline `26d1e43`: run [`51305854292`](https://github.com/chucloudqi-cmyk/OmniREStudio/actions/runs/51305854292) — **success**. Hardening commit `f264534` run `51301964279` also succeeded; WS5 baseline `38b1b5f` run `51290979647` succeeded.

## Supply-chain workflows (v2.0.0)
- `.github/workflows/scorecard.yml` — OpenSSF Scorecard on push to `main` and weekly schedule; publishes results (`publish_results: true`, OIDC) and uploads SARIF to GitHub code scanning; actions pinned by commit SHA. Free for public repositories. Branch protection is not enabled yet, so the Branch-Protection check will report low.
- `.github/workflows/slsa-provenance.yml` — triggered on `v*` tags and manual dispatch; builds Windows release binaries (`studio-app`, `uia-test-app`, `render-test-app`, `behavior-test-app`), writes `SHA256SUMS.txt`, generates GitHub/Sigstore SLSA build provenance with `actions/attest-build-provenance@v4` and uploads the attested binaries as a workflow artifact (`release-binaries-slsa-provenance`). It does **not** attach binaries to the GitHub Release and does not cover local distribution / VM image / model weights.
- Verify a downloaded workflow artifact:

```powershell
gh attestation verify OmniREStudio.exe --repo chucloudqi-cmyk/OmniREStudio
```

- `SECURITY.md` documents private vulnerability reporting and the isolation/asset policy.

## Local verification (v2.0.0)
| Check | Result |
|---|---|
| `cargo clippy --workspace --all-targets -- -D warnings` | PASS (0 warnings) |
| `cargo test --workspace` | PASS (103 passed / 0 failed) |
| `cargo audit` 0.23.0 | PASS (349 deps, 0 vulnerabilities, 3 unmaintained warnings without fixes) |
| `cargo deny check` 0.22.3 | PASS (advisories/bans/licenses/sources OK) |
| `cargo-cyclonedx` 0.5.10 | PASS (8 SBOM JSONs) |
| Local distribution package (built at baseline `38b1b5f`; not rebuilt after hardening) | 3,652 files / 11,763,937,172 B / 11,219.0 MiB; `SHA256SUMS.txt` 126 entries / 0 mismatches; 4 `BUILD-INFO.json` / `SHA256SUMS.txt` copies byte-identical |
| Installer | exit 0 in 7.20 s; 3,652 files / 11,737,667,028 B; target-outside writes 0; installed hashes match dist |
| Uninstaller | exit 0 in 1.22 s; `uninstallDirRemoved=true` at first check; no leftovers |
| Local release build from `26d1e43` (`cargo build --release -p studio-app -p uia-test-app -p render-test-app -p behavior-test-app`) | `OmniREStudio.exe` 32,888,763 B, SHA-256 `98926A12580F27A86640B0A0C1F23773BADE6AEFB4C057BF7398E1D4549CCBA0` (standalone `-p studio-app` build: 32,506,805 B, SHA-256 `DBB84C7403C72CF22794EF2B8954139138A9B960062334605B2C83D051419629`; feature-unification differs; not attached) |
| Live hardening spot checks on `26d1e43` | QMP Frida `confirmed` (41 calls / 6 APIs / 4 categories), broker limited action exit 0 with `-m 2048 -smp 2`, 5 s timeout exit 1 in 6.06 s with no residual QEMU, disk budget rejection in 0.08 s — see `docs/22-hardening-audit-fixes.md` |

Local tool evidence for the original WS6 baseline is stored under `docs/evidence/ws6-baseline/` in the local distribution bundle (not committed to source); hardening live evidence is committed under `docs/evidence/hardening-live/`.

## Remaining WS6 work
- Authenticode code signing requires a certificate and is not applied.
- Third-party isolation/penetration audit has not been performed.
- Reproducible-build verification and CVE response SLA are follow-ups.
- Branch protection/rulesets and SHA-pinning of the remaining tag-based actions in `ci.yml` are recommended free follow-ups for the OpenSSF Scorecard.
- The local distribution package should be rebuilt and re-verified when shipping a non-source binary bundle from the `v2.0.0` tree.
