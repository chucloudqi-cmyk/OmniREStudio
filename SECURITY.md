# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| `v2.0.0` | Security fixes via `main` |
| `v2.0.0-rc` / `v2.0.0-alpha` | Historical pre-releases only |

## Reporting a vulnerability

Please **do not open a public issue** for security vulnerabilities. Use GitHub's private vulnerability reporting:

https://github.com/chucloudqi-cmyk/OmniREStudio/security/advisories/new

Include reproduction steps, affected commit/version, impact and any relevant logs (remove credentials and third-party sample data).

## Scope and isolation model

OmniRE Studio is a local reverse-engineering workstation. Third-party samples are analyzed read-only on the host and are only executed inside a QEMU guest snapshot; the host never executes untrusted samples. Guest isolation is defense-in-depth (QEMU + WHPX/TCG, `-snapshot`, `-nic none` where applicable, disposable FAT32 payload disk, default single-file payload staging, strict VM resource budgets). Model isolation is process-level, not a kernel sandbox.

See `docs/09-security-boundaries.md` for the complete boundary model and `docs/11-health-audit.md` for known gaps. This project has no third-party security audit or certification; do not treat it as a hardened malware-analysis sandbox for hostile samples without your own risk assessment.

## Supply chain

- RustSec audit: `cargo audit`
- License/advisory/source policy: `cargo deny check`
- CycloneDX SBOM generation in `.github/workflows/ci.yml`
- OpenSSF Scorecard: `.github/workflows/scorecard.yml`
- SLSA build provenance attestations for workflow-built binaries: `.github/workflows/slsa-provenance.yml`

## Release assets

GitHub releases are source-only. Windows guest images (`.qcow2`), model weights (`.gguf`), runtime binaries and third-party samples are never attached to releases or committed to the repository.
