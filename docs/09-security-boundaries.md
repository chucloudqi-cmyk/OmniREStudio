# Security and Isolation Boundaries

- **No host execution of samples**: third-party samples are only analyzed read-only on the host; sample execution happens only inside the isolated QEMU guest. The only host-executed binaries are self-authored benign regression targets under `examples/` (render/uia/behavior test apps) used for pipeline acceptance.
- **Guest network**: normal modes use `-nic none`. Frida prototype mode uses SLIRP `restrict=on` with a single loopback host-forward to guest port 27042.
- **Snapshot and injection**: guests boot with `-snapshot`; sample payloads are copied into a disposable MBR+FAT32 disk and deleted after the run. Host folders are never mounted in the guest.
- **Evidence honesty**: `Detected`, `Observed`, `Confirmed`, `Contradicted`, `Unverified` and `NotObserved` are distinct. `NotObserved` does not mean unimplemented. Model output is `ModelInferred` only.
- **Model isolation**: llama-server binds to loopback only, with cleared environment, sandboxed working directory and process cleanup. This is process-level isolation, not a kernel sandbox.
- **Network policy**: offline by default with an optional Baidu allowlist (`www.baidu.com`, `baidu.com`, `baike.baidu.com`; HTTPS/443, no redirects, no API, no cookies, no login) only after `KNOWLEDGE_BOUNDARY`; disable with `--no-web`.
- **Clean-room guard**: WS4 generated skeletons are template/evidence-derived only; `clean-room-guard/1` rejects decompiler markers, verbatim decompiled-body fragments, embedded target binaries/hashes and code that invokes the original target, and every `BehaviorSpecV2` item must resolve to an evidence record with a matching payload SHA-256.
- **Model profiles**: user-supplied 1-2 local models are declared in `ModelProfileManifest` with path, SHA-256, quantization, license and purposes. Model endpoints must be loopback; file hashes are verified by streaming SHA-256 on request; no multi-model weights are bundled in the repository or distribution.
- **Ghidra headless adapter**: executes a user-installed `analyzeHeadless` with explicit argv (batch launchers via `cmd.exe` on Windows), timeout kill, output SHA-256 and `unavailableReason`; no Ghidra binaries are bundled. `ExportFunctions.java` is embedded in the binary and written only into the adapter work directory.
- **Commercial adapters**: IDA / Binary Ninja / BinDiff manifests are `user-supplied` with `redistributionAllowed=false` and require explicit legal license attestation before installation; they are never auto-discovered as bundled and contain no license-bypass logic.
- **Known gaps**: automated firewall/UAC automation is fragile; no code signing, SBOM/CVE scan or third-party penetration test yet.

