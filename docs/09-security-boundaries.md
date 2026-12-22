# Security and Isolation Boundaries

- **No host execution**: samples are only analyzed read-only on the host; dynamic execution happens only inside the isolated QEMU guest.
- **Guest network**: normal modes use `-nic none`. Frida prototype mode uses SLIRP `restrict=on` with a single loopback host-forward to guest port 27042.
- **Snapshot and injection**: guests boot with `-snapshot`; sample payloads are copied into a disposable MBR+FAT32 disk and deleted after the run. Host folders are never mounted in the guest.
- **Evidence honesty**: `Detected`, `Observed`, `Confirmed`, `Contradicted`, `Unverified` and `NotObserved` are distinct. `NotObserved` does not mean unimplemented. Model output is `ModelInferred` only.
- **Model isolation**: llama-server binds to loopback only, with cleared environment, sandboxed working directory and process cleanup. This is process-level isolation, not a kernel sandbox.
- **Network policy**: offline by default with an optional Baidu allowlist (`www.baidu.com`, `baidu.com`, `baike.baidu.com`; HTTPS/443, no redirects, no API, no cookies, no login) only after `KNOWLEDGE_BOUNDARY`; disable with `--no-web`.
- **Known gaps**: automated firewall/UAC automation is fragile; no code signing, SBOM/CVE scan or third-party penetration test yet.

