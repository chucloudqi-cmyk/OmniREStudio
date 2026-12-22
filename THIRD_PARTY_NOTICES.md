# Third-Party Notices

This repository contains source code and documentation only. Built release bundles may include third-party runtime components under their respective licenses. No third-party samples, model weights, VM images or commercial tools are committed to this repository.

## QEMU 11.2.0 (Windows x64, unmodified)
- Exact version: `QEMU emulator version 11.2.0 (v11.2.0-12142-g6a538989ad)`, x64 Windows build from qemu.weilnetz.de.
- Local distribution binary: `runtime/qemu/qemu-system-x86_64.exe` - SHA-256 `C685BE563D0E139596A8AA9DDB6BE7236E205AB104B89A69A7798D1B319D11BC`.
- License: GPLv2 (`licenses/QEMU-COPYING.txt`) and LGPLv2.1 (`licenses/QEMU-COPYING.LIB.txt`). Source: https://qemu.org and https://qemu.weilnetz.de/w64/ .
- QEMU runs as a separate executable and is not modified or trimmed.

## llama.cpp b13603 (Windows CPU x64)
- Exact version: `1.2.0-dev (build 13603, commit a46f1ce76)`, Clang 22.1.8 for Windows x86_64.
- Local distribution binaries: `runtime/llama/llama-server.exe` SHA-256 `8A21F5642B792A44A403BB87C4FB93FB9F159B2B96B93F1D38A0BC6F3C439C60`; `runtime/llama/llama.exe` SHA-256 `51E7064C5F11033751D606A088267CCAC8B4895426B3A4CCB71CA5E5457B4165`.
- License: MIT (`licenses/MIT-llama.cpp.txt`); LLVM OpenMP license at `runtime/llama/LICENSE-LLVM-OpenMP`. Source: https://github.com/ggml-org/llama.cpp .

## Qwen2.5-Coder-1.5B-Instruct GGUF (Q4_K_M)
- Local distribution file: `runtime/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf` (1,117,320,768 bytes), SHA-256 `CC324AF070C2ECBFD324A30884D2F951A7FF756ABA85CB811A6EC436933BB046`.
- License: Apache 2.0 (`licenses/Apache-2.0.txt`, `licenses/Qwen2.5-Coder-1.5B-Instruct-GGUF-LICENSE.txt`). Source: https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF .
- Model weights are not committed to this repository. Model output is advisory `ModelInferred` evidence only.

## Frida runtime (local distribution only)
- frida-server 17.32.1 (Windows x86_64), Frida Python client 17.32.1, Python 3.13.5 embeddable runtime.
- License: LGPL-2.1 (`licenses/Frida-COPYING`) and Python license (`licenses/Python-3.13.5-LICENSE.txt`). Source: https://frida.re and https://github.com/frida/frida .
- Frida binaries, embedded Python and the client are not committed to this repository.

## Windows 10 Pro guest image (local-use only, not redistributable)
- The local distribution's guest image is built by the user from a user-supplied Windows 10 ISO for local use only.
- It is not a Microsoft-distributed image and is not affiliated with Microsoft. Windows licensing and activation remain the user's responsibility.
- The guest image must not be redistributed, resold or republished. It is excluded from this repository.

## Other components
- Linux guest assets in the local distribution: Alpine Linux v3.20 netboot kernel 6.6.134-0-virt (GPL-2.0), initramfs and MIT-licensed guest agent.
- OmniRE Studio source code is MIT-licensed (`licenses/OmniRE-Studio-MIT.txt`).
- Rust crates (eframe, egui, wgpu, glow, goblin, serde, sha2, regex, fatfs, image, etc.) retain their own licenses in `Cargo.lock` and crate metadata.
- IDA / Binary Ninja / BinDiff are not bundled or cracked. Only user-supplied manifests and license attestations are supported.

## SHA-256 verification
```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\runtime\qemu\qemu-system-x86_64.exe
# Verify every entry in a local distribution manifest:
Get-Content .\SHA256SUMS.txt | ForEach-Object { if ($_ -match '^([0-9A-F]{64})  (.+)$') { $w=$Matches[1]; $f=$Matches[2]; [pscustomobject]@{File=$f; OK=((Get-FileHash -Algorithm SHA256 -LiteralPath $f).Hash -eq $w)} } }
```
