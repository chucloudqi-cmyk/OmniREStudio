# Third-Party Notices（第三方组件、版本与校验说明）

本文件适用于 `dist\OmniREStudio_final\`（OmniRE Studio v0.1.0，发行包约 11.25 GB）。所有第三方二进制均位于 `runtime\` 或 `licenses\`，OmniRE Studio 不捆绑、不破解 IDA / Binary Ninja / BinDiff 等商业工具。

## 1. QEMU 11.2.0（Windows x64，完整未裁剪）
- **组件 / 精确版本**：QEMU emulator version **11.2.0**（`v11.2.0-12142-g6a538989ad`，Windows x64 构建，来源 qemu.weilnetz.de）。
- **路径 / 校验**：`runtime\qemu\qemu-system-x86_64.exe`，SHA-256：`C685BE563D0E139596A8AA9DDB6BE7236E205AB104B89A69A7798D1B319D11BC`。
- **许可**：GPLv2（`licenses\QEMU-COPYING.txt`）与 LGPLv2.1（`licenses\QEMU-COPYING.LIB.txt`）；上游源码：https://qemu.org / 构建来源：https://qemu.weilnetz.de/w64/ 。
- **使用方式**：QEMU 作为独立可执行文件启动（`-accel whpx` 或 TCG），本版本未执行任何裁剪、DLL 删除或二进制修改；对应源码可从上游获取，书面提供义务按 GPL/LGPL 执行。

## 2. llama.cpp b13603（Windows CPU x64）
- **组件 / 精确版本**：llama.cpp `version: 1.2.0-dev (build 13603, commit a46f1ce76)`，Clang 22.1.8 for Windows x86_64。
- **路径 / 校验**：`runtime\llama\llama-server.exe` SHA-256：`8A21F5642B792A44A403BB87C4FB93FB9F159B2B96B93F1D38A0BC6F3C439C60`；`runtime\llama\llama.exe` SHA-256：`51E7064C5F11033751D606A088267CCAC8B4895426B3A4CCB71CA5E5457B4165`。
- **许可**：MIT（`licenses\MIT-llama.cpp.txt`），另含 LLVM OpenMP 运行时许可 `runtime\llama\LICENSE-LLVM-OpenMP`；源码：https://github.com/ggml-org/llama.cpp 。

## 3. Qwen2.5-Coder-1.5B-Instruct GGUF（Q4_K_M，随包单模型）
- **文件**：`runtime\models\qwen2.5-coder-1.5b-instruct-q4_k_m.gguf`，**1,117,320,768 bytes**。
- **SHA-256**：`CC324AF070C2ECBFD324A30884D2F951A7FF756ABA85CB811A6EC436933BB046`。
- **许可**：Apache License 2.0（`licenses\Apache-2.0.txt`、`licenses\Qwen2.5-Coder-1.5B-Instruct-GGUF-LICENSE.txt`）；模型卡：`licenses\Qwen2.5-Coder-1.5B-Instruct-README.md`；来源：https://huggingface.co/Qwen/Qwen2.5-Coder-1.5B-Instruct-GGUF 。
- 模型推理输出仅作 `ModelInferred` advisory 证据，不构成 Confirmed 行为结论。

## 4. Windows 10 Pro Guest 镜像 `windows10-pro.qcow2`（用户本地自用；禁止再分发）
- **性质**：该镜像由用户在本机使用自备 Windows 10 Business Editions 22H2 ISO（`install.wim` 索引 3，Windows 10 Pro）自行本地构建、保守精简并压缩，**不是 Microsoft 官方发行镜像，与 Microsoft 无关联**。
- **路径 / 大小 / SHA-256**：`runtime\guest\windows\windows10-pro.qcow2`，**9,022,210,048 bytes**（压缩后 qcow2，`qemu-img convert -c`），SHA-256：`CCE0227D3CD984E0A5CBC775ADC883F5006FD13E1C0EA272AE1249879F132977`。
- **使用限制（重要）**：**仅限用户本地自用；禁止再分发、转售、公开传播或随商业产品再次打包**。Windows 操作系统及相关组件的许可、激活与合规责任完全由用户自行承担；不得将本镜像视为可自由再分发的第三方资产。
- **构建说明**：无人值守 BIOS/MBR 两分区安装；交互桌面 Startup 启动 Guest Agent；保守精简仅禁用服务与清理磁盘（未强删 Appx/Edge/WebView2/Store 运行时）；运行探针/样本闭环使用 `-snapshot` 临时叠加，不污染黄金镜像。安装 Windows 所用 ISO 不随发行包分发。

## 4b. Frida 运行时（仅本地发行包，不随 Git 仓库分发）
- **frida-server**：17.32.1 Windows x86_64（`runtime\frida\frida-server.exe`，103,683,584 bytes），仅在一次性隔离 Windows Guest 内运行；许可 LGPL-2.1（`licenses\Frida-COPYING`），上游 https://frida.re / https://github.com/frida/frida 。
- **Frida Python 客户端**：frida 17.32.1（`runtime\frida\pylibs\frida\_frida.pyd` 等）与 **Python 3.13.5 embeddable**（`runtime\frida\python\`）；许可见 `licenses\Frida-COPYING`、`licenses\Python-3.13.5-LICENSE.txt`。
- **网络边界**：仅 `--guest-frida` 原型模式使用 QEMU SLIRP `restrict=on` + loopback hostfwd 到 Guest frida-server TCP 27042；普通模式仍 `-nic none`。
- **状态**：手动诊断已捕获真实 API 参数（796 calls / 9 APIs），自动化 `--guest-frida` 防火墙/UAC 握手仍为 partial；Git 仓库与 Release 不含任何 Frida 二进制/模型/Windows 镜像。
## 5. Linux Guest 资产（随包）
- `runtime\guest\linux\vmlinuz-virt`（kernel 6.6.134-0-virt，Alpine Linux v3.20 netboot，GPL-2.0；SHA-256 `BE523954AD673A78C9CDFD3D473A8D39609F5901ADFCC68402C67DC037A64C7E`）。
- `runtime\guest\linux\initramfs.cpio`（SHA-256 `528712C15B19914603AD6664B2BC53978861D9FE3D1A3807C82B0269D14DE8EA`）、`omni-guest-agent-linux-x86_64`（SHA-256 `BAC4708E87EC40CA66071176AB1FB36FCB2DCBE98ABF632CF028BDFE44278942`）。
- Windows Guest Agent：`runtime\guest\windows\omni-guest-agent.exe`，SHA-256 `7D7D9643349434A950319262C2E56A612DEC2A34C851F6BD8C0283557C8A404F`（OmniRE 自有代码，MIT）。

## 6. OmniRE Studio 与 Rust crates
- OmniRE Studio 自有代码：MIT（`licenses\OmniRE-Studio-MIT.txt`）。
- eframe / egui / wgpu / glow / goblin / serde / sha2 / regex / fatfs / image 等 Rust crates 的版本与许可见 `Cargo.lock` 与 crate 元数据；SBOM 可用 `cargo metadata` / `cargo-cyclonedx` 生成。
- 商业逆向工具（IDA / Binary Ninja / BinDiff 等）：**不捆绑**；`examples/` 仅提供用户自有许可的 manifest 示例。

## 7. SHA-256 校验说明
- 规范清单：发行目录根部 `SHA256SUMS.txt`（以及 `docs\SHA256SUMS.txt`），格式为 `<64 位大写十六进制 SHA-256>  <相对路径>`；本文件列出关键运行时与镜像的精确哈希。
- Windows 单文件校验：
  ```powershell
  Get-FileHash -Algorithm SHA256 -LiteralPath .\runtime\qemu\qemu-system-x86_64.exe
  # 或：certutil -hashfile .\runtime\qemu\qemu-system-x86_64.exe SHA256
  ```
- 按 `SHA256SUMS.txt` 批量校验（在 `dist\OmniREStudio_final\` 内执行）：
  ```powershell
  Get-Content .\SHA256SUMS.txt | ForEach-Object {
    if ($_ -match '^([0-9A-F]{64})  (.+)$') {
      $want=$Matches[1]; $file=$Matches[2]
      $got=(Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash
      [pscustomobject]@{ File=$file; OK=($got -eq $want) }
    }
  }
  ```
- 关键哈希速查：

| 文件 | 版本/说明 | SHA-256 |
|---|---|---|
| `OmniREStudio.exe` | v0.1.0 主程序（29,567,620 bytes） | `CEE1AD70A145221D571DCA026B851B11FCE727DABB21CC87353D1659ECCF115B` |
| `runtime/qemu/qemu-system-x86_64.exe` | QEMU 11.2.0 x64 | `C685BE563D0E139596A8AA9DDB6BE7236E205AB104B89A69A7798D1B319D11BC` |
| `runtime/llama/llama-server.exe` | llama.cpp b13603 | `8A21F5642B792A44A403BB87C4FB93FB9F159B2B96B93F1D38A0BC6F3C439C60` |
| `runtime/models/qwen2.5-coder-1.5b-instruct-q4_k_m.gguf` | Qwen2.5-Coder-1.5B-Instruct Q4_K_M | `CC324AF070C2ECBFD324A30884D2F951A7FF756ABA85CB811A6EC436933BB046` |
| `runtime/guest/windows/windows10-pro.qcow2` | 用户本地自用，禁止再分发 | `CCE0227D3CD984E0A5CBC775ADC883F5006FD13E1C0EA272AE1249879F132977` |

- 若任一校验不匹配，请停止使用并重新获取完整发行包；对 `windows10-pro.qcow2` 请仅在本地自用范围内保留，不进行再分发。

