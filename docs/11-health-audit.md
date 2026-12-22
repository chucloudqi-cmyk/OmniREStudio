# 11. 全流程体检与上线审计（诚实结论）

## 结论摘要
**不能确认“100% 逆向分析工作站”，也不能保证“获得权威认证”或直接上架 GitHub。** 本版本是可运行、证据可追溯的 v0.1.0 工程原型：静态分析、Guest 探针/样本 GDI 闭环、Dashboard/Render 真实数据接入、68 条知识种子、Verified Behavior 录入、安装/卸载均已实测；但 Frida 自动化握手、D3D11/D2D 管线抓帧、完整 UIA、行为级复刻尚未完成，且存在必须处理的 GitHub 分发红线。

## 1. 已实测 PASS
- **安装/卸载（最终含 Frida 运行时包，约 11.25 GB）**：installer exit 0 / 7.4 s；3592 files / 11,770,684,873 bytes；outsideTargetWrites=0；安装后 `--version` 正常；安装后 exe 与 Windows 镜像 SHA-256 与源一致；frida-server 存在；uninstall exit 0 / 11.8 s；安装目录完全移除。
- **静态分析/自检**：`--analyze Dock_64.exe --json` exit 0（8 claims / 5 evidence / 4 unknowns）；`--self-test` exit 0；`cargo test --release --workspace` 35 passed / 0 failed。
- **知识库**：全新数据目录 `--knowledge --json` 返回 68 builtin seeds / 30 类别；`--search "AI 逆向提炼"` 命中 5 条；`--record-sample dock64-slim-report.json` 后 entries 69 / runtime 1 / verified 1。
- **Guest 证据（历史记录）**：Linux TCG selftest 7/7；精简压缩 Windows 镜像 probe 6/6（96 进程/37 窗口/GDI）；Dock_64 样本闭环 captured（5 窗口、桌面 GDI 1024×768 BMP 3,145,782 bytes sha256 32786891…）；Dashboard/Render UI 截图验证。
- **Frida 手动诊断**：隔离 Guest 内捕获 796 API calls / 9 APIs，含真实参数/返回值（SteamAPI_Init→0x0、Software\Valve\Steam\ActiveProcess、CreateFileW/A、LoadLibraryExW、GetProcAddress、CreateWindowExW）。证据 `docs/evidence/windows-guest/frida-manual/`。
- **清洁度**：仓库文本扫描（71 files）无 `OmniRE!2026`/私钥/常见 token 命中、无替换字符/锟斤拷乱码；dist/data 仅空 logs/sessions（清理后）；无残留 QEMU/OmniREStudio/Python 进程。

## 2. PARTIAL / FAIL（不得宣称完成）
- **Frida 自动化 `--guest-frida`**：全新快照中 Windows 防火墙/UAC 自动接受不稳定；多次自动运行客户端 55 s 超时、report=no_hooks。当前 `fridaAdapter` 为 partial；只有手动诊断证据，不能称“一键抓参/自动升级 Confirmed 已完成”。
- **渲染采集**：仅 DWM 桌面 GDI 截屏，不含 D3D11/D2D 管线抓帧；gui-uia 仅 EnumWindows 清单，非 UIA 控件树/动作。
- **真实能力边界**：8 阶段复刻=静态 dossier + 验证脚手架，非行为复刻；模型 1.5B 仅 advisory；无商业工具捆绑；无宿主执行样本（设计约束）。
- **最终 11.25GB 发行包**的自动化 Windows Guest probe/UI smoke 未再次全套重跑（复用上一二进制/镜像与已存档证据；新 exe 仅 KB/Frida/诊断文案变化，release 单测通过）。

## 3. 隔离与安全隐患审计
- **已具备**：正常模式 `-nic none`、`-snapshot` 临时叠加、宿主只读静态分析、样本经一次性 FAT32 副本注入且运行后删除、缺 Guest fail-closed、llama 仅 loopback + env_clear + 沙箱 cwd/tmp、Baidu 仅显式知识边界白名单（HTTPS/443、max-redirs 0、无 API/Cookie/登录）、安装只写目标目录（outsideTargetWrites=0）。
- **需关注/待加固**：
  1. Frida 模式引入 QEMU SLIRP + hostfwd；虽 `restrict=on` 且只映射 loopback 27042，但与普通 `-nic none` 边界不同，需在 UI/文档持续醒目标注，并考虑认证 token 或改用非网络传输（virtio-serial/COM 隧道）。
  2. Guest 防火墙/UAC 自动接受依赖 QMP 键盘注入，属 UI 自动化脆弱面，不应作为无人值守安全边界。
  3. 模型输出 `KNOWLEDGE_BOUNDARY` 可被提示词诱导从而触发 Baidu 查询（仅白名单域，但仍是网络出口）；建议默认策略更严格/明确用户确认开关。
  4. 未做代码签名、SBOM/CVE 扫描、依赖锁定审计、外部渗透测试；QEMU/llama/Frida 二进制大且需各自许可与源码提供义务。
  5. QEMU 卸载注册表项需管理员清理（历史残留）。

## 4. GitHub 上架红线审计
- **禁止入库**：`windows10-pro.qcow2`（8.4 GiB，Windows 版权/再分发风险且超 GitHub 限制）、`Dock_64.exe` / `MyDockFinder` 第三方样本、`*.gguf` 模型权重、`target/`、`dist/`、`runtime/` 二进制、`*.img/*.iso/*.exe/*.dll/*.pyd`。
- **仓库仅包含**：源码 `crates/`、`Cargo.toml/Cargo.lock`、文档 `docs/*.md`、轻量知识种子 `knowledge/re-seeds.json`、许可、示例/schema、脱敏/自有 Demo（GIF 仅用自有 Guest 桌面、Notepad 副本与 probe）。
- 已生成 `github-release/OmniREStudio/` 干净暂存目录并配置 `.gitignore`；提交前运行红线扫描确保零命中。

## 5. GitHub / 权威认证就绪度
- **GitHub 开源就绪**：源码 + README（Use Case 优先、第一人称标题、GIF、Quick Start）+ 发布手册 + .gitignore + SECURITY.md + 基础 CI 可上架；但需用户提供 GitHub 仓库与凭据执行 push（本环境未认证时不得伪造已上传）。
- **权威认证就绪度：未就绪**。需要：移除/替换不可再分发的 Windows 镜像、完成 Frida 自动化与隔离审计、第三方安全审计/渗透测试、代码签名与可复现构建、SBOM/依赖漏洞治理、许可证合规复核、公开安全响应流程。**在完成这些之前，不能承诺任何权威认证或 100% 能力。**

