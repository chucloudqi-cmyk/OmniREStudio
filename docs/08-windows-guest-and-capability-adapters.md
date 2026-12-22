# Windows Guest 镜像与 Guest Capability Adapters

## 1. 本机环境与方法
- 宿主：Windows 10 19045 x64 / REDMI Book Pro 16 2025 / 32 GB RAM / HypervisorPresent=True。
- 管理员已启用 HypervisorPlatform + VirtualMachinePlatform，QEMU 11.2 WHPX 可用（`qemu-system-x86_64 -accel whpx,kernel-irqchip=off`）。
- Windows 10 ISO：`D:\zh-cn_windows_10_business_editions_version_22h2_updated_oct_2025_x64_dvd_d4e92df7.iso`，install.wim 索引 3 = Windows 10 Pro。
- 构建镜像：48 GB qcow2；Autounattend.xml（两分区 BIOS/MBR：System Reserved 500MB + Windows NTFS；OOBE 本地管理员 omni；AutoLogon；FirstLogonCommands 从应答 ISO 复制 agent 到 C:\OmniRE 并创建 ONSTART SYSTEM 计划任务 OmniGuestAgent）。
- 启动配置：`-accel whpx,kernel-irqchip=off -machine pc -smp 1 -m 8192 -boot order=c,once=d -nic none -vga std`。
  - 关键经验：WHPX 多 vCPU 会高占用冻结；`-cpu max` 在 Windows Setup ~57% 触发 BSOD `IRQL_NOT_LESS_OR_EQUAL`；TCG 安装过慢（约 1MB/s 写入）。最终使用 WHPX 单 vCPU + 默认 CPU 模型 + kernel-irqchip=off，安装/OOBE/关机全程成功（约 9 分钟，QEMU exit 0）。
  - `once=d,order=c` 使首次从安装 ISO 启动、后续重启自动回到硬盘，避免再次进入 DVD 引导。

## 2. Guest Agent Windows 实现修正
- 初版 Windows agent 直接 `OpenOptions::open("\\.\COM1")`，只写出 `guest-agent-ready` 后读取会立即 EOF 退出，导致宿主 ping/sysinfo 超时。
- 修正（`crates/studio-guest/src/bin/omni-guest-agent.rs` + `winops.rs`）：
  - `CreateFileW("\\.\COM1")` + `GetCommState/SetCommState`（115200 8N1，DTR/RTS enable）+ `SetCommTimeouts`（阻塞无超时）+ 1-byte blocking `ReadFile` 封装为 `ComReader`，写端使用同一句柄的 `File`。
  - 新增 Win32 guest ops：`proc_list`（Toolhelp32 进程）、`module_list`（Toolhelp32 模块）、`window_list`（EnumWindows + rect/title/class/pid/visible）、`screen_capture`（GDI BitBlt + GetDIBits，经 GDI+ 保存 PNG，失败回退 BMP；base64 返回宿主保存）。
- 重新构建镜像并在运行态验证宿主↔guest 双向串口协议。

## 3. 宿主侧 Capability Adapter 映射（诚实范围）
- `--guest-image-probe`：启动安装好的 Windows qcow2（`-snapshot` 临时快照，不污染黄金镜像），验证 agent ping/sysinfo，并执行 proc/module/window/screen_capture 全部 Win32 能力，报告写入 `data/guest-image-probe/report.json`。
- `--guest-action <capability>`（QemuBackend::execute 同样映射）：
  - `render-capture` → guest `screen_capture`：Win32 GDI 截屏（桌面或指定 hwnd），保存 PNG/BMP 工件；**这不是 DWM/D3D11 swapchain 或 GPU 帧捕获**。
  - `gui-uia` → guest `window_list`：Win32 窗口清单 JSON；**不是完整 UI Automation 控件树/动作执行**。
  - `frida` → guest `proc_list+module_list`，状态 `partial_not_frida`；**镜像未安装 frida-server，未执行 Frida hooking/instrumentation**。
- QemuBackend 返回 `trustDomain=guest_observed`、工件路径/sha256 与明确 limitations；不伪造 Frida 注入或 DWM 帧。
- 运行镜像时使用 `-snapshot` 临时快照、`-nic none`、无共享目录；真实宿主样本不会在宿主执行。

## 4. 实测结果（2026-12-22）

- **镜像**：Windows 10 Pro 22H2 安装完成，AutoLogon + Startup VBS 交互会话启动 agent；约 9 分钟安装 + OOBE，首次 agent-ready 约 70–90 秒冷启动。
- **`--guest-image-probe --json`**（最终发行版 dist exe、WHPX）: PASS
  - guest.ping: pong=true; guest.sysinfo: os=windows arch=x86_64 protocol=1
  - windows.proc_list: processes=132; windows.module_list: modules=17; windows.window_list: windows=36
  - windows.screen_capture: 1024x768 3,145,782 bytes → guest-screen.bmp（GDI capture，PNG 回退 BMP）；后一次 render-capture 走 GDI+ PNG 输出 331,050 bytes。
- **`--guest-action render-capture --json`**：exit 0；status=guest_captured；adapter=win32-gdi-screen-capture；artifact `guest-screen.png` 331,050 bytes (1024x768, sha256 5f2d408d…)，证据 `docs/evidence/windows-guest/guest-action-render-capture.png`。
- **`--guest-action gui-uia --json`**：exit 0；status=guest_observed；adapter=win32-enum-windows；windows=36（含 Shell_TrayWnd、ConsoleWindowClass 等），artifact guest-windows.json 7,570 bytes。
- **`--guest-action frida --json`**：exit 0；status=partial_not_frida；adapter=win32-toolhelp-proc-module；artifact guest-procs.json 17,263 bytes；明确警告未安装 Frida、未执行 hooking。
- **Linux TCG guest 回归**：`--guest-selftest` 7/7 passed（kernel 6.6.134-0-virt，snapshot rollback=true），使用重建后的 musl agent/initramfs。
- **单元测试**：`cargo test --workspace` 33 passed / 0 failed。
- **仍缺**：真实 Frida 运行时注入（需把 frida-server 打入镜像）、DWM/D3D11/GPU 帧捕获、完整 UI Automation 控件树与动作执行、直接使用黄金镜像读写（当前运行 probe/action 均用 `-snapshot` 临时叠加）。

## 5. 最小样本动态采集闭环实测（2026-12-22 最终）

- 命令：`OmniREStudio.exe --guest-sample-loop notepad --json --data-dir <dir>`，使用完整未裁剪的 QEMU 与发行版 Windows Guest 镜像。
- 流程：WHPX 冷启动 Windows Guest → guest agent ready → 基线进程 127 → QMP `send-key` 打开 Win+R 并输入 `notepad` 回车 → agent `proc_list` 发现新进程 13 个（含 notepad.exe PID 1600）→ agent `window_list` 返回 3 个样本窗口，主窗口 `class=Notepad, title=无标题 - 记事本, rect=[104,104,872,629], visible=true` → agent `screen_capture(hwnd=131796)` 回传真实 guest Win32 GDI 截图（BMP 768x525, 1,612,854 bytes, sha256 1c32162acee3c40859314bc9edf52a15d858013ca0a7e09f85d6e9db6d009fbd）→ status=`captured`。
- 证据：`docs/evidence/windows-guest/sample-loop/sample-loop-report.json`、`sample-loop.log`、`sample-capture.bmp`、`sample-capture.png`。
- 说明：此闭环证明 gui-uia（窗口清单）与 render-capture（GDI 回传）真实动态数据；frida 仍为 partial_not_frida（镜像无 frida-server，仅 Toolhelp 进程/模块）。按最新要求停止 QEMU 体积分析/依赖检查/裁剪，QEMU 文件未改动；联网边界回退保留（默认关闭，仅 Baidu 白名单）。

## 6. Windows Guest 保守精简与 Dock_64 实样本接入（最终）

- **原则**：只禁用服务与清理磁盘，不删除 Edge/WebView2、Store/UWP 运行时、Appx 框架等核心依赖，避免 DWM/UIA 依赖损坏。
- **执行方式**：以提权 PowerShell（QMP Win+R → ELEVATE.CMD → UAC Shift+Tab/Enter）在运行中的镜像内执行 `SLIM.PS1`；完整步骤记录见 `docs/evidence/windows-guest/slim-cleanup/PROGRESS.TXT`、`SLIM_DONE.TXT`、`SLIM.PS1`。
- **精简项**：休眠/快速启动关闭；系统还原点删除并禁用；pagefile 关闭；Windows Update 服务与计划任务禁用并清 Download 缓存；Defender 实时保护关闭（不改文件）；Store InstallService 禁用 + Store 策略；禁用 Spooler/PrintNotify/Fax/bthserv/BTAGService/BthAvctpSvc/BluetoothUserService/Audiosrv/AudioEndpointBuilder/WSearch/SysMain/MapsBroker/Xbox*/DiagTrack/SDRSVC/swprv/RemoteRegistry 等；删除 WinRE；清事件日志/临时/WER；CompactOS；DISM StartComponentCleanup/ResetBase。
- **实测结果**：精简后 `--guest-image-probe` PASS：进程 **96**（原 132）、窗口 **37**、GDI 截屏成功；Dock_64 样本循环 `status=captured`，基线 94–97 进程，新增 1 个 `Dock_64.exe`，5 个窗口，桌面 GDI 1024×768 BMP 3,145,782 bytes（sha256 `32786891d21a1b8303cd23f91a69eeb9c027650031744bb176709f3f376aec70`）。
- **镜像压缩**：`qemu-img convert -c -O qcow2` 后为 9,022,210,048 bytes（8.40 GiB）；压缩镜像重新通过 probe 与 Dock_64 样本循环验证。
- **Dock_64 诚实观察**：该样本在 Guest 中弹出 “Please run Steam to verify your purchase!” 校验窗；未绕过保护。真实采集到的是该校验弹窗、Dock_64.exe 进程/模块/窗口清单与桌面 GDI 帧。
- **UI 接入**：Dashboard 与 Render Graph 从 `data_dir/guest-sample-loop/sample-loop-report.json` 加载真实报告、进程/窗口与 BMP/PNG 截图纹理；已用 `OMNI_STUDIO_DATA_DIR` 实测并截图（`ui-dashboard-dock64.png`、`ui-render-dock64.png`）。
