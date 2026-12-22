# GitHub 上架与「每日一社区」发布手册

## 1. 发布红线（上传前逐项确认）
- [ ] 仓库中无 `windows10-pro.qcow2`（8.4 GiB，微软 Windows 版权/再分发风险 + 超出 GitHub 文件限制）。
- [ ] 仓库中无 `Dock_64.exe` / `MyDockFinder` 任何文件；仅保留自有分析文本或脱敏截图；演示 GIF 仅用内置 Notepad / 自写 Demo / 自有 Guest 桌面。
- [ ] 无 `target/`、`dist/`、`*.img`、`*.iso`、`*.wim`、`*.gguf`、`*.exe`、`*.dll`、`*.pyd`、`runtime/` 二进制、模型权重或本地缓存。
- [ ] `.gitignore` 已拦截上述路径；提交前执行 `git status --short` 与禁传扫描。
- [ ] 模型/外部资源只通过文档说明由用户本地构建或获取；商业软件（IDA/Binary Ninja/BinDiff）不捆绑不破解。
- [ ] 宣传口径诚实：不写“100% 逆向能力”“已获权威认证”“Frida 全自动完成”；当前 Frida 为 manual-verified prototype，自动化防火墙/UAC 仍 partial。

## 2. README 与 Demo 原则
- 标题第一人称、接地气，例如：
  - EN: *I got tired of risking my host PC for Windows app reversing, so I built an offline QEMU reverse-engineering workstation in Rust.*
  - 中文：*受够了每次分析 Windows 软件都要冒着弄脏宿主机的风险，我用 Rust 搓了个默认断网的本地逆向工作站。*
- 打开仓库先看到 GIF/实拍图（本仓库 `docs/github/demo.gif`：隔离 Guest 桌面 → Notepad 样本窗口 → 精简 Guest probe），不要先甩架构图。
- 3 句话讲清 Use Case：不用手动配虚拟机；不怕样本污染宿主机；不把隐私样本传上云端。
- 之后才放：一行命令 Quick Start → 已实测/部分/未实现 → 架构 → 安全隔离边界 → 知识库结构 → THIRD_PARTY_NOTICES。

## 3. 每日一社区定制钩子（不要全网复制粘贴）
| 社区 | 人设/关注点 | 标题钩子示例 | 正文重点 |
|---|---|---|---|
| GitHub / Hacker News (Show HN) | 极客、重工程与安全 | *Show HN: I built an offline QEMU + Frida RE workstation in Rust so samples never touch my host* | `-nic none`、`-snapshot`、Rust + egui、Evidence-first IR、模型不能伪造动态证据；主动坦白 Frida 自动化 handshake 仍 partial，请审隔离边界 |
| Reddit r/ReverseEngineering | 硬核实战、讨厌营销 | *I built a local QEMU guest loop that captures window screenshots + API arguments — roast my isolation boundaries* | 放真实 Demo GIF（桌面 GDI + API Hook 抓参 796 calls/9 APIs 的手动诊断结果）；直接请人挑隔离漏洞；遵守版规/自荐限制 |
| Reddit r/netsec | 安全边界、可验证性 | *Offline Windows reversing lab: QEMU WHPX + guest agent + restricted hostfwd Frida; what would you break?* | 威胁模型、网络 hostfwd 仅 loopback、FAT32 一次性注入、模型 loopback 隔离；不夸大、不营销 |
| V2EX / 掘金 / 吾爱破解 / X | 接地气、效率、中文开发者 | *我用 Rust 做了个开箱即用的离线逆向工作站：受够了每次重装虚拟机、整理证据* | 第一人称踩坑故事（WHPX 单核、-cpu max 蓝屏、COM1 阻塞读、FAT32 挂载）；68 条 RE 知识种子 + AI 逆向提炼思维模型；附 Quick Start 与本地构建说明 |

## 4. 每日发布节奏与 Product-Market Fit 迭代
- **Day 1**：GitHub 仓库 + README/GIF 上线（Release 仅源码/文档；二进制与 Windows 镜像不入库），不发外链洪流。
- **Day 2**：Hacker News / GitHub 圈；记录评论中提到的隔离疑虑与安装失败点，24 小时内修文档或代码。
- **Day 3**：Reddit r/ReverseEngineering（先看版规是否允许 self-promotion）；把 Demo GIF 换成最受欢迎的那一帧。
- **Day 4**：Reddit r/netsec 或 V2EX；标题与正文换成对应社区钩子，附上上一轮修复的 changelog。
- **Day 5**：掘金 / 吾爱破解 / X 中文长文；附架构图与 AI 提炼方法（剥离现象 → 底层逻辑 → 心智模型 → 可复用公式）。
- **每日记录指标**：upvotes、comments、issues、stars、clone/zip 下载、安装失败原因 Top3；每周只保留留存最高的叙事（GIF vs 教程 vs 安全讨论）。
- **红线**：不买 star、不刷 upvote、不跨社区垃圾群发；同一个问题 24 小时内回复；安全漏洞走私下报告；不伪造测试数据。

## 5. 上架 GitHub 前最终检查命令（PowerShell）
```powershell
git status --short
Get-ChildItem -Recurse -File | Where-Object { $_.Name -match 'windows10-pro|Dock_64|MyDockFinder' -or $_.Extension -in '.exe','.dll','.pyd','.gguf','.qcow2','.img','.iso','.wim' }
```
预期：第二条命令无输出。本仓库即按此红线生成。

