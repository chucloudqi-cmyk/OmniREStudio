# 02. Tool Pack 规范（v0.1）

## 1. 目的

Tool Pack 是 OmniRE Studio 与逆向工具之间的唯一契约，解决四件事：

1. **离线接入**：工具、脚本、文档以签名包形式导入 Guest 分析镜像，不在运行时下载。
2. **能力路由**：Planner 按 capability 而不是工具名请求；Tool Router 选择已安装工具并自动回退。
3. **许可合规**：明确区分内置开源包与用户自备许可工具；不破解、不篡改、不隐藏分发。
4. **证据归一**：每个工具调用的输入、输出、版本、摘要、信任域都进入 Analysis IR。

## 2. 分发类别与许可原则

| distributionClass | 说明 | 是否可随产品分发 | 示例 |
|---|---|---|---|
| `bundled-open-source` | 许可证允许再分发的开源工具，随官方分析镜像提供 | 是（附 LICENSE/NOTICE） | Ghidra、Rizin、objdump、Frida、CAPA、FLOSS、YARA、Volatility 3 |
| `official-adapter` | 官方只提供适配脚本/协议，不包含第三方二进制 | 是（仅适配器） | `diff-verify` 对用户已装工具的桥接 |
| `user-supplied` | 用户自行在 Guest 镜像安装的商业/免费软件，工具包只含适配器与许可引用 | **否** | IDA、Binary Ninja、WinDbg、x64dbg、商业 BinDiff |
| `local-built` | 用户自建/内部分发的工具包 | 否（本机信任） | 团队内部脚本、自研插件 |

**硬规则**：

- `redistributionAllowed=false` 的包不得被复制到其他机器或产品发布物中；导入时必须用户确认其拥有合法许可。
- 适配器只能调用工具官方 CLI / headless / 插件 API / 自动化接口；禁止修改二进制、去除授权检查、伪造 license 或绕过功能限制。
- 商业工具的 license 文件只保存在其 Guest 镜像中；Host 不读取、不复制、不校验授权算法。
- 没有商业工具时，所有核心能力必须有开源/内置回退；商业工具只是增强。

## 3. 包格式与目录布局

扩展名建议：`.omnitool`（实质为确定性 tar.zst 或 zip；首个实现推荐 zip + 独立签名文件，便于离线校验）。

~~~text
render-capture-1.2.0.omnitool
├─ manifest.json              # 本规范定义的元数据（唯一入口）
├─ checksums.sha256           # payload/ 下每个文件的 SHA-256
├─ signatures/
│  └─ pack.ed25519            # 对 manifest.json + checksums.sha256 的签名
├─ licenses/
│  ├─ LICENSE.txt             # 主许可文本（或第三方工具的许可引用）
│  └─ NOTICE.txt              # 第三方声明
├─ adapter/                   # 适配器脚本/配置（由 Guest Tool Runtime 执行）
└─ payload/                   # 可再分发的二进制/资源（user-supplied 包必须为空）
~~~

Guest 内安装路径：`/opt/omni/toolpacks/<toolPackId>/<version>/`（只读挂载，内容寻址）。

## 4. Manifest 字段

| 字段 | 类型 | 必填 | 说明 |
|---|---|---|---|
| `schemaVersion` | integer | 是 | 当前为 `1` |
| `toolPackId` | string | 是 | 反向域名或 kebab-case，稳定唯一 |
| `name` / `version` | string | 是 | 显示名与 SemVer |
| `publisher` | object | 是 | `id`、`displayName`、`keyFingerprint`（Ed25519 公钥指纹） |
| `distributionClass` | enum | 是 | 见第 2 节 |
| `redistributionAllowed` | boolean | 是 | 与 distributionClass 一致；Host 导入时再次校验 |
| `license` | object | 是 | `spdx`、`name`、`textPath`、`acceptanceRequired`、`licenseRef`（商业工具用户自备时） |
| `description` | string | 是 | 工具包用途 |
| `guestCompatibility` | object | 是 | `os: windows-x64|linux-x64`、`minBuild`、`arch` |
| `capabilities` | array | 是 | 能力声明列表，见第 5 节 |
| `entrypoints` | object | 是 | action → 启动配置（argv 数组，禁止 shell 字符串） |
| `permissions` | array | 是 | 仅 Guest 内权限；禁止 `host.*` |
| `artifacts` | array | 否 | 产物类型、MIME、schemaRef、大小上限 |
| `healthCheck` | object | 否 | 版本/可用性检测 |
| `limits` | object | 否 | 默认超时、最大输出、最大内存 |
| `adapter` | object | 是 | `kind`、`executable`、`args`、`protocolVersion` |

### 4.1 内置开源示例（render-capture，节选）

完整文件见 `examples/tool-pack.render-capture.json`。

~~~json
{
  "schemaVersion": 1,
  "toolPackId": "org.omnire.render-capture",
  "name": "Render Capture (WARP + D3D11/D2D hooks)",
  "version": "1.0.0",
  "publisher": { "id": "omnire", "displayName": "OmniRE Studio", "keyFingerprint": "ed25519:..." },
  "distributionClass": "bundled-open-source",
  "redistributionAllowed": true,
  "license": { "spdx": "Apache-2.0", "name": "Apache License 2.0", "textPath": "licenses/LICENSE.txt", "acceptanceRequired": false },
  "guestCompatibility": { "os": "windows-x64", "minBuild": 19041, "arch": "x64" },
  "capabilities": [
    { "id": "render.capture", "inputKinds": ["pe-gui"], "outputSchemas": ["render-frame/v1", "render-graph/v1"] }
  ],
  "entrypoints": {
    "capture": { "argv": ["render-capture.exe", "--config", "{configPath}", "--out", "{outputDir}"], "timeoutMs": 120000, "shell": false }
  },
  "permissions": ["sample.read", "process.trace", "process.memory.read", "gui.screenshot", "fs.guest.write"],
  "limits": { "maxOutputBytes": 268435456, "maxMemoryMb": 1024, "timeoutMs": 120000 }
}
~~~

### 4.2 用户自备商业工具示例（IDA，节选）

完整文件见 `examples/tool-pack.ida-user-supplied.json`。

~~~json
{
  "schemaVersion": 1,
  "toolPackId": "user.hexrays.ida-adapter",
  "name": "IDA Pro / IDA Free — user-supplied adapter",
  "version": "1.0.0",
  "distributionClass": "user-supplied",
  "redistributionAllowed": false,
  "license": {
    "spdx": "LicenseRef-HexRays-IDA",
    "name": "User-provided IDA license",
    "acceptanceRequired": true,
    "licenseRef": "user-attested"
  },
  "capabilities": [
    { "id": "decompile", "inputKinds": ["pe", "elf"], "outputSchemas": ["function-semantics/v1", "decompiled-function/v1"] }
  ],
  "entrypoints": {
    "decompile": {
      "argv": ["{toolHome}/idat64.exe", "-A", "-S{adapter}/idapython_export.py", "{samplePath}"],
      "timeoutMs": 300000,
      "shell": false,
      "requiresUserInstalledPath": "{toolHome}"
    }
  },
  "permissions": ["sample.read", "fs.guest.write"],
  "adapter": { "kind": "python-api-bridge", "protocolVersion": 1 }
}
~~~

说明：该包 **不包含 IDA 任何二进制**，只包含适配脚本与 manifest；`{toolHome}` 由用户在 Guest 镜像内配置；IDA 自行校验 license。

## 5. Capability 分类

| capability id | 含义 | 输出 schema 示例 |
|---|---|---|
| `triage` | 格式/哈希/熵/加壳/签名 | `triage/v1` |
| `disassemble` | 线性/函数级反汇编 | `disassembly/v1` |
| `decompile` | 伪代码/HLSL 反编译 | `decompiled-function/v1` |
| `debug` | 断点、单步、寄存器 | `debug-trace/v1` |
| `instrument` | Frida Hook/Stalker/参数追踪 | `hook-trace/v1` |
| `trace` | 进程/模块/文件/注册表/网络/ETW | `behavior-trace/v1` |
| `gui.snapshot` | 窗口/控件树/截图 | `gui-snapshot/v1` |
| `gui.input` | 键鼠/控件事件回放 | `gui-action/v1` |
| `render.capture` | DrawCall/Shader/管线状态/帧 | `render-frame/v1` |
| `scan` | YARA/CAPA/FLOSS/签名能力 | `capability-signal/v1` |
| `memory.forensics` | 内存转储结构分析 | `memory-analysis/v1` |
| `emulate` | Qiling/Unicorn/Speakeasy 仿真 | `emulation-trace/v1` |
| `fuzz` | 输入变异与崩溃 | `fuzz-result/v1` |
| `diff` | 二进制/函数/行为/API/GUI 差异 | `diff-result/v1` |
| `config.parse` | JSON/XML/INI/SQLite/注册表 | `state-model/v1` |
| `test.generate` | 测试向量/断言/场景 | `test-spec/v1` |

Planner 只提交 capability 请求；Tool Router 解析为已安装 Tool Pack 的 entrypoint。

## 6. 执行协议

### 6.1 ActionEnvelope（Host Broker → Guest Agent）

~~~json
{
  "schemaVersion": 1,
  "actionId": "act_01J...",
  "analysisId": "an_20261222_...",
  "experimentId": "exp_003",
  "capability": "render.capture",
  "toolPackId": null,
  "targetRef": { "kind": "sample", "artifactKey": "sample-001" },
  "args": { "backend": "warp", "frameLimit": 120, "captureShaders": true },
  "constraints": {
    "timeoutMs": 120000,
    "maxMemoryMb": 1024,
    "maxOutputBytes": 268435456,
    "network": "none"
  },
  "evidenceRequirements": ["frameHash", "drawCalls", "shaderBytecode", "backend", "captureLimitations"]
}
~~~

### 6.2 ResultEnvelope（Guest Tool Runtime → Host Evidence Plane）

~~~json
{
  "schemaVersion": 1,
  "actionId": "act_01J...",
  "status": "ok | partial | failed | timeout | denied",
  "exitCode": 0,
  "tool": { "toolPackId": "org.omnire.render-capture", "version": "1.0.0", "digest": "sha256:..." },
  "trustDomain": "guest_observed",
  "captureBackend": "warp",
  "artifacts": [
    { "artifactKey": "frame-0001", "kind": "render-frame", "mime": "application/json", "schemaRef": "render-frame/v1", "size": 48213, "sha256": "..." },
    { "artifactKey": "shot-0001", "kind": "image", "mime": "image/png", "size": 91233, "sha256": "..." }
  ],
  "warnings": [],
  "captureLimitations": ["dwm_final_frame_unavailable_in_warp_guest"]
}
~~~

Host 收到后执行：bounded read → Schema 校验 → 配额 → 图片净化 → CAS 落盘 + 重算 hash → trust 标记 → IR 写入。Guest 提供的 `sha256` 只作提示，Host 必须重算。

### 6.3 错误与回退语义

- `failed`/`timeout`/`partial` 都要保留为 `ToolRun` 证据，不准静默丢弃。
- 输出不符合 Schema 视为工具失败，进入回退链。
- 路由必须把 `attempts[]`（工具、版本、结果、耗时）写入证据，供后续审计与归因。

## 7. Adapter 类型

| adapter.kind | 机制 | 适用 | 规则 |
|---|---|---|---|
| `cli` | 直接 exec argv 数组（`shell:false`） | Ghidra analyzeHeadless、Rizin、objdump、CAPA、YARA | 禁止 shell 字符串；参数模板只允许白名单占位符 |
| `python-api-bridge` | 工具自带 Python 运行时执行适配脚本，返回 JSON | IDA IDAPython、Binary Ninja API、Ghidra/Jython 桥 | 只调用官方 API；不修改工具安装；脚本随适配器签入 |
| `daemon-rpc` | 本地守护进程/命名管道/Unix Socket | Frida、调试器控制、长期分析服务 | 仅 Guest 回环；连接目标由 Broker 指定 |
| `gui-automation` | UIA/AX + 输入回放 + 截图 | GUI-only 工具（x64dbg 等） | 仅 Guest 桌面；状态/截图入证据；失败可重放 |

### 7.1 参数模板占位符（白名单）

- `{samplePath}`：由 Guest Agent 分配的只读路径
- `{outputDir}`：Guest Agent 创建的临时输出目录
- `{configPath}`：Broker 生成的只读配置
- `{adapter}`：工具包安装路径
- `{toolHome}`：用户配置的工具安装目录（user-supplied）

禁止 `${...}`、管道、重定向、`..` 路径、宿主路径。

## 8. Capability Router 与回退链

### 8.1 路由器输入

`capability`、目标格式/语言/保护状态、已安装 Tool Packs、license 状态、健康检查、当前 VM profile 权限、预算与超时、历史失败记录。

### 8.2 默认回退链（v1）

| 能力 | 默认链 | 失败条件与动作 |
|---|---|---|
| `triage` | 内置 triage → Detect It Easy（可选） | 内置永不失败回退；外部失败记录后忽略 |
| `decompile` | Ghidra → Rizin → objdump → 内置结构 | 引擎缺失/超时/无函数结果/输出不合 schema → 下一引擎 |
| `disassemble` | Ghidra → objdump/llvm-objdump → 内置 | 同上 |
| `instrument` | Frida → LLDB/GDB 断点（有限） → 记录受限 | 受保护进程/注入失败 → `capture_limited`，不伪造 |
| `gui.snapshot` | UIA + PrintWindow → GDI 截图 | 无桌面/窗口 → `capture_limited`；记录桌面会话状态 |
| `render.capture` | WARP+API Hook（R1/R2/R3） → 原生 GPU（若 profile 允许 R4） | WARP 不支持/被检测 → 标记 backend/limitations，可选升级 profile |
| `diff` | 内置 binary/API/行为 diff → Diaphora（若安装） → 用户自备 BinDiff 适配器 | 商业包未安装时自动用内置；不阻断 |
| `emulate` | Unicorn → Qiling → Speakeasy（按包可用性） | 无可用包 → Unknown，不伪造执行结果 |
| `memory.forensics` | Volatility 3（内置包） | 缺符号/画像 → 记录限制与建议 |

路由规则：

1. 用户可显式指定 `toolPackId`（例如指定 IDA 适配器）；此时不静默回退，失败直接返回并标注。
2. 默认按链路回退；每次尝试写 `attempts[]`。
3. 商业工具仅当用户已导入且 healthCheck 通过时参与候选；否则跳过。
4. 若所有候选失败，结果写入 `Unknown`，并给出建议（例如安装某 Tool Pack 或切换 profile）。

## 9. 许可元数据与离线导入流程

### 9.1 导入步骤（Host）

1. 用户通过离线文件选择 `.omnitool` 或预置工具包目录。
2. Host 验证 archive 结构、拒绝路径穿越/符号链接/绝对路径、无安装后脚本。
3. 校验 `signatures/pack.ed25519`（官方包用内置公钥；用户自建包可要求确认公钥指纹）。
4. 逐文件校验 `checksums.sha256`；校验 manifest 与 schema。
5. 若 `redistributionAllowed=false` 且 `acceptanceRequired=true`：要求用户勾选“我拥有该工具的合法许可”，记录 `attestedAt`、`attestedBy`、`licenseRef`、操作者备注；不收集/不复制真实 license 文件。
6. 将包安装到 Guest 只读 Tool 层或用户指定 VM 镜像；将安装记录写入 Host `tool-installations.json`（含包 hash、签名者、许可声明）。
7. 将 Tool Pack 版本/摘要写入后续 Analysis ID 的环境指纹。

### 9.2 禁止事项（导入器硬编码拒绝）

- 含破解补丁、license 生成器、去授权脚本、绕过校验的注入代码；
- 将商业二进制伪装为开源包；
- `redistributionAllowed=false` 却尝试加入官方镜像/导出包；
- post-install hooks 访问 Host 或网络；
- 引用宿主绝对路径或环境变量展开。

## 10. 安全与进程隔离（Guest 内）

- 工具安装目录只读；每个 action 在独立工作目录运行；进程树超时清理；
- 每个工具受 `limits` 约束；输出大小/产物大小/数量上限；
- 工具只通过 ResultEnvelope 回传声明的 artifacts；所有内容按不可信处理；
- 工具进程不能直接写 Analysis IR 或知识库；只能写 Guest 临时输出目录；
- 不向工具暴露 Host 路径、令牌或宿主环境变量（使用最小 env）；
- 采集插件与被分析目标尽量分离运行；高危样本采用双 VM 模式。

## 11. 版本与兼容

- `schemaVersion` 变更才允许破坏性修改；Host 与 Guest 协议版本不匹配时拒绝执行并提示升级离线包。
- Tool Pack `version` 遵循 SemVer；`capabilities` 增量为 minor，移除/语义变化为 major。
- `guestCompatibility` 不满足时 router 跳过该包并记录原因。
- 每次安装/调用记录 `toolPackId@version#digest` 到 Analysis ID 环境指纹与证据 provenance。

## 12. 内置官方插件与 Tool Pack 映射

| 插件 | 默认 Tool Pack | 说明 |
|---|---|---|
| `static-disasm` | `org.omnire.static-disasm` | Ghidra/Rizin/objdump 适配 + 内置解析器回退 |
| `dynamic-frida` | `org.omnire.dynamic-frida` | Frida 注入、Hook、Stalker、内存扫描 |
| `gui-uia` | `org.omnire.gui-uia` | UIA 窗口/控件树、截图、输入回放 |
| `render-capture` | `org.omnire.render-capture` | WARP、D3D11/D2D/DXGI Hook、Shader、帧 |
| `diff-verify` | `org.omnire.diff-verify` | 内置 diff + 测试执行；可选 Diaphora/BinDiff 用户包 |

## 13. 示例文件

- `examples/tool-pack.render-capture.json`
- `examples/tool-pack.ida-user-supplied.json`
- `examples/tool-pack.binaryninja-user-supplied.json`
- `schemas/tool-pack.schema.json`（manifest JSON Schema，Draft 2020-12）
