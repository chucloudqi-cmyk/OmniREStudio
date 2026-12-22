# OmniRE Studio — 文档索引（v0.1.0 封版）

> 发行目录：`dist\OmniREStudio_final\` · 发行包 **10.97 GB** · 先读 README 的「本版本状态」。

## 最终口径（优先阅读）
| 文档 | 内容 |
|---|---|
| [`../README.md`](../README.md) | 版本状态、已实测 / 部分实现 / 未实现能力、联网策略、快速开始 |
| [`09-security-boundaries.md`](./09-security-boundaries.md) | 安全边界、信任域、证据语义、Guest/模型隔离、Baidu 白名单、合规与发布检查清单 |
| [`10-test-records.md`](./10-test-records.md) | 按主题归档的测试记录：单测、TestGen、知识库、复刻、AI 流水线、Linux/Windows Guest、adapters、样本闭环、UI 验证、安装器历史测试与未复测声明 |
| [`11-health-audit.md`](./11-health-audit.md) | 全流程体检与上线审计（诚实 PASS/PARTIAL/FAIL、隔离隐患、GitHub 红线） |
| [`github-launch-kit.md`](./github-launch-kit.md) | GitHub 上架与每日一社区发布手册 |
| [`04-implementation-status.md`](./04-implementation-status.md) | 实施过程日志与最终增补（第 8–10 节）；早期章节为历史记录 |
| [`07-guest-ai-installer.md`](./07-guest-ai-installer.md) | Guest/TestGen/知识库/助手/自修复/安装器的增补细节 |
| [`08-windows-guest-and-capability-adapters.md`](./08-windows-guest-and-capability-adapters.md) | Windows Guest 镜像构建、COM 修复、保守精简、Win32 guest ops 与 adapter 诚实范围 |

## 设计基线（历史设计文档）
| 文档 | 内容 |
|---|---|
| [`00-product-decisions.md`](./00-product-decisions.md) | 产品与技术决策、边界与非目标 |
| [`01-system-architecture.md`](./01-system-architecture.md) | 四平面架构、权限模型、IR/证据、模型与离线设计基线（设计阶段文本；最终实现以 09/10 为准） |
| [`02-tool-pack-spec.md`](./02-tool-pack-spec.md) | Tool Pack 规范：manifest、许可证元数据、Adapter 协议、回退链、离线导入 |
| [`03-rust-ui-render-stack.md`](./03-rust-ui-render-stack.md) | 纯 Rust 原生 UI、节点图与渲染栈技术方案 |
| [`06-reference-ui-alignment.md`](./06-reference-ui-alignment.md) | 参考 UI 对齐说明（信息架构与视觉语汇，非像素级复刻） |

## 第三方与校验
- [`../THIRD_PARTY_NOTICES.md`](../THIRD_PARTY_NOTICES.md)：QEMU 11.2.0、llama.cpp b13603、Qwen GGUF 精确版本/许可/SHA-256，以及 `windows10-pro.qcow2` 用户本地自用、禁止再分发条款与校验命令。
- `../SHA256SUMS.txt`、`SHA256SUMS.txt`：发布文件 SHA-256 清单。
- `evidence/`：实测报告、截图与工件（Windows Guest probe、render-capture、sample-loop、slim-cleanup、UI 截图、静态分析）。

