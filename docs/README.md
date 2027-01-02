# LocalMCP 文档索引

安装或升级请先看[中文使用说明](README_ZH.md)或[最新正式版](https://github.com/ssesweb/local-mcp/releases/latest)。参与开发前请读[项目协作规范](../AGENTS.md)，其中第 5 节说明工作树和合并检查，第 6 节说明发版流程。

[English](../README.md) · [简体中文](README_ZH.md) · [繁體中文](README_ZH_HANT.md) · [日本語](README_JA.md) · [Español](README_ES.md) · [한국어](README_KO.md) · [Français](README_FR.md) · [Deutsch](README_DE.md) · [Português](README_PT.md)

## 按任务查找

| 要做什么 | 从哪里开始 |
| --- | --- |
| 从命令行安装、启动或管理服务 | CLI（命令行）指南有[中文](CLI_ZH.md)、[英文](CLI.md)和[日文](CLI_JA.md)版本 |
| 配置智能体、服务和隧道 | [自动安装与配置](AGENT_SETUP.md) · [环境变量示例](env.example) · [智能体引导示例](GUIDE.example.md) |
| 排查网站访问或桌面运行问题 | [国内访问排查](CN_ACCESS.md) · [Linux 桌面使用与构建](LINUX_DESKTOP_ZH.md) · [macOS 锁屏使用](MACOS_LOCKED_USE.md) · [Mac 锁屏检测与验收](MAC_DESKTOP_GUARD.md) |
| 接入外部 Bot 或分享已有 Bot | [外部 Bot 接入](EXTERNAL_BOTS.md)介绍如何连接外部程序。[分享隐私决策](BOT_SHARING_REVIEW.md)说明复用已有会话的风险、授权和撤销边界。 |
| 调整界面或群聊协作 | [设计规范](DESIGN.md)定义导航、字号、布局和验收要求。[群聊协作规格](GROUP_MESH_SPEC.md)描述各阶段的目标行为。 |
| 核对引擎信息与第三方材料 | [额度信号](ENGINE_QUOTA_SIGNALS.md) · [图标来源](ENGINE_ICON_SOURCES.md) · [中文许可速查](THIRD_PARTY_NOTICES.md) · [随包分发的许可全文](../THIRD_PARTY_NOTICES.md) |
| 确认版本已交付哪些变更 | 查阅[发布记录](https://github.com/ssesweb/local-mcp/releases)和[正式版更新清单](../version.json)。[路线图](TODO.md)用于安排后续工作。 |

## 修改移动端时选哪个目录

**正式版与预览版的 Android 安装包均由 `android/` 构建。** 两条发布流程都读取 `android/app/build/outputs/apk/release/app-release.apk`。修改共享工作台请从 [Web 前端](../src/ui/public/)入手，修改 Android 原生行为请从 [MainActivity.kt](../android/app/src/main/java/net/localmcp/mobile/MainActivity.kt) 入手。

| 工程 | 用途 | 构建与发布 |
| --- | --- | --- |
| [android/](../android/) | Android 原生壳，加载共享工作台 | [正式发布](../.github/workflows/release.yml)和[预览发布](../.github/workflows/preview-release.yml)负责分发。[独立 APK 检查](../.github/workflows/android-apk.yml)由涉及指定路径的预览分支拉取请求或手动操作触发。 |
| [mobile/](../mobile/) | Flutter 工程 | [手动构建](../.github/workflows/flutter-mobile.yml)生成 Android 测试包，并检查 iOS 能否在不签名的情况下编译。 |
| [mobile-rn/](../mobile-rn/) | React Native 工程 | [Android 构建](../.github/workflows/mobile-rn-android.yml)由指定路径变更或手动操作触发，生成独立测试包。 |

后两种工程的 Android 包保存在各自的 GitHub Actions 构建产物中。排查用户从正式版或预览版下载的安装包时，先核对对应发布流程的 `build-android` 任务。

## 如何判断文档适用范围

设计规范、群聊协作规格、分享隐私决策和路线图在标题下标明状态（Status）、文档修订号（Version）和更新日期（Updated）。修订号从本次整理的 `r1` 起按文件独立计数。产品版本见[发布记录](https://github.com/ssesweb/local-mcp/releases)，历史决策的原始时间与依据可查各文件的 Git 历史。

修改决定时保留原依据，并链接替代它的新决定。移动文档前先核对仓库内的引用和发布脚本，避免已有入口失效。
