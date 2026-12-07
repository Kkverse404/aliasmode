# AliasMode（纯本地精简增强版）

> **二开声明**：本项目基于开源指纹浏览器项目 [aliasmode/aliasmode](https://github.com/aliasmode/aliasmode)（`v0.1.0-beta.75`，Apache-2.0 协议）进行二次开发。完整保留上游的多引擎指纹浏览器（AliasMode Chromium / AliasMode Firefox / CloakBrowser）、Playwright 本地脚本自动化、Local API（兼容 AdsPower）与核心本地 MCP 能力；移除了官方账号/云端登录、付费/赞助、WebDAV 同步、内置 AI 助手、自动更新及代理池/机场订阅，专注打造轻量化纯本地指纹浏览器。

[![GitHub Releases](https://img.shields.io/github/v/release/Kkverse404/aliasmode?label=Release)](https://github.com/Kkverse404/aliasmode/releases)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

---

## 本二开版主要特性

### 1. 纯本地架构（开箱即用）
- **零账号与零云端依赖**：启动桌面端直接进入本地模式，无需注册或登录任何账号，所有浏览器环境、指纹配置、Cookies、分组与本地脚本均保存在本机数据目录。
- **精简界面**：移除官方云登录、付费/赞助入口、WebDAV 同步、内置 AI 助手、自动更新及代理池/机场订阅侧栏，界面聚焦于环境管理、本地脚本、扩展与网络外观设置。

### 2. 单环境三模式网络路由与 Mihomo 代理内核
- **每环境独立三模式路由**：
  1. **本地直连**：绕过系统代理与 Clash TUN，直出本机网络。
  2. **本地 Clash**：走本机代理端口（如 `127.0.0.1:7897`），支持一键自动探测常见 Clash / v2rayN 本地端口。
  3. **代理节点（支持链式前置代理）**：为单个环境直接配置多协议代理 URI（**VLESS** / **VMess** / **Trojan** / **Shadowsocks** / **Hysteria 2** / **TUIC** / **WireGuard** / **AnyTLS** / **Snell** / **SSR** / **HTTP** / **HTTPS** / **SOCKS5**）及可选链式前置代理（本地 Clash → 落地节点，或前置节点 → 落地节点），按需通过独立隔离的 `Mihomo`（Clash Meta）进程（`dialer-proxy` 链式 + 物理网卡 `interface-name` TUN 绕过）出网，不干扰宿主机系统代理。
- **单环境代理检测与 IP 风险评估**：在环境新建/编辑页支持一键检测出口 IP、国家/地区、城市、ISP、Anycast HTTP 204 真实延迟与 IP 风险分。
- **TUN 环境 DNS 抗死锁 & 放行规则生成器**：`Mihomo` 内置纯 IP DoH 解析（`proxy-server-nameserver`，`respect-rules: true`）避免 Clash TUN Fake-IP DNS 死锁；并在 **「设置 → 网络与外观」** 提供基于安装路径自动生成的 **Clash YAML 规则** 与 **Clash Verge JS 覆写脚本（`String.raw`）** 一键复制。

### 3. 外观主题切换（浅色 / 深色 / 跟随系统）
- 在 **「设置 → 网络与外观」** 支持切换 **跟随系统（System）**、**浅色（Light）**、**深色（Dark）** 主题，偏好持久化到 `shell.json`、首屏无闪烁预渲染，并同步原生窗口标题栏主题。

### 4. 精简 10 项本地 MCP 服务
- 内置本地 stdio MCP 服务（`aliasmode-mcp`），提供 **10 项核心本地工具**，方便对接 Claude Code、Codex 等外部 AI Agent 操作浏览器：
  - 环境管理：`aliasmode_profiles_list`、`aliasmode_profile_create`、`aliasmode_profile_update`、`aliasmode_profile_delete`（支持单环境 `proxyMode`、`proxyUri`、`preProxyMode`、`preProxyUri`、`proxyFrom`）
  - 浏览器控制：`aliasmode_browser_open`、`aliasmode_browser_select`、`aliasmode_browser_status`、`aliasmode_browser_close`、`browser_close`
  - 代理运行时状态：`aliasmode_mihomo_status`

---

## 下载与安装

请前往本仓库 [**Releases 页面**](https://github.com/Kkverse404/aliasmode/releases) 下载对应平台的最新安装包：

| 平台 | 推荐安装包 | 说明 |
| --- | --- | --- |
| **Windows x64（推荐）** | `AliasMode_<ver>_x64-setup.exe` | 在线精简安装包（复用系统自带 WebView2） |
| **Windows x64（离线版）** | `AliasMode_<ver>_x64-offline-setup.exe` | 内置 Microsoft Edge WebView2 离线组件 |
| **macOS Apple Silicon (M1–M4)** | `AliasMode_<ver>_aarch64.dmg` / `.app.tar.gz` | 原生 `arm64` 版本 |
| **macOS Intel (x64)** | `AliasMode_<ver>_x64.dmg` / `.app.tar.gz` | 适用于 Intel 芯片 Mac |
| **Linux x86_64** | `AliasMode_<ver>_amd64.deb` / `_x86_64-linux.tar.gz` | Debian / Ubuntu 推荐 `.deb`，其他发行版可用 `.tar.gz` |

macOS / Linux 也支持终端一键安装（自动校验 SHA-256 并拉取本仓库最新版）：

```sh
# macOS (Apple Silicon / Intel)
curl -fsSL https://raw.githubusercontent.com/Kkverse404/aliasmode/main/scripts/install-macos.sh | bash

# Linux x86_64
curl -fsSL https://raw.githubusercontent.com/Kkverse404/aliasmode/main/scripts/install-linux.sh | bash
```

> **使用提示**
> - **macOS 首次打开**：由于未经过 Apple 商业公证，如系统提示「已损坏」或无法验证开发者，请在终端执行 `xattr -dr com.apple.quarantine /Applications/AliasMode.app`，或在 **系统设置 → 隐私与安全性** 中点击「仍要打开」。
> - **Clash TUN 模式**：若同时开启 Clash Verge / Mihomo TUN，建议在应用内 **「设置 → 网络与外观」** 复制生成的 TUN 放行规则并应用，确保「本地直连」「代理节点」与「本地 Clash」三种模式均可正常工作。
> - **Mihomo 核心**：首次启动代理节点环境或检测单环境代理节点时，会自动复用本机 Mihomo 或按需下载匹配当前系统的官方 `Mihomo`（`v1.19.34`）二进制（双 SHA-256 校验）。

---

## 保留的原项目核心能力

- **多浏览器内核**：支持 [AliasMode Chromium](https://github.com/aliasmode/aliasmode-chromium)、[AliasMode Firefox](https://github.com/aliasmode/aliasmode-firefox)（基于 Camoufox 的 C++ 指纹隔离内核）及 CloakBrowser，首次使用时自动下载并校验 SHA-256。
- **环境与指纹管理**：分组、标签、自定义编号、Cookies 导入、2FA（TOTP）、扩展管理、回收站恢复以及批量导入（AdsPower / GoLogin / Multilogin / Dolphin Anty / HideMyAcc 等）。
- **自动化与 Local API**：
  - 内置 JavaScript / Python Playwright 本地脚本批量执行能力。
  - 兼容 AdsPower 的本地回环接口 Local API（仅监听 `127.0.0.1`）。

---

## 本地开发与构建

环境依赖：[Bun](https://bun.sh/)、Node.js（推荐 22.23.2），桌面端打包另需 Rust 工具链与对应平台 Tauri 依赖。

```sh
# 安装依赖
bun install

# 运行测试与类型检查
bun test
bun run typecheck
bun run i18n:locales:check
bun run docs:public:check

# 源码模式启动本地服务与 Web 控制台（默认 http://127.0.0.1:50400）
bun cli.ts start
```

### 桌面端本地打包

```sh
# Windows x64（需 MSVC Build Tools）
bun run desktop:prepare
bun run desktop:build:nsis

# macOS（支持 ALIASMODE_MACOS_ARCH=arm64|x64）
bun run desktop:build:macos

# Linux x86_64（需 libwebkit2gtk-4.1-dev 等 GTK 开发库）
bun run desktop:build:linux
```

本仓库同时配置了全平台自动打包工作流 [`.github/workflows/release-all.yml`](.github/workflows/release-all.yml)，推送 `v*` 标签或手动触发 workflow 即可自动构建 Windows（在线/离线）、macOS（Apple Silicon / Intel）和 Linux（`.deb` / `.tar.gz`）全部版本并发布至 GitHub Release。

---

## 上游项目与开源协议

- 上游主项目：[aliasmode/aliasmode](https://github.com/aliasmode/aliasmode)（由 [Xreacher](https://xreacher.com/) 团队构建维护）
- 开源浏览器内核：[aliasmode/aliasmode-firefox](https://github.com/aliasmode/aliasmode-firefox)（MPL-2.0）、[aliasmode/aliasmode-chromium](https://github.com/aliasmode/aliasmode-chromium)
- 第三方代理核心：[MetaCubeX/mihomo](https://github.com/MetaCubeX/mihomo)（`v1.19.34`，[GPL-3.0](https://www.gnu.org/licenses/gpl-3.0.html)）——**不随本仓库或安装包打包分发**，仅在用户主动启用代理节点时按需下载并校验双 SHA-256 后独立进程运行（详见 [`NOTICE`](NOTICE)）。
- 本仓库继续遵循 **[Apache-2.0](LICENSE)** 开源协议发布。
