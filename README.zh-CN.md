![PICO Matrix Bridge](assets/brand/banner.svg)

# PICO Matrix Bridge

[![源码检查](https://github.com/nkanf-dev/pico-matrix-bridge/actions/workflows/check.yml/badge.svg)](https://github.com/nkanf-dev/pico-matrix-bridge/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-b33921.svg)](LICENSE)

[English](README.md) · [PICO Store Lab](https://github.com/nkanf-dev/pico-store-lab) · [接入指南](docs/integration.md)

在国区 PICO 头显上使用国际区账号运行支持的应用，无需切换头显地区或 root。

Matrix Bridge 为使用 PICO Platform SDK 的应用准备适配副本，嵌入兼容运行时并交接登录授权。适配副本会重新签名，并将应用内的签名校验同步更新为新签名。

## 配合 PICO Store Lab 使用

1. 在 PICO Store Lab 登录你的 PICO 国际区账号。
2. 选择并下载应用（付费应用需使用已购买账号）。
3. 选择适配版并确认安装。
4. 打开应用即可直接使用已登录账号，也可在应用内登录。

集成构建方法见 [开发与构建](docs/development.md)。

## 目录结构

```text
modules/    核心 Android/JVM 库、应用内嵌运行时与维护 CLI
profiles/   各应用专属适配规则、代码与 profile APK 包装
scripts/    构建、检查、发布与 VD 自动适配脚本
docs/       开发、接入与维护文档
```

| 模块 | 用途 |
|---|---|
| `modules/adapter` | 在 Android 或 JVM 上检测应用、嵌入运行时并重写安装包 |
| `modules/account` | Passport 登录、加密会话存储与目标应用授权交接 |
| `modules/installer` | 为副本签名、调用 `PackageInstaller`、管理签名 profile |
| `modules/bootstrap`、`modules/runtime` | 在目标应用进程内加载并运行兼容层 |
| `modules/protocol`、`modules/tools` | Matrix Wire 协议定义与离线分析/打包工具 |

## 构建与检查

需要 JDK 17、Python 3.12+ 和 Android SDK（`platforms;android-35`、`build-tools;36.0.0`）。

```sh
./scripts/verify.sh
```

宿主接入见 [接入指南](docs/integration.md)，协议更新与适配维护见 [维护指南](docs/maintenance.md) 与 [贡献指南](CONTRIBUTING.md)。

## 许可

项目源码采用 [MIT 许可](LICENSE)。第三方应用与依赖沿用其各自许可。
