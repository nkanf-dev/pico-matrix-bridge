![PICO Matrix Bridge](assets/brand/banner.svg)

# PICO Matrix Bridge

[![Source checks](https://github.com/nkanf-dev/pico-matrix-bridge/actions/workflows/check.yml/badge.svg)](https://github.com/nkanf-dev/pico-matrix-bridge/actions/workflows/check.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-b33921.svg)](LICENSE)

[简体中文](README.zh-CN.md) · [PICO Store Lab](https://github.com/nkanf-dev/pico-store-lab) · [Integration guide](docs/integration.md)

Use your PICO international account in supported apps on a China-region headset, without changing the headset region or requiring root.

Matrix Bridge prepares an installable copy of apps using the PICO Platform SDK, embeds the compatibility runtime, and hands over your signed-in account. Adapted copies are re-signed; publisher signature checks are updated to match the new signing key.

## With PICO Store Lab

1. Sign in to PICO Store Lab with your PICO international account.
2. Choose and download an app (for paid apps, use an account that owns it).
3. Select the adapted copy when offered and confirm installation.
4. Open the app to continue with your signed-in account, or sign in directly inside the app.

See the [development guide](docs/development.md) to build Lab with the integration.

## Repository layout

```text
modules/    Core Android/JVM libraries, embedded runtime, and CLI tools
profiles/   Per-application adaptation rules, code, and APK wrappers
scripts/    Build, verification, release, and VD CI adaptation scripts
docs/       Development, integration, and maintenance documentation
```

| Module | Purpose |
|---|---|
| `modules/adapter` | Inspect APKs, embed the compatibility runtime, and rewrite packages |
| `modules/account` | Passport sign-in, session storage, and target grant handoff |
| `modules/installer` | Sign prepared APKs, run `PackageInstaller`, and load signed profiles |
| `modules/bootstrap` & `modules/runtime` | Run the compatibility layer inside the adapted app |
| `modules/protocol` & `modules/tools` | Matrix Wire schema and offline inspection/packaging CLI |

## Build and verify

Requirements: JDK 17, Python 3.12+, and the Android SDK (`platforms;android-35`, `build-tools;36.0.0`).

```sh
./scripts/verify.sh
```

For host integration details, see [host integration](docs/integration.md). For protocol updates and profile maintenance, see [maintenance](docs/maintenance.md) and [contributing](CONTRIBUTING.md).

## License

[MIT](LICENSE) for this project's source code. Third-party applications and dependencies retain their respective licenses.
