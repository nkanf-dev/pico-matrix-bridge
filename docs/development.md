# 开发与检查

环境：JDK 17、Python 3.12+、Android SDK `platforms;android-35` 与 `build-tools;36.0.0`（构建 Lab 另需 platform 37）。通过 `JAVA_HOME` 和 `ANDROID_HOME` 指向本机环境。

## 源码检查

```sh
./scripts/verify.sh
```

执行生成常量检查、profile 注册表校验、Python/JVM 单元测试、Android 库与运行时构建以及 lint。

## 构建兼容 bundle、profile 与 Lab

原始 APK 保留在本地研究目录，使用全新的输出路径（已有目录不会覆盖）：

```sh
./gradlew :tools:installDist :runtime:assembleRelease :bootstrap:assembleRelease
python3 scripts/build_bundle.py   --matrix /path/to/pico-global-matrix-6.3.4.apk   --client /path/to/VirtualDesktop.Android.apk   --output /path/to/build-001/compatibility-bundle
python3 scripts/build_profile.py --key vd --output /path/to/build-001/profile-vd
python3 scripts/build_profile.py --key generic --output /path/to/build-001/profile-generic
mkdir -p /path/to/build-001/profiles
cp /path/to/build-001/profile-{vd,generic}/matrix-profile-*.apk /path/to/build-001/profiles/
python3 scripts/build_lab.py   --lab /path/to/pico-store   --bundle /path/to/build-001/compatibility-bundle   --profiles-dir /path/to/build-001/profiles
```

- 如需针对特定 VD APK 从头重新编译配方，可给 `build_profile.py --key vd` 传入 `--client /path/to/VirtualDesktop.Android.apk`。
- `release` 变体使用环境变量 `PICO_PROFILE_KEYSTORE`、`PICO_PROFILE_KEY_ALIAS`、`PICO_PROFILE_STORE_PASSWORD`、`PICO_PROFILE_KEY_PASSWORD` 签名；本地贡献者可通过 `--development-profile-certificate` 验证自签证书。
- 可通过 `--built-at 2026-09-23T12:34:56Z` 固定 `versionCode` / `versionName` 复现同一构建产物。

## 样本差分回归

安装 `scripts/adaptation/requirements.txt` 依赖后，可通过环境变量针对真实样本运行 Python 与 JVM 逐字节差分回归：

```sh
VD_RESEARCH_ROOT=/path/to/vd-research   python3 -m unittest discover -s scripts/tests -p test_vd_integrity.py -v

MATRIX_PORTABLE_RESEARCH=/path/to/differential MATRIX_VD_APK=/path/to/VirtualDesktop.Android.apk MATRIX_TEST_CERT=/path/to/target-public-cert.der   python3 -m unittest discover -s scripts/tests -p test_portable_profile.py -v
```
