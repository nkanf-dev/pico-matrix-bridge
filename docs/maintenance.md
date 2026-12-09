# 维护应用与协议支持

各应用 profile 的清单、配方、代码与 APK 配置位于 `profiles/<key>/`；Matrix 协议基线位于 `modules/protocol/baselines/`。

## 1. 检查 APK 与协议差异

```sh
python3 scripts/matrix.py inspect /path/to/client.apk --output /path/to/client-inspection.json
python3 scripts/matrix.py profile /path/to/matrix.apk --output /path/to/matrix-profile.json
python3 scripts/matrix.py compare modules/protocol/baselines/matrix-global-6.3.4.json /path/to/matrix-profile.json --output /path/to/profile-diff.json
```

## 2. 更新协议基线

```sh
python3 scripts/contracts.py extract /path/to/matrix-inspection.json   modules/protocol/baselines/matrix-global-6.3.4.json   --java modules/protocol/src/main/java/org/picomatrix/bridge/protocol/MatrixContract.java
python3 scripts/matrix.py check-generated
```

`build_bundle.py` 会从该基线提取运行时所需的最小字段（`source.sha256` 与 `entrypoints.requestSigner`）打入 `matrix-runtime-profile.json`。

## 3. 更新应用规则与发布

- VD 的定期取样、自动重定位、OMP Agent 自主修复与发布流程见 [持续适配 CI](maintenance/vd-continuous-adaptation.md)。
- 手动编译 VD 配方：`python3 profiles/vd/scripts/compile.py /path/to/VirtualDesktop.Android.apk --output profiles/vd/recipe.json`
- 所有 profile 的清单规则由 `scripts/profile_registry.py` 在源码检查阶段统一校验，冲突的 `(packageMatcher, priority)` 会被拒绝。
- 提交代码前运行 `./scripts/verify.sh`。
