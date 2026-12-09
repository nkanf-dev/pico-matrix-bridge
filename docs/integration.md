# Android 宿主接入

PICO Store Lab 负责目录、购买、下载与安装入口；Matrix Bridge 提供账号、APK 检测、适配与安装状态管理。目标应用仍调用原有 PICO Platform / Matrix SDK，兼容运行时嵌入目标进程内部执行。

## 模块分工

| 模块 | 职责 |
|---|---|
| `modules/adapter` | JVM/Android 共用检测、runtime 嵌入与 APK 改写，不含应用特化逻辑 |
| `profiles/vd` / `profiles/generic` | 各自独立签名的应用适配代码与配方 APK |
| `modules/account` | Passport 登录、会话加密存储、目标应用授权与安装后交接 |
| `modules/installer` | 签名 profile 加载、Android Keystore 签名、`PackageInstaller` 与状态恢复 |
| `modules/bootstrap` / `modules/runtime` | 目标应用内启动引导、未绘制登录回退、Matrix SDK 路由与授权续期 |
| `modules/protocol` / `modules/tools` | 协议常量与离线维护工具 |

## 宿主调用

将兼容 bundle 放入 `assets/matrix-bridge/`，初始签名 profile 放入 `assets/matrix-profile-<key>.apk`。在工作线程执行以下调用：

```java
MatrixAccount account = new MatrixAccount(context);
account.sendCode(email);
account.login(email, code);

MatrixInstaller installer = new MatrixInstaller(context);
AutoCloseable subscription = installer.observe(status -> updateUi(status.code));
installer.reconcile();

File bundle = AssetBundle.open(context, "matrix-bridge");
List<ApplicationProfile> profiles = new ArrayList<>();
for (String key : discoveredKeys) {
    ProfileStore store = new ProfileStore(context, "org.picomatrix.bridge.profile." + key,
        bundledKeys.contains(key) ? "matrix-profile-" + key + ".apk" : null,
        BuildConfig.PROFILE_SIGNER_SHA256);
    profiles.add(store.current().implementation);
}
AdapterEngine.Inspection result = AdapterEngine.inspect(downloadedApk, bundle, profiles);
installer.prepareAndInstall(downloadedApk, bundle, MatrixInstaller.Mode.ADAPTED, profiles);
```

- `Mode.ORIGINAL` 保留原签名安装；`Mode.ADAPTED` 要求检测结果可适配，否则停止并返回原因。
- 安装完成且收到 `STATUS_SUCCESS` 后，`MatrixInstaller` 核对包名/版本/签名并调用 `GrantProvisioner.provision(...)` 交接账号。
- 若交接失败，安装状态进入 `installed_login_required`，宿主可调用 `retryAccount(id)` 重试，或由目标应用内启动器处理登录（若系统跳过 VR 包 2D 绘制，启动器会提示并跳转回宿主完成登录）。
