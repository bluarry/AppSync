# Moe Memos 完全未签名 IPA 安装失败排查

## 问题

在 iOS 17.2.1（21C66）、Dopamine rootless 和 ElleKit 1.2 的环境中，`MoeMemos-1.0.4-unsigned.ipa` 无法通过系统安装校验。换成官方 AppSync Unified 116.0 rootless 包并重启 userspace 后，问题仍可复现。

## 设备上的证据

以下时间为 2026 年 12 月 13 日，UTC+8。

| 时间 | 环境和结果 |
| --- | --- |
| 14:16 | 同一台设备成功安装 Moe Memos 1.0.4 签名版。 |
| 15:46 | 使用第三方 AppSync 118.0 安装未签名版，`installd` 报 `0xe800801c (No code signature found.)`。 |
| 16:03 | 使用第三方 `com.dao.appsyncunified` 116.0 安装同一未签名版，`installd` 报缺少 `application-identifier`。 |
| 16:07–16:08 | 更换为 `ai.akemi.appsyncunified` 116.0 rootless 版。设备上两份 AppSync 动态库的 SHA-256 均与官方发布包一致。换包后执行了 userspace 重启，`installd` 于 16:08:20 记录了 `Reboot detected`。 |
| 16:08:35 | 官方版下重试同一未签名 IPA，`installd` 再次报缺少 `application-identifier`，校验阶段失败。 |

官方版下的关键日志摘录：

```text
_validateApplicationIdentifierForNewBundleSigningInfo:error: 988: Application is missing the application-identifier entitlement.
_installInstallable:containingSymlink:error: Verification stage failed
```

SSH 只读检查确认，IPA 压缩包通过完整性测试，系统也成功解包并识别出 Bundle ID `me.mudkip.moeMemos`。直接读取 IPA 内的 `Payload/Runner.app/Runner` 后，确认它是 arm64 Mach-O，70 条加载命令中没有 `LC_CODE_SIGNATURE`。这个命令用于指向可执行文件内的签名数据。安装日志里的 `application-identifier` 是签名中的应用身份字段，Bundle ID 则来自 `Info.plist`。

第三方 118.0 附带的 `asu_trustcache` 服务曾返回 `EX_CONFIG (78)`。它用于处理应用启动，换成官方版后该服务已不存在，16:08 的失败发生在安装阶段。

## 源码调用链

本 fork 的提交 `235aca6` 与官方 116.0 rootless 发布包对应的提交一致。 [官方发布页](https://github.com/akemin-dayo/AppSync/releases/tag/116.0)

1. `copyEntitlementDataFromFile` 遍历 Mach-O 加载命令，返回值默认为 `kCopyEntUnknown`，在找到并处理 `LC_CODE_SIGNATURE` 的分支里才置为 `kCopyEntSuccess`。这份 `Runner` 没有对应的命令，因此走到函数末尾仍返回 `kCopyEntUnknown`。 [dump.cpp](../AppSyncUnified-installd/dump.cpp#L394-L439)
2. `copyIdentifierAndEntitlements` 只在上一步返回成功时处理 entitlements 并补充缺失的 `application-identifier`。读取失败时，供上层使用的 entitlements 输出仍为空。 [AppSyncUnified-installd.x](../AppSyncUnified-installd/AppSyncUnified-installd.x#L71-L87)
3. 调用方只有在拿到 entitlements 时才把它们加入返回的签名信息。完全无嵌入签名的输入走到这一步时，返回的签名信息仍缺少该字段，对应设备日志中的应用身份校验错误。 [AppSyncUnified-installd.x](../AppSyncUnified-installd/AppSyncUnified-installd.x#L135-L151)

## 结论与验证范围

AppSync 的文档把未签名 IPA 列为支持对象。116.0 的源码对完全没有嵌入签名的主程序存在一个兼容性缺口，上述调用链能解释为什么 `installd` 仍会收到缺少应用身份的签名信息。 [AppSync 功能说明](../README.md#what-is-appsync-unified)

此次确认了 IPA 的签名状态、官方 AppSync 包的文件一致性，以及重启后可复现的安装错误。现有设备日志未能直接证实 AppSync 动态库在失败时已加载到 `installd`，因此源码分析与设备症状吻合，运行时调用链仍待验证。尚未测试带 `application-identifier` 的本地 ad-hoc 签名副本。

## 修复

版本号提升至 116.1，针对「完全没有嵌入签名」的主程序补齐三处缺口：

1. `dump.cpp` 的 `copyEntitlementDataFromFile`：Mach-O 解析成功但不存在 `LC_CODE_SIGNATURE` 时，按「没有内嵌 entitlements」返回 `kCopyEntSuccess`（数据为空），不再返回 `kCopyEntUnknown`。同时给 `LC_CODE_SIGNATURE` 内的 `SuperBlob` 增加了偏移与长度边界检查，畸形签名数据不会再越界读取。 [dump.cpp](../AppSyncUnified-installd/dump.cpp#L394-L475)
2. `AppSyncUnified-installd.x`：`copyIdentifierAndEntitlements` 不再依赖读取结果，始终返回一份字典，并在缺少 `application-identifier` 时用 Bundle ID（必要时退化为 `.app` 目录名）合成该字段；`com.apple.developer.team-identifier` 存在时使用标准 `<team-id>.<bundle-id>` 形式。libmis 返回非空但残缺的签名信息时，只补 `application-identifier` / `CdHash` / `SigningID`，其余字段保持系统原值。 [AppSyncUnified-installd.x](../AppSyncUnified-installd/AppSyncUnified-installd.x#L47-L186)
3. `cdhash.m`：`find_cdhash` 在二进制没有可用代码签名（因而没有可哈希的 CodeDirectory）时，改为对映射后的镜像做分块 SHA-256，产出稳定可复现的合成 cdhash，保证交给 `installd` 的签名信息里始终带 `CdHash`。 [cdhash.m](../AppSyncUnified-installd/cdhash.m#L355-L410)

设备侧复验步骤：覆盖安装 116.1 后 `launchctl reboot userspace`，再用原 `MoeMemos-1.0.4-unsigned.ipa` 安装，检查 `installd` 是否越过 `Verification stage failed`。

## 自动打包

`.github/workflows/build-deb.yml` 在 push 到 `master`/`main` 时构建并发布滚动预发布包（tag `pre-release`），`.github/workflows/release-deb.yml` 在推送 `116.1` 这类版本 tag 时构建并附到 GitHub Release。两者都调用 `scripts/build-debs.sh`，在 macOS runner 上用 Theos 分别产出：

| 变体 | 架构字段 | 适用 |
| --- | --- | --- |
| rootless | `iphoneos-arm64` | iOS 15+（Dopamine 等 `/var/jb` 越狱） |
| rootful | `iphoneos-arm` | iOS 5+ 传统越狱，附带 `nodelete-*` 过渡包 |

`Makefile` 现在按 `THEOS_PACKAGE_SCHEME` 切换 `TARGET`/`ARCHS`：rootless 用 iOS 15.0 起步的 `arm64 arm64e`，rootful 保持 `armv7 armv7s arm64 arm64e`。切换 scheme 前后必须 `make clean`，脚本已按顺序处理。

### 为能打包而修的两处构建兼容问题

这两处和安装校验无关，但会让「用当前 Theos 打包」直接失败，所以一起修了：

1. `pkg-actions.m` / `asu_inject.c` 用 `ROOT_PATH(目录) "/文件名"` 的方式拼接路径。新版 `rootless.h` 把 `ROOT_PATH()` 展开成 libroot 的函数调用（`JBROOT_PATH_CSTRING`）或 GCC statement expression，前者不能再和字符串字面量相邻拼接，后者不能出现在文件作用域初始化里。现在改成把完整路径一次性交给 `ROOT_PATH()`，`asu_inject.c` 的三条路径改为运行时初始化。 [pkg-actions.m](../pkg-actions/pkg-actions.m#L18-L27) [asu_inject.c](../asu_inject/asu_inject.c#L20-L36)
2. `pkg-actions/Makefile` 与 `asu_inject/Makefile` 里硬写了 `ARCHS = armv7 armv7s arm64`，会覆盖根 Makefile 按 scheme 选好的架构，导致 rootless 出现 `armv7-apple-ios15.0` 这种非法组合。现在删除该行、继承上层 `ARCHS`。
3. `scripts/ci-setup-theos.sh` 里带一个幂等的兼容补丁：当前 Theos master 的 `makefiles/targets/_common/iphone.mk` 中两行 `LEGACYFLAGS :=` 是 TAB 缩进，在已定义过 `before-*-all::` 规则后会被当成 recipe 执行，导致任何部署目标低于 iOS 9.0 的构建报 `LEGACYFLAGS: command not found`。补丁只去掉这两行的 TAB，上游修好后自动失效。

## 安装成功后启动即闪退（116.2）

116.1 能让未签名 IPA 通过 `installd` 校验并完成安装，但装好的 app 一启动就退出。设备侧取证（iPhone 13，iOS 17.2.1，Dopamine rootless）指向 IPA 本身的两个打包缺陷，与 AppSync 的验签逻辑无关：

```text
termination: {code:1, namespace:DYLD, indicator:"Library missing",
  reasons:["Library not loaded: @rpath/Flutter.framework/Flutter",
           "… /MoeMemos.app/Frameworks/Flutter.framework/Flutter (errno=13)"]}
```

1. **可执行文件没有执行位。** `MoeMemos-1(1).ipa` 是 FAT/Windows 属性打的包，`zipinfo` 显示 `Runner`、`Flutter.framework/Flutter`、`App.framework/App` 的权限都是 `-rw-a--`（0644，`version made by 6.3`）。装进设备后 dyld 需要 `mmap(PROT_EXEC)`，直接 `EACCES`（`errno=13`）。
2. **部分 Mach-O 完全没有代码签名。** `MoeMemos-1.0.4-unsigned.ipa` 里 `Runner` 与 `flutter_secure_storage.framework` 没有任何 CodeDirectory（`ldid -h` 报 “requre a signed binary”），`App.framework/App` 也没有执行位。设备上直接运行会得到：

   ```text
   Reason: … 'App.framework/App' (code signature in … not valid for use in process:
     mapped file has no cdhash, completely unsigned? Code has to be at least ad-hoc signed.)
   ```

   `App.framework/App` 不在 `Runner` 的 `LC_LOAD_DYLIB` 里（只有 `Flutter.framework/Flutter` 和 `flutter_secure_storage` 是链接期依赖），它是 Flutter 运行时 `dlopen` 的 AOT 快照；加载失败就会在 `FlutterView` 初始化里 `abort()`，对应 16:23 的崩溃栈。

修复方式（`AppSyncUnified-installd.x` 的 `ASU_preparePayload`）：在读取 entitlements / 计算 cdhash 之前先处理安装暂存目录里的 bundle：

- 目录一律 0755；`machoCodeSignatureState()` 判定为 Mach-O 的文件一律 0755（其它文件只补读权限，不动已有执行位）；
- 判定为「没有可用 `LC_CODE_SIGNATURE`」的 Mach-O，就地补一份 ad-hoc 签名：由 `signer.cpp` 自己按 ldid 的结构生成 CodeDirectory（SHA-256 页哈希 + entitlements 特殊槽）与 SuperBlob，重写 `LC_CODE_SIGNATURE` / `__LINKEDIT` 后写回文件。不依赖设备上是否存在 `ldid`，也不 `posix_spawn` 任何外部程序；entitlements 用 `application-identifier` + `keychain-access-groups` + `get-task-allow` 合成，保证 keychain 类插件（如 flutter_secure_storage）能用。 [signer.cpp](../AppSyncUnified-installd/signer.cpp)

> **116.3 回滚了这一步。** 设备侧验证发现 `signer.cpp` 会 mis-sign 且在某些输入上直接段错误（`sign: OK` 之后紧跟 `Segmentation fault: 11`），对已签名的文件还会沿用旧 CDHash；`SecStaticCodeCheckValidity` 对它的产物返回 `-67045`。用这种签名装出来的 app 一启动就把系统的 launchd 拖进 panic（`initiated task: pid 1: launchd`，`exit reason namespace 2`），所以 116.3 只保留权限规范化，签名留给「在 PC 侧用参考实现验证过之后」再做。

设备侧的 panic 记录（2026-12-13 19:40:40，用户点击图标后 25 秒）：

```text
panic(cpu 4 caller ...):  initproc exited -- exit reason namespace 2 subcode 0xa
Panicked task ...: 2188 pages, 5 threads: pid 1: launchd
```

对应的临时验证包（设备上生成，直接放到 `/var/mobile/Documents/`）：`MoeMemos-1.0.7-fixed.ipa`（仅修权限并重新 ad-hoc 签名，保留原 entitlements 信息）与 `MoeMemos-1.0.4-adhoc.ipa`（全部 Mach-O 用合成 entitlements ad-hoc 签名）。
