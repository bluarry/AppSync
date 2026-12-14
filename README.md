# AppSync Unified（本项目为改造版）

> English README: [README.en.md](README.en.md) ｜ 上游原项目：[akemin-dayo/AppSync](https://github.com/akemin-dayo/AppSync)

在越狱的 iOS 上安装 **ad-hoc 签名 / 伪造签名 / 未签名 / 证书已过期** 的 IPA，并且**装完之后能正常打开**。

## 下载

从 [Releases](https://github.com/bluarry/AppSync/releases/latest) 下载对应包：

| 包 | 适用 | 文件名 |
|---|---|---|
| rootless（iOS 15+ 的越狱，`/var/jb`） | Dopamine / palera1n rootless 等 | `ai.akemi.appsyncunified_<版本>_iphoneos-arm64.deb` |
| rootful（旧式越狱，`/` 直写） | checkra1n / unc0ver 等 | `ai.akemi.appsyncunified_<版本>_iphoneos-arm.deb` |

安装方式：Sileo / Zebra / Filza 里打开 deb，或 `dpkg -i <deb>`。
装完**建议重启用户态**（`launchctl reboot userspace` / `ldrestart`）一次以激活 tweak。

## 本项目改造了什么

上游 AppSync Unified 解决的是「**装得上**」：它 hook `installd`，让签名不合法的 IPA 通过安装期校验。

但在 iOS 15+ 的越狱（如 Dopamine）上，这还不够——**点开应用时会失败**，`launchd` 日志里是：

```text
posix_spawn(…/Runner.app/Runner) failed, error 0x55 - Bad executable (or shared library)
```

原因是内核 `execve` 要求镜像的 cdhash 被信任，AppSync 的伪造签名信息不覆盖这一步。

本项目的改动：

| 改动 | 说明 |
|---|---|
| **新增 `asu_trustd` 守护进程** | 每 3 秒扫描 `/private/var/containers/Bundle/Application`，把**没有证书链**的 arm64 镜像 cdhash 通过 `jbctl trustcache add` 登记进越狱的信任缓存；每约 2 分钟全量重登记一次（信任缓存是内存态，重启/重越狱后会清空） |
| **安装期处理增强** | 规范化 payload 权限（修 Windows 重打包产生的 0644 FAT 属性）、为未签名镜像补齐 `application-identifier`，避免 `0xE800801C` |
| **构建** | 全部由 GitHub Actions 产出（`.github/workflows/`），不再使用本地编译产物 |
| **文档** | [`docs/fakesigned-app-launch.md`](docs/fakesigned-app-launch.md)：三道关卡、排障手册、走过的弯路 |

守护进程只做「读目录 + 调用 `jbctl`」——不写 app 容器、不 hook 系统进程，因此不会再出现「无法与帮助程序通信」这类把 `installd` 搞崩的问题。

### 效果

装 IPA → 等几秒 → 直接点开，全程不需要手动跑命令，也不需要 sideload 重签（前提是这个包本身的信任/描述文件没有过期；**证书信任开关仍由 iOS 自己决定**）。

## 使用与排障

日常使用就是「装 IPA，然后点开」。如果打不开，先看现象：

| 现象 | 含义 | 处理 |
|---|---|---|
| 提示「不再可用」/ 点了没反应 | 系统里没有这个 app 的安装记录 | 用安装器（Sileo/Filza 的「安装 IPA」）**重装一次** |
| 闪退且日志有 `0x55 / 85 Bad executable` | cdhash 未被信任 | 确认 `asu_trustd` 在跑：`tail /var/tmp/asu_trustd.log` |
| 能启动但白屏/闪退 | app 自身问题（例如 Flutter 初始化失败） | 与本 tweak 无关，换一个正常构建 |

细节见 [`docs/fakesigned-app-launch.md`](docs/fakesigned-app-launch.md)。

## 构建

只使用 CI：

- `.github/workflows/build-deb.yml`：每次 push 构建并把两个 deb 发布到 rolling `pre-release`
- `.github/workflows/release-deb.yml`：打 tag 时构建并发布正式 release

本地构建脚本（`scripts/build-debs.sh`）仅用于参考，**本机工具链可能与 CI 不一致，产物不要用于发布**。

## 致谢

本项目是 [akemin-dayo/AppSync](https://github.com/akemin-dayo/AppSync)（作者 Karen/あけみ）的改造版：

- 安装期校验绕过、`installd` / `FrontBoard` hook、`pkg-actions` 设计都来自上游；
- 上游解决了「装得上」，本项目只是补上「打得开」这一层，并保持原有行为不变；
- 上游 README 的英文原文保留在 [README.en.md](README.en.md)，也请支持上游作者的官方源 <https://cydia.akemi.ai/>。

感谢 Karen/あけみ 以及所有贡献者。

## 声明

**请不要用本项目进行盗版行为。** AppSync Unified 首先是面向开发者的工具（安装自研未签名构建、Xcode 调试、克隆/降级等）。
请支持你使用的软件与插件的开发者。若你使用的 IPA 需要付费购买或订阅，请购买正版。
