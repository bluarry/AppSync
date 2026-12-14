# 为什么「装得上却打不开」——AppSync Unified 修复记录

本文记录本仓库相对上游 [AppSync Unified](https://github.com/akemin-dayo/AppSync) 做了哪些改动、为什么这么改，以及排查过程中确认的结论与坑。
所有结论都来自真机（iPhone13,2 / iOS 17.2.1 / Dopamine rootless）上的实验，不是推测。

---

## 1. 结论先说

在 iOS 15+ 的越狱环境中，一个 IPA 从「文件」到「能点开」要过**三道独立的关卡**，AppSync 上游只覆盖第一道：

| # | 关卡 | 判断者 | 失败表现 | 谁来负责 |
|---|---|---|---|---|
| 1 | **安装期签名校验** | `installd`（libmis / `MICodeSigningVerifier`） | `0xE800801C`：missing `application-identifier` 等 | AppSync 原有 hook（伪造「已验证」签名信息） |
| 2 | **内核 `execve` 校验** | 内核 / AMFI（信任缓存） | `launchd: Could not spawn process …: 85: Bad executable`、`posix_spawn … error 0x55` | 本仓库新增 `asu_trustd`（登记 cdhash） |
| 3 | **用户态信任与安装记录** | SpringBoard / `MIS` / LaunchServices | 点图标提示「不再可用」、或点了完全没反应（日志里没有 launchd 记录） | 需要重新经 `installd` 安装一次；证书信任需用户在设置里点头 |

关键点：**第 1 关过了不代表第 2 关过**。AppSync 让安装成功，但内核仍然按「这个镜像的 cdhash 是否被信任」决定能不能执行。

---

## 2. 关卡 2 的细节（本仓库真正修复的部分）

### 现象

安装成功、图标出现，点开即闪退，`/var/log/com.apple.xpc.launchd/launchd.log`：

```text
Service could not initialize: posix_spawn(/var/containers/Bundle/Application/<UUID>/Runner.app/Runner) failed,
  error 0x55 - Bad executable (or shared library)
Could not spawn process …: 85: Bad executable (or shared library)
```

`85 = EBADEXEC`，发生在内核态，与 SpringBoard 无关。

### 判定依据

| 样本 | `SecStaticCodeCheckValidity` | 能否 exec |
|---|---|---|
| 完全未签名 | `-67062`（errSecCSUnsigned） | 否 |
| ad-hoc 签名（ldid 或自研签名器） | `-66996` | 取决于 cdhash 是否被信任 |
| 带证书链（CMS）签名 | `0` | 是 |

对同一份二进制，`ldid` 的 ad-hoc 签名能 exec，而自研签名器逐字段对齐后依然被拒——说明「结构正确」还不够，**内核只认签名是否被信任**。

### 修复

新增 `asu_trustd`（见 `asu_trustd/asu_trustd.c`）：

1. 每 3 秒扫描 `/private/var/containers/Bundle/Application`；
2. 对每个 **thin arm64、带 CodeDirectory、但没有 CMS blob（无证书链）** 的镜像，计算 cdhash（对主 CodeDirectory 做 SHA-256）；
3. 通过 `jbctl trustcache add <cdhash>` 登记到越狱的 root trust cache；
4. **每约 2 分钟全量重登记一次**——信任缓存是内存态，重启或重新越狱后会清空（实测：panic 重启后原本可用的 app 又变回 `0x55`）；
5. 只做「读目录 + spawn jbctl」，不写容器、不 hook 任何系统进程。

由 `pkg-actions`（见 `pkg-actions/pkg-actions.m`）在 postinst 用 `ROOT_PATH` 生成 launchd 任务并加载，prerm 卸载；全部 best-effort，失败不影响安装。

---

## 3. 走过的弯路（都验证过，记下来避免重复）

| 尝试 | 结果 | 原因 |
|---|---|---|
| 在 `installd` hook 里做签名 | `installd` 崩溃 → 安装器报「无法与帮助程序通信」 | hook 跑在 utility 队列，tweak 里的 ObjC 调用不稳：`+[NSCharacterSet characterSetWithCharactersInString:]` 触发 PAC trap，`-[__NSDictionaryI objectForKey:]` / `isEqualToString` 收到坏对象直接 `EXC_BAD_ACCESS` |
| 用自研 ldid 等价签名器 | 内核仍 `EBADEXEC` | 与 ldid 逐字段一致、`SecStaticCode` 同分，但内核不认 |
| 守护进程「签名后拷回容器」 | `copy-back failed (errno=1)` | dpkg postinst 里 `launchctl load` 只能落到 `user/501` 域，该域对 app 容器无写权限 |
| `dlopen(libjailbreak)` 直接在 installd 里登记 | installd 崩溃 | 该库会安装 hook，破坏进程 ObjC 状态 |
| 把守护进程塞进 `system` 域 | 不生效 | 已加载于用户域时 `bootstrap system` 直接报 already bootstrapped |
| 本机（WSL/Theos）编译 tweak | **必崩 installd** | 本机工具链与 CI 不一致；同样的源码由 GitHub Actions 构建就正常 |

**据此确立的规则：所有构建只走 GitHub Actions，不使用本地编译产物。**

---

## 4. 关卡 3 的细节（容易误判为签名问题）

- 「不再可用」/ 点了没反应，且 launchd 日志里**没有任何这次启动的记录** → 说明请求根本没到 launchd，是 SpringBoard 拦下的。
- 常见原因是 **MIS 里没有这个 app 的安装记录**：例如直接把 `.app` 拷进容器、或卸载后残留图标。
- 处理：用安装器（Sileo/Filza 的「安装 IPA」）重装一次，让 `installd` 走 hook 重建记录；必要时 `uicache -a -r` 刷新。
- 证书信任（设置 → 通用 → VPN与设备管理）是 iOS 自己的开关，AppSync 不改变它：用真实证书 + 描述文件签名的包仍需用户信任一次。

---

## 5. 排障手册（按现象定位关卡）

```text
点开无反应 / 提示「不再可用」
  └─ grep 'moeMemos' log 有无本次记录？
       无 → 关卡 3：重装（经 installd），必要时 uicache -a -r
       有 → 往下看

launchd 日志出现 0x55 / 85 Bad executable
  └─ 关卡 2：确认 cdhash 是否在信任缓存
       ldid -h <binary> | grep CDHash
       jbctl trustcache info | grep -i <cdhash>
     缺失 → asu_trustd 是否在跑？/var/tmp/asu_trustd.log 有无登记记录

能启动但白屏/闪退（进程真的起来了）
  └─ app 自身问题（例如 Flutter 初始化 abort），与本 tweak 无关
```

常用命令：

```sh
# 应用的注册状态（Team ID / Type / 路径）
uicache -i <bundle-id>

# 单个镜像的签名与 cdhash
ldid -h <binary>

# 信任缓存内容与条数
jbctl trustcache info

# 守护进程日志
tail -f /var/tmp/asu_trustd.log
```

---

## 6. 验证过的环境

- iPhone13,2（A14），iOS 17.2.1（21C66），Dopamine rootless，ellekit
- `ldid`、`jbctl`、`uicache`、`sbreload` 均来自该越狱的 bootstrap
- 对照物：LocalSend（同机可正常运行的 Flutter 应用）、Dopamine 自身（免费证书侧载）

## 7. 已知边界

- 信任缓存登记是**运行时**状态，重启后依赖 `asu_trustd` 重新登记（已实现周期全量重登记）。
- 无 `jbctl` 的越狱上，登记会跳过（守护进程会记录一条日志），此时 ad-hoc 应用仍可能 `EBADEXEC`。
- 本仓库不伪造证书，不改变用户对开发者的信任决定。
