# 2026-12-05：CVE-2026-99491 临时 root 与 userspace Magisk（阶段汇报）

> **2026-12-26 整理**：本页合并了原 docs/11（2026-12-06 Magisk 启动链路）与 docs/12（2026-12-13 LSPosed/Vector 黑屏定位），见文末两节。
> 2026-12-20 起 98260 链也能拿到 root 并加载 KernelSU（见 [docs/02](02-98260-64560.md) 末节）；99491 仍是本机唯一可配合修改版 Magisk 的持久化（半持久）临时 root 通道。

43499 / 98260 结案后（[docs/07](07-restart-conditions.md)），主线转向 **CVE-2026-99491**（HID wacom 兄弟设备 `touch_input` UAF；上游 EXP：[woshigenm/CVE-2026-99491-FANXIAOCHAO](https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO)）。本页汇报截至 2026-12-05 已实测的成果、当前 root 形态与 su 授权方式。

> **后续进展**：2026-12-06 起已改用 Caffeine 修改版 Magisk，启动链路、`service` 阶段与 Zygisk/LSPosed 实测见文末「2026-12-06」与「2026-12-13」两节。本页第 3、4 节描述的「userspace 无弹窗、Zygisk 不可用」为 12-05 当时形态，已被取代。

> **授权结论先行**：当前形态下，**目标应用使用 su 需要在 Magisk 管理器「超级用户」页手动添加并允许**；未授权应用调用 su 得到的是直接拒绝（无弹窗询问）。原因见第 4 节。本仓库不发布任何绕过 magiskd 授权模型（使未授权应用取得 root）的机制。

## 1. CVE-2026-99491 链路在本机实测成立

上游 EXP 面向其他机型/内核（6.12.58-android16），本机按其 profile 适配流程从 boot 镜像静态推导了 AMP-AN00（`6.1.99-android14-11-g5859fbdbad8c`）的符号与偏移（标记 static-derived / unverified）。`real_cred` 模式各阶段全部实测通过：

| 阶段 | 结果（实测） |
|---|---|
| KASLR 泄漏（uhid 等待队列 / worker 自指针索引） | 每次运行均得出 slide |
| uinput 载链任意写（含 oracle 校验防护） | 多个 boot 上触发成功 |
| forged cred 安装（`cred == real_cred`） | `uid=0`、cap_effective 全量 |
| SELinux | setcon 至 shell 域 + permissive 窗口，`getenforce` 状态可控 |
| 交付 | 提权进程内直接获得 uid 0 shell |

- 形态为**临时 root**：全部效果随重启消失，需重跑链路；同一 boot 内重复触发受上游 PARKED 防护约束（防同 boot 重复 fire 造成不可控状态），必须显式移动标记后强制。
- 提权后的会话内可用 root；上游亦提供会话内 root 执行通道（生命周期与启动会话绑定），属"半持久"形态。
- 仓库照例不含 EXP 二进制与 profile 原件，上游见[鸣谢](../ACKNOWLEDGEMENTS.md)。

## 2. KernelSU 内核模块路线：本机收口（不再尝试）

为把临时 root 交付成 KernelSU 形态，用上游 `--ksu` 内联加载（ko_patch + finit_module）与官方 `ksud late-load` 两条路径，测试了 SukiSU-Nova 与 BakaSU 两个变体：

- ko_patch 各次均成功（符号重定位、vermagic 改写、`sig_enforce` 清零、`ksu-patched.ko` 生成）；
- **全部 7 次尝试（含更早 4 次）在模块 init 后系统冻结**：`crtca_commit` 长期 D 状态、内存耗尽、所有应用无法启动，日志停在 `sig_enforce clear` 之后（崩溃瞬间 stdout 缓冲丢失，无 oops）；
- 根因指向 late-load 固定执行的钩子安装 + `setenforce(true)`（模块参数、管理器包名均与冻结无关，已逐一排除）。

**结论：本机不加载任何 KernelSU 系内核模块，root 交付完全走 userspace。**

## 3. userspace Magisk：只起 magiskd、禁用 Zygisk（实测成功）

12-04 的旧脚本曾以「magiskd + umount 系统挂载」方式启动，二次运行引发 `libcrypto.so` 变 0 字节与整机重启事故。为此重写启动脚本（本地工具，不入库），原则改为**只动 userspace、不碰任何系统挂载**：

1. `nsenter` 到 init 的 mount namespace（magiskd 的运行要求）；
2. `/debug_ramdisk` 已是 tmpfs 则复用，**绝不 umount**；
3. 同步 `/data/adb/magisk` 资产；
4. 仅 `magisk --daemon` 启动守护进程；
5. **禁用全部 Zygisk 相关模块**（`zygisksu`、`zygisk_vector`、`zn_magisk_compat` 一律 `touch disable`，恢复被改写的 `module.prop`）；
6. 执行非 Zygisk 模块的 `post-fs-data / service / boot-complete` 阶段。

实测（12-05）：magiskd 31.1 应答正常（`magisk -v`），模块目录 4 个、Zygisk 系全部禁用，非 Zygisk 模块阶段正常执行；脚本可重复运行，无挂载事故。

Zygisk 判死原因：boot 无 magiskinit 补丁 ⇒ 注入点缺失；ZN / Vector 类模块在本机只会引发注入中止与不稳定，全部禁用。

## 4. su 授权模型与本机限制（重要）

- magiskd 的授权走 `/data/adb/magisk.db` 的 `policies` 表，**per-uid**（policy 0=deny / 1=ask / 2=allow），**没有全局允许开关**。
- 本机 boot 镜像未打 magiskinit 补丁（bootloader 锁定、boot 分区不可写），Magisk App 判定「需要修复运行环境」，其**弹窗询问通道不可用**：未授权应用调 su 得到的是直接拒绝，而不是弹窗。
- **因此目标应用使用 su 前，需在管理器「超级用户」页手动添加并允许该应用**（shell、Shizuku 已按此方式授权，实测可用）。
- ⚠️ 管理器弹出的「需要修复运行环境」**不要点确定**——它会尝试补丁 boot 镜像并自动重启，bootloader 锁定下必然失败，且丢失当前 boot 的临时 root。

## 5. 状态汇总（截至 2026-12-05）

| 项 | 状态 |
|---|---|
| 99491 临时 root（real_cred） | 多 boot 实测成功；重启失效需重跑 |
| root 执行通道 | 会话内通道，与启动会话绑定（半持久） |
| KernelSU 模块 | 7 次冻结，收口不再尝试 |
| userspace magiskd 31.1 | 实测启动成功（无 Zygisk） |
| 非 Zygisk 模块 | post-fs-data / service / boot-complete 正常 |
| 应用 su 授权 | 管理器内手动白名单（弹窗通道本机不可用） |

## 6. 安全边界

- 本页只汇报提权通道与 userspace 守护进程的成果及**授权方式**；不包含 exploit 二进制、profile 原件或启动脚本本体。
- **不发布**任何绕过 magiskd 授权模型（使未授权应用免授权取得 root）的机制；此类内容不在本仓库范围内。


---

## 2026-12-06 Magisk 启动链路与阶段说明（原 docs/11）

> 本页取代 [docs/09](09-99491-temp-root-magisk.md) 第 3、4 节中「userspace Magisk 无弹窗、Zygisk 不可用」的旧结论。
> 授权模型没有变化：应用取得 root 仍需经 Magisk 管理器弹窗或手动允许；本仓库不发布任何绕过该模型的机制。

### 1. 换用修改版的原因

旧形态（docs/09）只起 magiskd、禁掉全部 Zygisk 模块，得到的是「无弹窗 + 无 Zygisk + 无 LSPosed」的白名单 su。设备侧后来提供了 **Caffeine 修改版 Magisk（30.7 / 30700，管理器包名仍为 `com.topjohnwu.magisk`，另有一个 `com.Caffeine.magisk` 启动器负责串联脚本）**，其启动方式与旧脚本有本质差别：

| 项 | 旧 userspace 方案 | Caffeine 版 |
|---|---|---|
| 挂载命名空间 | shell 命名空间 | **`nsenter -t 1 -m` 进入 init 命名空间** |
| sepolicy | 事后补丁 | **magiskd 启动前 `magiskpolicy --live`** |
| 模块挂载 | 不做 | 正常（模块 systemless 挂载生效） |
| Zygisk | 禁用 | Zygisk-Next + LSPosed 可用 |
| su 授权 | 手动白名单 | 管理器弹窗（屏幕熄灭时 10 秒超时拒绝，可手动允许） |

关键差别在**命名空间**：旧方案在 shell ns 里补挂载，会把 `/dev`、`/system` 的挂载视图改乱；Caffeine 版在 init ns 里操作，模块挂载才与系统一致。这一点也解释了 12-05 期间「启用 systemless 类模块后 `/dev/binder` 消失、system_server 崩溃」的现象（见 [docs/07](07-restart-conditions.md) 的相关记录）。

### 2. 启动链路（逐阶段）

前置：99491 通道已取得 uid 0（real_cred，SELinux permissive）。以下阶段全部在**同一条 root 会话**内完成。

| # | 阶段 | 动作要点 | 实测判据 |
|---|---|---|---|
| 1 | 命名空间 | `nsenter -t 1 -m` 进入 init 挂载命名空间 | 日志 `ns=mnt:[4026532699]` |
| 2 | `/debug_ramdisk` | 已是 tmpfs 则**复用**，绝不再 umount；`make-shared` | `liblog=OK` |
| 3 | 二进制 | 铺 `magisk/magisk32/magiskinit/magiskboot/magiskpolicy`，建 `su`/`resetprop`/`supolicy` 软链 | `二进制: ... su supolicy` |
| 4 | MAGISKBIN | 同步 `/data/adb/magisk` | `MAGISKBIN: 12 文件` |
| 5 | **sepolicy** | `magiskpolicy --live` **必须在 magiskd 之前**；随后验证可切到 magisk 域 | `✓ magisk 域可用` |
| 6 | stub.apk | 放置管理器 APK 作为 stub，防止被判定「需修复」后自卸 | `stub.apk: 11630254 字节` |
| 7 | magiskd | `magisk --daemon` | `magiskd=6706 域=u:r:magisk:s0`、`版本 30700` |
| 7b | settings | 写 `zygisk=0`、`bootloop=0`（内置 Zygisk 与本机不兼容，交给 Zygisk-Next） | `settings: key=zygisk|value=0 ...` |
| 9 | post-fs-data | 模块第一阶段 | `stub=已消费✓` |
| **9b** | **service** | **`magisk --service`（本页最重要的经验，见第 3 节）** | `service 阶段完成, lspd=7060` |
| 10 | boot-complete | 模块收尾阶段 | `boot-complete 完成` |
| 11 | preinit/权限 | `--preinit-device`（`MAKEDEV=1`）、socket 权限、`/apex/com.android.virt/bin` 等 PATH 软链（应用默认 PATH 可见） | 应用侧可直接调 `su` |
| 13 | policies | 仅写入 `0`、`2000`、管理器 uid 为 allow；其余保持 ask | `策略 UID: 0 2000 ...` |
| 14 | 验证 | `su -c id`、`liblog`、管理器路径 | `uid=0 context=u:r:magisk:s0` |

### 3. 关键经验：`service` 阶段必须手动补

本机没有 magiskinit 钩子，init 不会触发 magiskd 的 `service` 阶段。缺这一阶段的直接后果：

- 模块的 `service.sh` 不执行；
- **`lspd`（LSPosed 守护进程）和 `zn-daemon` 都不会启动**；
- Zygisk 侧看起来正常（zygote 已注入、模块已载入），但 LSPosed 显示 **bridge = 0**，等于没有生效。

补上 `magisk --service` 后，`lspd` 立即起来，bridge 从 0 变为 1。该阶段已固化进设备侧脚本（1-activate / 3-apply），不再是手工步骤。

同类问题还有一处：**本机没有 `sqlite3` 命令**，所有数据库读写必须走 `magisk --sqlite`，而它依赖 magiskd 在运行——因此 `settings` 与 `policies` 的写入必须排在 `--daemon` 之后，不能照搬「先写库再起守护进程」的顺序。

### 4. Zygisk / LSPosed 生效方式

1. 管理器内启用 `zygisksu`、`zygisk_lsposed` 模块；
2. 跑一次 zygote 重启（脚本 2-fixzygisk），让 Zygisk-Next 注入新 zygote；
3. 跑脚本 3-apply 做软重启，让全部模块在干净进程树里生效。

2026-12-06 实测（boot `ff4cafdb`，新流程从头跑）：

| 指标 | 结果 |
|---|---|
| zygote64 zygisk 映射 | 6（≥1 即注入成功） |
| ZN `inject_state` | 1 |
| 已载模块 | `zygisk_lsposed`（64 位与 32 位均载入） |
| `modules_with_issue` | 0 |
| LSPosed bridge | 1 |
| 管理器 | `com.topjohnwu.magisk`（30.7 / 30700），LSPosed 管理器寄生在 `com.android.shell` |
| su | `uid=0 context=u:r:magisk:s0` |
| 系统界面 | 正常（system_server 存活） |

### 5. 稳定性说明

形态仍是**临时 root**：重启即失效，需重跑链路。Caffeine 版解决的是「模块/Zygisk 能不能用」，并不改变 99491 的内核副作用——伪造 cred 与 uhid 锚点会留在内核里，长时间挂 root 存在延迟 panic 的观测（12-06 期间仍出现过一次无操作自发重启）。使用建议：

- 需要 root 时一次做完，做完尽快重启回干净状态；
- 不在 root 会话里长时间挂 magiskd 当日常环境；
- 出问题先看 `/cache/magisk.log` 与设备侧各阶段日志（`1-activate.log` / `2-fixzygisk.log` / `3-apply.log`）。

### 6. 安全边界

- 本页只描述**启动链路、阶段顺序与判据**；不含 exploit 二进制、profile 原件、启动脚本本体与修改版 Magisk 组件。
- su 弹窗属于 magiskd 授权模型本身；本仓库**不发布**任何使其失效（未授权应用免询问取得 root）的机制。


---

## 2026-12-13 LSPosed / Vector 黑屏定位（原 docs/12）

> 本页记录 AMP-AN00 上「启用 LSPosed 后系统黑屏 2~3 分钟、强制重启才能恢复」的完整排查结论与规避方案。
> 结论与 [docs/11](09-99491-temp-root-magisk.md) 的启动链路配合使用：链路本身没问题，问题出在**重启 zygote 的时机**上。

### 1. 现象

- Caffeine 修改版 Magisk 激活后，为让 Zygisk-Next 注入，必须重启一次 zygote。
- 只要 LSPosed（`zygisk_lsposed`）参与了注入，重启 zygote 后：
  - 屏幕长时间停在开机第二屏（或直接黑屏），2~3 分钟进不了桌面；
  - 无线 adb 在 framework 重启期间短暂不可达（adbd 随框架一起重启），取证窗口很短；
  - 最终多为系统自行重启（部分机型装了自动救砖模块时会表现为「panic 后自动重启」）。
- 用 Caffeine 管理器自带「激活模块」则能正常开机、Zygisk 正常，但 LSPosed 显示未激活。

### 2. 对照实验（全部在真机完成）

| # | 条件 | 结果 |
|---|---|---|
| A | Zygisk-Next 在、`zygisk_lsposed` 启用 | ❌ 黑屏，42 个进程全部 `start timeout` |
| B | Zygisk-Next 在、`zygisk_lsposed` **disable** | ✅ 正常进桌面 |
| C | 杀掉 `zn-daemon` 后重启 zygote（完全无 Zygisk） | ✅ 正常进桌面 |
| D | `zygisk_lsposed` 启用，但**所有 Xposed 模块 app 冻结** | ❌ 仍然黑屏 |
| E | 启用 `zygisk_lsposed`，但把 `modules_config.db`（模块配置）**清空**（零模块） | ✅ 正常进桌面 |
| F | 换成 Vector（JingMatrix v2.2 / 3080，同为 Zygisk 模块） | ❌ 同样黑屏 |

由此排除：**与具体 Xposed 模块无关**（D）、**与 Zygisk-Next 无关**（B/C）、**不是 LSPosed 与 Vector 的实现差异**（F）。
唯一决定因素是「重启 zygote 时 LSPosed 的模块配置里是否有启用的模块」（E）。

### 3. 证据链（logcat，一次黑屏的完整时序）

```
00:37:02 zn-daemon64: ** new zygote process: 16842 /system/bin/app_process64 name=zygote
00:37:03 zn-daemon64: zygote 16842 hook status: 3
00:37:03 zn-daemon64: ** inject success for 16842
00:37:06 zn-daemon64: nscleaner for zygote started
00:37:06 zn-daemon64: [zn-zygisk-loader64,0,16842,16842]preloaded 1/1 modules
00:37:07 LSPosedService: LSPSystemServerService: starting new bridge
00:37:28 LSPosedService: system restarted...
00:37:28 LSPosed : mount dex2oat /apex/com.android.art/bin/dex2oat64
00:37:28 LSPosed : mount dex2oat /apex/com.android.art/bin/dex2oat32
00:37:35 LSPosed : cleanup dex2oat wrapper in zygote 16842 ns
00:37:38 起  Zygote: Forked child process ...（systemui / launcher / settings / phone ...）
00:38:28 LSPosed : Failed with Broken pipe(32): write
```

- 新 zygote 注入成功（`hook status: 3`），LSPosed 只在**新** zygote 里重新安装注入通道；
- 它把 `/apex/com.android.art/bin/dex2oat{64,32}` 换成自己的包装器（用来编译 Xposed 模块代码）；
- 之后每个新 fork 的应用进程都卡在「还没打印任何 ART 日志」的阶段，10 秒后被 AMS 以 `start timeout` 杀掉；
- 系统侧表现：`mSystemBooted=false`、`windows=0`、`com.android.systemui` 偶发启动后 7 秒内消失 → 全黑。

旁证：该机型 `/apex/com.android.art/bin` 位于 quota 卷（`installd: Found quota mount /dev/block/dm-29 at /apex/com.android.art/bin/dex2oat64`），
与 LSPosed 的 dex2oat 包装器强相关；零模块时不会走到这条路径，因此不触发。

### 4. 为什么「之前成功过一次」

那次成功只说明**守护进程起来了**：管理器显示「已激活」，system_server 里能看到模块 hook 记录。
但 LSPosed 对**普通应用进程**的模块注入从未成功过——一旦有模块进入注入路径，就是第 3 节的黑屏。
Caffeine 管理器「激活模块」之所以能开机，是因为它没有在 LSPosed 有模块配置的情况下重启 zygote。

### 5. 规避方案（已实装到 rootkit）

思路：**让新 zygote 以「零模块」启动**，桌面起来后再把模块配置还给 LSPosed。

| 步骤 | 动作 |
|---|---|
| 1 | 提权（99491） |
| 2 | `1-activate.sh` 激活 Magisk |
| 3 | `3-apply.sh`（委托 `2-fixzygisk.sh`）：先把 `/data/adb/lspd/config/modules_config.db*` 改名为 `*.hold` 并 `pkill lspd`，再 `kill -9 zygote64` |
| 4 | 桌面正常后跑 `4-enable-modules.sh`：把 `*.hold` 改回原名、重启 `lspd` |
| 5 | 打开目标应用即加载模块（模块只对之后启动的进程生效） |

要点与坑：

- **第 4 步之后不要再重启 zygote**：再重启会重新触发注入卡死，需要重走 3 → 4。
- 暂存/恢复的是 `modules_config.db`，因此 scope（作用域勾选）一并保留，不需要手动重选应用。
- `3-apply.sh` 已改为「只重启 zygote、不重复激活 magiskd」：重复激活会让 magiskd 重建 worker 并对已挂载路径二次 bind（`bind_mount ... ENOENT`、`symlink ... EEXIST`），属于另一条独立的软砖诱因。
- `1-activate.sh` 增加幂等保护：同 boot 已激活则只补 `--service` 并打印 `[skip]`，不再重复全套激活。

### 6. 取证过程中遇到的两个坑

| 坑 | 说明 |
|---|---|
| `Frosty` 模块 | 默认 `ENABLE_LOG_KILLING=1`，把 `/system/bin/logcat`、`logd` 替换成 `exit 0` 的空壳，导致所有 `logcat` 抓取都是 0 字节；需 `touch /data/adb/modules/<Frosty 模块目录>/disable` 或改配置后才能取证 |
| `RescueBrick` 模块 | 自动救砖：黑屏超时后会主动重启设备，容易与「内核 panic」混淆；排查期间建议 disable |

### 7. 未解决 / 边界

- 根因仍未定位到 LSPosed 源码级具体函数（阻塞点落在 dex2oat 包装器还是注入 socket 尚无直接栈证据，设备未开 pstore）。
- 该规避方案要求每次开机执行「重启 zygote → 恢复模块」两步，属于本方案的结构性代价：Magisk 是**开机后**才起来的，无法在 boot 阶段完成注入。
- Vector 同样受影响，不建议作为 LSPosed 的替代品。

### 8. 2026-12-27 补充：作为其余链条的总入口（Permissive 窗口 + su）

- 2026-12-26 深夜 ~ 12-27 凌晨真机实测中，99491 的 `exp --mode=real_cred`（无 tracefs 路线）被反复用于从 **adb shell（uid 2000、Enforcing）** 重新起步：一次 fire 同时拿到 ① 自身会话内的临时 root 与 uid=0 的 `su` 服务端（shell 域、full caps），② `selinux_state.enforcing=0`（Permissive）。
- 这层 Permissive 窗口是 143466 / 97935 / 99235 / 99490 / 99163 等「要写 tracefs 或 `perf_event_open(exclude_kernel=0)`」链条的前置：它们在 Enforcing 下被 SELinux 拒，但在 99491 打开窗口后以 uid=2000 全部跑通；90329 则自带 enforce 1→0 窗口，仅需 99491 的 root 辅助来提升 `RLIMIT_NOFILE`。
- 注意：su 服务端的 socket 仅在 Permissive 下对 shell 可连；重启后（Enforcing 恢复、su daemon 消失、KASLR slide 改变）需重新 fire 99491 一次，并在 root 下把 `panic_on_oops=0` 以便坏页/伪对象只 Oops 不重启。详见 [docs/14](14-progress.md) 文末「2026-12-26 深夜 ~ 12-27 凌晨 真机实测」节。
