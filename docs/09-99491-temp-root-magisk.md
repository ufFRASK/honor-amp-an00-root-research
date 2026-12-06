# 2026-12-05：CVE-2026-99491 临时 root 与 userspace Magisk（阶段汇报）

43499 / 98260 结案后（[docs/07](07-restart-conditions.md)），主线转向 **CVE-2026-99491**（HID wacom 兄弟设备 `touch_input` UAF；上游 EXP：[woshigenm/CVE-2026-99491-FANXIAOCHAO](https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO)）。本页汇报截至 2026-12-05 已实测的成果、当前 root 形态与 su 授权方式。

> **后续进展**：2026-12-06 起已改用 Caffeine 修改版 Magisk，启动链路、`service` 阶段与 Zygisk/LSPosed 实测见 [docs/11](11-magisk-boot-chain.md)。本页第 3、4 节描述的「userspace 无弹窗、Zygisk 不可用」为 12-05 当时形态，已被取代。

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
