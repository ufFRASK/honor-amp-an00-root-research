# Magisk 启动链路与阶段说明（Caffeine 修改版，2026-12-06）

> 本页取代 [docs/09](09-99491-temp-root-magisk.md) 第 3、4 节中「userspace Magisk 无弹窗、Zygisk 不可用」的旧结论。
> 授权模型没有变化：应用取得 root 仍需经 Magisk 管理器弹窗或手动允许；本仓库不发布任何绕过该模型的机制。

## 1. 换用修改版的原因

旧形态（docs/09）只起 magiskd、禁掉全部 Zygisk 模块，得到的是「无弹窗 + 无 Zygisk + 无 LSPosed」的白名单 su。设备侧后来提供了 **Caffeine 修改版 Magisk（30.7 / 30700，管理器包名仍为 `com.topjohnwu.magisk`，另有一个 `com.Caffeine.magisk` 启动器负责串联脚本）**，其启动方式与旧脚本有本质差别：

| 项 | 旧 userspace 方案 | Caffeine 版 |
|---|---|---|
| 挂载命名空间 | shell 命名空间 | **`nsenter -t 1 -m` 进入 init 命名空间** |
| sepolicy | 事后补丁 | **magiskd 启动前 `magiskpolicy --live`** |
| 模块挂载 | 不做 | 正常（模块 systemless 挂载生效） |
| Zygisk | 禁用 | Zygisk-Next + LSPosed 可用 |
| su 授权 | 手动白名单 | 管理器弹窗（屏幕熄灭时 10 秒超时拒绝，可手动允许） |

关键差别在**命名空间**：旧方案在 shell ns 里补挂载，会把 `/dev`、`/system` 的挂载视图改乱；Caffeine 版在 init ns 里操作，模块挂载才与系统一致。这一点也解释了 12-05 期间「启用 systemless 类模块后 `/dev/binder` 消失、system_server 崩溃」的现象（见 [docs/07](07-restart-conditions.md) 的相关记录）。

## 2. 启动链路（逐阶段）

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

## 3. 关键经验：`service` 阶段必须手动补

本机没有 magiskinit 钩子，init 不会触发 magiskd 的 `service` 阶段。缺这一阶段的直接后果：

- 模块的 `service.sh` 不执行；
- **`lspd`（LSPosed 守护进程）和 `zn-daemon` 都不会启动**；
- Zygisk 侧看起来正常（zygote 已注入、模块已载入），但 LSPosed 显示 **bridge = 0**，等于没有生效。

补上 `magisk --service` 后，`lspd` 立即起来，bridge 从 0 变为 1。该阶段已固化进设备侧脚本（1-activate / 3-apply），不再是手工步骤。

同类问题还有一处：**本机没有 `sqlite3` 命令**，所有数据库读写必须走 `magisk --sqlite`，而它依赖 magiskd 在运行——因此 `settings` 与 `policies` 的写入必须排在 `--daemon` 之后，不能照搬「先写库再起守护进程」的顺序。

## 4. Zygisk / LSPosed 生效方式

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

## 5. 稳定性说明

形态仍是**临时 root**：重启即失效，需重跑链路。Caffeine 版解决的是「模块/Zygisk 能不能用」，并不改变 99491 的内核副作用——伪造 cred 与 uhid 锚点会留在内核里，长时间挂 root 存在延迟 panic 的观测（12-06 期间仍出现过一次无操作自发重启）。使用建议：

- 需要 root 时一次做完，做完尽快重启回干净状态；
- 不在 root 会话里长时间挂 magiskd 当日常环境；
- 出问题先看 `/cache/magisk.log` 与设备侧各阶段日志（`1-activate.log` / `2-fixzygisk.log` / `3-apply.log`）。

## 6. 安全边界

- 本页只描述**启动链路、阶段顺序与判据**；不含 exploit 二进制、profile 原件、启动脚本本体与修改版 Magisk 组件。
- su 弹窗属于 magiskd 授权模型本身；本仓库**不发布**任何使其失效（未授权应用免询问取得 root）的机制。
