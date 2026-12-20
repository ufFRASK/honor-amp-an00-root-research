# HONOR 300 PRO (AMP-AN00) 提权研究笔记
### 目前进度：
CVE-2026-99491 通道已在本机取得**临时 root**（半持久）；已接入 Caffeine 修改版 Magisk，su 弹窗、Zygisk-Next 与 LSPosed 均实测可用（[docs/11](docs/11-magisk-boot-chain.md)）；
**CVE-2026-43499 已在本机跑通任意写 + boot_id 泄漏 KASLR**（[docs/21](docs/21-43499-write-primitive-and-kaslr-leak-20261219.md)；该流程**需已有 root**，无 99491 时纯 adb shell 无法提权，[docs/22](docs/22-43499-no-root-adb-shell-20261220.md)）；
**CVE-2026-98260 的无 root 提权机制可行**（[docs/23](docs/23-98260-noroot-feasibility-20261220.md)）：2026-12-15 由 Hyperbreak.apk 在本机以 shell 身份实测到 `uid=0`，其后 KernelSU 加载步崩（[docs/24](docs/24-hyperbreak-apk-analysis-20261220.md)）；**2026-12-20 13:20 已在本机以 adb shell 直接复现拿到 root**（`pc98260-su -c id` → `uid=0(root)`，[docs/25](docs/25-98260-shell-to-root-repro-20261220.md)）；**同日下午 MagicRoot.apk v1.0.5 用 98260 + g264-cga 复刻模块把 KernelSU 起起来了**（`kernelsu` LKM live、`/system_ext/bin/su` 可用、管理器可开，[docs/26](docs/26-magicroot-apk-and-ksu-status-20261220.md)）

> 完整进度与各线状态见 [进度汇报](docs/14-progress.md)。

> **关于本仓库**
>
> - 本仓库的文档、分析与整理文字由 **AI 辅助生成**。
> - 实验在真实设备 **AMP-AN00（6.1.99-android14-11-g5859fbdbad8c）** 上由人工配合执行：命令、崩溃与日志均由人在设备上操作和采集，文中带"实测"的结论有对应运行记录支撑。
> - 引用前请自行复核：**43499 消费阶段**现已用 kprobe + fetchargs 取到字段级证据（[docs/18](docs/18-43499-consumer-chain-death-20261219.md)、[docs/19](docs/19-43499-fake-lock-page-not-ours-20261219.md)），但本机仍无 pstore/oops 通道，崩溃类结论只能靠 trace 与探针推断。
> - 本仓库**不含任何可利用二进制**（无 exploit、无镜像、无日志原件），只有文档与只读/零风险的小工具。

HONOR 300 PRO / **AMP-AN00** / Snapdragon 8 Gen 3 (SM8650) / Android 15 (MagicOS 9) 上的三条公开提权路线：

| 路线 | 结论 | 文档 |
|---|---|---|
| CVE-2026-99491（HID wacom 兄弟设备 `touch_input` UAF） | 链路在本机**实测成立**：临时 root（半持久）+ Caffeine 修改版 Magisk；su 弹窗、Zygisk-Next、LSPosed 可用（LSPosed 需按 docs/12 的顺序规避黑屏）。注：每跑一次都是一次真实 UAF 赌注，失败不回滚，这是“重复 fire 后卡死重启”的主要原因 | [docs/09](docs/09-99491-temp-root-magisk.md)、[docs/11](docs/11-magisk-boot-chain.md)、[docs/12](docs/12-lsposed-zygote-black-screen.md) |
| CVE-2026-98260（POSIX CPU timer UAF） | 触发层确定性成立；六类通用载体跨 cache 零命中；cred_jar 路线依赖 tracefs 分配跟踪。**2026-12-19：root 下 tracefs/kprobe 已实测可写可用。2026-12-20：Hyperbreak 的 98260 链（`exploit-android-key-ptr`）本机以 shell 身份实测到 `uid=0`；同日下午以 adb shell 直接跑 `run6157_full.sh`（`MAGICROOT_98260_KSU=0`，跳过 sig_enforce 清零）复现成功：`pc98260-su -c id` → `uid=0(root)`（rootd su 套接字 `/data/local/tmp/pc98260-root.sock`）；带 KSU 的那条路 12-15 崩在 `[ksu] zero sig_enforce`** | [docs/02](docs/02-98260-64560.md)、[docs/16](docs/16-root-unlock-reopened-routes-20261219.md)、[docs/23](docs/23-98260-noroot-feasibility-20261220.md)、[docs/24](docs/24-hyperbreak-apk-analysis-20261220.md)、[docs/25](docs/25-98260-shell-to-root-repro-20261220.md) |
| CVE-2026-143204（TCP request-child OOO shallow-copy UAF，UAR） | 模板链在本机 **Stage 0 root 门限不可达**：640 次尝试无一次 `victim_rmem=0`；放宽门限后 Stage A 泄漏对象经 4 MB 页 + 2560 个 2k 对象仍未被覆盖（未释放）⇒ 本触发判死 | [docs/15](docs/15-uar-cve-2026-143204-20261219.md) |
| CVE-2026-43499（futex PI 栈上假 waiter） | **已跑通闭环**：伪 waiter 盖章 → 注入已知页假 lock → `rt_mutex_adjust_prio_chain` → `raw_spin_trylock` → `rb_erase` 把 `random_table[4].data` 写成 `loggers` 别名 → `boot_id` 泄漏 `nfulnl_logger` 运行时指针 → 解出 `_text`（与 kallsyms 一致），`EXP_RC=0`；关键修复是 waiter 全程 `SCHED_FIFO(99)` + consumer 同优先级 `FIFO→RR` 触发（避免 `resched_curr` 覆盖内核栈），并发现 kprobe `s1` 自身会压 `pt_regs` 踩掉伪 waiter | [docs/03](docs/03-43499-carrier.md)、[docs/04](docs/04-excluded-hypotheses.md)、[docs/18](docs/18-43499-consumer-chain-death-20261219.md)、[docs/19](docs/19-43499-fake-lock-page-not-ours-20261219.md)、[docs/20](docs/20-43499-known-kernel-page-trylock-20261219.md)、[docs/21](docs/21-43499-write-primitive-and-kaslr-leak-20261219.md)、[docs/22](docs/22-43499-no-root-adb-shell-20261220.md)（无 99491 时纯 adb shell 不能提权） |
| KernelSU / LKM late-load | **已走通（MagicRoot 1.0.5，2026-12-20 13:4x）**：98260 写原语清 `sig_enforce` → `g264-cga` 复刻模块 `ksm-g5859-base.ko` 经 `ko_slide_patch` 打本 boot slide 后 `insmod`（`kernelsu 237568 Live (OE)`，vermagic 精确匹配 g5859）→ `ksud 3.3.1` + su overlay（`/system_ext/bin/su`）→ 管理器可开、`su -c id` 为 `uid=0`。该模块为精简复刻版（su_compat/kernel_umount NOT_SUPPORTED）；`sig_enforce` 目前仍是 N（未还原，重启恢复 Y）。此前 12-15 走 Hyperbreak 旧脚本 + 管理器 LKM 抽壳时在 `[ksu] zero sig_enforce` 崩溃 | [docs/16](docs/16-root-unlock-reopened-routes-20261219.md)、[docs/24](docs/24-hyperbreak-apk-analysis-20261220.md)、[docs/26](docs/26-magicroot-apk-and-ksu-status-20261220.md) |
| AVB/FEC 缺陷改 system（社区思路） | FEC 内核能力在但**未启用**（无 `*-fec` 设备），攻击前提缺失 ⇒ 本机不可行 | [docs/13](docs/13-avb-fec-feasibility.md) |
| **已测漏洞/面一页汇总** | 15 个 CVE + 若干攻击面逐条：机理一句话、适用性、是否上机、最终状态；**1 条已利用成功（99491）**，其余均有判死/挂起证据 | [docs/10](docs/10-tested-vuln-matrix.md) |

## 目录

- [设备基线](docs/01-baseline.md)
- [98260 / 同机理 64560](docs/02-98260-64560.md)
- [43499：载波、盖章与消费崩溃](docs/03-43499-carrier.md)
- [43499：被否掉的假设清单](docs/04-excluded-hypotheses.md)
- [可观测性与收口依据](docs/05-observability.md)
- [其它排查面（eventpoll / kgsl / f2fs / perf / 厂商私有）](docs/06-other-surfaces.md)
- [2026-11-15 候选面批次（eventpoll / kgsl / f2fs / perf / 厂商私有，逐面判据）](docs/08-candidate-surfaces-20261115.md)
- [99491 临时 root 与 userspace Magisk（2026-12-05 阶段汇报）](docs/09-99491-temp-root-magisk.md)
- [已测漏洞与攻击面汇总（2026-12-05）](docs/10-tested-vuln-matrix.md)
- [Magisk 启动链路与阶段说明（Caffeine 修改版，2026-12-06）](docs/11-magisk-boot-chain.md)
- [LSPosed/Vector 在「事后重启 zygote」时导致黑屏的定位（2026-12-13）](docs/12-lsposed-zygote-black-screen.md)
- [AVB / FEC 缺陷路线在本机的可行性验证（2026-12-14）](docs/13-avb-fec-feasibility.md)
- [进度汇报（全部线路，截至 2026-12-14）](docs/14-progress.md)
- [UAR（CVE-2026-143204）移植与 Stage 0 判死（2026-12-19）](docs/15-uar-cve-2026-143204-20261219.md)
- [2026-12-19 重开各线：99491 临时 root 下的复测计划](docs/16-root-unlock-reopened-routes-20261219.md)
- [**更正 v2**：43499 真实失败谱系（安全返回 / 硬死 / 进程被杀）](docs/17-correction-43499-hang-not-oops-20261219.md)
- [43499 消费端取证：假 waiter 落点正确、假 lock 页内容错位（2026-12-19）](docs/18-43499-consumer-chain-death-20261219.md)
- [43499 最后一环：假 lock 页根本不是我们的 payload（2026-12-19）](docs/19-43499-fake-lock-page-not-ours-20261219.md)
- [43499 第三轮：假 lock 换成地址已知内核页，链已过 trylock（2026-12-19）](docs/20-43499-known-kernel-page-trylock-20261219.md)
- [43499 终局：任意写落地 + boot_id 泄漏 KASLR 成功（2026-12-20）](docs/21-43499-write-primitive-and-kaslr-leak-20261219.md)
- [43499 无 99491 时纯 adb shell 不能提权：凭据与前提实测评估（2026-12-20）](docs/22-43499-no-root-adb-shell-20261220.md)
- [98260 能不能无 root 提权：机制可行，本机已由 Hyperbreak 实测到 uid=0（2026-12-20）](docs/23-98260-noroot-feasibility-20261220.md)
- [Hyperbreak.apk 逆向：98260 链、KernelSU 启动方式与 12-15 那轮为什么“后面不行”（2026-12-20）](docs/24-hyperbreak-apk-analysis-20261220.md)
- [98260 复现：以 shell 身份跑通 run6157_full.sh 拿到 root（2026-12-20 13:20）](docs/25-98260-shell-to-root-repro-20261220.md)
- [MagicRoot.apk 分析 + KernelSU 现状：98260 后由 g264-cga 复刻模块起 KSU（2026-12-20）](docs/26-magicroot-apk-and-ksu-status-20261220.md)
- [重启条件与后续方向](docs/07-restart-conditions.md)
- [工具](tools/README.md)
- [鸣谢](ACKNOWLEDGEMENTS.md)

## 一句话

**99491 提供临时 root；43499 已在本机完整跑通「栈上伪 waiter → 任意写 → boot_id 泄漏 KASLR」；98260 已能以 adb shell 无 root 直接复现拿到 `uid=0(root)`（docs/25；KernelSU 加载那步 12-15 崩在 sig_enforce 清零）**；三者的判据与复现资产都在本仓库里。

最新（2026-12-20，[docs/21](docs/21-43499-write-primitive-and-kaslr-leak-20261219.md)）：43499 终局实测成功——
`kp46` 中伪 waiter 11 字盖章正确，链以 helper 匿名页 `LOCK=页+0x350` 进入并走过 `raw_spin_trylock`
（`res=1 q0=1`），`rb_erase` 把 `&random_table[4].data` 写成 `LGR=P0_ALIAS(&loggers[0][0])`
（`bD/bC bid=0xffffff802a092998`），helper 页的假 lock 等待树也被填成 waiter 指针；
`/proc/sys/kernel/random/boot_id` 随即读出 `nfulnl_logger=0xffffffd266292a48`，解出
`_text=0xffffffd264200000`（与 `/proc/kallsyms` 一致）。`EXP_RC=0`，设备不重启。

关键修复：① waiter 全程 `SCHED_FIFO(99)`，consumer 做同 class 同优先级 `FIFO→RR` policy 翻转来调用
`rt_mutex_adjust_pi`（避免跨 class/降 prio 触发 `resched_curr` IPI 让 `do_notify_resume→__schedule`
覆盖 waiter 内核栈）；② 定位到 kprobe 自身的 BRK 会在 `poll_select_finish` 入口压 `pt_regs` 踩掉
伪 waiter（验证探针 `s1` 的伪影），移除危险探针后一次成功；③ 假 lock 页内偏移必须是 `0x350`。

之前的阶段性结论（已由 docs/21 闭环）：43499 曾用 kprobe 把消费端钉到单条指令级——
假 waiter 落点正确、链能稳定进入，**唯一失败原因是假 lock 页从来不是我们的 payload**：撞上活的
`futex_pi_state` 就安全返回（owner==task → -EDEADLK），撞上被回收的用户页就在 `rb_leftmost` 解引用处 panic
（[docs/18](docs/18-43499-consumer-chain-death-20261219.md)、[docs/19](docs/19-43499-fake-lock-page-not-ours-20261219.md)）。

第三轮（[docs/20](docs/20-43499-known-kernel-page-trylock-20261219.md)）把修法落地到实测：用 `SLIDE_POISON_LOCK`
把 `waiter->lock` 整字换成指定内核地址后，**伪 waiter 的 11 个字逐字对照全部正确**，链以注入的 lock 进入
（`chwalk=0 orgl=0 next=<注入值>`），并已走过 `raw_spin_trylock`（`+0xf8` 探针被这次事件单点禁用即为证）。
同时判死两条路：**pagemap 换算不可信**（PFN 双峰，部分落在 40 GB+，超出 MemTotal 11.5 GB）；
**重复 attempt 会在同一假 lock 页里累积 rt_mutex 树状态**（换成 kallsyms 的 `empty_zero_page` 后整机重启，
而假地址 lock 跑满 20 轮毫无反应）。下一步是把两次写改成无害落点（`SLIDE_WORD0/1/2` + `SLIDE_ATTEMPTS=1`），
用 `boot_id` 前后对照取「写原语落地」的直接证据。

**无 99491 时的边界（2026-12-20，[docs/22](docs/22-43499-no-root-adb-shell-20261220.md)）**：纯 adb shell（uid 2000）
不能用 43499 提权——实测 `CapEff=0`、`ulimit -r=0`、`chrt -f 99` 返回 EPERM，无法满足触发所需的
`SCHED_FIFO(99)` 与同 class `FIFO→RR`；假 lock 页的 `pagemap` PFN 也需 root 级权限；而 KernelSnitch+skb 的原设计路径
本机 0 命中。要使用 43499，前置仍是任意一条 root 通道（本机 = 99491 临时 root 或解锁 BL 后的 Magisk）。

**98260 的无 root 提权（2026-12-20，[docs/23](docs/23-98260-noroot-feasibility-20261220.md)、[docs/24](docs/24-hyperbreak-apk-analysis-20261220.md)）**：
与 43499 不同，98260 的触发/回收全是普通进程可用的系统调用（不需 `CAP_SYS_NICE`、不读 pagemap），
shell 下 `/proc/slabinfo` 可读（`tracefs` 只读、`kmalloc/enable` 写不进去）。设备残留日志显示
2026-12-15 21:14 Hyperbreak.apk（v2.1.10）的 `exploit-android-key-ptr`（2.3 MB，未剥离符号）
以 shell 身份跑通 98260 UAF → `reclaim_stream`/`reclaim_pipe` 回收 → cred 覆写：
`[cred] answer uid=0 euid=0 gid=0 egid=0 r=2000`，随后 rootd 套接字与 root kallsyms 落盘都成功。
断点在 `[ksu] zero sig_enforce attempt 1 target=0xffffffd88783d3e0`：exploit 用同一个 `one_uaf(target)`
把内核 .data 的 `sig_enforce` 清零以加载未签名的 KernelSU 模块，日志到此截断（后 885 字节为 0），
新写入的 19.3 MB `kallsyms-manager.txt`、5.3 MB `syms-manager-runtime.txt`、`98260-check.json`、
`98260-verify.*` 重启后全为 0 —— 即该步内核崩/复位，KernelSU 未加载成（“后面不行”的直接证据）。

**98260 无 root 复现成功（2026-12-20 13:20，[docs/25](docs/25-98260-shell-to-root-repro-20261220.md)）**：
以 adb shell（uid 2000）在设备上直接跑 Hyperbreak 的 `run6157_full.sh`，设 `MAGICROOT_98260_KSU=0`
（让 exploit 跳过 `[ksu] zero sig_enforce`，直接起 rootd）：`98260_SUCCESS=1`、`98260_CHAIN_END=OK`，
`/data/local/tmp/magic/98260-g5859/pc98260-su -c id` 返回 `uid=0(root) gid=0(root) groups=0(root)`，
`/proc/self/status` 的 Uid/Gid 全 0。`sig_enforce` 未动（仍 Y），KernelSU 未加载；root 只活在本 boot，
不要杀 exploit 进程，重启后需重跑。

## 说明

- 全部结论基于**只读**分析与用户手动执行的少量用户态程序；仓库不含利用二进制、日志原件、镜像或设备标识。
- 带「实测」标记的是我们在这台设备上跑出来的；带「引用」标记的是沿用上游公开思路/代码。
