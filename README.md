# HONOR 300 PRO (AMP-AN00) 提权研究笔记
### 目前进度：
CVE-2026-99491 通道已在本机取得**临时 root**（半持久）；已接入 Caffeine 修改版 Magisk，su 弹窗、Zygisk-Next 与 LSPosed 均实测可用（[docs/09](docs/09-99491-temp-root-magisk.md)）；
CVE-2026-43499 已在本机跑通任意写 + boot_id 泄漏 KASLR（[docs/03](docs/03-43499-carrier.md)；该流程**需已有 root**，无 99491 时纯 adb shell 无法提权）；
CVE-2026-98260 的无 root 提权已跑通（[docs/02](docs/02-98260-64560.md)）：2026-12-20 以 adb shell 直接拿到 `uid=0(root)`，并由 MagicRoot.apk v1.0.5 用 98260 + g264-cga 复刻模块把 KernelSU 起起来（`kernelsu` LKM live、`/system_ext/bin/su` 可用、管理器可开）；
**2026-12-26 深夜 ~ 12-27 凌晨真机实测**：143466、99490、90329、97935、99235 五条新拿到 `uid=0`（full CapEff + Permissive）→ 本机**累计 8 条 CVE 实测拿到 root**（[docs/14](docs/14-progress.md) 文末新节、[docs/10](docs/10-tested-vuln-matrix.md)）

> 完整进度与各线状态见 [进度汇报](docs/14-progress.md)。
> **2026-12-26 整理**：不再为每次进展单开新文档——原 docs/11、12 已并入 [docs/09](docs/09-99491-temp-root-magisk.md)；原 docs/16 并入 [docs/14](docs/14-progress.md)；原 docs/17–22 并入 [docs/03](docs/03-43499-carrier.md)；原 docs/23–26 并入 [docs/02](docs/02-98260-64560.md)。
> **2026-12-26 静态评估（未上机）**：六 CVE 候选批次（43284 / 53361 / 97935 / 98937 / 99235 / 145930）与 AwesomeHyper 后续方向九项（143466 / 99490 / 90329 / 80770 / 99163 / 99489 / 64366 / 80775 / 80521）已完成纯静态深核（[docs/08](docs/08-candidate-surfaces-20261115.md)、[docs/10](docs/10-tested-vuln-matrix.md) §2b）；**其最终状态已在 12-27 真机实测更新**：143466（P0）、99490、90329、97935、99235 → ✅ root；99163 ✅ 只读 kread、98937 ✅ 只读 slide；99489 / 80770 归档（非 root 线 / 静态否定）；其余负项不变。

> **关于本仓库**
>
> - 本仓库的文档、分析与整理文字由 **AI 辅助生成**。
> - 实验在真实设备 **AMP-AN00（6.1.99-android14-11-g5859fbdbad8c）** 上由人工配合执行：命令、崩溃与日志均由人在设备上操作和采集，文中带"实测"的结论有对应运行记录支撑。
> - 引用前请自行复核：**43499 消费阶段**现已用 kprobe + fetchargs 取到字段级证据（[docs/03](docs/03-43499-carrier.md) 后半），但本机仍无 pstore/oops 通道，崩溃类结论只能靠 trace 与探针推断。
> - 本仓库**不含任何可利用二进制**（无 exploit、无镜像、无日志原件），只有文档与只读/零风险的小工具。

HONOR 300 PRO / **AMP-AN00** / Snapdragon 8 Gen 3 (SM8650) / Android 15 (MagicOS 9) 上的公开提权路线（三条基线 + 2026-12-27 实测新增五条 root 链）：

| 路线 | 结论 | 文档 |
|---|---|---|
| CVE-2026-99491（HID wacom 兄弟设备 `touch_input` UAF） | 链路在本机**实测成立**：临时 root（半持久）+ Caffeine 修改版 Magisk；su 弹窗、Zygisk-Next、LSPosed 可用（LSPosed 需按 docs/09 里 2026-12-13 那节的顺序规避黑屏）。注：每跑一次都是一次真实 UAF 赌注，失败不回滚，这是“重复 fire 后卡死重启”的主要原因 | [docs/09](docs/09-99491-temp-root-magisk.md) |
| CVE-2026-98260（POSIX CPU timer UAF） | **✅ 无 root 已利用（2026-12-20）**：Hyperbreak/MagicRoot 的 `exploit-android-key-ptr`（UAF → stream 页回收 → cred 覆写）以 shell 身份拿到 `uid=0(root)`；MagicRoot.apk v1.0.5 走 `run6157_full.sh` → 清 `sig_enforce` → `g264-cga` 复刻模块 `ko_slide_patch` + `insmod` 起 KernelSU（`kernelsu` LKM live、ksud 3.3.1、su overlay `/system_ext/bin/su`）。per-boot，重启失效 | [docs/02](docs/02-98260-64560.md) |
| CVE-2026-143204（TCP request-child OOO shallow-copy UAF，UAR） | 模板链在本机 **Stage 0 root 门限不可达**：640 次尝试无一次 `victim_rmem=0`；放宽门限后 Stage A 泄漏对象经 4 MB 页 + 2560 个 2k 对象仍未被覆盖（未释放）⇒ 本触发判死 | [docs/15](docs/15-uar-cve-2026-143204-20261219.md) |
| CVE-2026-43499（futex PI 栈上假 waiter） | **✅ 已跑通闭环（2026-12-20，需 root 前置）**：伪 waiter 盖章 → 注入已知页假 lock → `rt_mutex_adjust_prio_chain` → `raw_spin_trylock` → `rb_erase` 把 `random_table[4].data` 写成 `loggers` 别名 → `boot_id` 泄漏 `nfulnl_logger` 运行时指针 → 解出 `_text`（与 kallsyms 一致），`EXP_RC=0`；关键修复是 waiter 全程 `SCHED_FIFO(99)` + consumer 同优先级 `FIFO→RR` 触发（避免 `resched_curr` 覆盖内核栈），并发现 kprobe `s1` 自身会压 `pt_regs` 踩掉伪 waiter | [docs/03](docs/03-43499-carrier.md)、[docs/04](docs/04-excluded-hypotheses.md) |
| KernelSU / LKM late-load | **已走通（MagicRoot 1.0.5，2026-12-20）**：98260 写原语清 `sig_enforce` → `g264-cga` 复刻模块 `ksm-g5859-base.ko` 经 `ko_slide_patch` 打本 boot slide 后 `insmod`（`kernelsu 237568 Live (OE)`，vermagic 精确匹配 g5859）→ `ksud 3.3.1` + su overlay（`/system_ext/bin/su`）→ 管理器可开、`su -c id` 为 `uid=0`。该模块为精简复刻版（su_compat/kernel_umount NOT_SUPPORTED）；`sig_enforce` 目前仍是 N（未还原，重启恢复 Y）。此前 12-15 走 Hyperbreak 旧脚本 + 管理器 LKM 抽壳时在 `[ksu] zero sig_enforce` 崩溃 | [docs/02](docs/02-98260-64560.md)、[docs/14](docs/14-progress.md) |
| AVB/FEC 缺陷改 system（社区思路） | FEC 内核能力在但**未启用**（无 `*-fec` 设备），攻击前提缺失 ⇒ 本机不可行 | [docs/13](docs/13-avb-fec-feasibility.md) |
| 后续方向九项（2026-12-27 真机实测，全部出决定性结果） | **✅ 五条新拿到 `uid=0`**：**143466**（P0 兑现，纯 socket `IPV6_ADDRFORM`；本机 g5859 移植版，`VMTRIG=1` 后 `ALL_OK`+`PARKED`，需 Permissive 窗口供 perf `REGS_INTR`）、**99490**（Wacom `shared->pen` UAF，四阶段全过）、**90329**（hid-nintendo `hidraw` UAF，自包含 enforce 1→0 窗口，boot #4 第 3 次尝试命中，无 Oops）、**97935**（命名 hist trigger UAF）、**99235**（field_var_hist UAF）；**只读**：99163 ✅ 字符串 kread、98937 ✅ 2 MiB slide；**归档**：99489 ❌ 非 root 只读 oracle、80770 ❌ 6.1 窗口不存在；64366/80775/80521 不适用不变 | [docs/14](docs/14-progress.md) 文末节、[docs/08](docs/08-candidate-surfaces-20261115.md) 回填节 |
| **已测漏洞/面一页汇总** | 28 个 CVE + 若干攻击面逐条：机理一句话、适用性、是否上机、最终状态；**8 条已利用成功（99491 / 98260 / 43499 / 143466 / 99490 / 90329 / 97935 / 99235）**，98937/99163 可用（只读），其余均有判死/归档/挂起证据 | [docs/10](docs/10-tested-vuln-matrix.md) |

## 目录（按重要性排序）

1. [进度汇报（全部线路总览，截至 2026-12-27；含 12-27 真机实测全记录）](docs/14-progress.md)
2. [99491 临时 root + Caffeine 修改版 Magisk + LSPosed 黑屏定位（adb shell 起步的主 root 通道）](docs/09-99491-temp-root-magisk.md)
3. [98260 / 同机理 64560（无 root 的 adb shell → uid=0、MagicRoot/KernelSU 复现）](docs/02-98260-64560.md)
4. [43499：载波、盖章与消费崩溃（任意写 + KASLR 泄漏，需 root 前置）](docs/03-43499-carrier.md)
5. [已测漏洞与攻击面汇总（截至 2026-12-27；含全部候选最终状态与统计）](docs/10-tested-vuln-matrix.md)
6. [候选面 / 后续方向九项深核（2026-11-15 起；含 12-27 实测回填）](docs/08-candidate-surfaces-20261115.md)
7. [其它排查面（eventpoll / kgsl / f2fs / perf / 厂商私有）](docs/06-other-surfaces.md)
8. [AVB / FEC 缺陷路线在本机的可行性验证（2026-12-14）](docs/13-avb-fec-feasibility.md)
9. [UAR（CVE-2026-143204）移植与 Stage 0 判死（2026-12-19）](docs/15-uar-cve-2026-143204-20261219.md)
10. [43499：被否掉的假设清单](docs/04-excluded-hypotheses.md)
11. [可观测性与收口依据](docs/05-observability.md)
12. [设备基线](docs/01-baseline.md)
13. [重启条件与后续方向（2026-12-14 旧计划，已被后续结果取代）](docs/07-restart-conditions.md)
14. [工具](tools/README.md)
15. [鸣谢](ACKNOWLEDGEMENTS.md)

## 一句话

**99491 提供临时 root（+ 修改版 Magisk，并打开 Permissive 窗口）；98260 以 adb shell 无 root 直接拿到 `uid=0(root)` 并可起 KernelSU（per-boot）；43499 提供任意写 + KASLR（需 root 前置）；2026-12-27 真机新跑通 143466、99490、90329、97935、99235 五条 root 链，99163/98937 提供只读 kread/slide —— 本机累计 8 条 CVE 实测拿到 `uid=0`。**

### adb 下如何获取 root（速查，2026-12-27）

- **A. 纯 adb shell（无 root、Enforcing）就能起步**：
  1. **CVE-2026-99491**（推荐先跑）：推送并运行 `exp --mode=real_cred`（无 tracefs 路线），得到临时 root + `su`、并把 SELinux 置 Permissive；细节与复现步骤见 [docs/09](docs/09-99491-temp-root-magisk.md)。
  2. **CVE-2026-98260**（不依赖 99491）：`adb push` 后用 `sh run6157_full.sh` 以 shell 身份拿到 `uid=0(root)`；配 MagicRoot 可起 KernelSU（per-boot，重启失效）；见 [docs/02](docs/02-98260-64560.md)。
- **B. 已有临时 root（或 99491 的 Permissive 窗口）后**：`143466`（`cred_chain_g5859`，必须 `VMTRIG=1`）、`90329`（uid=2000 身份 + 起始 enforce=1，需 root 辅助提 `RLIMIT_NOFILE` 到 131072 并预热 tracefs；自包含 enforce→0 窗口）、`99490`、`97935`、`99235`（需 Permissive 窗口写 tracefs）；`43499`（任意写 + KASLR，需 root 前置）。见 [docs/14](docs/14-progress.md) 文末节 §4。
- **C. 只读原语（非 root）**：`99163`（tracefs 字符串 kread）、`98937`（perf → 2 MiB KASLR slide）。
- **D. 已归档**：`99489`（只读 oracle，非 root）、`80770`（6.1.99 窗口不存在）及 43284/145930/53361/64366/80775/80521 等负项。
- 说明：利用二进制、profile 与日志原件不在本仓库；各链的具体启动参数与证据位移见本地工作区记录（`docs/14` 文末节列出产物名）。

### 43499 终局（2026-12-20，详见 [docs/03](docs/03-43499-carrier.md) 后半）

`kp46` 中伪 waiter 11 字盖章正确，链以 helper 匿名页 `LOCK=页+0x350` 进入并走过 `raw_spin_trylock`
（`res=1 q0=1`），`rb_erase` 把 `&random_table[4].data` 写成 `LGR=P0_ALIAS(&loggers[0][0])`
（`bD/bC bid=0xffffff802a092998`），helper 页的假 lock 等待树也被填成 waiter 指针；
`/proc/sys/kernel/random/boot_id` 随即读出 `nfulnl_logger=0xffffffd266292a48`，解出
`_text=0xffffffd264200000`（与 `/proc/kallsyms` 一致）。`EXP_RC=0`，设备不重启。

关键修复：① waiter 全程 `SCHED_FIFO(99)`，consumer 做同 class 同优先级 `FIFO→RR` policy 翻转来调用
`rt_mutex_adjust_prio`（避免跨 class/降 prio 触发 `resched_curr` IPI 让 `do_notify_resume→__schedule`
覆盖 waiter 内核栈）；② 定位到 kprobe 自身的 BRK 会在 `poll_select_finish` 入口压 `pt_regs` 踩掉
伪 waiter（验证探针 `s1` 的伪影），移除危险探针后一次成功；③ 假 lock 页内偏移必须是 `0x350`。

之前的阶段性结论（已由终局闭环）：43499 曾用 kprobe 把消费端钉到单条指令级——
假 waiter 落点正确、链能稳定进入，**唯一失败原因是假 lock 页从来不是我们的 payload**：撞上活的
`futex_pi_state` 就安全返回（owner==task → -EDEADLK），撞上被回收的用户页就在 `rb_leftmost` 解引用处 panic。

**无 99491 时的边界**：纯 adb shell（uid 2000）不能用 43499 提权——实测 `CapEff=0`、`ulimit -r=0`、
`chrt -f 99` 返回 EPERM，无法满足触发所需的 `SCHED_FIFO(99)` 与同 class `FIFO→RR`；假 lock 页的
`pagemap` PFN 也需 root 级权限；而 KernelSnitch+skb 的原设计路径本机 0 命中。要使用 43499，
前置仍是任意一条 root 通道（本机 = 99491 临时 root，或 98260 的 root）。

### 98260 无 root 与 KernelSU（2026-12-20，详见 [docs/02](docs/02-98260-64560.md) 后半）

- 与 43499 不同，98260 的触发/回收全是普通进程可用的系统调用（不需 `CAP_SYS_NICE`、不读 pagemap）；
  shell 下 `/proc/slabinfo` 可读（`tracefs` 只读）。
- 2026-12-15 Hyperbreak.apk（v2.1.10）残留日志显示 `exploit-android-key-ptr`（2.3 MB，未剥离符号）
  以 shell 身份跑通 98260 UAF → `reclaim_stream`/`reclaim_pipe` 回收 → cred 覆写：
  `[cred] answer uid=0 euid=0 gid=0 egid=0 r=2000`；断点在 `[ksu] zero sig_enforce attempt 1`
  （exploit 用同一条 `one_uaf(target)` 把内核 .data 的 `sig_enforce` 清零以加载未签名模块，日志截断、
  新写文件重启后全 0 → 该步崩溃/复位）。
- 2026-12-20 13:20：以 adb shell 直接跑 `run6157_full.sh`（`MAGICROOT_98260_KSU=0` 跳过 sig_enforce
  清零）→ `98260_SUCCESS=1`、`98260_CHAIN_END=OK`，`pc98260-su -c id` → `uid=0(root)`。
- 2026-12-20 下午：MagicRoot.apk v1.0.5 用 98260 + `g264-cga` 复刻模块 `ksm-g5859-base.ko`
  （`ko_slide_patch` 打 slide 后 `insmod`）把 KernelSU 起起来；`kernelsu 237568 Live (OE)`、
  `ksud 3.3.1`、su overlay `/system_ext/bin/su`，`su -c id` → `uid=0`；`sig_enforce` 目前 N（未还原）。

## 说明

- 全部结论基于**只读**分析与用户手动执行的少量用户态程序；仓库不含利用二进制、日志原件、镜像或设备标识。
- 带「实测」标记的是我们在这台设备上跑出来的；带「引用」标记的是沿用上游公开思路/代码。
- 2026-12-26 起文档按主题合并（同一主题的后续进展以日期小节追加到旧文档，不再单开新文件）。
