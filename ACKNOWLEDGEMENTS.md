# 鸣谢

本研究的**结论与实验**均为本机实测；下列上游项目提供了思路、框架或工具。凡是"沿用了思路但未直接使用代码"的，也一并注明。

## 载波与利用框架

- **[CVE-2026-99491-FANXIAOCHAO](https://github.com/woshigenm/CVE-2026-99491-FANXIAOCHAO)**（woshigenm，GPL-2.0）—— wacom HID 兄弟设备 `touch_input` UAF 的完整 EXP（KASLR 泄漏 → uinput 载链任意写 → forged cred → setcon，三种模式）。本机按其 profile 适配流程静态推导偏移后，链路实测成立，成为当前临时 root 的唯一通道（见 [docs/09](docs/09-99491-temp-root-magisk.md)）。
- **[IonStack / GhostLock 系（pselect 载波）]**（原公开链接已失效，仅存思路）—— 提供 futex PI + pselect 栈上伪造 waiter 的整体框架与 `PSELECT_WAITER_WORD_SHIFT` 概念；本仓库的 shift 推导、res-encode 验证与消费阶段实验都建立在这套思路上。
- **[magicpad3-root-research](https://github.com/saltlyfish666/magicpad3-root-research)** —— 同 bug 在 6.1.157 荣耀设备上的公开研究：黄金命中日志、失败法证、`ashmem_miscs+0x10 → fops → pipe → init_task → cred` 的链路结构。本仓库的写目标语义与判据表参考了它；其核心利用未公开，我们的 0x58 布局参数是自行重推的。
- **[TimerRoot](https://github.com/MVN123-ai/TimerRoot)** —— 98260 的 conf 驱动实现（`boot.img` 静态推导 `do_timer_create` 的 `kmem_cache_alloc` 返回址、cred 零写）；本仓库的静态 conf 推导方法沿用其思路。
- **[cve-2026-98260-ppg-an00](https://github.com/yxc0915/cve-2026-98260-ppg-an00)** —— 98260 在另一台荣耀机上的移植笔记，提供了"延迟落地"等现场经验与 conf 字段清单。
- **[cve-2026-43499-aak-an00](https://github.com/hui191/cve-2026-43499-aak-an00)** —— 43499 在另一台荣耀机上的纯文档研究：`rt_sigreturn` 载波、线性映射别名免 KASLR、两段式 cred 改写等替代路径。
- **[CVE-2026-43499-Poc-Analysis](https://github.com/Linuxoid-cn/CVE-2026-43499-Poc-Analysis)** —— `LD_PRELOAD` 注入与"从 boot.img 生成 target.h"的工程化做法。
- **[CVE-2026-53361](https://github.com/Aoki-Shinshi/CVE-2026-53361)**（Aoki-Shinshi）—— AF_UNIX 异步 GC `gc_in_progress` 缺陷的上游 PoC；我们克隆其源码做本机静态评估，结论为**缺陷不在本树**（[docs/10](docs/10-tested-vuln-matrix.md) #10）。
- **[CVE-2026-99233](https://github.com/Aoki-Shinshi/CVE-2026-99233)**（Aoki-Shinshi）—— tracefs 合成事件引用计数缺陷的上游 PoC；我们克隆其源码做本机适用性评估，结论为 tracefs 全拒、**环境死**（[docs/10](docs/10-tested-vuln-matrix.md) #9）。
- **[KsuLateLoad](https://github.com/NanoTurtle1145/KsuLateLoad)**（NanoTurtle1145）—— 基于 43499 helper root + Shizuku 的 late-load 方案；评估后未采用（其依赖的 43499 在本机结案，且本质仍加载 kernelsu.ko）。

## 内核模块交付端（KernelSU 系与各变体）

本机为临时 root 形态，内核模块路线**全部收口**；以下项目均被编译/上机测试或列入候选，在此完整致谢：

- **[KernelSU](https://github.com/tiann/KernelSU)**（tiann）—— 原始内核模块与 `ksud`；本机编译并尝试 `ksud late-load` 与 finit 加载，均在模块 init 后系统冻结（[docs/09](docs/09-99491-temp-root-magisk.md) 第 2 节）。
- **[KernelSU-Next](https://github.com/KernelSU-Next/KernelSU-Next)** —— 候选序列第 4 位；完成针对本机 6.1.99 的编译，未进入上机（前置候选已冻结）。
- **[SukiSU-Nova](https://github.com/SukiSU-Nova/SukiSU-Nova)** —— 首选候选（`1439545f`）；编译成功并上机 finit 加载，模块 init 后系统冻结。
- **[BakaSU](https://github.com/Baka-SU/BakaSU)** —— 备选（`903493e7`）；编译成功并上机 finit 加载，同样在模块 init 后冻结。
- **[SukiSU-Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra)** —— 仅列入候选顺序最后一位，未尝试。
- **[KernelPatch](https://github.com/bmax121/KernelPatch)**（APatch 内核补丁方案，bmax121）—— 评估为**需刷写 boot 镜像**，本机 bootloader 锁定不可行，未采用。

## userspace 运行时与模块

- **[Magisk](https://github.com/topjohnwu/Magisk)** —— userspace 守护进程交付端；本机只启动 magiskd、禁用全部 Zygisk 模块，应用 su 授权走管理器手动白名单（[docs/09](docs/09-99491-temp-root-magisk.md) 第 3、4 节）。
- **Caffeine 修改版 Magisk（玻璃纤维定制版 30.7 / 30700）** —— 设备侧提供的第三方定制构建与其配套启动器脚本：以 `nsenter` 进入 init 挂载命名空间、sepolicy 预加载的方式启动 magiskd，使模块挂载、su 弹窗、Zygisk-Next 与 LSPosed 在本机可用（[docs/09](docs/09-99491-temp-root-magisk.md)）。本仓库不包含其二进制与脚本本体。
- **[Zygisk Next](https://github.com/Dr-TSNG/ZygiskNext)** —— 设备上的 `zygisksu` 模块；12-05 因无 magiskinit 补丁被禁用，12-06 起随 Caffeine 版 Magisk 正常注入（[docs/09](docs/09-99491-temp-root-magisk.md) 2026-12-06 节）。
- **[LSPosed](https://github.com/LSPosed/LSPosed)** —— 设备上的 `zygisk_lsposed` 模块；经 Zygisk-Next 注入，bridge 实测成立（[docs/09](docs/09-99491-temp-root-magisk.md) 2026-12-06 节）。
- **[Shizuku](https://github.com/RikkaApps/Shizuku)** —— 无 root 获取 shell 上下文的方案，是全部上机实验的执行前提（本仓库未包含其代码）。

## 工具

- **[vmlinux-to-elf](https://github.com/marin-m/vmlinux-to-elf)** —— 从裸 `Image` 重建带符号的 ELF，是本仓库所有 kallsyms/BTF 推导的基石。
- **[ExtractKit](https://github.com/qq2770355800/ExtractKit)** —— 内置多机型内核 profile；我们用它交叉核对了本机 `g5859fbdbad8c` 的若干符号地址（结论一致），但未使用其利用载荷。
- **[capstone](https://github.com/capstone-engine/capstone)** —— 反汇编与函数对比工具（kdis/指令级核对）。

## 2026-12-26 静态评估引用的公开仓与工具

- **[ExtractKit](https://github.com/qq2770355800/ExtractKit)**（9.770 / versionCode 959）—— 本次重新对照其现役六链（53361/99235/99491/143204/98260/97935）与 `calibrate-98260.py`、`Ek97935Calibrator`、`EkProfileForge`、`ek-loader`/`ek-extractko`/`ksu_stage.sh`/`ek_finalize.sh` 等工具；离线产出了本机 6.1.99 的 98260 profile 与全符号表（见 [docs/08](docs/08-candidate-surfaces-20261115.md) 2026-12-26 节）。
- **[AwesomeHyper](https://github.com/AwesomeHyper)** —— 2026-12-26 后续方向九项与相关仓的来源：`CVE-2026-143466`（首选蓝本 `cred_chain_final.c`）、`CVE-2026-99490`、`CVE-2026-90329`、`CVE-2026-80770`、`CVE-2026-99489`、`CVE-2026-99163`、`CVE-2026-64366`、`CVE-2026-80775`、`CVE-2026-80521`，以及 `CVE-2026-97935` / `CVE-2026-99235` / `CVE-2026-143204` / `MagicRoot` / `Shark` / `HyperBreak` 等。
- **[woshigenm](https://github.com/woshigenm)** —— `CVE-2026-98937`（perf callchain slide oracle）、`CVE-2026-98260`、`CVE-2026-99491`、`CVE-2026-53361`、`CVE-2026-98499`、`OTA-payload-extract`。
- **[V4bel/UAR](https://github.com/V4bel/UAR)** —— CVE-2026-143466 的原始 Use-After-Rebirth 根因报告（1/8）。
- **DirtyFrag / DirtyWrap 系** —— [V4bel/dirtyfrag](https://github.com/V4bel/dirtyfrag)（含 issue #23 的 6.1 偶然缓解分析）、[diabl0w/DFRoot](https://github.com/diabl0w/DFRoot)、[combeng6th/DirtyInit](https://github.com/combeng6th/DirtyInit)、[agusnicco/DirtyWrap](https://github.com/agusnicco/DirtyWrap)；用于 CVE-2026-43284 / CVE-2026-145930 的本机静态判定。

## 说明

- 本仓库**不包含**上述任何项目的利用二进制或私有代码；只引用公开思路与公开文档。
- 带"实测"的结论（触发时序、载体命中数、slab 参数、帧几何、六次崩溃的停点、tracefs 拒绝、bugreport 内容）均为本机独立测量，未照抄上游。
- KernelSU 系各变体仅用于"能否在本机加载"的验证，全部冻结；本仓库不提供任何模块加载流程或绕过授权模型的机制。
