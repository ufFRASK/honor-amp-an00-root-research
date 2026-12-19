# HONOR 300 PRO (AMP-AN00) 提权研究笔记
### 目前进度：CVE-2026-99491 通道已在本机取得**临时 root**（半持久）；已接入 Caffeine 修改版 Magisk，su 弹窗、Zygisk-Next 与 LSPosed 均实测可用（[docs/11](docs/11-magisk-boot-chain.md)）

> 完整进度与各线状态见 [进度汇报](docs/14-progress.md)。

> **关于本仓库**
>
> - 本仓库的文档、分析与整理文字由 **AI 辅助生成**。
> - 实验在真实设备 **AMP-AN00（6.1.99-android14-11-g5859fbdbad8c）** 上由人工配合执行：命令、崩溃与日志均由人在设备上操作和采集，文中带"实测"的结论有对应运行记录支撑。
> - 引用前请自行复核，尤其是 **43499 消费阶段**：结论已多次修正。**当前版本**：真 payload 累计 7 轮**一次都没崩**，但也没写成功；毒化 payload 4 轮中有 1 轮在第一次读假 waiter 时把整机打死（毒化值 `0xffff70000000dead` 不可能被其它路径碰到 ⇒ 至少那一次盖章确实落点）。失败模式是**持锁硬死**而非 oops，`panic_on_oops=0` 与 `pstore` 都没用。详见 [docs/17](docs/17-correction-43499-hang-not-oops-20261219.md)。
> - 本仓库**不含任何可利用二进制**（无 exploit、无镜像、无日志原件），只有文档与只读/零风险的小工具。

HONOR 300 PRO / **AMP-AN00** / Snapdragon 8 Gen 3 (SM8650) / Android 15 (MagicOS 9) 上的几条公开提权路线：

| 路线 | 结论 | 文档 |
|---|---|---|
| CVE-2026-99491（HID wacom 兄弟设备 `touch_input` UAF） | 链路在本机**实测成立**：临时 root（半持久）+ Caffeine 修改版 Magisk；su 弹窗、Zygisk-Next、LSPosed 可用（LSPosed 需按 docs/12 的顺序规避黑屏）。注：每跑一次都是一次真实 UAF 赌注，失败不回滚，这是“重复 fire 后卡死重启”的主要原因 | [docs/09](docs/09-99491-temp-root-magisk.md)、[docs/11](docs/11-magisk-boot-chain.md)、[docs/12](docs/12-lsposed-zygote-black-screen.md) |
| CVE-2026-98260（POSIX CPU timer UAF） | 触发层确定性成立；六类通用载体跳 cache 零命中；cred_jar 路线依赖 tracefs 分配跟踪。**2026-12-19 更新：root 下 tracefs/kprobe 已实测可写可用，环境阻塞解除，利用本体未动** | [docs/02](docs/02-98260-64560.md)、[docs/16](docs/16-root-unlock-reopened-routes-20261219.md) |
| CVE-2026-143204（TCP request-child OOO shallow-copy UAF，UAR） | 模板链在本机 **Stage 0 root 门限不可达**：640 次尝试无一次 `victim_rmem=0`；放宽门限后 Stage A 泄漏对象经 4 MB 页 + 2560 个 2k 对象仍未被覆盖（未释放）⇒ 本触发判死 | [docs/15](docs/15-uar-cve-2026-143204-20261219.md) |
| CVE-2026-43499（futex PI 栈上假 waiter） | **触发层 100%（EDEADLK）**、帧几何与 shift=13 经 capstone 复核无错、δ=0 经 cmdline/bootconfig 实证。消费端：真 payload 7 轮全部安全返回但**无写入**；毒化 payload 4 轮中 1 轮当场硬死（=盖章确实落点）。失败模式为**持锁 spin 死锁**，不产生 oops，`panic_on_oops=0` 无效，本机无 ramoops 后端存不下现场。下一步：kprobe + `trace_pipe` 落盘确认 `next_lock` | [docs/03](docs/03-43499-carrier.md)、[docs/04](docs/04-excluded-hypotheses.md)、[docs/16](docs/16-root-unlock-reopened-routes-20261219.md)、[docs/17](docs/17-correction-43499-hang-not-oops-20261219.md) |
| KernelSU / LKM late-load | **签名强制硬死**：`sig_enforce=Y` + `CONFIG_MODULE_SIG_FORCE=y`，未签名 .ko 一律 `ENOKEY`（`Loading of unsigned module is rejected`）；root 无法关。`/data/adb/{ksu,modules}` 只说明 `ksud` 在 userspace built-in 模式可用，不代表内核驱动曾加载 | [docs/16](docs/16-root-unlock-reopened-routes-20261219.md) |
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
- [拿到临时 root 后：可重开的漏洞线逐条复测（2026-12-19）](docs/16-root-unlock-reopened-routes-20261219.md)
- [**更正 v2**：43499 真实失败谱系（安全返回 / 硬死 / 进程被杀）](docs/17-correction-43499-hang-not-oops-20261219.md)
- [重启条件与后续方向](docs/07-restart-conditions.md)
- [工具](tools/README.md)
- [鸣谢](ACKNOWLEDGEMENTS.md)

## 一句话

**99491 已给出临时 root；43499 已能稳定触发到「盖章」，且毒化实验证明盖章会概率性落到消费端——但真 payload 至今 7 轮只“安全返回、不写”**。卡点在假 waiter 的字段形状，以及“死机现场拿不回来”这个观测难题。

## 说明

- 全部结论基于**只读**分析与用户手动执行的少量用户态程序；仓库不含利用二进制、日志原件、镜像或设备标识。
- 带「实测」标记的是我们在这台设备上跑出来的；带「引用」标记的是沿用上游公开思路/代码。
