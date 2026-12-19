# HONOR 300 PRO (AMP-AN00) 提权研究笔记
### 目前进度：CVE-2026-99491 通道已在本机取得**临时 root**（半持久）；已接入 Caffeine 修改版 Magisk，su 弹窗、Zygisk-Next 与 LSPosed 均实测可用（[docs/11](docs/11-magisk-boot-chain.md)）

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
| CVE-2026-99491（HID wacom 兄弟设备 `touch_input` UAF） | 链路在本机**实测成立**：临时 root（半持久）+ Caffeine 修改版 Magisk；su 弹窗、Zygisk-Next、LSPosed 可用（LSPosed 需按 docs/12 的顺序规避黑屏） | [docs/09](docs/09-99491-temp-root-magisk.md)、[docs/11](docs/11-magisk-boot-chain.md)、[docs/12](docs/12-lsposed-zygote-black-screen.md) |
| CVE-2026-98260（POSIX CPU timer UAF） | 触发层确定性成立；六类通用载体跨 cache 零命中；cred_jar 路线依赖 tracefs 分配跟踪，本机 **SELinux 全拒** ⇒ 环境死 | [docs/02](docs/02-98260-64560.md) |
| CVE-2026-43499（futex PI 栈上假 waiter） | 几何与盖章已验证；消费端已用 kprobe 钉到单指令级：链能稳定进入，唯一失败原因是**假 lock 页未被 skb payload 命中**（撞上真 pi_state 则安全返回，撞上用户页则复位）；写原语尚未执行 | [docs/03](docs/03-43499-carrier.md)、[docs/04](docs/04-excluded-hypotheses.md)、[docs/18](docs/18-43499-consumer-chain-death-20261219.md)、[docs/19](docs/19-43499-fake-lock-page-not-ours-20261219.md) |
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
- [2026-12-19 重开各线：99491 临时 root 下的复测计划](docs/16-root-unlock-reopened-routes-20261219.md)
- [43499 更正：真 payload 是整机 hang 而非 oops（2026-12-19）](docs/17-correction-43499-hang-not-oops-20261219.md)
- [43499 消费端取证：假 waiter 落点正确、假 lock 页内容错位（2026-12-19）](docs/18-43499-consumer-chain-death-20261219.md)
- [43499 最后一环：假 lock 页根本不是我们的 payload（2026-12-19）](docs/19-43499-fake-lock-page-not-ours-20261219.md)
- [重启条件与后续方向](docs/07-restart-conditions.md)
- [工具](tools/README.md)
- [鸣谢](ACKNOWLEDGEMENTS.md)

## 一句话

**98260 与 43499 在本机都不是「漏洞不成立」，而是「环境不允许把它变成可控写并观测」**：前者卡在 tracefs 权限，后者卡在内核崩溃日志不可读。两条线的判据、实验方法与被排除项都在本仓库里，换机或拿到可读 pstore 后可以直接接续。

最新（2026-12-19）：43499 已用 kprobe 把消费端钉到**单条指令级**，并用 fetchargs 直接读了假 lock 页的现场——
假 waiter 落点正确、链能稳定进入，**唯一失败原因是假 lock 页从来不是我们的 skb payload**：撞上活的
`futex_pi_state` 就安全返回（owner==task → -EDEADLK），撞上被回收的用户页就在 `rb_leftmost` 解引用处 panic
（[docs/18](docs/18-43499-consumer-chain-death-20261219.md)、[docs/19](docs/19-43499-fake-lock-page-not-ours-20261219.md)）。
修法已明确：把假 lock 搬到 waiter 的内核栈上（内容本就在我们手里），彻底去掉对内核页 reclaim 的依赖。

## 说明

- 全部结论基于**只读**分析与用户手动执行的少量用户态程序；仓库不含利用二进制、日志原件、镜像或设备标识。
- 带「实测」标记的是我们在这台设备上跑出来的；带「引用」标记的是沿用上游公开思路/代码。
