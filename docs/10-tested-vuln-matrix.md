# 已测漏洞与攻击面汇总（截至 2026-12-27）

> **2026-12-27 更新（真机实测批次）**：2026-12-26 深夜 ~ 12-27 凌晨已上机把 §2b 的后续方向九项与候选批次测到决定性结果，详见 [docs/14](14-progress.md) 文末新节；本页对应行已标「2026-12-27 实测」。一句话：**143466 / 97935 / 99235 / 99490 / 90329 五条真实拿到 `uid=0`（full CapEff + Permissive）**；99163 只读 kread 通过、98937 实机采到内核 callchain；99489 定性为只读 oracle（非 root 线，归档）；80770 公开链在 6.1 不成立；其余不可用/不适用项 root 复核不变。
> **2026-12-26 更新**：98260 与 43499 的最终状态已改变（见下 #3/#5），KernelSU/LKM 已走通（见 [docs/02](02-98260-64560.md) 末节与 [docs/14](14-progress.md)）；本页 2026-12-05 时的“均不可用”结论已过时。
> **2026-12-26 静态评估批次**：新增六 CVE 候选批次（43284 / 97935 / 99235 / 145930；53361 与 98937 已在 #8/#10 按 2026-12-26 复核更新）与后续方向九项（143466 / 99490 / 90329 / 80770 / 99163 / 99489 / 64366 / 80775 / 80521），见 §2b；该节为当天的纯静态判定（未上机），其中 143466 / 97935 / 99235 / 99490 / 90329 / 99163 的最终状态已在 12-27 真机更新（见各行），详细判据见 [docs/08](08-candidate-surfaces-20261115.md) 的 2026-12-26 三节 + 2026-12-27 实测回填。

本页把本项目在 AMP-AN00（`6.1.99-android14-11-g5859fbdbad8c`，user 构建，Enforcing，仅 `adb shell`）上**实际评估/测试过的全部漏洞与攻击面**汇总成一页矩阵：每条给出机理一句话、对本机的适用性结论、是否上机验证过、最终状态。判据细节一律见"来源"列指向的文档；本页不重复论证。

> **列口径**：
> - **上机「是」** = 利用或排除性实验在真机跑过（触发时序、扫描、探针、崩溃观测等）；
> - **「可达性实测」** = 只在真机跑过 open/ioctl 等无风险探针，利用本体未上机；
> - **「未上机」** = 纯静态（源码 / 二进制 / BTF / config）判定，从未在真机执行对应利用。
> - 判定用语沿用 [docs/08](08-candidate-surfaces-20261115.md) 的 A（可提权候选）/ B（有洞但环境打不到）/ C（仅 DoS）三分法。

## 1. 主线提权 CVE

| # | CVE | 机理一句话 | 本机适用性结论 | 上机 | 最终状态 | 来源 |
|---|---|---|---|---|---|---|
| 1 | CVE-2026-99491 | wacom 兄弟设备移除时 `shared->touch_input` 悬垂，pad 事件在已释放 `input_dev` 上触发受控调用链 | 本树未修（< 6.1.193）；uhid/uinput/evdev 全可达；自生成 6.1.99 profile 后整链成立 | **是**（多 boot 复现） | ✅ **已利用成功**：临时 root + userspace Magisk | [docs/09](09-99491-temp-root-magisk.md) |
| 2 | CVE-2026-98499 | wacom `serial_enforce` 无界 usage 数组越界读，作为 99491 链的 KASLR 泄漏锚点 | idx 推导经 BTF + 反汇编 + 实机复核，端到端控制实验通过 | **是**（实机诊断，随链成功） | ✅ **已利用成功**（99491 链组件） | [docs/09](09-99491-temp-root-magisk.md) |
| 3 | CVE-2026-98260 | `execve→de_thread` 与 POSIX CPU timer `cleanup_timerqueue` 竞争，`k_itimer` 悬空后 `rb_erase` 形成 8 字节写 | 触发层确定性成立；2026-12-20 用 Hyperbreak 的 `exploit-android-key-ptr`（UAF → stream 页回收 → cred 覆写）**以 shell 身份拿到 `uid=0(root)`**；MagicRoot.apk v1.0.5 进而用 98260 + `g264-cga` 复刻模块起 KernelSU（LKM live、su overlay） | **是** | ✅ **已利用成功**（无 root → root，per-boot；并起 KernelSU） | [docs/02](02-98260-64560.md) |
| 4 | CVE-2026-64560 | 与 98260 同机理（POSIX CPU timer UAF 家族） | 机理与触发同 98260，结论共享；本机未单独上机 | 未单独上机 | ◐ **随 98260 成立**（未单独验证） | [docs/02](02-98260-64560.md) |
| 5 | CVE-2026-43499 | futex PI 栈上伪造 waiter 混入 `rt_mutex_adjust_prio_chain` 消费链 | 2026-12-20 终局跑通：伪 waiter 盖章 → 已知内核页假 lock → `rb_erase` 写 `&random_table[4].data` → `boot_id` 泄漏 `nfulnl_logger` → 解出 `_text`（与 kallsyms 一致）；**需已有 root 前置**（CAP_SYS_NICE / pagemap PFN），无 root 纯 adb shell 走不通 | **是**（kp46 成功，EXP_RC=0） | ✅ **已利用成功**（任意写 + KASLR 泄漏；root 前置） | [docs/03](03-43499-carrier.md)、[docs/04](04-excluded-hypotheses.md) |

## 2. 独立评估的候选 CVE（2026-11 批次）

| # | CVE | 机理一句话 | 本机适用性结论 | 上机 | 最终状态 | 来源 |
|---|---|---|---|---|---|---|
| 6 | CVE-2026-98432 | IPv4 TCP `ireq_opt` 裸 `kfree` 与 RCU 读者竞争（SYN 选项 UAF） | 本树为修前形态且 shell 可达；但按本树指令布局读者窗口仅约 0.1–0.3 µs（softirq、不可抢占），提权链不成立，最多 DoS/偶发 oops | 未上机（静态 + 二进制指令级） | ✖ **不可用**（可达但提权不成立） | 本地评估（未公开全文） |
| 7 | CVE-2026-43503 | `__pskb_copy_fclone`/`skb_shift` 不传播 `SKBFL_SHARED_FRAG` → `esp_input()` 原地解密写页缓存（DirtyFrag 族） | 本树为更早形态（连 `skb_has_shared_frag` 检查都没有），但触发链需 SA 创建 + `nft dup`/`xt_TEE`（全部 `CAP_NET_ADMIN`）；本树 `USER_NS=n`、`NF_TABLES=n` | 未上机（配置判死） | ✖ **不可用**（环境打不到） | 本地评估（未公开全文） |
| 8 | CVE-2026-98937 | perf `exclude_kernel=1 + exclude_callchain_kernel=0` 校验缺失，采样旁路拿内核 IP（KASLR slide 完整 2 MiB 值） | 本树未修（`kernel/events/core.c:12298-12302`，修复 `a4b016d0a290` 仅 6.12.113/6.18.56/7.2.10，6.1 无回补记录）、`perf_event_paranoid=-1` 使 paranoid 门形同虚设，bypass 成立；2026-12-27 实测：shell 采样拿到内核 IP/callchain 样本（`K ffffffdf...`），仅 2 MiB 粒度 slide、无写原语，作 143466 的 slide 来源 | **是**（2026-12-27 实机：输出 6000 条内核 IP 样本）；仅只读信息泄漏 | ✅ **可用（仅信息泄漏，已实测）**：MagicRoot `targets.conf` 需补 g5859 行 | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md)、[docs/14](14-progress.md) 2026-12-27 节 |
| 9 | CVE-2026-99233 | tracefs 合成事件字段更新时 `event_call` 身份未校验 → 引用计数错乱 | 本树含缺陷（< 6.1.191）；但利用全程需写 tracefs，本机 tracefs 全 `EACCES`（SELinux，非 DAC） | 可达性实测（tracefs 全拒）；利用未上机 | ✖ **不可用**（环境死） | 本地评估（未公开全文） |
| 10 | CVE-2026-53361 | AF_UNIX 异步 GC `unix_gc` 忘置 `gc_in_progress` 致 GC 重入 | **缺陷不在本树**：官方受影响区间 6.1.141–6.1.183（修复 6.1.183），本机 6.1.99 低于下限；本机是旧同步 GC（`net/unix/garbage.c:189-222`，无 `unix_schedule_gc/__unix_gc/unix_add_edges`） | 未上机（无必要） | ✖ **不适用**（漏洞不存在） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |
| 11 | CVE-2025-40271 | `proc_readdir_de` 的 `rb_erase` 后未 `RB_CLEAR_NODE`，悬垂读 | 本树源码确认未修；但 shell 域找不到无特权 `remove_proc_entry` 触发路径（`/proc/<pid>` 为动态 dentry，不走该 rbtree） | 未上机（触发路径分析） | ◐ **挂起**（代码在、触发不在） | 本地评估（未公开全文） |

## 2b. 2026-12-26 静态评估批次（未上机，13 个 CVE）

> 全部为纯静态评估（官方 cveawg + 公开仓源码/docs/profile + 本机厂商源码/config/`Image` BTF/反汇编 + shell 可达性），**未在真机执行对应利用**；详细判据见 [docs/08](08-candidate-surfaces-20261115.md) 的「2026-12-26 候选 CVE 批次」「仓库对照/扫描」「后续方向九项深核」三节。判定沿用三层：`✅ 可用/可推进`、`◐ 缺陷在但环境封死或需大改`、`✖ 不可用/不适用`。

### 2b.1 六 CVE 候选批次（43284 / 53361 / 97935 / 98937 / 99235 / 145930）

| # | CVE | 机理一句话 | 本机适用性结论 | 上机 | 最终状态 | 来源 |
|---|---|---|---|---|---|---|
| 22 | CVE-2026-43284 | DirtyFrag：xfrm ESP 原地解密写页缓存（`MSG_SPLICE_PAGES` 页缓存页进 skb frag） | 消费端在（`esp4.c:908-919` 无 shared-frag 检查），但**触发端不存在**：6.1 `__ip_append_data`（`ip_output.c:1236-1269`）无 `MSG_SPLICE_PAGES` 分支、永远复制；`skb_splice_from_iter`/`splice_to_socket` 符号 0 个；`USER_NS=n`、`AF_RXRPC=n`；V4bel issue #23 与 DFRoot FAQ 均证「6.1 偶然缓解」 | 未上机（静态） | ✖ **不可用** | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |
| 23 | CVE-2026-97935 | tracing 命名 hist trigger 先注册后校时钟 → 失败路径不摘链 → `named_triggers` UAF | 缺陷在树且已编入（`trace_events_hist.c:6264-6277`，修复不在树）；入口需写 tracefs hist trigger（Enforcing shell 全 EACCES）；**2026-12-27 实测**：在 Permissive 窗口内以 uid=2000 跑通（自生成 g5859 profile；split-rss writer：helper 线程 fault 66 页 + 主线程 `MADV_DONTNEED` 使每条命令恰好一条 `rss_stat(member=1, common_pid=writer)`；新 trigger 名 `h97936`/`h97937` 避开 parked 引擎） | **是**（2026-12-27 真机，uid=2000 → uid=0；引擎 PARKED pid=14440） | ✅ **已利用成功**（uid=0、CapEff full、Permissive；需已有 Permissive 窗口） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md)、[docs/14](14-progress.md) 2026-12-27 节 |
| 24 | CVE-2026-99235 | tracing hist `field_var_hist` 存兼容 hist 的 `hist_data` 而非 event_file → 删除顺序致 UAF → 8 B 写 | 缺陷在树且已编入（`trace_events_hist.c:3033`/`5991`，无 `event_file` 字段）；入口需写 tracefs hist trigger（Enforcing shell EACCES）；**2026-12-27 实测**：在 Permissive 窗口内 uid=2000 跑通三发 hist：`h2a` 翻 `selinux_state.enforcing` → permissive；`h2b` 改 `cred` → `uid=0 euid=0`；再 exec `/system/bin/sh` 写 proof（`SLIDE=0x19ca600000`） | **是**（2026-12-27 真机，uid=2000 → uid=0） | ✅ **已利用成功**（uid=0、完整 cap、Permissive；需已有 Permissive 窗口写 tracefs） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md)、[docs/14](14-progress.md) 2026-12-27 节 |
| 25 | CVE-2026-145930 | DirtyWrap：kTLS `tls_clone_plaintext_msg` 复用 `sg.curr` 游标 → 绕环写被 splice 的页缓存 | 源码是漏洞形态（`tls_sw.c:320-342`），但 **`CONFIG_TLS is not set`**（config:1146），`tls_sw_sendmsg`/`tls_init`/`tls_setsockopt` 等符号 0 个，无 `tls.ko` | 未上机（静态） | ✖ **不可用**（内核里没有 kTLS） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |

（CVE-2026-53361 见 #10，CVE-2026-98937 见 #8，均已按 2026-12-26 复核更新。）

### 2b.2 后续方向九项（AwesomeHyper 新仓深核：143466 / 99490 / 90329 / 80770 / 99163 / 99489 / 64366 / 80775 / 80521）

| # | CVE | 机理一句话 | 本机适用性结论 | 上机 | 最终状态 | 来源 |
|---|---|---|---|---|---|---|
| 26 | CVE-2026-143466 | `IPV6_ADDRFORM` 转换后 stale `pinet6` → 跨缓存重占 → `pt_regs` 伪造 `sk_buff` → `sock_ofree` 任意 32 位减 | **P0 新链，2026-12-27 实测跑通**：官方 `< 6.1.194`；本机转换链逐行吻合；`cred_chain_g5859`（本机 g5859 适配版，K=480 S=4060）以 uid=2000 跑通：`LEAK_OK pt_regs=… slide=0x2a03600000` → `CRED_OK` → `UID_OK`…`BSET1_OK` 16 项 → `ALL_OK` → `PARKED`（持页不杀）；首跑未加 `VMTRIG` 在喷插座阶段 panic 重启，`VMTRIG=1`（等 order-3 页回 buddy）后通过；跑在 99491 已打开的 Permissive 窗口内（`ALREADY_PERMISSIVE`；perf `REGS_INTR` 在 Enforcing 下被 SELinux 拒） | **是**（2026-12-27 真机，uid=2000 → uid=0，per-boot） | ✅ **已利用成功**（root、full caps、Permissive；需已有 Permissive 窗口；`ROOT_CMD` 写 `/data/local/tmp/root_proof.txt`） | [docs/14](14-progress.md) 2026-12-27 节 |
| 27 | CVE-2026-99490 | Wacom `wacom_bamboo_pad_pen_event` 无 RCU 读 `wacom->shared->pen`，移除侧释放/置空竞争 | **2026-12-27 实测跑通**：本机 BTF 适配后四阶段全过：① worktouch 竞态 canary（1024 喷涂、`reclaim=true`、`WORKTOUCH_RACE=ok`）；② `P3_SELINUX` 写 `selinux_state.enforcing`（1↔0 可逆）；③ `P3_ZERO` 清 `sig_enforce`（proof `SIG_ENFORCE=N`，仅本 boot）；④ `P3_CRED` 改自身 `cred` → `ROOT Uid 0 / CapPrm+CapEff full` → `ROOT_CMD` 写 proof；引擎寻址中枢仍依赖 tracefs（跑在 Permissive 窗口内） | **是**（2026-12-27 真机，uid=2000 → uid=0，boot #3 slide 0x19ca600000） | ✅ **已利用成功**（uid=0、CapInh/Prm/Eff full、ENFORCE=0；需已有 Permissive 窗口；`sig_enforce=N` 仅本 boot） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md)、[docs/14](14-progress.md) 2026-12-27 节 |
| 28 | CVE-2026-90329 | hid-nintendo 失败探测缺 `hid_device_io_stop` → `hidraw_disconnect` 释放 `hidraw` 但 `hid->hidraw` 悬垂 → `hidraw_report_event` `wake_up(&dev->wait)` UAF | **2026-12-27 实测跑通（boot #4，自包含窗口链）**：6.1.99 适配版 `cve90329`（profile 6199、cred-only）以「uid=2000 shell 身份、起始 enforce=1、CapEff=0」运行（root 父进程 `run_as_shell` 先把子进程 `RLIMIT_NOFILE` 32768→131072，否则 bind spray 在 ~20762 被 fd 上限截断，再降 uid 后写回 enforce=1）；伪造 `blk_mq_dispatch_wake` 三个 hctx 等待队列 → `cred->cap_effective` lo/hi 与 `selinux_state.enforcing` 原子减 → enforce 0 + full CapEff；boot #4 第 3 次尝试 `CRED-RACE-HIT`（`P=0xffffff88802e6000`，binds=32998），`ROOT_CMD` 写 proof，无 kernel Oops；需 tracefs trigger 已开启/预热（本 boot 内先有 Permissive 运行） | **是**（2026-12-27 真机，uid=2000 身份 → uid=0；boot #4 slide 0x23d6400000） | ✅ **已利用成功**（uid=0、CapPrm/CapEff full、ENFORCE=0、FINALIZER_DONE；自包含 SELinux 窗口；需 root 辅助提 nofile + 预热 tracefs） | [docs/14](14-progress.md) 2026-12-27 节 |
| 29 | CVE-2026-80770 | hid-nintendo `nintendo_hid_probe` 失败路径缺 `hid_device_io_stop` → `joycon_ctlr` devres UAF（公开 harness） | **上游缺陷在树**（`< 6.1.187`），但公开 harness 的窗口是 6.18 专有顺序（先 `devres_release_group` 释放 `ctlr`、后 `hid_close_report`、最后清 `driver`）；本机 6.1.99 先 `hid_close_report` 再清 `driver`、`devres_release_all` 在其后 → 窗口不存在；还需 tracefs `kmem:kfree` watcher | 未上机（静态；root 取样复核不变） | ✖ **公开链原语在 6.1 不成立**（静态否定，归档） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) §5 |
| 30 | CVE-2026-99163 | tracefs hist 合成 stacktrace 字段类型混淆 → 8 字节标量被当指针解引用读 NUL 结尾字符串 | 缺陷在树（官方 `6.1.43 ≤ v < 6.1.191`）；入口需写 `synthetic_events`/trigger 并读 trace ring（Enforcing shell EACCES，需 Permissive 窗口）；**2026-12-27 实测**：`kread_nosu` 流程把 `linux_banner` 运行时指针读回整串 `Linux version 6.1.99-android14-11-g5859fbdbad8c ...`；只读、遇坏页会 fault（需 `panic_on_oops=0`） | **是**（2026-12-27 真机，Permissive/root 下） | ✅ **可用（只读字符串 kread，已实测）**：非 root 原语 | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md)、[docs/14](14-progress.md) 2026-12-27 节 |
| 31 | CVE-2026-99489 | Wacom `wacom_hdev_data->dev` 从不清理 → `wacom_get_hdev_data`/`wacom_are_sibling` 悬垂读 → 侧信道只读 oracle | 缺陷在树（`< 6.1.193`；`wacom_sys.c` 只清 `touch/pen`、不摘链表、不清 `data->dev`）；本机 BTF 偏移已核；但公开 harness `trace::enable_kmem()` 失败直接退出、靠 tracefs 找重占槽真实地址编伪造指针图，常量面向非 6.1.99 档；只读 4 字节侧信道、无写原语/提权，本机已有 98499/98937 两个泄漏 | 未上机（静态 + 归档定性） | ✖ **非 root 线**（只读 oracle，无提权能力，归档不再投入） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) §6 |
| 32 | CVE-2026-64366 | Wacom `wacom_wac_queue_insert` kfifo 越界写 | **代码层证伪**：官方 `< 6.15` unaffected（引入 `5e013ad2` 在 6.15）；本机同名函数存在，但 `kfifo_alloc(...,361)` → 容量 512 B，`wacom_raw_event` 先丢弃 `size > 361`，`kfifo_avail < size` 时 `kfifo_len ≥ 151 > 0` → 空 fifo `kfifo_skip` 不可达、`kfifo_in` 不溢出 | 未上机（无需） | ✖ **不适用**（官方非受影响 + 源码反证） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |
| 33 | CVE-2026-80775 | futex 私有 hash（`phash`）初始引用计数竞态 | **代码不在本树**：6.17+ 新代码；本机 `kernel/futex/core.c:121` 是全局 `futex_queues`，无 `futex_hash_allocate`/`phash`；cveawg 6.1 分支无 affected 区间 | 未上机（无需） | ✖ **不适用**（漏洞代码不存在） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |
| 34 | CVE-2026-80521 | AF_UNIX SCC GC 竞态（与 53361 同族） | **版本与源码双重不符**：官方 6.1 区间 `6.1.141 ≤ v < 6.1.189`，本机 `6.1.99` 低于下限；`net/unix/garbage.c` 为旧同步 GC（无 `unix_add_edges`/`scc_entry`） | 未上机（无需） | ✖ **不适用**（版本低于下限 + 实现不存在） | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |

## 3. 候选攻击面批次（docs/06 / docs/08）

| # | 面 / CVE | 机理一句话 | 本机适用性结论 | 上机 | 最终状态 | 来源 |
|---|---|---|---|---|---|---|
| 12 | eventpoll（CVE-2025-38349 / CVE-2026-46242，同族同判） | `ep_clear_and_put` 解锁后才递减引用，存在 ns 级 UAF 窗口 | 窗口 2–3 ns；**2.0M 次候选 unlock 零命中**（p ≤ 1.5×10⁻⁶），非喷涂形态问题 | **是**（大批量扫描实测） | ✖ **实测排除**（B：窗口不可命中） | [docs/08 §1](08-candidate-surfaces-20261115.md) |
| 13 | perf ring buffer（CVE-2026-89791 / CVE-2026-23248，同族同判） | `perf_mmap_close` 计数/映射竞态 UAF | `perf_event_open` + mmap 实测全通；但本树 `mmap_count` 为 `atomic_t` 旧语义，两 CVE 所需的 `refcount_set`/加零检查形态不存在 → 命中也不构成 UAF | 可达性实测；语义为静态判定 | ✖ **不可用**（B：本树上限仅 DoS/无 UAF） | [docs/08 §4](08-candidate-surfaces-20261115.md) |
| 14 | f2fs `atomic_inode` 悬垂指针（上游 e0288584ba 修复对象） | `atomic_inode` 无锁清空后 `f2fs_is_cow_file` 使用侧悬垂 | 唯一真实内存安全缺陷但仅 `background_gc` 可命中（时机不可控）；前台触发需 `CAP_SYS_ADMIN`；后果 panic | 可达性实测（f2fs ioctl OK） | ✖ **不可用**（C：仅 DoS） | [docs/08 §3](08-candidate-surfaces-20261115.md) |
| 15 | kgsl（`msm_kgsl.ko` 整面） | GPU 驱动 ioctl 族（drawobj/syncpoint 生命周期） | 三档实测可达（ENOTTY/EFAULT/ENODEV）；全接口审计无「用户可控 → 内核写」，仅两处确定性泄漏 | **是**（可达性三档实测） | ✖ **整面判死**（B：无原语） | [docs/08 §2](08-candidate-surfaces-20261115.md) |
| 16 | binder（含荣耀私有扩展） | 私有 descriptor / transaction_brief 扩展的解析面 | `BINDER_VERSION` 实测 OK；私有扩展逐行检查双检查完整、未见越界；binderfs 调试节点 SELinux 拒 | 可达性实测 + 逐行审计 | ○ **观察面**（无可定位缺陷） | [docs/06](06-other-surfaces.md) |
| 17 | uhid / uinput | 用户态提交任意 HID 描述符，触发内核 HID 解析 | 实测可 open（shell 在 uhid 组）；本身无已定位缺陷；**后来成为 99491/98499 链的入口** | **是**（open 实测；后成为主战场入口） | ○ **观察面 → 链入口**（间接成功） | [docs/09](09-99491-temp-root-magisk.md) |
| 18 | ashmem | `ashmem_area` 对象面 | 主节点 shell `EACCES`；别名 `/dev/ashmem<uuid>` 可 open 但无缺陷 | **是**（open 实测） | ✖ **排除**（无缺陷，仅 43499 备选写目标） | [docs/08 §5](08-candidate-surfaces-20261115.md) |

## 4. 厂商私有模块

| # | 模块 | 机理一句话 | 本机适用性结论 | 上机 | 最终状态 | 来源 |
|---|---|---|---|---|---|---|
| 19 | `logger.ko` | hwlog 写路径长度/边界检查可绕 | 落点与内容不可控，不构成可控写 | **是**（可达实测 + 反汇编） | ✖ **不可用**（C） | [docs/06](06-other-surfaces.md) |
| 20 | `hw_memcheck.ko` | `0xAF01–0xAF0B` ioctl 家族缺 pid 权限校验 | 缺校验 ≠ 内存破坏，无 UAF/越界写 | **是**（可达实测） | ✖ **不可用**（C） | [docs/06](06-other-surfaces.md) |
| 21 | `tango32.ko` | `0x4008/0xc018/0x8004/0x4010/0x400c` 命令族 | 输入校验完整，未见类型混淆 | **是**（可达实测） | ✖ **不可用**（B） | [docs/06](06-other-surfaces.md) |

## 5. 环境可达性快速淘汰批次（探针实测，一次判死）

以下面在只读探针（`probe_reach*`，只建链/立即释放）上一次跑完即淘汰，不再单独立项：

| 面 | 实测淘汰理由 |
|---|---|
| BPF（unpriv） | `bpf(BPF_MAP_CREATE)` → `EACCES`（SELinux 直接拒绝） |
| io_uring | `io_uring_setup` → `EACCES`（SELinux；App 域另有 seccomp） |
| userfaultfd | → `EPERM`（非特权禁用，无 `CAP_SYS_PTRACE`） |
| dma-buf heaps | 节点 `cr--r--r-- system system`，且 `DMABUF_HEAPS_*` 未编 |
| sw_sync / drm render / vhost-vsock | `open` → `EACCES` |
| netfilter / nftables | `CONFIG_NF_TABLES=n`、iptables 需 `CAP_NET_ADMIN`、`USER_NS=n` 无法自建 netns |
| 挂载型 f2fs/ext4 镜像解析 | 需 `CAP_SYS_ADMIN` mount |
| KVM | 无 `/dev/kvm` 节点 |
| USB / HID 外设 / UVC | 设备为 gadget 端，需物理 host |
| SCTP / DCCP / RDS / AF_ALG | 配置未开（tipc 加载但 socket 面价值未成立） |
| vendor 私有节点（IPA/RMNET/adsprpc/spcom/qseecom 等） | 节点属 system/radio/usb 组（0640/0660），shell 无权；唯一 0666 的 vendor 大面是 kgsl（已立项，见 #15） |
| keys / add_key | 实测 `EINVAL` |

## 6. 汇总统计（截至 2026-12-27）

| 统计项 | 数 |
|---|---|
| 主表条目（CVE + 攻击面） | 34（其中独立 CVE 28 个：原 15 + 2026-12-26 静态批次 13） |
| ✅ 已利用成功（真机拿到 `uid=0`） | 8 条 CVE：99491（临时 root + Magisk）、98260（无 root → uid=0 + KernelSU）、43499（任意写 + KASLR，root 前置）、**143466、97935、99235、99490、90329**（2026-12-27 新实测）；另 98499 为 99491 链内组件 |
| ✅ 可用（只读原语，已实测） | 2 条：98937（perf callchain bypass → 2 MiB KASLR slide）、99163（tracefs 合成事件字符串 kread） |
| ◐ 随 98260 成立 / 挂起 | 2 条：64560（随 98260）、40271（代码在、触发不在） |
| ✖ 判不可用 / 排除 / 不适用 / 非 root 归档 | 19 条（含 2026-12-27 归档：80770 静态否定、99489 只读 oracle 非 root；43284/145930/53361/80521/80775/64366 复核不变） |
| ○ 观察面（无可定位缺陷） | 2 条（binder、uhid/uinput） |
| 环境快速淘汰批次 | 12 面 |

**读法**：截至 2026-12-27，本机走通并实测拿到 `uid=0`（full CapEff + Permissive）的共 **8 条 CVE**：
99491（临时 root + Caffeine 修改版 Magisk）、98260（**纯 adb shell 无 root 起步** → uid=0 + KernelSU LKM）、43499（任意写 + KASLR，需 root 前置），以及 2026-12-27 真机新跑通的 **143466、97935、99235、99490、90329**（五条均在 99491 打开的 Permissive 窗口内起步；其中 90329 自带 enforce 1→0 的 SELinux 窗口，其余四条依赖已有 Permissive 窗口写 tracefs/perf）。只读原语 98937（slide）/99163（kread）已实测；**99489 定性为非 root 线（只读 4 字节 oracle）、80770 公开链在 6.1.99 不成立**，均归档；43284/145930/53361/64366/80775/80521 不可用或不适用不变。换设备或放宽环境时，此矩阵即为重启优先级清单。

## 7. 说明与边界

- 本页为汇总索引；「本地评估（未公开全文）」条目的完整判据在本地评估笔记中（各 `_assess_*` 目录的 ASSESSMENT.md），仓库只保留结论，避免直接可用的利用步骤。
- 本仓库不含任何利用二进制、profile 原件或启动脚本本体；不发布绕过 magiskd 授权模型的机制。
