# 2026-11-15 候选面批次（参考资料）

本批与 98260 / 43499 主线并列，属于同一台设备（AMP-AN00，`6.1.99-android14-11-g5859fbdbad8c`，user 构建，Enforcing，shell `uid=2000`）上的**旁路排查**。每节结构一致：目标对象与版本 / 原语或缺陷位置 / 窗口量级 / 前置条件与权限 / 判定 / 被什么实测排除。

> 判定用语严格区分三类：
> **A. 可提权候选**（可控写 / 可命中 UAF / 越界写 / 类型混淆）；
> **B. 代码有洞但环境打不到**（原语成立，本机无法打开或无法稳定命中）；
> **C. 有缺陷但仅 DoS**（能崩，不能写、不能提权）。
> 本批没有任何一项落在 A。

## 1. eventpoll 引用计数 UAF（CVE-2025-38349 一族）——判定 B

- **目标对象**：`struct eventpoll`，`sizeof = 0xc0 = 192` → `kmalloc-192`（`do_epoll_create` 内联 `ep_alloc`）。源码：`fs/eventpoll.c`。
- **缺陷位置**：`ep_clear_and_put()` `:787-829`——`:824` 递减引用、`:825` `mutex_unlock`、`:827-828` 在需要 dispose 时 `ep_free()`→`kfree(ep)`；设备侧 `ep_clear_and_put @0xffffffc008273dfc` 指令序为 `lock → ldaddl(dec) → unlock → 慢路径 free`。
- **窗口量级**：**2–3 ns**。来源是 `__mutex_unlock_slowpath @0xffffffc009080ce8` 中 `CAS` 释放成功后到 `d5c` 的 4–6 条指令；`raw_spin_lock` 区段内抢占已关闭，不能计为窗口。
- **前置条件与权限**：需要多个 closer 与 waiter-spinner 在同一 ep 上竞争；shell 可创建 epoll，但无法扩大窗口（无 `userfaultfd`、无 FUSE、无 `SCHED_FIFO` 特权）。
- **判定**：**B（代码有洞但环境打不到）**。递减与释放的顺序确实"先 dec 后 unlock"，但窗口只有 ns 级，且已被两个结构性事实封死：最后一个引用永远由 `ep_clear_and_put` 自己递减、`ep_free` 前已无并发引用点。
- **实测排除**：**2.0M 次候选 unlock、0 命中**；按 `slept>20 µs` 估"释放时有等待者"的候选 unlock ≈ 0，实测 `p ≤ 1.5×10⁻⁶`（95% 上界 3/2M），比模型低三个数量级 ⇒ 不是喷涂形态问题，是窗口本身不可命中。

## 2. kgsl（`msm_kgsl.ko`）——判定 B（整面判死，非 DoS）

- **目标对象**：`/dev/kgsl-3d0`（478,0，`gpu_device`，DAC 0666）；驱动内 `kmalloc-192` 对象：cmd drawobj（`kgsl_drawobj_cmd_create` `0x75474` `kzalloc(0xa8)`）、sync drawobj（`kgsl_drawobj_sync_create` `0x749dc` `kmalloc_trace(0x98)`）、syncpoint 槽（`add_synclist` `0x76b28`，槽 0x88 B）。
- **缺陷位置**：逐接口审计（create/destroy、drawobj、syncpoint、GPU 命令提交、`IOCTL_KGSL_*` 全表），**未见可控写**；引用计数自洽，无 UAF；仅两处"确定性泄漏"（单线程可触发），属 DoS 级。
- **窗口量级**：不适用（未找到可命中的竞态或越界）。
- **前置条件与权限**：shell 域**可 open 并到达 handler**——实测三档：非法 req `0xdeadbeef` → `ENOTTY(25)`；合法 req + NULL 指针 → `EFAULT(14)`；合法 req + 有效缓冲 → `ENODEV(19)`。三档都不是 `EPERM`，说明 ioctl 分发确实执行到了驱动内部。
- **判定**：**B**。可达但无原语：整面（本轮范围）判死；不是"仅 DoS"（泄漏是 DoS 级，但主结论是无内存破坏）。
- **实测排除**：三档 errno 证明可达性；泄漏仅计数增长，不指向释放路径。

## 3. f2fs 私有 / 压缩 / atomic 面——判定 C（唯一内存安全缺陷仅 DoS）

- **目标对象**：`/data` 为 f2fs（`background_gc=on`、`compress_mode=user`、`discard`）；私有 ioctl（`HP_PREALLOC` 等）、压缩、GC、checkpoint 四个方向。
- **缺陷位置**：唯一真实内存安全缺陷是 **`atomic_inode` 悬垂指针**——`inode.c:811-814` 在**无锁**下执行 `clear_inode_flag(cow, FI_COW_FILE); atomic_inode=NULL; iput(cow)`；使用侧 `f2fs_is_cow_file(inode) ? F2FS_I(inode)->atomic_inode->i_mapping : ...`。上游 `e0288584ba`（2026-05-21）修复。相关入口 `f2fs_ioc_start_atomic_write @0xffffffc008321b28`。
- **窗口量级**：free 走 RCU，回收窗口不可控；前台 GC ioctl 需要 `CAP_SYS_ADMIN`，本机 shell 没有。
- **前置条件与权限**：只能由**内核 `background_gc`** 命中（无需用户权限，但时机不可控）；用户态要在前台触发则需要 `CAP_SYS_ADMIN`，shell 不满足。
- **判定**：**C（有缺陷但仅 DoS）**：命中后果是 `BUG_ON`/GPF → panic，没有可用的写原语，**不是提权**。
- **实测排除**：其余三类差异（`f2fs_find_consecutive_secs` 取第一个满足段等）判为非内存安全；D9/D10 需要构造镜像挂载，shell 无权限，不在判据内。

## 4. perf ring buffer mmap 竞态（89791 / 23248 族）——判定 B（本树上限仅 DoS/无 UAF）

- **目标对象**：`perf_event` 的 `mmap_count` 与 ring buffer 生命周期；本树仍是 `atomic_t` 语义（`atomic_dec_and_mutex_lock`）。
- **缺陷位置**：`perf_mmap_close` 与 `perf_mmap` 的计数/映射竞态；CVE-2026-89791 需要 `refcount_set(&event->mmap_count, 1)` 这种"1→1 隐形写"，CVE-2026-23248 需要 `refcount_t` 的 addition-on-0 检查，**本树 `atomic_t` 两者都不具备**。
- **窗口量级**：约 **5 条指令（ns 级）**，必须靠抢占撑开；mmap 侧 `rb_alloc` 的 µs 级长路径不拓宽 close 侧的缝。
- **前置条件与权限**：shell 实测 `perf_event_open` OK（`perf_event_paranoid=-1`）、`mmap(2 pages)` OK ⇒ 面可达。
- **判定**：**B**：可达、窗口存在，但本树命中也不构成 UAF（计数语义不同）；若换到 6.18+ 的 `refcount_set` 形态才是另一种问题。
- **实测排除**：权限与 mmap 可用性已实测；语义差异由符号/指令确认（`atomic_dec_and_mutex_lock`，无 `refcount_dec_and_mutex_lock`）。

## 5. 厂商私有面（logger / hw_memcheck / tango32 / ashmem 别名）——判定 B+C 混合

| 对象 | 缺陷位置 | 可达性 | 判定 |
|---|---|---|---|
| `logger.ko`（`/dev/file_deleted`、`/dev/hwlog_exception`） | hwlog 写路径长度/边界检查可绕，但落点与内容不可控 | shell 可 open（RW） | **C**：有缺陷，不构成可控写 |
| `hw_memcheck.ko`（同节点 ioctl 转发） | `0xAF01–0xAF0B` 家族缺 pid 权限校验 | 分发可达，handler 执行 | **C**：缺校验 ≠ 内存破坏，无 UAF/越界写 |
| `tango32.ko`（`/dev/tango32`） | `0x4008/0xc018/0x8004/0x4010/0x400c` 命令族 | shell 可 open | **B**：输入校验完整，未见类型混淆 |
| ashmem（内建） | 无缺陷；别名 `/dev/ashmem<uuid>`（`ashmem_libcutils_device`，同 10,125）可 open | 可 open | 仅作为 43499 的写目标备选 |

- **前置条件**：上述节点 DAC 均为 0666，shell 可 open；被 SELinux 拒的私有节点族已单列（策略放宽才成为直接面）。
- **实测排除**：logger/hw_memcheck/tango32 的常量与分发表逐一反汇编核对，未见"用户可控 → 内核写"的路径。

## 6. 汇总

| # | 面 | 分类 | 一句话 |
|---|---|---|---|
| 1 | eventpoll 38349 | **B** | 窗口 2–3 ns；2.0M 候选 unlock 零命中（p ≤ 1.5e-6） |
| 2 | kgsl | **B** | ioctl 三档可达（ENOTTY/EFAULT/ENODEV），但无原语，整面判死 |
| 3 | f2fs atomic_inode | **C** | 唯一内存安全缺陷，仅 background_gc 可命中，需 CAP_SYS_ADMIN 才能前台触发，后果 panic |
| 4 | perf ring | **B** | 窗口 ~5 条指令；本树 `atomic_t`，即使命中也无 UAF |
| 5 | 厂商私有 | **B/C** | logger/hw_memcheck 有缺陷不可控；tango32 无类型混淆 |

## 7. 方法学备注

- 分类 B 与 C 不能混写：B 是"原语成立但环境不给你机会"，C 是"环境给你机会但原语只能崩"。
- 所有"可达"结论都以实测 errno / 实际 open 结果为准，不以 `ls -l` 权限位推断。
- 本批结论早于 43499 结案，作为"为什么没有继续在这些面上投入"的依据保留。

---

## 2026-12-26 候选 CVE 批次静态评估（43284 / 53361 / 97935 / 98937 / 99235 / 145930）

> 本批为 2026-12-26 的纯静态评估（**不连 USB、不上机**）：官方 cveawg 记录 → 公开仓 README/文档/profile/源码 → 本机 `Image`（`symbols.txt`、`work/vmlinux/kernel_config_extracted`、BTF）+ 厂商源码（`AMP-AN00_Code_Opensource.tar.gz` 抽取件）逐条核对「缺陷是否在树」→ shell（uid 2000，`u:r:shell:s0`，Enforcing）可达性。
> 判定用语沿用本页 A/B/C 三分法；「未上机」= 纯静态（源码 / 二进制 / BTF / config）判定。汇总矩阵见 [docs/10](10-tested-vuln-matrix.md) §2b，进度见 [docs/14](14-progress.md)。

| CVE | 主题 | 6.1.99 代码状态 | 官方修复（6.1.y） | shell 可达性 | 判定 | 优先级 |
|---|---|---|---|---|---|---|
| CVE-2026-43284 | DirtyFrag：xfrm ESP 原地解密写页缓存 | 消费端在（`esp4.c:908-919` 无 shared-frag 检查）；**触发端不存在**（`__ip_append_data` 无 `MSG_SPLICE_PAGES` 分支） | 6.1.171 / 6.1.172 | ✖（6.1 偶然缓解 + `USER_NS=n`） | ✖ **不可用** | 关档 |
| CVE-2026-53361 | AF_UNIX GC `gc_in_progress` 竞争 → `oob_skb` UAF | **否**：本树是旧同步 GC（`garbage.c:189-222`） | 6.1.183（受影响 6.1.141–6.1.183） | — | ✖ **不适用**（漏洞形态不存在） | 关档 |
| CVE-2026-97935 | tracing 命名 hist trigger UAF → 内核写 | 是（`trace_events_hist.c:6264-6277` 先注册后校时钟） | 6.1.191 | ✖ tracefs 写被 SELinux 拒 | ◐ **缺陷在、环境封死** | P2（仅复测） |
| CVE-2026-98937 | perf kernel callchain 权限绕过 → KASLR slide | 是（`core.c:12298-12302`） | 6.12.113 / 6.18.56 / 7.2.10（6.1 无回补记录） | ✔ `perf_event_open` OK、paranoid=-1 | ✅ **可用（仅信息泄漏）** | **P1（唯一可上机项）** |
| CVE-2026-99235 | tracing hist `field_var_hist` UAF → 内核写 | 是（`trace_events_hist.c:3033` / `5991`） | 6.1.191 | ✖ tracefs 写被 SELinux 拒 | ◐ **缺陷在、环境封死** | P2（仅复测） |
| CVE-2026-145930 | DirtyWrap：kTLS 页缓存写 | 源码是漏洞形态（`tls_sw.c:320-342`），但 **`CONFIG_TLS` 未编入**（config:1146） | 6.1.195 | ✖ 内核里没有 kTLS | ✖ **不可用** | 关档 |

一句话：**6 个里只有 98937 在本机「缺陷在树 + shell 可达」，但它只给 KASLR slide（2 MiB 粒度），没有写原语；43284 / 53361 / 145930 在本机分别被「6.1 缺零拷贝 splice 路径」「旧同步 GC」「`CONFIG_TLS=n`」判死；97935 / 99235 代码在、但被 tracefs 的 SELinux 门封死。**

### CVE-2026-43284 — DirtyFrag（xfrm ESP-in-UDP 原地解密写页缓存）—— ✖ 不可用

- **官方**：`xfrm: esp: avoid in-place decrypt on shared skb frags`（修复 `f4c50a4034e6`；稳定版 6.1.171 / 6.1.172、6.6.138、6.12.87、6.18.28、7.0.5）。
- **机理**：`MSG_SPLICE_PAGES` 把 pipe 页（可为只读文件的 page cache）直接挂成 skb frag；IPv4/IPv6 UDP append 路径漏设 `SKBFL_SHARED_FRAG`，`esp_input()` 对未克隆非线性 skb 走 `skip_cow` 快路径，**原地解密**写坏页缓存。
- **本树核对**：
  - 消费端缺陷在：`net/ipv4/esp4.c:908-919`，`if (!skb_cloned(skb)) { ... goto skip_cow; }` 无 `skb_has_shared_frag()` 检查（与 2026-11-22 对 43503 的结论一致）。
  - **触发端不存在**：`net/ipv4/udp.c:1357-1369` 的 `udp_sendpage()` 确实把 `MSG_SPLICE_PAGES` 放进 `msg.msg_flags` 并调 `udp_sendmsg()`；但 `net/ipv4/ip_output.c:1236-1269` 的 `__ip_append_data()` **没有任何 `MSG_SPLICE_PAGES` 分支**：非 `zc` 路径走 `sk_page_frag_refill()` + `getfrag` 复制到私有 `sk_page_frag`，`zc` 路径只认 `MSG_ZEROCOPY`；页缓存页永远进不了 skb frag。`ip6_output.c` 同理。
  - 符号面：`skb_splice_from_iter`、`splice_to_socket` 均为 0 个。
  - 配置面：`CONFIG_USER_NS` 未开（config:221）、`CONFIG_AF_RXRPC` 未开（config:1665）；`CONFIG_XFRM_USER=y`、`CONFIG_INET_ESP=y`、`CONFIG_INET6_ESP=y`。
  - 公开旁证：V4bel/dirtyfrag issue #23（comment 4405314290）逐条说明 6.1 `__ip_append_data()` 没有 `MSG_SPLICE_PAGES` 快路径、永远复制；DFRoot README FAQ 也写「Accidental mitigation (typically seen on kernel 6.1)」。
- **判定**：✖ 不可用（6.1 偶然缓解；且本机 userns 关、RxRPC 未编）。不上机；设备上线后最多只读确认 `ip xfrm state` 为空/被拒。

### CVE-2026-53361 — AF_UNIX GC `gc_in_progress` 竞争 —— ✖ 不适用

- **官方**：`af_unix: Set gc_in_progress to true in unix_gc()`；受影响 **6.1.141–6.1.183**，修复 6.1.183 / 6.6.144 / 6.12.95 / 6.18.38。
- **机理**：新异步 GC 模型（`unix_schedule_gc()` + `queue_work()`）存在交错，使 `unix_gc()` 在 `gc_in_progress==false` 下运行，`unix_peek_fpl()` 误判 MSG_PEEK，GC 释放的 skb 与 `oob_skb` 悬垂形成 UAF；公开仓 `Aoki-Shinshi/CVE-2026-53361` 用 `unix_add_edges` + `unix_gc_lock` 做 32-bit dataref 递减 + 8 B 写。
- **本树核对**（沿用并复核 2026-11-28 评估）：
  - 旧同步 GC：`net/unix/garbage.c:189-222` `static bool gc_in_progress;`、`unix_gc()` 在 `unix_gc_lock` 下同步执行；`wait_for_unix_gc()` 直接调 `unix_gc()`。
  - 符号：`unix_gc` 在（`0xffffffc0084a3808`），`unix_schedule_gc` / `__unix_gc` / `unix_add_edges` 均为 0 个。
  - 历史 oob_skb UAF（CVE-2024-36972）修复在树。
  - 公开仓 `profiles/` 只有 6.1.157 等，无 `6.1.99-g5859`；README 还要求 `/dev/uhid` 与可写 tracefs。ExtractKit 9.770 的 53361 链同样无 6.1.99 档。
- **判定**：✖ 不适用（漏洞形态不存在，且 6.1.99 在受影响区间 6.1.141+ 之外）。不上机。

### CVE-2026-97935 — tracing 命名 hist trigger UAF —— ◐ 缺陷在、环境封死

- **官方**：`tracing: Set the trace clock before registering the histogram trigger`；修复 6.1.191 / 6.6.160 / 6.12.112 / 6.18.53 / 7.2.7（受影响 4.17+）。
- **机理**：`hist_register_trigger()` 先 `data->ops->init(data)`（`event_hist_trigger_init()` → `save_named_trigger()` 挂进全局 `named_triggers` 链表），再 `tracing_set_clock()` 校验时钟；写 `hist:name=foo:...:clock=bogus` 时 init 已入链、时钟校验失败返回 `-EINVAL`，错误路径直接 `kfree(trigger_data)`/`destroy_hist_data(hist_data)` 而不摘链；下一次同名查找 `find_named_trigger()` 遍历悬垂节点 → slab UAF。
- **本树核对**：
  - `kernel/trace/trace_events_hist.c:6264-6277`：`data->ops->init(data)` 在 6264-6268，`tracing_set_clock()` 在 6270-6277；`event_hist_trigger_init()` 在 5971-5981；`find_named_trigger()`（`trace_events_trigger.c:1117-1132`）遍历 `named_triggers` 并 `strcmp`。**修复不在树**。
  - 编译面：`CONFIG_FTRACE=y`、`CONFIG_HIST_TRIGGERS=y`；符号 `hist_register_trigger`、`find_named_trigger`、`save_named_trigger`、`event_hist_trigger_free` 都在。
  - **可达性（唯一门槛）**：需写 tracefs 的 `events/<subsys>/<event>/trigger`（或任何 hist 触发入口）。本机 [docs/01](01-baseline.md) 实测 tracefs 文件标签 `debugfs_tracing_debug`，shell 写 `events/kmem/*/enable`、`trace_pipe`、`set_event_pid`、`instances` mkdir 全部 **EACCES（SELinux 拒，非 DAC）**。
  - 公开 Android harness：`AwesomeHyper/CVE-2026-97935`（4 个 profile：6.12.58 gdf8d34 + 3×6.18.21；README 自述入口条件：shell 域须能写 `events/kmem/rss_stat/trigger` 且有 readtracefs/uhid 组）；无 6.1.99 profile。ExtractKit 9.770 的 `Ek97935Calibrator` / `calibrate-97935.py` 可离线从 raw Image+BTF+kallsyms 标定 g5859 档（8/8 符号齐、BTF 全），但入口仍需 shell 写 tracefs → 只能留作 Permissive 窗口研究。
- **判定**：◐ 缺陷在树且已编入，但 shell 写不了 tracefs ⇒ 不可达。设备上线后做一次只读复测（见下节「设备上线后的施行方案」P2）；除非复测意外放行，否则关档。

### CVE-2026-98937 — perf kernel callchain 权限绕过（KASLR slide 泄漏）—— ✅ 可用（仅信息泄漏）

- **官方**：`perf/core: Check kernel access when kernel callchains are requested`（修复 `a4b016d0a290`，2026-06-30 合入；稳定版 6.12.113 / 6.18.56 / 7.2.10 / 7.3+；6.1.y 无回补记录，且本机 6.1.99 构建于 2025-07-22，早于修复）。
- **机理**：`perf_event_open()` 只在 `!attr.exclude_kernel` 时调 `perf_allow_kernel()`（paranoid 检查 + SELinux `perf_event { kernel }`）。设 `exclude_kernel=1` 但 `exclude_callchain_kernel=0` 并请求 `PERF_SAMPLE_CALLCHAIN`，采样溢出中断发生在内核态时 `perf_callchain()` 仍收集内核栈帧 → 经 perf ring 读出内核 IP → 推 2 MiB 对齐的 KASLR slide。**只有信息泄漏，没有写原语。**
- **本树核对**：
  - `kernel/events/core.c:12298-12302`：只有 `if (!attr.exclude_kernel) { err = perf_allow_kernel(&attr); ... }`，**无 callchain 检查**（修复不在树）。
  - 环境：`CONFIG_PERF_EVENTS=y`、`CONFIG_FRAME_POINTER=y`、`CONFIG_ARM_PMU=y`、`CONFIG_HW_PERF_EVENTS=y`；2026-11 实测 `/proc/sys/kernel/perf_event_paranoid=-1`、`perf_event_open` OK、`mmap(2 pages)` OK。
  - 本地已有资产：MagicRoot 的 `kaslr-98937/`（`poc98937`、`slide98937`、`run98937.sh`、`targets.conf` 22 个内核）——**`targets.conf` 没有 g5859 行**，需要补一行（取自 `symbols.txt`）：
    `6.1.99-android14-11-g5859fbdbad8c 0xffffffc008010000 0xffffffc0090b0000 0xffffffc008000000 0xffffffc0081003c4 0xffffffc00a6d89d0`
    （`_stext` / `_etext` / `_text` / `prepare_creds` / `selinux_state`）。
  - 公开仓库：`woshigenm/CVE-2026-98937`（分析 + 验证 PoC + precheck；在 HONOR YLP-W00 6.12.38/6.12.58 与 Redmi K70 5.15.178 上验证 slide oracle，shell 域 Enforcing 下可用）；ExtractKit 无 98937（其 KASLR 泄漏是 99235/53361 的 UHID OOB 路径）。
- **判定**：✅ 可用（本批唯一「缺陷在树 + shell 可达」）。产出是 2 MiB 粒度的内核 text slide；可单独作为 KASLR oracle，也可为 99235 这类需要 `slide_hex` 的 harness 供参，以及作为 143466 链的 slide 来源（见下节）。风险：只读采样，不写内核内存。

### CVE-2026-99235 — tracing hist `field_var_hist` UAF —— ◐ 缺陷在、环境封死

- **官方**：`tracing: Save the event file instead of the compatible histogram`；修复 6.1.191 / 6.6.161 / 6.12.115 / 6.18.60 / 7.2.14 / 7.3.1（受影响 4.17+）。
- **机理**：`create_field_var_hist()` 用 `find_compatible_hist()` 找到已有兼容 hist，把它的 `hist_data` 指针存进 `var_hist->hist_data`（而不是自己的 event_file）。该兼容 hist 无变量时 `check_var_refs()` 返回 false，用户可先删除它；随后删除目标 trigger 时 `unregister_field_var_hists()` 经 `hist_data->field_var_hists[i]->hist_data->event_file` 解引用已释放的 `hist_data` → slab UAF（公开 harness 用 AF_UNIX skb 回收 kmalloc-2048 槽位，伪造 `trace_event_file`/`trace_event_call`/`tracepoint`，经 `tracepoint_probe_unregister → tracepoint_update_call → __static_call_update` 做 8 B 写）。
- **本树核对**：
  - `struct field_var_hist`（`trace_events_hist.c:541-544`）只有 `hist_data` 与 `cmd`（**没有 `event_file` 字段**，修复不在树）；`create_field_var_hist()` 在 3032-3033 行 `var_hist->hist_data = hist_data;`；`unregister_field_var_hists()` 在 5983-5997 行，5991 行 `file = hist_data->field_var_hists[i]->hist_data->event_file;`；`event_hist_trigger_free()` 在 5999-6018 行。
  - 编译面：`CONFIG_HIST_TRIGGERS=y`；符号 `event_hist_trigger_free` 在（`0xffffffc008908d50`）。
  - **可达性**：需写 tracefs hist trigger（harness 要建 `power/suspend_resume` 命名 hist H1 + `kmem/rss_stat` hist H2）→ 本机 shell 写 tracefs 全 EACCES（同上）。
  - 公开 harness：`AwesomeHyper/CVE-2026-99235`（Rust；验证 6.12.58-g142；要求精确 per-release profile + 99163 synth-string 读取门 + tracefs 写 + `slide_hex` 参数）；无 6.1.99 profile。ExtractKit 9.770 的 `EkProfileForge.forge99235` 需 7 个链接符号 + 58 个 BTF 键，本机 7/7 符号在、BTF 全 → 可离线 forge g5859 档，但入口仍需写 tracefs。
- **判定**：◐ 缺陷在树且已编入，但 shell 写不了 tracefs ⇒ 不可达。若未来 tracefs 放行，它是比 97935 更完整的链，但需从 6.12/6.18 移植到 6.1.99 布局并补 99163 读取器；当前不值得投入。

### CVE-2026-145930 — DirtyWrap（kTLS 页缓存写）—— ✖ 不可用

- **官方**：`tls: set the copy cursor before cloning plaintext`（修复 `80a141905909`；稳定版 6.1.195 / 6.6.165 / 6.12.122 / 6.18.68 / 7.3.9；影响 4.20+）。
- **机理**：kTLS 把发送记录拼成 `sk_msg` 环：`send()` 拷贝的 buffer + `splice()` 无拷贝挂入的页。`tls_clone_plaintext_msg()` 复用前一次 `send()` 留下的 `sg.curr` 游标，若下一次 `send()` 起点正好落在上一项末尾，内核会扩展该项而游标停在空槽，随后 `copy()` 绕环写进记录第一项——即被 splice 的页缓存页。修复是在克隆明文前重置 `copybreak/curr`。
- **本树核对**：
  - 源码是漏洞形态：`net/tls/tls_sw.c:320-342` `tls_clone_plaintext_msg()` 没有任何游标设置（修复不在树）；1245-1247 行 `tls_sw_do_sendpage` 有 `copybreak = 0; curr = end;`（CVE-2024-0646 的旧修复在，即 6.1.99 属于「wrap」形态）。6.1.99 无 `splice_to_socket`（符号 0 个）。
  - **致命阻塞：kTLS 没编进内核**：`kernel_config_extracted:1146` `# CONFIG_TLS is not set`；`symbols.txt` 中 `tls_sw_sendmsg` / `tls_init` / `tls_setsockopt` / `tls_set_sw_offload` 均为 0 个（`tcp_set_ulp` 在，但没有可注册的 `tls` ULP）；无 `tls.ko` 可加载。
- **判定**：✖ 不可用（kTLS 未编入）。不上机；设备上线后可用一行只读确认（`zcat /proc/config.gz | grep CONFIG_TLS`）。

### 设备上线后的施行方案（2026-12-26 批次）

- **P0 只读确认（一次 adb shell 会话，零风险）**：`zcat /proc/config.gz` 核对 `CONFIG_TLS/USER_NS/AF_RXRPC/HIST_TRIGGERS/PERF_EVENTS/XFRM_USER/INET_ESP`；`grep` kallsyms 确认 `tls_*`/`unix_schedule_gc`/`skb_splice_from_iter` 缺失、`esp_input`/`hist_register_trigger`/`unix_gc` 存在；`ip xfrm state` 空/被拒；tracefs trigger 写权限复测（预期 EACCES）；`cat /proc/sys/kernel/perf_event_paranoid`（预期 -1）。
- **P1 唯一可上机项 CVE-2026-98937（只读）**：给 `targets.conf` 追加 g5859 行 → 推 `poc98937`/`slide98937`/`run98937.sh`/`targets.conf` → `MAGICROOT_98937_SECONDS=2 MAGICROOT_98937_PERIOD=1000 sh run98937.sh`（或 `poc98937 --force --duration 2 --period 1000`）→ 验收：`KASLR_SLIDE` 为 2 MiB 对齐、`slide98937` 唯一解且 `KASLR_ANCHORS≥3`、`PREPARE`/`SELINUX_ARG` 与 profile 链接地址 + slide 重算一致、结果落盘带 boot_id。该 oracle 只读、不需 root，可作为后续任何需要 text slide 的链的通用输入（`MAGICROOT_KASLR_SOURCE=98937`）。
- **P2 97935 / 99235（仅复测，不移植）**：只做 P0 的 tracefs 写权限复测；若 EACCES → 关档。
- **P3 43284 / 53361 / 145930（关档）**：不跑任何利用，理由固化见上。

---

## 2026-12-26 仓库对照：ExtractKit 9.770 / 上游仓库 / 作者旧仓

> 来源：`https://github.com/Subtle-profound/ExtractKit`（main，9.770 / versionCode 959，2026-12-25，MIT）；已拉取 623 个文件（跳过 32 份大 `.ksyms`）。另对照作者旧仓 `ExtractKit-99491` / `ExtractKit-53361` / `CVE-2026-99235`。

- **版图**：现役六链 = 53361、99235、99491、143204、98260、97935；**没有 43284 / 98937 / 145930**。共同架构：`ChainGate` 精确 release 门禁 → 引擎做到 `uid=0` 即停 → 统一 `ek_finalize.sh`（`ek-loader` 补丁装载或 `ksu_stage.sh` late-load、恢复 `enforcing=1`、`/proc/modules` 存活验收）。
- **对六 CVE 的对照**：

| 我们的 CVE | ExtractKit / 作者仓覆盖 | 对本机结论 |
|---|---|---|
| 43284 DirtyFrag | 无 | 无变化，仍不可用 |
| 53361 | 有链：29 档（6.1.128/6.1.157/6.6/6.12，5.15 fail-closed） | 本机 6.1.99 为旧同步 GC、不在受影响区间 → **仍不适用** |
| 97935 | 完整链：30 份精确档；`Ek97935Calibrator`/`calibrate-97935.py` 可离线标定；`self_clear_sig_enforce` | 本机 Image/kallsyms/BTF 满足全部前提（8/8 符号齐）→ **可离线标定 g5859 档**，但入口仍需 shell 写 tracefs hist trigger → 仍不可从 shell 起步 |
| 98937 | **无**（其 KASLR 泄漏是 99235/53361 的 UHID OOB 路径，不是 perf callchain） | 仍用 MagicRoot 98937，补 `targets.conf` g5859 行 |
| 99235 | 有链：27 档；6.6.139 适配；`EkProfileForge.forge99235` 需 7 链接符号 + 58 BTF 键 | 本机 7/7 符号在、BTF 全 → **可离线 forge g5859 档**，但入口仍写 tracefs → 仍不可达 |
| 145930 DirtyWrap | 无 | 无变化，仍不可用（`CONFIG_TLS=n`） |

- **可迁移增量（不在六 CVE 内）**：
  - **98260 标定器**：`tools/calibrate-98260.py` / `Ek98260Calibrator` 已在本机 Image + kallsyms 上实跑，产出 `ek98260-g5859fbdbad8c.profile`（17 键：`static_timer_site=0xffffffc0083897c0`、`timer_site_low21=0x1897c0`、`copy_process_low21=0x7ebf4`、`selinux_state=0xffffffc00a6d89d0`、`panic_on_warn=0xffffffc00a08ae08`、`root_user=0xffffffc00a0b01d8`、`init_user_ns=0xffffffc00a0aff48`、`init_ucounts=0xffffffc00a0b1a68`、`init_groups=0xffffffc00a0b14f8`、`off_task_cred=0x838`、`cred_req=0xb0`、`cred_alloc=0xc0`、`timer_alloc=0x108`、`task_alloc_bytes=0x12c0`、`task_alloc_max=0x16c0`、`cred_uid_off=0x4`、`selinux_cred_off=0x0`），与 `ConfigGen.kt` 遗留的 g5859（AMG-AN00 / 6.1.99）实测值一致；但 `timer.c` 运行时写 tracefs `enable_event:kmem:*`、`tracing_on` 并读 `trace_pipe_raw` → shell 被拒。
  - **99491（Wacom）**：ExtractKit 随包的是 tracefs 非主线链（入口需 tracefs）；本地 `exp.c`（`no-tracefs` / `real_cred`）已跑通，不换引擎。可参考的增量：28 档真实镜像标定（105 键）、ToolSerial 32 位泄漏修复、`cred_site_low21` 回填、self sigclear、统一 finalizer。
  - **143204（UAR）+ 143466/61821**：28 档；Honor g160 6.6.139 专用 `uar-honor`（143466 写原语 + 61821）；本机 6.1.99 的旧 UAR 模板已于 2026-12-19 实测卡 Stage 0 → 判死；g160 hybrid 不适用。
  - **装载/收尾流水线（最可直接迁移）**：`ek-loader`（按全符号表 + slide 修 `manager.ko` 的 UND→ABS、vermagic grow、NOP setenforce、`finit_module`/回读、sigclear）+ `ek-extractko`（从已安装 KernelSU/SukiSU/Nova/Fina APK 抽 `manager.ko`/`ksud`）+ `ksu_stage.sh` + `ek_finalize.sh`（uid=0 硬门、恢复 enforcing=1、模块存活验收）。已按 `.ksyms` 格式生成本机全符号表 `ek-g5859fbdbad8c.ksyms`（102,266 符号；含 `sig_enforce 0xffffffc00a43d3e0`、`selinux_state`、`prepare_creds` 等），可直接喂 `ek-loader`。
  - **找包 / 索引**：`linux_kernel_index.tsv` 含 AMP-AN00 `6.1.99-android14-11-g5859fbdbad8c` 的官方 OTA 行（9.0.0.189=664193/8963745685、9.0.0.187=634705/8962342134、9.0.0.110=702086/8748872313），可按其 `HonorOtaDownloader` 逻辑 Range 取官方 boot.img 用于标定复核。
- **一句话**：ExtractKit 9.770 没有改变六 CVE 的任何可达性结论（98937 仍是唯一 shell 可达项）；真正可迁移的增量是 ① 98260 g5859 profile 标定与内核索引；② `ek-loader` 等后提权装载/收尾流水线 + g5859 全符号表；③ 99491/143204 的档位与审计信息。

---

## 2026-12-26 仓库扫描：woshigenm / AwesomeHyper 其他仓

> 通过 GitHub API 列出 `woshigenm`（9 仓）、`AwesomeHyper`（20 仓）、`Aoki-Shinshi`（8 仓），逐个抓 README 并核对目录树。**这些仓库没有任何 6.1.99-g5859 的 profile/档位**；目标集中在 6.12.58（vivo PD2618 / iQOO 15 / HONOR YLP-W00）、6.18.21（OnePlus PYB110 / Xiaomi madrid）、6.6 与 5.15。

| 仓库 | 内容 / 最新状态 | 对本机的意义 |
|---|---|---|
| `AwesomeHyper/MagicRoot` | 源码已是 v1.0.6（versionCode 13）；`kaslr-98937/targets.conf` 24 个目标，**仍无 g5859 行**；含 64560/98260/66118/6689/61821/6658 链、多管理器、LKO 补丁与 6.18 自适应 profile | 98937 仍按上文自行追加 g5859 行；其多管理器/LKO 补丁思路与 `ek-loader` 类似，可对照 |
| `woshigenm/CVE-2026-98937` | 12 个文件（`docs/analysis.md`、`src/poc.c`、`vuln_precheck.h`、`scripts/slide-from-leak.py`）；验证 6.12.38 / 6.12.58 / 5.15.178，无 6.1.99 目标 | 无新增；结论不变 |
| `woshigenm/CVE-2026-98260` | 仅 YLP-W00 6.12.38 / 6.12.58；`scripts/adapt.py` 可从 `vmlinux.elf` 适配新 release | 无 6.1.99 档；ExtractKit 标定器已产出 g5859 档 |
| `woshigenm/CVE-2026-99491` / `AwesomeHyper/CVE-2026-99491` | 原版 5.15.178（Redmi K70）与 6.18.21 / 6.12.58 移植 | 无 6.1.99 内容；不替换本地已跑通的 `exp.c` |
| `woshigenm/CVE-2026-53361` | YLP-W00 6.12.58 g142 验证 | 本机 6.1.99 旧同步 GC，仍不适用 |
| `AwesomeHyper/CVE-2026-145930` | DirtyWrap，仅 6.12.58（`tls` 模块已加载） | 本机 `CONFIG_TLS=n`，仍不可用 |
| `AwesomeHyper/CVE-2026-143204` | 仅 6.12.58 gdf8d34 与 6.18.21 g5489049 | 本机 6.1.99 UAR 仍按 2026-12-19 实测判死 |
| `AwesomeHyper/CVE-2026-97935` | 2026-12-25 更新：4 档（6.12.58 + 3×6.18.21），新增 PYB110 真机验证；入口仍 `/dev/uhid` + tracefs | 无 6.1.99 档，入口仍被 tracefs 门挡；可离线标定 g5859 档留作 Permissive 窗口研究 |
| `AwesomeHyper/CVE-2026-99235` | clean-room Rust；验证 6.12.58 g142；仍 tracefs hist 入口 | 同上，可 forge g5859 档但仍不可从 shell 起步 |
| `AwesomeHyper/CVE-2026-99233` / `CVE-2026-99163` | tracefs synthetic event fake ring-buffer write / synthetic string field read；验证 6.12.58 g142；入口依赖 tracefs | 本机 shell tracefs 被拒，不适用（99163 详见下节） |
| `AwesomeHyper/CVE-2026-99489` | Wacom sibling read oracle（4 字节 mapped 地址探测），`/dev/uhid`；修复为 6.12.117 移除 `data->dev` | 只读 oracle；6.1.99 源码缺陷在树，但公开 harness 硬依赖 tracefs 定位重占对象指针（详见下节） |
| `woshigenm/CVE-2026-98499` | 纯 OOB read（KASLR slide + `uhid_device` 基址），6.12.58 验证；需 `/dev/uhid` + wacom 绑定 | 即 99491/53361 链里的 uhid 锚点泄漏；本机 99491 链已用，无新增 |
| `woshigenm/OTA-payload-extract` | 华为/荣耀 A/B OTA `payload.bin`（CrAU）解析 | 可辅助从官方 OTA 抽 boot.img，与 ExtractKit `HonorOtaDownloader` 互补 |
| `AwesomeHyper/Shark` | 产品化临时 Root App（`com.shark.kty`），内置 99490/99491/143204/143466/97935 后端，只列 6.12.58/6.18.21 等档 | 无 6.1.99 后端；仅架构参考 |
| `AwesomeHyper/HyperBreak` | 通用 CVE 验证框架 UI | 无新漏洞/新链 |

**不在六 CVE 内、记为后续方向的新仓（9 个，深核见下节）**：`AwesomeHyper/CVE-2026-143466`（`IPV6_ADDRFORM` stale `pinet6`）、`CVE-2026-64366`（Wacom kfifo OOB）、`CVE-2026-99490`（Wacom `shared->pen` UAF）、`CVE-2026-90329`（hid-nintendo 失败探测 `hidraw` UAF）、`CVE-2026-80770`（hid-nintendo `joycon_ctlr` UAF）、`CVE-2026-80775`（futex private-hash）、`CVE-2026-80521`（AF_UNIX SCC GC）、`CVE-2026-99163`（tracefs synth string 只读）、`CVE-2026-99489`（Wacom 4 字节只读 oracle）。

**一句话**：woshigenm / AwesomeHyper 其余仓库没有改变六 CVE 的可达性结论，也没有任何 6.1.99-g5859 档位；可留作后续的只有 ① MagicRoot v1.0.6 仍需自补 g5859 行；② `OTA-payload-extract` 可取官方 boot.img；③ `98499`/`99489` 是 `/dev/uhid` 下只读原语（前者已用）；④ 上述 9 个新仓漏洞需逐条深核 6.1.99 适用性（见下节）。

---

## 2026-12-26 后续方向九项深核（AwesomeHyper 新仓，纯静态未上机）

> 范围：上节列出的 7 个新仓漏洞（143466、64366、99490、90329、80770、80775、80521）+ 2 个只读原语（99163、99489），共 9 个。方法同 2026-12-26 候选批次：官方 cveawg 记录 → 公开仓源码/docs/profile 精读 → 本机厂商源码（`AMP-AN00_Code_Opensource.tar.gz` 抽取件）+ `kernel_config_extracted` + `kallsyms` + 独立原始 BTF 解析器（`btf_exact.py`，直读 `Image` 的 `size/type` 联合字段与匿名成员）+ `Image` 反汇编与 kCFI type hash 核验 → shell（uid 2000 / `u:r:shell:s0` / Enforcing）可达性。全程未连 USB、未上机。

### 1. 本机横向约束（这批仓能否直接用的共同前提）

1. **tracefs 是 SELinux 硬墙**：[docs/01](01-baseline.md) 实测，`events/kmem/*/enable`、`rss_stat` trigger / `tracing_on` / `synthetic_events` 写、`set_event_pid`、`instances` 自建均 `Permission denied`，`trace_pipe`/`trace_pipe_raw` 读 `EACCES`；文件标签 `debugfs_tracing_debug`，shell 虽有 `gid=3012(readtracefs)` 过 DAC 仍被 SELinux Enforcing 拒。
   - **关键判别**：`AwesomeHyper` 这批 Rust 引擎（99490、99489、90329、80770）都内置 `src/trace.rs`——它不是日志库，而是 **tracefs `kmem` 分配跟踪器**：写 `events/kmem/rss_stat/trigger` 下发 `enable_event:kmem:kmalloc` 等，再读 `per_cpu/cpuN/trace_pipe_raw` 解析 `call_site/ptr/req` 拿堆地址与 slide。它们在参考机上能 shell 起步，是因为那些设备 SELinux 允许 shell 这么干；**本机 g5859 全部 EACCES**。
   - 对照：本机 99491 能跑通用的是 `exp.c` 的 **`no-tracefs` / `real_cred`** 路线（`exp.c:24-26, 103`）。
2. **非 tracefs 的可用通道**：
   - `perf_event_open`：shell 实测 OK（`perf_event_paranoid=-1`）；`98937`（`exclude_kernel=1` + `exclude_callchain_kernel=0`）校验缺陷在树；`exclude_kernel=0` 在 Enforcing 下被拒、Permissive 后放行（与 143466 `PERF-SLIDE.zh.md` 一致）。
   - `/proc/slabinfo`：`0640 root:log`，`adb shell` 有 `log` 组可读（脱离 `log` 组、仅 `groups=2000` 的 su 子进程读不到）；第 5/6 列给出 `objperslab`/`pagesperslab`。
   - `/proc/self/pagemap`：shell 可读但 **PFN 域为 0**（无 `CAP_SYS_ADMIN`）。
   - `/dev/uhid` 可写、`/dev/uinput` 可用、evdev 可读；`CONFIG_UHID=y`、`CONFIG_HIDRAW=y`、`CONFIG_HID_NINTENDO=y`、`CONFIG_IPV6=y`、`CONFIG_FUTEX=y`。
3. **缓解与本机硬参数**（已从 config / `Image` / BTF / kallsyms 核实）：
   - `CONFIG_CFI_CLANG=y`（kCFI 严格模式，间接调用前校验 `[func-4]` 的 32-bit type hash，失败 `brk #0x8228`）；`CONFIG_PANIC_ON_OOPS=1`。
   - `CONFIG_SLUB=y`、`CONFIG_SLAB_FREELIST_RANDOM=y`、`CONFIG_SLAB_FREELIST_HARDENED=y`、`CONFIG_INIT_ON_ALLOC_DEFAULT_ON=y`、`CONFIG_RANDOMIZE_KSTACK_OFFSET=y` 但 `DEFAULT is not set`（系统调用栈偏移随机化默认关闭）。
   - `CONFIG_UEVENT_HELPER` 未开；`CONFIG_STATIC_USERMODEHELPER=y` 且 `PATH="/system_ext/bin/coredumpzip"`（非空 → 改 `uevent_helper` 收尾在本机不可用；143466 公开仓在 PD2618 上也放弃该收尾）。
   - `tcpv6_prot = 0xffffffc00a53b098`（`obj_size=2520=0x9d8`、`slab_flags=0x80000` 即 `SLAB_TYPESAFE_BY_RCU`）；`tcp_prot = 0xffffffc00a533e58`（`obj_size=2368=0x940`、`slab_flags=0x80000`）——从 `Image` 数据段 `proto.obj_size`（`+0x150`）/`slab_flags`（`+0x154`）读出核实。

### 2. 九个漏洞总览判定表

| CVE | 官方 6.1 区间 / 修复 | 本机 6.1.99 代码在树？ | shell 入口可达？ | 公开 harness 关键卡点 | 综合判定 | 优先级 |
|---|---|---|---|---|---|---|
| **143466**（`IPV6_ADDRFORM` stale `pinet6`） | `< 6.1.194`（`31c5ea8a3296` 移除 `IPV6_ADDRFORM`） | **是**，完整分支与转换/克隆链逐行吻合 | **纯 socket 可达**，无需 `CAP_NET_ADMIN`、无需 `/dev/uhid`、无需 tracefs | 主力原型 `cred_chain_final.c` **零 tracefs**；依赖 perf `REGS_INTR` 泄 `pt_regs`（未在本机实测）与跨缓存页重占 | ✅ **可推进（首选新链候选）** | **P0** |
| **99490**（Wacom `shared->pen` UAF） | `< 6.1.193` | **是**（`wacom_wac.c:3220-3244` 无 RCU） | `/dev/uhid` 可达 | 仓内**已有 6.1.157 适配**（`layout=61`），但引擎硬依赖 `trace::enable_kmem()`/`trace_pipe_raw` 定位堆地址和 cred | ◐ **缺陷在树 + 有 6.1 引擎底子，shell 被 tracefs 封死，需重写寻址层** | P2 |
| **90329**（hid-nintendo 失败探测 `hidraw` UAF） | `< 6.1.188` | **是**，6.1 窗口序列完整成立 | `/dev/uhid` 可达（`057e:200e`） | slide、`H`、`memstart_pfn`、页 `P` PFN、cred **五处全走 tracefs raw ring**；伪造链表终止必须嵌入 `H` 地址 | ◐ **窗口在树，公开链 tracefs 依赖深入骨髓，非机械移植** | P3 |
| **80770**（hid-nintendo `joycon_ctlr` UAF） | `< 6.1.187` | **上游缺陷在树**，但公开 harness 的 `devres` 先释放窗口**在 6.1 不存在** | `/dev/uhid` 可达 | 6.1 `hid_device_probe` 先 `hid_close_report` 再清 `hdev->driver=NULL`，`devres_release_all` 在其后 → `hid_input_report` 被 `!hid->driver` 挡死；公开链还依赖 tracefs `kmem:kfree` watcher | ◐（CVE 在树）/ **✖（公开链原语不成立）** | P4 |
| **99163**（tracefs synth stack 字段当指针读字符串） | `6.1.43 ≤ v < 6.1.191` | **是**（`check_synth_field` 与修复前镜像逐字一致） | **不可达**：需写 `synthetic_events`、trigger 并读 trace ring | 全程 tracefs 写 + ring 读，本机 SELinux 全 EACCES；只读 NUL 结尾字符串 | ◐ **缺陷在树，环境封死**（同 99233） | P4 |
| **99489**（Wacom `data->dev` 悬垂读 oracle） | `< 6.1.193` | **是**（`data->dev` 从不清理，读侧无锁） | `/dev/uhid` 可达 | 公开 harness `trace::enable_kmem()` 失败直接退出，靠 `trace_pipe_raw` 定位重占槽 `F_pad`/`F_reclaimed` 内核地址构造伪造指针图 | ◐ **缺陷在树，公开 oracle 依赖 tracefs，只读且慢** | P4 |
| **64366**（Wacom `wacom_wac_queue_insert` kfifo OOB 写） | **官方 `< 6.15` 明确 `unaffected`**（引入 `5e013ad20689` 为 6.15，修复 `6b3014ec0e9a`） | **否**：同名函数在，但 6.1 无超长 report/小 fifo 前提，空队列 `kfifo_skip` 不可达 | 入口可达但 bug 不可触发 | 代码层面即不适用 | ✖ **不适用（官方非受影响 + 源码反证）** | 排除 |
| **80775**（futex 私有 hash 初始引用竞态） | 6.17+ 新代码 | **否**：本树是全局 `futex_queues`，无 `futex_hash_allocate`/`phash` | 入口代码不存在 | 参考机也需 root/BPF/tracefs 辅助 | ✖ **不适用** | 排除 |
| **80521**（AF_UNIX SCC GC 竞态） | `6.1.141 ≤ v < 6.1.189` | **否**：6.1.99 低于下限，且旧同步 GC（无 `unix_add_edges`/`scc_entry`） | 入口代码不存在 | 公开链要求 6.12.58 g142 且依赖 tracefs kmem | ✖ **不适用** | 排除 |

### 3. 【P0 首选】CVE-2026-143466：`IPV6_ADDRFORM` stale `pinet6` → 跨缓存重占 → `pt_regs` 伪造 `sk_buff` 任意 32 位减

- **仓库**：`https://github.com/AwesomeHyper/CVE-2026-143466`（上游根因报告 `https://github.com/V4bel/UAR`，Use-After-Rebirth 1/8）。本地 `_assess_20261226/new_cves/repos/AwesomeHyper__CVE-2026-143466/`。
  - 关键文件：`src/prototypes/cred_chain_final.c`（36 KB，**在 PD2618 shell uid 2000 / Enforcing 真机拿到完整 uid=0 + `CapPrm/CapEff/CapBnd=ffffffffffffffff` 的精确源码**）、`src/cve143466.c`（69 KB，整合 vivo gate/FinaSU 收尾；其 tracefs kprobe 只用于拿到权限之后的验证/收尾，不是主原语必要组成）、`tools/{addrform_probe,stale_close_probe,perf_slide_probe,perf_regs_probe,perf_regs_ops_probe}.c`、`docs/{CVE,START.zh,PTREGS-FAKE-SKB.zh,PERF-SLIDE.zh,CRED-CHAIN-VALIDATION.zh,KASLR-NATIVE-LEAK.zh,PATCH-SERIES.zh}.md`。
  - 该仓档位只有 `6.12.58 gdf8d34`（真机）与 `6.18.21`（静态档），**无 6.1 档**；以下 6.1.99 参数全部由我们自行从本机 `Image` 反汇编/BTF/源码推导。

**源码逐段核对（根因与转换链全部在树）**：

1. **`IPV6_ADDRFORM` 分支完整且无 capability 检查**：`net/ipv6/ipv6_sockglue.c:124` 列入 `setsockopt_needs_rtnl`，`:418-426` 只加 `rtnl_lock` + `sockopt_lock_sock`，`:430-517` `case IPV6_ADDRFORM:` 无 `capable()`。
   - TCP 条件（`:433-462`）：`val == PF_INET`；`sk_type != SOCK_RAW`；`sk_protocol == IPPROTO_TCP`；`sk_prot == &tcpv6_prot`（`:445`）；`sk_state == TCP_ESTABLISHED`（`:453`）；`!ipv6_only_sock(sk) && ipv6_addr_v4mapped(&sk->sk_v6_daddr)`（`:458-459`；初始监听 socket 显式设 `IPV6_V6ONLY=0` 即可）。
   - TCP 转换体（`:474-486`）：`WRITE_ONCE(sk->sk_prot, &tcp_prot)`（`:481`）、`WRITE_ONCE(icsk->icsk_af_ops, &ipv4_specific)`（`:483`）、`sk->sk_socket->ops = &inet_stream_ops`（`:484`）、`sk->sk_family = PF_INET`（`:485`）。随后 `:506 np->rxopt.all = 0` → `:508 inet6_cleanup_sock(sk)`（清理的是**父自己的活 `np`**，把父 `np->opt/pktoptions/rxpmtu/ipv6_fl_list` 全部 `xchg` 成 NULL——这正是「先关子再关父」探针安全的原因）→ `:516 retv = 0`。**全程不改 `sk->sk_destruct`（仍 `inet6_sock_destruct`）和 `inet->pinet6`**（`inet_sock+0x358`，BTF 核实）。
2. **`connect(AF_UNSPEC)` 断开、转 `listen()` 无 `8cc3aef0` 拦截**：
   - `af_inet.c:642-645`：`if (uaddr->sa_family == AF_UNSPEC) { err = sk->sk_prot->disconnect(sk, flags); ... }` → 进 `tcp_disconnect`。
   - `tcp.c:3098-3184`（`tcp_disconnect`）：清队列/定时器/状态为 `TCP_CLOSE`，**不改 `sk_prot`、`icsk_af_ops`、`sk_destruct`、`pinet6`**。
   - `inet_connection_sock.c:1239-1273`（`inet_csk_listen_start`）：`get_port` → `sk->sk_prot->hash(sk)`（`&tcp_prot` → IPv4 hash），**无 `8cc3aef0` 拦截**。
   - **与 143204 判死区分**：12-19 判死的是 5.10 参考模板的 OOO 队列 `rmem=0` 竞态门（victim 仍 ESTABLISHED、`rmem=1344`），不是 `IPV6_ADDRFORM` 被修；`8cc3aef0` 未回合进本机。
3. **IPv4 接受子连接继承父 `pinet6` 与 `inet6_sock_destruct`**：
   - 转换父 `icsk_af_ops = &ipv4_specific` → SYN-ACK 收包走 `tcp_v4_syn_recv_sock`（`tcp_ipv4.c:1502`）→ `:1523 tcp_create_openreq_child`（`tcp_minisocks.c:470-474`）→ `inet_csk_clone_lock`（`inet_connection_sock.c:1141-1181`）→ `sk_clone_lock` → `sock_copy`（`net/core/sock.c:2031-2056`）。
   - `sock_copy` 用两段 `memcpy` 复制 `[0, sk_dontcopy_begin)` 与 `[sk_dontcopy_end, prot->obj_size)`；`pinet6`（`+0x358`）与 `sk_destruct`（`+0x2d8`）均在前段内，克隆路径**未重置**。
   - 子套接字从 **`TCP` 缓存**分配（`obj_size=2368=0x940`），但 `pinet6` 拷贝自父，指向 **`parent + 0x940`**（BTF `tcp6_sock.inet6` 偏移 `0x940`，`tcp6_sock` 总大小 `0x9d8=2520`）——父一旦被释放，子 `pinet6` 成为指向已释放 `TCPv6` 槽尾部的**跨对象悬垂指针**。
   - `inet_csk_clone_lock:1160` 给子清掉 `SOCK_RCU_FREE`（子析构不走 socket RCU 延迟）。

**清理顺序与写原语指令级核验（含 kCFI）**：

`inet6_sock_destruct`（`af_inet6.c:114-118`）先调 `inet6_cleanup_sock` → `inet6_destroy_sock`（`af_inet6.c:500-524`），实际执行顺序（`np = parent + 0x940`）：

| 步骤 | 源码行 | 访问字段（相对 `parent`） | 重占应填 | 结果 |
|---|---|---|---|---|
| ① | `:508-509` `xchg(&np->pktoptions, NULL); kfree_skb(skb);` | `np+0x78` = **`parent+0x9b8`**（同时写 NULL） | **`&pt_regs`（内核地址）** | `kfree_skb(&pt_regs)` → 伪造 `sk_buff` → `sock_ofree` **任意 32 位减** |
| ② | `:511-512` `rxpmtu` | `np+0x80` = **`parent+0x9c0`** | `0` | `kfree_skb(NULL)` 立即返回（`kfree_skb_reason` 首条 `cbz x0`） |
| ③ | `:515` `fl6_free_socklist(sk)` | `np->ipv6_fl_list` 在 `np+0x68` = **`parent+0x9a8`** | `0` | `ip6_flowlabel.c:286` 判空立即返回 |
| ④ | `:519-523` `opt = xchg(&np->opt, NULL); if (opt) ...` | `np+0x70` = **`parent+0x9b0`** | `0` | `opt==NULL` 跳过 |

- `kfree_skb` → `kfree_skb_reason`（`0xffffffc00814a528`）对 `users`（`+0xec`）==1 走递减归零分支 → `skb_release_all`（`skbuff.c:838-872`）：`_skb_refdst`（`+0x58`）=0 跳过；`destructor`（`+0x60`）非空 → 校验 `[x8, #-4] == 0x50ad483a` 后 `blr x8`。实测 `Image`：**`sock_ofree` 链接地址 `0xffffffc0085e4248` 前 4 字节正是 `0x50ad483a`**（kCFI 完美匹配）。
- `sock_ofree`（`net/core/sock.c:2639-2644`，反汇编 `0xffffffc0085e4248`）完整指令体：
  ```asm
  ldr  x9, [x0, #0x18]   ; skb->sk
  ldr  w8, [x0, #0xe8]   ; skb->truesize（32-bit delta）
  neg  w8, w8
  add  x9, x9, #0x148    ; &sk->sk_omem_alloc（BTF sock.sk_omem_alloc = +0x148）
  stadd w8, [x9]         ; atomic_sub(delta, target)
  ret
  ```
  **不碰 `sk_refcnt`、不 `sock_put`**——纯粹「对任意内核地址做 32 位原子减 `delta`」原语（`X→Y` 取 `delta = (X - Y) mod 2^32`：`uid 2000→0` 取 `delta=2000`、`cap_effective 0→0xffffffff` 取 `delta=1`、`enforcing 1→0` 取 `delta=1`）。
- 伪造 `sk_buff` 放在阻塞线程内核栈 `pt_regs`（`pt_regs.regs[0..30]` 恰 `0xf8` 字节，BTF `sizeof(sk_buff)=0xf8`，与参考 `PTREGS-FAKE-SKB` 表逐字节一致）：

  | `sk_buff` 字段 | 本机 BTF 偏移 | `pt_regs` 槽 | 伪造值 |
  |---|---|---|---|
  | `sk` | `+0x18` | `x3` | `target - 0x148` |
  | `_skb_refdst` | `+0x58` | `x11` | `0` |
  | `destructor` | `+0x60` | `x12` | `sock_ofree + slide` |
  | `_nfct` | `+0x68` | `x13` | `0` |
  | `fclone` 位段 | 字节 `+0x7e` | `x15` 第 6 字节 | `x15 = 0x0008000000000000`（`byte[0x7e]=0x08` → `fclone=2=SKB_FCLONE_CLONE`） |
  | `head` | `+0xd8` | `x27` | `0`（`skb_release_all` `skbuff.c:855` 跳过 `skb_release_data`） |
  | `truesize` / `users` | `+0xe8` / `+0xec` | `x29` 低/高 32 位 | `(1ULL<<32) \| delta` |
  | `extensions` | `+0xf0` | `x30` | `0` |
  | `fclone_ref` | `pt_regs.sp`（`+0xf8`） | 进入 `close` 时的用户 `sp` | 低 32 位 `>= 2`（`refcount_dec_and_test` 后非零，`kfree_skbmem` `skbuff.c:832-833` 直接 `return`，不 `kmem_cache_free` 内核栈） |

- 工程注意：`close()` 由预载 `x0..x30` 的 asm stub 发起；`fclone_ref` 递减把 `pt_regs.sp` 低 32 位减 1，stub 在 `svc` 后不能用栈、需立即用寄存器常量恢复 `sp`。参考机因 `netd` 监听 `sock_diag`，`__sk_free`（`sock.c:2221-2226`）把析构放到 `sock_diag_broadcast_destroy_work` kworker 异步执行 → 用 `fake_read_svc`（预载寄存器的阻塞 `read()`）让 `pt_regs` 在睡眠期间不被覆盖；本机同样运行 netd，需沿用。

**跨缓存几何与统一重占（已算尽 13 个槽余数）**：

- 父对象来自 `TCPv6` slab（`obj_size=2520`，`SLAB_TYPESAFE_BY_RCU`）；子 `pinet6 = parent_base + 0x940`。
- 父释放后 `TCPv6` slab 页要回到 buddy 再被 `kmalloc-2k`（`ipv6_txoptions`）整页重占：
  - `SLAB_TYPESAFE_BY_RCU` 页回收需跨 RCU 宽限期；用 `/proc/vmstat` 的 `nr_slab_unreclaimable` 下降幅度触发（预计下降 ≥ `blocks*8` 的 70% 时喷 `kmalloc-2k`；需先确认 shell 读 `/proc/vmstat` 的 SELinux 权限，否则退化为按 slabinfo/时间窗）。`vmstat` 方案本身不用 tracefs。
  - 重占对象：`setsockopt(IPPROTO_IPV6, IPV6_2292PKTOPTIONS, buf, 1984)`（shell 无 `CAP_NET_ADMIN` 可用；`ipv6_sockglue.c:697-745`：`:718 opt = sock_kmalloc(sk, sizeof(*opt) + optlen, GFP_KERNEL)`，`sizeof(ipv6_txoptions)=64=0x40` → `64+1984=2048` 精确落入 `kmalloc-2k`；`:727 copy_from_sockptr(opt+1, optval, optlen)` 从对象 `+0x40` 起拷入，前 64 字节头由 `memset` 清零；前 16 字节用户数据放 `cmsg_level=0` 合法占位 cmsg 头，此后 **`+0x50 .. +0x7ff`** 全为任意可控字节）。
  - **本机槽位余数核算**（相对 PD2618 的关键变化：PD2618 `TCPv6` 槽距 2688，本机 `obj_size=2520`）：
    - 设 `TCPv6` slab 对象步长 `S`（预期 `2520`，上机第 0 步用 `/proc/slabinfo` 的 `TCPv6` 行核实 `objsize/objperslab/pagesperslab`），块大小 `32768`（order 3，与 `kmalloc-2k` 同阶，同样需在 slabinfo 核实 `pagesperslab=8`）。
    - 以 `S=2520` 计，槽 `i` 的 4 个目标在 32 KiB 块内偏移为 `i*S + {0x9a8(fl_list), 0x9b0(opt), 0x9b8(pktoptions), 0x9c0(rxpmtu)}`。
    - `pktoptions` 对 2048 的余数集合（12 槽）：`{0x78,0x118,0x1b8,0x250,0x2f0,0x390,0x428,0x4c8,0x568,0x600,0x6a0,0x740}`；第 13 槽（`13*2520=32760 ≤ 32768`）余数为 `0x7d8`。
    - **最小 `fl_list` 余数 `0x68 > 0x50`，最大 `rxpmtu` 末字节 `0x7d8+8=0x7e0 < 0x800`**——13 个槽的 4 个字段（含 8 字节宽度）全部落在 `[0x50,0x800)` 纯可控字节区，**一个固定内容的喷洒模板即可通吃所有父槽位，无需按槽过滤**。若实际 `S != 2520` 或 `pagesperslab != 8`，按实际值重算余数表再确认。

**信息泄漏闭环（全程不用 tracefs）**：

1. **KASLR slide**（两个非 tracefs 来源互校）：
   - 来源 A：`perf_event_open` 设 `exclude_kernel=1`、`sample_type = PERF_SAMPLE_IP|PERF_SAMPLE_CALLCHAIN`、`exclude_callchain_kernel=0`（即 98937 bypass）。Enforcing 下 `exclude_kernel=0` 会 EACCES，但 callchain 遗漏校验让 syscall 入口 PMI skid 样本带出内核返回地址（本机 kallsyms 有 `local_daif_restore=0xffffffc0081916e0`、`el0t_64_sync_handler=0xffffffc00907259c`、`el0_svc=0xffffffc009072680` 等，可用「`A - slide` 前 4 字节是 `BL` 且目标落在已知 ksym」打分在离线 kallsyms 表上算唯一 slide）。
   - 来源 B（已在本机 99491 链实测可用的兜底）：`98499` Wacom UHID 泄漏可取得内核 text/静态指针换算 slide。
2. **`&pt_regs`（内核栈地址）**：`perf_event_open` 附加 `PERF_SAMPLE_REGS_INTR`（33 寄存器 mask）+ `exclude_kernel=1`/`exclude_callchain_kernel=0` 采样（参考 `PTREGS-FAKE-SKB`：在 `el0_svc → local_daif_restore` 采样到内核寄存器，`x19 = &pt_regs`，`x18 = init_shadow_call_stack`）。
   - 本机自校验：本机 kallsyms 有 `init_shadow_call_stack = 0xffffffc00a09d140`，若采样里 `x18 - 0xffffffc00a09d140 == 已算出的 slide` 且 `x19` 是合理内核栈地址（多次采样稳定），即证明 `REGS_INTR` 在本机确实抓到了内核寄存器。
   - **这是 143466 在本机最大的未实测技术风险**（`perf_event_open` 在本机只测过开 fd 与 mmap）；第 0 阶段上机必须先做这个只读验证，通过了再谈后面所有写链。
3. **自身 `cred` 内核地址**（仅第 1 次写入 `selinux_state.enforcing` 转 Permissive 之后需要）：
   - 本机 `__arm64_sys_getuid`（`0xffffffc008192268`）反汇编：`+0x08 ldr x8,[x8,#0x838]`（`task_struct.cred=0x838`）、`+0x0c ldr w9,[x9,#0x748]`、`+0x10 ldr w8,[x8,#4]`（`cred.uid=+4`）。PMU 采样 IP 落在 `getuid+0x0c`（`0xffffffc008192274`）或 `+0x10`（`0xffffffc008192278`）时 `x8` 都是 `current->cred`。
   - 第一发先把 `selinux_state.enforcing`（`0xffffffc00a6d89d0`）减 1 转 Permissive，之后 `exclude_kernel=0` 被 SELinux 放行，再用上述 `getuid` 采样泄 `cred`。
   - `selinux_state` BTF：`enforcing` bool `+0x0`、`checkreqprot` `+0x1`、`initialized` `+0x2`、`policycap[8]` `+0x3`。对 `selinux_state+0` 低 32 位 `stadd -1`：低字节 `1→0` 无借位，字节 1..3 不动。
   - 本机 `cred` BTF（`sizeof(cred)=176=0xb0`，与 6.12 参考 `0xb8` 不同，**必须重填**）：`usage +0x0`（绝不动）、`uid +0x4`、`gid +0x8`、`euid +0x14`、`egid +0x18`、`fsuid +0x1c`、`fsgid +0x20`、`securebits +0x24`、`cap_inheritable +0x28`、`cap_permitted +0x30`、`cap_effective +0x38`、`cap_bset +0x40`、`security +0x78`。直接改自身正在使用的 `cred`（原地字段减法），不需跨缓存重占 `cred`。参考全链共 16 次有效写。

**上机施行方案（连 USB 后分阶段，先安全后写入）**：

- **阶段 0（纯只读/无破坏安全探针）**：
  1. 编译运行 `addrform_probe.c`（仓 `tools/`）。安全审计已做：它在末尾是 **`close(child)` 在前、`close(conv)`（父）在后**（`:185-186`，中途 `:167-169` 也是先关旧子 `c1`）；关闭子时父仍存活，而父 `np` 的 `pktoptions/rxpmtu/opt/ipv6_fl_list` 在转换时已被清零 → 子析构跑 `kfree_skb(NULL)`，**不触发 UAF 野指针，也不会因退出顺序 panic**。预期输出 `ADDRFORM_PROBE_OK`（若 `setsockopt(IPV6_ADDRFORM)` 返回 `-ENOPROTOOPT` 才说明修复已回合；静态已证未回合，预期 rc=0）。
     - **不要一上来跑 `stale_close_probe.c`**：它先释放父再关子，靠部分 slab 仍被其它系统 `TCPv6` 套接字保住且尾部未污染赌零值，在 `PANIC_ON_OOPS=1` 下有残余 panic 风险，留到有重占喷洒保护的阶段再用。
  2. 采集基线：`grep -E '^(TCPv6|TCP|kmalloc-2k)\s' /proc/slabinfo`；`grep -E 'nr_slab_unreclaimable|nr_slab_reclaimable' /proc/vmstat`；记录 `TCPv6` 的 `objsize`/`objperslab`/`pagesperslab` 并复核余数表（必须全部 `0x50 ≤ r_fl` 且 `r_rxpmtu + 8 ≤ 0x800`）。
  3. 运行只读 perf 探针 `perf_slide_probe.c`、`perf_regs_probe.c`（必要时 `perf_regs_ops_probe.c`）：
     - 判据 A（slide）：`exclude_kernel=1` + `exclude_callchain_kernel=0` 开 fd 成功，ring 收到内核 text IP，离线打分得唯一 2 MiB 对齐 slide；有 98499 泄漏则与之一致。
     - 判据 B（`pt_regs`）：`PERF_SAMPLE_REGS_INTR` 样本非全零，`x18` 换算的 slide 与 A 一致，且同一阻塞任务多次采样 `x19` 稳定、指向内核地址空间。**判据 B 不通过 → 暂停 143466 原语移植**，转评估其它内核栈地址来源或切备选方向。
- **阶段 1（单发 `enforcing` 翻转，最小副作用、可逆）**：以 `cred_chain_final.c` 为蓝本做干净 C 移植（删 vivo gate 清理、FinaSU 专属逻辑与死代码），填入本机常量（`tcpv6_prot` 槽距/余数表、`sock_ofree=0xffffffc0085e4248`、`selinux_state=0xffffffc00a6d89d0`、`init_shadow_call_stack=0xffffffc00a09d140`、`__arm64_sys_getuid=0xffffffc008192268` 采样点 `+0x0c/+0x10`、`cred` 偏移表、伪造 `sk_buff` 偏移）。第一发只打 `selinux_state.enforcing`（`delta=1`）；命中判据：`/sys/fs/selinux/enforce` 变 `0`、设备不重启、无 oops。写失败兜底：所有候选余数位填 `&pt_regs`、其余候选字段位显式清零；若父 slab 页未被重占，父 `np` 字段在转换时已是 0 → 只是 `xchg(NULL)` + `kfree_skb(NULL)` 安全空转（对 `PANIC_ON_OOPS=1` 友好）。未被子 socket 覆盖的危险 fd 由 `setsid` 后 park 的父进程永久持有（`PARKED`），不直接 `exit`。
- **阶段 2（完整 cred 与收尾）**：Permissive 后用 perf `getuid` 泄自身 `cred`，按本机 `cred` 偏移写 `uid/gid/euid/egid/fsuid/fsgid/securebits` 与 `cap_permitted/cap_effective/cap_bset`（沿用参考 16 写顺序逻辑，只换偏移）。拿到 uid=0/caps/Permissive 后：用本地 ExtractKit `ek-loader` 做 LKO 符号/`vermagic` 重定位后装载**匹配本机 6.1.99-g5859 构建的模块**（**绝不用参考仓捆绑的 6.12/6.18 LKO**——99490 适配文档明确警告不匹配 LKO 曾导致新 `execve` 全部 `ENOSYS` 只能重启），按需写回 `enforcing=1`。`cred` 是原地修改自身 cred，pid 退出自动释放，无需回写。

### 4. 【P2】CVE-2026-99490：Wacom `shared->pen` UAF（仓内自带 6.1 适配先例，但 tracefs 是寻址中枢）

- **仓库**：`https://github.com/AwesomeHyper/CVE-2026-99490`（clean-room Rust）。**新发现**：仓内不仅有 6.12.81 档，还内置 **`docs/adaptation-6.1.157-g01d7.md` 与 `profiles/99490-g01d7b7f7ad74.profile`**，目标 HONOR AMG-AN00 `6.1.157-android14-11-g01d7b7f7ad74`，且该适配在真机（clean boot、shell uid 2000、`u:r:shell:s0`、Enforcing、`/dev/uhid` 可用、无 `su`）上跑通了 `P3_DRY`、`WORKTOUCH_RACE=ok`、`P3_SELINUX=1`（`enforcing=0`）、`P3_CREDLEAK`（`uid=0, CapEff=ffffffff`）与 `finit_module` LKO 装载。
- **官方区间**：`< 6.1.193`（修复给 `pen/touch` 加 `__rcu` 与 `rcu_read_lock`）→ 本机 6.1.99 在区间内。
- **6.1.99 源码/BTF 核对**：
  - `drivers/hid/wacom_wac.c:3220-3244`（`wacom_bamboo_pad_pen_event`）锁外直接读写 `wacom->shared->pen`（`hid_input_report(wacom->shared->pen, ...)`），无 `rcu_read_lock`；由 `:3296` 按 `data[0] == WACOM_REPORT_BPAD_TOUCH` 且 `data[1] & 0x01` 触发。
  - 竞争写侧：`wacom_sys.c:849-867` `wacom_remove_shared_data` 把 `wacom_wac->shared->pen = NULL` 并 `wacom_wac->shared = NULL`；`wacom_shared` 本体在 `wacom_hdev_data` 内（BTF `wacom_hdev_data` size 80、`kref +0x10`、`shared +0x20`，`kref_put` 归零后 `wacom_release_shared_data` `kfree(data)`）。
  - **与 `g01d7` 6.1 `layout=61` 的本机 BTF 对比**：

    | 参数 | 仓内 `g01d7`（6.1.157） | 本机 `g5859`（6.1.99） | 一致？ |
    |---|---|---|---|
    | `sizeof(hid_device)` | `0x1eb8`（7864）→ `kmalloc-8k` | `0x1eb8` → `kmalloc-8k` | 一致 |
    | `driver_input_lock` / `driver` / `ll_driver` | `0x18c8` / `0x1c70` / `0x1c78` | 同 | 一致 |
    | `status` / `claimed` / `io_started` | `0x1ce8` / `0x1cf0` / — | `0x1ce8` / `0x1cf0` / `0x1cfc` | 一致 |
    | `dev` / `dev.driver_data` / `driver_data` | `0x18e0` / `0x1978` / `0x1e20` | 同 | 一致 |
    | `debug` / `debug_list` | `0x1e50` / `0x1e70` | 同（8k skb 数据预算 `0x1e80` 恰好覆盖） | 一致 |
    | `hid_report` `field`/`maxfield`/`size` | `0x40`/`0x848`/`0x84c` | 同 | 一致 |
    | `hid_field.report_count` | `0x28` | `0x28`（`value/new_value` 位于匿名 union，需按完整 union 展开核对） | 一致 |
    | `wacom` 内 `features` / `shared` | `0x2a8` / `0x328` | `0x2a8` / `0x328`（`wacom_wac` 在 `wacom+0x10`） | 一致 |
    | **`wacom.hdev`** | **`0x3d8`** | **`0x3d0`**（BTF `wacom.hdev=976`） | **不同（差 8 字节，必须用本机值）** |
    | `wacom_features` `type` / `device_type`（相对 `wacom`） | `0x2c0` / `0x2e0` | `0x2c0` / `0x2e0` | 一致 |
    | `struct devres` 头 / `data` | `0x40`（64） | `0x40`（64） | 一致 |
    | `selinux_state` 头四字段 | `enforcing@0, checkreqprot@1, initialized@2, policycap@3` | 同 | 一致 |
    | 符号/调用点地址 | `g01d7` 专属（如 `selinux_state=0xffffffc00a6fde00`） | 全换本机 kallsyms/BTF（`selinux_state=0xffffffc00a6d89d0`、`wacom_udev_list_lock=0xffffffc00a519610` 等） | 全换 |

- **为什么公开 harness 在本机 shell 跑不了**：适配文档「Known limitations」原话 `/dev/uhid, tracefs kmem access and writeable trace ring buffer are required.`（`trace::enable_kmem()` 还写 `/sys/kernel/tracing/buffer_size_kb` 到 4096）；`src/main.rs` 里 `trace::enable_kmem()` / `read_allocs*` / `enable_workqueue` / `enable_lock_contention` 出现数百次且核心路径硬失败退出（`main.rs:702-733`、`:779-813`、`:4019` 起 `P3` 拓扑定位；`P3_CREDLEAK` 用 `cred_site_low21` 在 trace 记录里筛 `prepare_creds` 分配返回地址拿 cred 指针）——它用来知道被释放的 `hid_device`/`wacom`/`wacom_hdev_data` 槽被哪块 skb 重占、以及 cred 在哪。ExtractKit 停用 99490 的理由（「内建装载 LKO」）只是其自身供应链门禁，不代表漏洞不存在；真正拦路虎是本机 tracefs SELinux。
- **移植到本机 clean-shell 的评估**：可复用 `KernelLayout::Six1` 大部分偏移（按上表改 `wacom.hdev` 等与匿名 union 核对）、`fake.rs` 伪造布局、8k AF_UNIX skb 重占与 `worktouch_race` 竞态引擎、`selinux_state_bytes()` 6.1 写法；`cred` 字段偏移按本机 6.1 BTF 重设（`cap_effective` 在 `+0x38`）。必须重写 `trace.rs` 为非 tracefs 定位：`cred` 可改用 perf `getuid` `x8` 泄漏（同 143466）或 99491 `real_cred` 思路；堆槽/重占确认可借鉴 99491 `no-tracefs` 方法（`98499` 锚点 + close-watch/evdev oracle），但 99490 的 `P3` 路径涉及 `hid_device`/`wacom`/`wacom_hdev_data`/8k skb 多代对象指针编织，没有 143466 那种「不靠对象指针地址就能盲喷通吃」的几何——伪造 `hid_device` 图里要嵌这些精确堆地址，参考实现里正是 tracefs `ptr` 提供的。**评级 ◐ P2**：有现成 6.1 骨架与大部分匹配 BTF 偏移，但去 tracefs 寻址仍是实质性研究改写。

### 5. 【P3】CVE-2026-90329：hid-nintendo 失败探测 `hidraw` UAF（窗口在 6.1.99 成立，公开链 tracefs 依赖是主要障碍）

- **仓库**：`https://github.com/AwesomeHyper/CVE-2026-90329`（作者 Aoki-Shinshi，woshigenm 2026-12-16 增补 g142 档、report-slot spray 与 `CVE90329_SLIDE_ONLY`）。
- **官方区间**：修复提交 "HID: synchronize input before cleaning up a failed probe"，6.1 分支 `6.1.188` 修复（`v < 6.1.188` affected）→ **6.1.99 在受影响区间内**。
- **6.1.99 源码窗口逐行证明（在树）**：
  1. `nintendo_hid_probe`（`hid-nintendo.c:2209-2315`）：`:2254 hid_hw_start(hdev, HID_CONNECT_HIDRAW)` → `hidraw_connect`（`hidraw.c:546-600`）分配 `kzalloc(sizeof(struct hidraw))`，BTF `sizeof(hidraw)=80` → **`kmalloc-96`**，设 `hid->hidraw = dev`（`+0x1d18`）与 `claimed |= HID_CLAIMED_HIDRAW`。`:2266 hid_device_io_start(hdev)`（`hid.h:990-997`）设 `io_started = true` 并 `up(&driver_input_lock)`。
  2. `:2268 joycon_init` 对充电握把（`jc_type_is_chrggrip` `:489-490` 匹配 `USB_DEVICE_ID_NINTENDO_CHRGGRIP`；UHID 用 `057e:200e`）USB 握手 1×`HZ` 无响应后 `:2085-2088` 返回 `-ETIMEDOUT` → `goto err_close`（`:2306-2309`）调 `hid_hw_close` → `hid_hw_stop`。**从未调用 `hid_device_io_stop`**。
  3. `hid_hw_stop`（`hid-core.c:2312-2316`）第一句就是 `hid_disconnect(hdev)` → `hid_disconnect`（`:2263-2273`）：`if (hdev->claimed & HID_CLAIMED_HIDRAW) hidraw_disconnect(hdev); hdev->claimed = 0;`。
  4. `hidraw_disconnect`（`hidraw.c:603-612`）→ `drop_ref(hidraw, 1)`（`hidraw.c:324-347`）：`open==0` 时执行 `hidraw->exist=0; device_destroy(...); kfree(hidraw);`（`:340`）——**从不清 `hid->hidraw`（悬垂指针残留）**。
  5. 同时：`uhid_hid_stop`（`uhid.c:152-158`）只做 `hid->claimed=0; uhid_queue_event(uhid, UHID_STOP);`——**不清 `uhid->running`**（在 `uhid.c:535` 置 true，只在 `:582` `uhid_dev_destroy` 或 `:87` add 失败路径清 false）→ `uhid_dev_input2`（`uhid.c:605-613`）的 `if (!READ_ONCE(uhid->running))` 在整个 teardown 期间都放行；`hdev->driver` 仍是 `nintendo_hid_driver`（直到 `hid_device_probe:2633` 才置 NULL），`report_enum` 也还没被 `hid_close_report` 清（`:2632`），`driver_input_lock` 因 `io_started==true` 一直可被 `down_trylock` 获取（`:2637` 跳过 `up`）→ `hid_input_report` 前两道检查都能过。
  6. `nintendo_hid_driver.raw_event = nintendo_hid_event`（`hid-nintendo.c:2369`）→ `joycon_ctlr_handle_event`（`:2151-2195`）在握手阶段 `msg_type` 不匹配返回 `0`（非负）→ `hid_input_report:2075-2078` 不 `goto unlock`，继续到 `:2081 hid_report_raw_event` → `claimed` 尚有 `HID_CLAIMED_HIDRAW`（在 `hid_disconnect:2272` 清零前）则进 `hidraw_report_event`（`hidraw.c:517-543`）。
  7. `hidraw_report_event` 在 `:524` 拿 `dev->list_lock`、`:539 spin_unlock_irqrestore` 重开中断、**`:541 wake_up_interruptible(&dev->wait)`** —— 在 `:539` 与 `:541` 之间被同 CPU 高优先级 storm 线程抢占的 writer，恢复时只解引用 `dev->wait`（`dev` = 已释放并被重占的 `H`）。**6.1.99 源码成立**。
- **本机重占与回调链核验（含与 6.18 参考的差异修正）**：
  - `H`（`kmalloc-96`）用抽象 `AF_UNIX bind` 的 `unix_address` 重占：BTF `struct unix_address { refcount_t refcnt; int len; sockaddr_un name[0]; }` **头恰好 8 字节**（`name` 偏移 `+0x8`），`8+88=96` → 用户 `sun_path` 原样覆盖 **`H+0x08 .. H+0x5f`**，完整覆盖 `wait.lock`（`+0x10`）、`wait.head.next/prev`（`+0x18/+0x20`）、`list_lock`（`+0x38`）、`list`（`+0x40/+0x48`）。`H+0..7` 不可控但 `wait`/`list` 都从 `+0x10` 起，不受影响。
  - `blk_mq_dispatch_wake`（本机 kallsyms `0xffffffc0081d7bd8`，`block/blk-mq.c:1789-1808`）：签名与 `wait_queue_entry_t.func` kCFI 类型一致。6.1 行为：`hctx = container_of(wait, struct blk_mq_hw_ctx, dispatch_wait); spin_lock(&hctx->dispatch_wait_lock); if (!list_empty(&wait->entry)) { list_del_init(&wait->entry); sbq = &hctx->tags->bitmap_tags; atomic_dec(&sbq->ws_active); } spin_unlock(...); blk_mq_run_hw_queue(hctx, true); return 1;`
  - 用本机 BTF 重算的伪造 `hctx` 参数（与 6.18 硬编码不同）：`hctx` 大小 **`0x280`**（640）→ 页 `P` 内 3 个伪造块间距改为 **`0x280`**（如 `P+0x000`、`P+0x280`、`P+0x500`，末尾 `0x780`）；`dispatch_wait` 偏移 **`0x140`**（`flags +0`、`func +0x10` 填 `blk_mq_dispatch_wake + slide`、`entry +0x18`）；`entry.next/prev` 指向页 `P` 内刮擦双字（如 `P+0xE00`/`P+0xE10`）让 `list_del_init` 自写自清；`dispatch_wait_lock` 在 `hctx+0x138` 置 0；`tags` 在 **`hctx+0x170`**；`blk_mq_tags.bitmap_tags` `+0x10`、`sbitmap_queue.ws_active` `+0x30` → **`tags+0x40` 与参考一致**（`tags = target - 0x40`；E1 打 `selinux_state=0xffffffc00a6d89d0`；E2/E3 打 `cred+0x38`/`cred+0x3c`——**本机 `cap_effective` 在 `cred+0x38` 而非参考 6.18 的 `cred+0x40`**）。`blk_mq_run_hw_queue` 无操作条件：`queue`（`hctx+0xe8`）→ 伪造 `request_queue`（`P+0x800`）：`elevator +0x8 = NULL`、`queue_flags +0x68 = 0`（`QUEUE_FLAG_HAS_SRCU` 为 0 → 走 `rcu_read_lock/unlock` 不碰 `q->srcu`）、`queue_lock +0x78 = 0`、`tag_set +0x3f8` → 伪造 `tag_set`（`flags +0x58 = 0`）；`hctx->dispatch`（`hctx+0x8`）自指、`ctx_map.map_nr`（`hctx+0x108`）置 0 → `blk_mq_hctx_has_pending` 返回 false → `need_run=false` 干净返回。
- **公开链对本机 shell 的致命依赖**：`src/main.rs:316-369` 开场 `trace::prepare()` 失败直接 `return 1`（`trace.rs:61-89` 通过 `rss_stat` trigger 写 `enable_event:pagemap:mm_lru_insertion`、`filemap_add_to_page_cache`、`kmem` 等）→ `trace::find_slide()` → `trace::harvest_memstart_pfn()` → `trace::wait_for_filemap_pfn()`（页 `P` 的 PFN/物理地址）→ `trace::wait_for_hidraw()`（捕获 **`H`（`hidraw` 内核地址）**）→ `trace::leak_self_cred()`。**`H` 的精确内核地址在伪造链里不可省**：`wq_head->head`（在 `H+0x18`）的 `next` 要指向 `P` 中 `E1.entry`，最后一个节点的 `entry.next` 要指回 **`H+0x18`** 才能终止循环，否则下一轮把 `H` 当 `wait_queue_entry` 调垃圾 `func` → kCFI `brk` → panic。`H`（kmalloc-96）与文件页 `P` 的精确地址在本机没有现成非 tracefs 泄漏器可替代（pagemap PFN 为 0，98499 只泄 `uhid/wacom` 周边锚点）。另外 `target.rs` 的 `ev_id_*` tracepoint ID、`aio_poll_wake` 的 work 偏移（UMH 路线）也按 6.12/6.18 写死，需按 6.1 重算。
- **判定**：◐ **漏洞与 UAF 窗口在 6.1.99 源码成立，但公开 harness 无法在 clean-boot shell 运行，非 tracefs 化属于「重造页/堆精确地址来源」的大改，不是换 profile**。若推进：① 先由 99491/143466 打开 Permissive/root 窗口后在窗口内启用 tracefs 运行，可验证 6.1.99 `hidraw` UAF 窗口与上述伪造 `hctx` 参数是否真机可命中（作为代码正确性实验而非提权起点）；② 投入寻找非 tracefs 的「指定对象 `H` + 可控页 `P`」双泄漏原语后重写 `main.rs`/`craft.rs` 寻址层（优先级低于 143466 与 99490）。

### 6. 【P4】CVE-2026-80770：上游缺陷在树，但公开 `joycon_ctlr` devres UAF 窗口是 6.18 专有顺序

- **仓库**：`https://github.com/AwesomeHyper/CVE-2026-80770`（clean-room Rust，仅 `6.18.21 g5489049`，常量硬编码 `src/target.rs`）。
- **官方区间与根因**：官方描述 "HID: nintendo: stop device IO before hid_hw_stop on probe failure"，`6.1.187` 修复（`v < 6.1.187` affected）→ 本机 6.1.99 在区间内，`hid-nintendo.c:2266` 调 `hid_device_io_start` 后 `:2306-2314` 错误路径确实没有 `hid_device_io_stop`。**这一层缺陷在树。**
- **但公开 harness 的 `joycon_ctlr` UAF 窗口在本机 6.1 不存在**：
  - 参考 `DESIGN.zh.md` §1：6.18.21 `__hid_device_probe()` 错误块顺序是 `devres_release_group(...)`（先 `kfree(joycon_ctlr)`）→ `hid_close_report(hdev)`（128 个大 field 描述符拉长 ~20 ms）→ `hdev->driver = NULL`。它的 20 ms 窗口完全靠「`ctlr` 已释放、但 `hdev->driver` 还没清、`report_id_hash` 还没清」，再用 `kmem:kfree` trace 记录捕获 `kfree(ctlr-128)` 时刻并喷 UDP 3600B skb 重占 `kmalloc-4k`，最后 `UHID_INPUT2` 洪泛让 `nintendo_hid_event` 在重占 `ctlr` 上走到 `wake_up(&ctlr->wait)`。
  - **本机 6.1.99 实际顺序**（`hid-core.c:2631-2640` + `drivers/base/dd.c`）：`hid_device_probe` 内 `if (ret) { hid_close_report(hdev); hdev->driver = NULL; }`（先清 `report_enum`，紧接着置 `driver=NULL`）→ `return ret`；而 `joycon_ctlr`（`devm_kzalloc` devres 对象）的释放发生在 `hid_device_probe` **返回之后**：`dd.c:639-655`（`call_driver_probe` 返回非 0 → `probe_failed`）→ `device_unbind_cleanup`（`dd.c:528-535`）：`devres_release_all(dev)`（`:530`，此时才 `kfree` `ctlr`）→ `dev->driver = NULL`（`:534`）。
  - 结果：`ctlr` 真正被 `kfree` 时，`hid_device->driver` 早已 NULL、`report_enum` 已清空、`claimed` 已清 0；`UHID_INPUT2` 进 `hid_input_report` 在 `hid-core.c:2051 if (!hid->driver) { ret = -ENODEV; goto unlock; }` 直接返回，永远碰不到已释放 `ctlr`。在 `ctlr` 释放之前的 `hid_close_report` 期间 `ctlr` 还活着，不构成 UAF。（本机 BTF `sizeof(joycon_ctlr)=2736=0xab0`，`devres` 头 `0x40` → 实际分配 `0x40+2736=2800` 字节，同 `kmalloc-4k`；`wait +0x908`、`msg_type +0x874`、`usb_ack_match +0x921`——即使几何同档，时间窗口在 6.1 不存在。）
- **另一个独立死穴**：参考 `DESIGN.zh.md` §3 要求 watcher 读 `/sys/kernel/tracing/per_cpu/cpu2/trace_pipe_raw` 捕获 `kmem:kfree` 定 `kfree(ctlr-128)` 时刻并写 `tracing_on=0`、同 CPU 发 UDP 重占——本机 shell 连 `trace_pipe_raw` 都打不开。
- **判定与定位**：上游 CVE 缺陷在 6.1.99（◐），但 **AwesomeHyper 80770 公开链的原语窗口在 6.1 不成立 + tracefs 硬依赖 → 不可移植为本机独立链（✖）**。价值只剩：① 与 90329 **共用同一个 `nintendo_hid_probe` 失败入口**（`057e:200e` + 不回应 USB 握手 → `joycon_init` 超时 `err_close`）；② 补 `hid_device_io_stop` 会同时关掉 90329 与 80770 的并发输入窗口。

### 7. 其余五项（99163、99489、64366、80775、80521）

- **CVE-2026-99163（◐ 缺陷在树 `6.1.43 ≤ v < 6.1.191`，shell tracefs 环境封死；只读字符串原语）**：仓 `AwesomeHyper/CVE-2026-99163`。官方 6.1 semver `6.1.43 ≤ v < 6.1.191`（`Fixes: 00cf3d672a9d` 主线 6.3 引入，后回合到 6.1.43）；修复补丁 `deb336ae7c7b` 在 `check_synth_field` 新增 `if (!!(hist_field->flags & HIST_FIELD_FL_STACKTRACE) != field->is_stack) return -EINVAL;`。本机 `kernel/trace/trace_events_hist.c:3822-3852` 与补丁 pre-image **逐字一致**（只判断 `strstr(hist_field->type, "long[") && field->is_stack` 放行，否则落到 `strcmp` + size/is_signed 回退）；合成 stacktrace 字段 `size=sizeof(u64)`、`is_signed=true`，其标量值在 `get_field_size()`/`trace_stack()` 被当 stacktrace 指针解引用，读 NUL 结尾字节串进 trace ring。可达性：必须写 `synthetic_events`、写 trigger 并读 trace ring → 本机全 EACCES（同 99233）。`kread_nosu.sh` 的 "no-su" 只是「不用 root su」，前提仍是设备允许 shell 访问 tracefs。只读、遇不可映射页会 fault/panic（`PANIC_ON_OOPS=1`），不是任意二进制读；只建议在 Permissive 窗口内当辅助读策略/路径/模块名字符串。
- **CVE-2026-99489（◐ 缺陷在 6.1.99 源码在树、偏移已核出，但公开只读 oracle 也硬依赖 tracefs 定位重占对象）**：仓 `AwesomeHyper/CVE-2026-99489`。官方 `< 6.1.193`。`wacom_sys.c:869-905`（`wacom_add_shared_data`）新建 `data` 时 `:887 data->dev = hdev`（只写一次）并挂 `wacom_udev_list`（`:888`；本机 `wacom_udev_list=0xffffffc00a519640`、`wacom_udev_list_lock=0xffffffc00a519610`）；`wacom_remove_shared_data`（`wacom_sys.c:849-867`）只清 `shared->touch`/`shared->pen`、`kref_put`、`wacom_wac->shared=NULL`——**从不清 `data->dev`，也不把 `data` 从链表摘除（除非 kref 归零）**。解引用：`wacom_get_hdev_data`（`:814-835`）遍历 `wacom_udev_list` 用 `data->dev` 做 `hid_compare_device_paths` 或 `wacom_are_sibling(hdev, data->dev)` → `wacom_are_sibling`（`:748-812`）经 `hid_get_drvdata(sibling)`（读 `sibling->dev.driver_data`）读 `features->device_type` 的 DIRECT/PEN/TOUCH 位决定匹配 → 1~数位布尔侧信道。**本机 BTF 偏移**：`hid_device.dev` `+0x18e0`、`device.driver_data` `+0x98` → 有效偏移 **`0x1978`**（非 `hid_device.driver_data` 的 `0x1e20`，也非参考 6.12 的 `0x1968`）；伪造 `wacom` 的 `device_type` 在 `wacom+0x2e0`（`wacom_wac +0x10`、`features +0x298`、`device_type +0x38`），`type` 在 `wacom+0x2c0`（需 `HID_GENERIC=0`）；`wacom_hdev_data` size 80（`kref +0x10`、`dev +0x18`、`shared +0x20`）；`wacom_shared` size 48（`pen +0x18`、`touch +0x20`）。公开 harness `src/main.rs:63-66`、`:439-441` 在 `trace::enable_kmem()` 失败时直接 `return`；更根本的是用 `trace::read_allocs()` 找 `F_pad`/`F_reclaimed` 的**真实内核地址**来编伪造 `wacom`/`device`/`phys` 字符串图（`fake::build_sibling_fake(f_pad, ...)`）——没有 tracefs `ptr` 就不知道重占对象内核地址，伪造指针图无法构造；且纯只读、逐位侧信道慢。本机已有 98499 与 98937，99489 优先级很低。
- **CVE-2026-64366（✖ 代码层面不适用）**：仓 `AwesomeHyper/CVE-2026-64366`。官方修复 `6b3014ec0e9a`，引入 `5e013ad20689`（6.15）；官方 `< 6.15` 明确 `unaffected`。本机 `wacom_sys.c:51-66` 虽有同名 `wacom_wac_queue_insert`，但：① `wacom_sys.c:1288` `kfifo_alloc(pen_fifo, WACOM_PKGLEN_MAX=361)`，`lib/kfifo.c:31` `roundup_pow_of_two(361)` → **fifo 容量 512 字节**；② `wacom_raw_event`（`wacom_sys.c:153`，`:161`）在进 `wacom_wac_pen_serial_enforce` 之前 `if (size > WACOM_PKGLEN_MAX) return 1;` → 恒有 `size ≤ 361 < 512`；③ `while (kfifo_avail < size)` 等价 `kfifo_len > 512 - size ≥ 151 > 0` → **循环体内 fifo 永不为空，`kfifo_skip` 不会在空 fifo 上执行**，且 `size < kfifo_size` 保证 `kfifo_in` 不溢出。`5e013ad2` 正是删掉 `size > WACOM_PKGLEN_MAX` 限制并把 fifo 改成 `min(PAGE_SIZE, 10*pktlen)`（小 pktlen 时 fifo 仅 256B 而 report 可达 4000+B），才造成空 fifo `kfifo_skip` 读残留长度搞坏 `out`/`kfifo_unused` → 越界写最多 3842B。本机无此前提，**彻底排除**（公开链的 tracefs 合成事件任意读也被本机封死，双重不适用）。
- **CVE-2026-80775（✖ 不适用）**：仓 `AwesomeHyper/CVE-2026-80775`。官方受影响代码是 futex 私有 hash（`phash`）机制引入后的初始引用计数竞态（6.17+，本 CVE 在 cveawg 6.1 分支无 affected 区间）。本机 `kernel/futex/core.c:121` `return &futex_queues[hash & (futex_hashsize - 1)];` 使用全局静态 `futex_queues`；无 `futex_hash_allocate`（kallsyms 与源码均无），`mm_types.h` 无 `futex.phash`。**排除。**
- **CVE-2026-80521（✖ 不适用）**：仓 `AwesomeHyper/CVE-2026-80521`（仅 `6.12.58 g142`）。官方 cveawg 对 6.1 的 semver 区间是 **`6.1.141 ≤ v < 6.1.189`**（`6.1.189` fixed）；本机 **`6.1.99 < 6.1.141`**。源码 `net/unix/garbage.c` 仍是旧同步 GC（`:189 static bool gc_in_progress;`、`:192-203 wait_for_unix_gc`、`:206 unix_gc` 持 `unix_gc_lock` 同步执行；无 `unix_schedule_gc`/`unix_add_edges`/`scc_entry`）。**排除。**

### 8. 公开仓库与本地资料清单（九项深核）

| 公开仓库 | 本地落盘（`_assess_20261226/new_cves/` 下） | 实际利用资料 |
|---|---|---|
| `AwesomeHyper/CVE-2026-143466` | `repos/AwesomeHyper__CVE-2026-143466/` | `cred_chain_final.c`、`cve143466.c`、`tools/{addrform,stale_close,perf_slide,perf_regs,perf_regs_ops}_probe.c`、`docs/*`（**首选蓝本 `cred_chain_final.c`**） |
| `AwesomeHyper/CVE-2026-99490` | `repos/AwesomeHyper__CVE-2026-99490/` | `docs/adaptation-6.1.157-g01d7.md`、`profiles/99490-g01d7b7f7ad74.profile`、`src/{main,trace,profile,fake}.rs` |
| `AwesomeHyper/CVE-2026-90329` | `repos/AwesomeHyper__CVE-2026-90329/` | `src/{main,trace,craft,target,kread}.rs`、`README.zh-CN.md`、`docs/CVE-2026-90329-ORPHAN-HIDRAW.md` |
| `AwesomeHyper/CVE-2026-80770` | `repos/AwesomeHyper__CVE-2026-80770/` | `docs/DESIGN.zh.md`、`README.zh-CN.md` |
| `AwesomeHyper/CVE-2026-99489` | `repos/AwesomeHyper__CVE-2026-99489/` | `src/{main,fake,trace}.rs` |
| `AwesomeHyper/CVE-2026-99163` | `repos/AwesomeHyper__CVE-2026-99163/` | `tools/{kread.sh,kread_nosu.sh}`、`docs/analysis.md` |
| `AwesomeHyper/CVE-2026-64366` | `repos/AwesomeHyper__CVE-2026-64366/` | 官方引入/修复补丁比对 |
| `AwesomeHyper/CVE-2026-80775` | `repos/AwesomeHyper__CVE-2026-80775/` | README/目录核对 |
| `AwesomeHyper/CVE-2026-80521` | `repos/AwesomeHyper__CVE-2026-80521/` | README 核对 |
| 上游补丁 `git.kernel.org` | `new_cves/patches/{6b3014ec,5e013ad2,f26c1129,deb336ae}.patch` | 64366 引入边界；143466 修复仅移除 `IPV6_ADDRFORM`；99163 `check_synth_field` 本机为修前形态 |
| `V4bel/UAR` | 仅文档引用 | 143466 1/8 原始 Use-After-Rebirth 报告 |

本地辅助脚本（`_assess_20261226/tools/`，可复跑）：`btf_exact.py`（直读 `Image` 原始 BTF，展平匿名 union，输出精确结构偏移并查 kallsyms）；`residues_check.py`（按 `TCPv6` 槽距 2520 算 `kmalloc-2k` 余数覆盖证明，可改 `S` 重算）。

### 9. 综合排序与目标施行建议（一句话决策版）

1. **唯一建议立即立项移植的新提权链：CVE-2026-143466（P0）**。它是 9 个里**唯一**满足「官方 6.1 受影响 + 6.1.99 根因逐行吻合 + 纯 socket 无特权入口 + 主原型 `cred_chain_final.c` 完全不碰 tracefs + `sock_ofree` 反汇编与 kCFI hash 在本机指令级确认 + 13 个槽重占余数全部落在可控字节区」的候选；给的是**自身 `cred` 原地减法 + `selinux_state.enforcing` 减法**，与已跑通的 99491 是**完全独立的第二条 clean-boot shell root 通道**。
   - 连 USB 后第一步只做安全验证包（一次 adb 会话）：① `addrform_probe`（保留先子后父顺序）看 `ADDRFORM_PROBE_OK`；② `perf_slide_probe` 验证 98937 bypass 是否泄出内核 IP 并算出唯一 slide；③ `perf_regs_probe`（`PERF_SAMPLE_REGS_INTR`）验证 `x18 - 0xffffffc00a09d140 == slide` 且 `x19` 为稳定内核栈地址（**关键生死判据**）。
   - 三项全过后用本机 g5859 常量改写 `cred_chain_final.c`，先 `selinux_state.enforcing` 单发可逆减法验证，再走 16 步自身 `cred` 减法拿完整 root；收尾用本地 `ek-loader` + 本机匹配 LKO。
2. **备选梯队（仅当 `PERF_SAMPLE_REGS_INTR` 拿不到内核寄存器时考虑）**：99490（P2，有 6.1.157 HONOR 引擎、BTF 大部一致但 `wacom.hdev=0x3d0` 需改、寻址层重写）；90329（P3，窗口源码成立、`tags+0x40` 与 `selinux_state` 字节布局可用、本机伪造 `hctx` 偏移已给出，但 `H`/`P` 精确地址无 tracefs 来源，clean-shell 化最难）。
3. **明确不作为起步链投入**：80770（公开 `joycon_ctlr` 窗口在 6.1 释放顺序下不存在 + tracefs kworker watcher）、99489（只读且靠 tracefs 找重占对象指针）、99163（tracefs 全封的只读字符串 oracle，与 99233 同判，仅 Permissive 窗口可选工具）；64366、80775、80521 代码层面不适用，永久排除。

---

## 2026-12-27 实测回填（后续方向九项 + 候选批次全部出决定性结果）

> 2026-12-26 深夜 ~ 12-27 凌晨真机上机（无人值守，网络 adb），把上面九项深核 + 六 CVE 候选批次逐条测到结论。完整过程、证据与产物清单见 [docs/14](14-progress.md) 文末「2026-12-26 深夜 ~ 12-27 凌晨 真机实测」节，矩阵见 [docs/10](10-tested-vuln-matrix.md) 各行的「2026-12-27 实测更新」。本节的静态判据保留原样（用于对照），最终状态以本节为准：

| CVE | 12-26 静态判定 | 12-27 真机最终状态 | 关键实测条件 |
|---|---|---|---|
| **143466** | ✅ P0 可推进 | ✅ **已利用成功**：uid=2000 → `uid=0`、full CapEff、`ALL_OK` + `PARKED`；`ROOT_CMD` 写 proof | 本机 g5859 移植版 `cred_chain_g5859`（K=480 S=4060）；**必须 `VMTRIG=1`**（首跑无 VMTRIG 在喷插座阶段 panic 重启）；跑在 99491 已打开的 Permissive 窗口（`ALREADY_PERMISSIVE`；perf `REGS_INTR` 需 `exclude_kernel=0`，Enforcing 下被 SELinux 拒） |
| **99490** | ◐ P2 备选（tracefs 封死） | ✅ **已利用成功**：四阶段全过（canary → `P3_SELINUX` → `P3_ZERO` → `P3_CRED`），`ROOT_UID=0`、CapInh/Prm/Eff full、`FINALIZER_DONE` | 本机 BTF 适配（`wacom.hdev` 等）后按 6.1 引擎跑；寻址靠 tracefs，需 Permissive 窗口；`sig_enforce=N` 仅本 boot（重启恢复 Y） |
| **90329** | ◐ P3 备选（tracefs 依赖深） | ✅ **已利用成功**：boot #4 第 3 次尝试 `CRED-RACE-HIT`，`uid=0`、CapPrm/CapEff full、`ENFORCE=0`、无 kernel Oops | 6.1.99 适配版（profile 6199、cred-only）以 uid=2000、**起始 enforce=1、CapEff=0** 跑通：`blk_mq_dispatch_wake` 伪造的三个 hctx 等待队列原子减 `cred->cap_effective` lo/hi 与 `selinux_state.enforcing` → 自包含 SELinux 窗口；需 root 辅助经 `run_as_shell` 把子进程 `RLIMIT_NOFILE` 32768→131072（否则 bind spray 在 ~20762 被 fd 上限截断，`H` 无法重占）+ tracefs trigger 已开启 |
| **97935** | ◐ tracefs 封死 | ✅ **已利用成功**：uid=2000 → `uid=0`、CapEff `0x1ffffffffff`、Permissive、`FINALIZER_DONE`；引擎 `PARKED pid=14440` | 自生成 g5859 profile；6.1.99 `SPLIT_RSS_COUNTING` 下改用「helper 线程 fault 66 页 + 主线程 `MADV_DONTNEED`」writer 使每条命令恰好一条 `rss_stat(member=1, common_pid=writer)`；需 Permissive 窗口写 tracefs hist |
| **99235** | ◐ tracefs 封死 | ✅ **已利用成功**：uid=2000 → `h2a` 翻 permissive、`h2b` 改 cred 为 `uid=0 euid=0`，exec sh 写 proof（`SLIDE=0x19ca600000`） | 需 Permissive 窗口；三发 hist（h2a/h2b/h2c）；`SIGCLEAR=skipped_no_symbol` |
| **99163** | ◐ 环境封死（只读） | ✅ **可用（只读 kread，实测）**：`linux_banner` 运行时指针读回整串 `Linux version 6.1.99-android14-11-g5859fbdbad8c ...` | Permissive/root 下写 synthetic events + 读 trace ring；非 root 原语 |
| **98937** | ✅ 仅信息泄漏 | ✅ **可用（只读，实测）**：shell 采样拿到 6000 条内核 IP 样本（`K ffffffdf...`），2 MiB 粒度 KASLR slide | 作为 143466 的 slide 来源；无写原语 |
| **99489** | ◐ 环境封死（只读 oracle） | ❌ **非 root 线（归档）** | 只读 4 字节侧信道、无写/提权；公开 harness 强依赖 tracefs 定位且常量面向非 6.1.99 档；本机已有 98499/98937 泄漏，无增量价值 |
| **80770** | ◐ 上游在树 / ✖ 公开链不成立 | ❌ **静态否定（归档）** | 6.1.99 失败路径先 `hid_close_report` 再清 `driver`、`devres_release_all` 在其后，公开链的 `joycon_ctlr` UAF 窗口不存在；root 取样复核不变 |
| 64366 / 80775 / 80521 | ✖ 不适用 | ❌ **结论不变** | root 取样复核不变 |
| 43284 / 145930 / 53361 | ✖ 不可用/不适用 | ❌ **结论不变** | root 取样复核不变 |

**对 §9「综合排序」的回填**：143466 的「三只读验证 → 移植」流程已走完并拿到 root（P0 判定被证实）；99490 与 90329 两条备选也已各自独立跑通，成为本机第 3、4 条新 root 通道；80770/99489/99163 的定位不变（前两者归档，99163 仅只读工具）。
