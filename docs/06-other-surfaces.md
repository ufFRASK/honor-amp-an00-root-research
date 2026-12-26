# 其它排查面

均为本仓库对应的设备（`6.1.99-android14-11-g5859fbdbad8c`，SM8650，Enforcing，无 root）上的静态审计结论。

| 面 | 结论 | 死因 |
|---|---|---|
| **eventpoll**（CVE-2025-38349 一族） | 代码形态仍是"修前"：`ep_clear_and_put` 顺序为 `mutex_lock → ldaddl(引用递减) → mutex_unlock → 慢路径 kfree`，即 **unlock 之后才 dec** | 可利用窗口为 ns 级精确竞争，无可控放大手段；`EPOLL_CTL_DEL` 路径无法拉长窗口 |
| **kgsl**（`msm_kgsl.ko`） | 全接口审计：`kmalloc-192` 对象与相关 ioctl 无"用户可控 → 内核写"的可用链；GPU 侧对象生命周期由驱动自身锁保护 | 应用侧无法在 untrusted 域触发目标路径（权限/SELinux 面），无稳定 reclaim |
| **f2fs 私有扩展** | 四个方向（`FS_IOC_*` 私有 ioctl、压缩、GC、checkpoint）逐一审计，无越界写/可控 UAF | 私有扩展的输入校验完整；需挂载权限与特定镜像 |
| **perf ring mmap 竞态** | 仍用 `atomic_t` 语义（`atomic_dec_and_mutex_lock`），不是 `refcount_t`；竞态存在 | 竞态窗口不可控，且 `perf_event_paranoid`/权限面在高版本 Android 上收紧 |
| **厂商私有：`logger.ko`** | hwlog 写路径"有缺陷但不可控"：长度/边界检查可绕，但落点与内容不对齐到可控写 | 无地址可控、无对象可控 |
| **厂商私有：`hw_memcheck.ko`** | `0xAF01–0xAF0B` 家族仍在；缺 pid 权限校验 | 缺校验 ≠ 内存破坏；无 UAF/越界写 |
| **厂商私有：`tango32.ko`** | `0x4008/0xc018/0x8004/0x4010/0x400c` 命令族未变 | 输入校验完整，未见类型混淆 |
| **OTA 6.1.128（待升级包）** | 与 6.1.99 在已知面**无利用性差异**：eventpoll/98260/perf 指令级一致；厂商三模块仍在、分发表未变；kgsl 模块存在且体积微变 | 升级不会让已知面变可利用；SPL 前移只减少未知面 |

## 备注

- 上述面的完整报告保存在本地（未公开），本仓库只保留结论与方法，避免直接可用的利用步骤。
- 若后续要重开任一方向，优先次序：eventpoll（需要窗口放大）→ kgsl（需要可触发上下文）→ perf（需要降 paranoid）。

## 2026-12-26 补充（候选 CVE 批次与后续方向静态评估）

> 来源：[docs/08](08-candidate-surfaces-20261115.md) 的 2026-12-26 三节与 [docs/10](10-tested-vuln-matrix.md) §2b。以下为纯静态（未上机）复核结论，用于修正本页 2026-11 时的旧判断。

| 面 | 2026-12-26 状态 | 依据 |
|---|---|---|
| **perf**（`perf_event_open` / paranoid） | 旧判断「需要降 paranoid」已过时：`perf_event_paranoid=-1`，`perf_event_open`/`mmap` 实测 OK；**CVE-2026-98937**（`exclude_kernel=1` + `exclude_callchain_kernel=0` 校验缺失）缺陷在树 → ✅ **可用（仅 KASLR slide，2 MiB 粒度，只读）**，是 2026-12-26 批次唯一 shell 可达项；perf ring mmap 竞态（89791/23248）仍为 B（`atomic_t` 语义无 UAF） | `kernel/events/core.c:12298-12302` 修复不在树；MagicRoot `kaslr-98937` 需补 `targets.conf` g5859 行 |
| **tracing hist / synthetic**（97935 / 99235 / 99163） | 缺陷均在树且已编入（`CONFIG_HIST_TRIGGERS=y`、`CONFIG_FTRACE=y`），但入口全部需要写 tracefs（`events/.../trigger`、`synthetic_events`）并读 trace ring；本机 shell 在 `debugfs_tracing_debug` 标签上被 SELinux Enforcing 全拒（[docs/01](01-baseline.md)）→ ◐ **环境封死**，与 99233 同判；ExtractKit 9.770 可离线标定/forge g5859 档，仅留作 Permissive 窗口研究 | `trace_events_hist.c:6264-6277`（97935）、`:3033/:5991`（99235）、`:3822-3852`（99163） |
| **Wacom / hid-nintendo 新仓**（99490 / 90329 / 80770 / 99489） | 99490（`shared->pen` UAF）与 90329（失败探测 `hidraw` UAF）窗口在 6.1.99 源码成立，但公开 Rust 引擎的 `src/trace.rs` 是 tracefs `kmem` 分配跟踪器（写 `rss_stat/trigger`、读 `trace_pipe_raw` 拿堆地址/slide/cred），本机全 EACCES；80770 的公开 `joycon_ctlr` 窗口在 6.1 释放顺序下不存在（`hid_device_probe` 先 `hid_close_report` 再清 `driver`，`devres_release_all` 在其后）；99489 为只读 oracle 且靠 tracefs 定位重占对象 | [docs/08 2026-12-26 后续方向九项深核](08-candidate-surfaces-20261115.md) |
| **xfrm ESP / kTLS / AF_UNIX GC / futex hash / Wacom kfifo**（43284 / 145930 / 53361 / 80521 / 80775 / 64366） | 43284 DirtyFrag：6.1 `__ip_append_data` 无 `MSG_SPLICE_PAGES` 分支（触发端不存在）；145930 DirtyWrap：`CONFIG_TLS is not set`；53361/80521：旧同步 GC 且 6.1.99 低于官方区间下限；80775：6.17+ 私有 futex hash 不在树；64366：官方 `< 6.15` unaffected，本机 kfifo 容量 512 B 且 `size ≤ 361` → 空 fifo `kfifo_skip` 不可达 → 全部 **✖ 不可用/不适用** | [docs/08 2026-12-26 候选 CVE 批次](08-candidate-surfaces-20261115.md) |
| **P0 新链候选：CVE-2026-143466** | 纯 socket `IPV6_ADDRFORM` stale `pinet6` → 跨缓存重占 → `pt_regs` 伪造 `sk_buff` → `sock_ofree` 任意 32 位减；6.1.99 源码逐行吻合，**不需要 `/dev/uhid`、不需要 tracefs**（perf 98937 + `PERF_SAMPLE_REGS_INTR`），与 99491 是完全独立的第二条 clean-boot shell root 通道；尚未上机，先跑只读验证包 | [docs/08 2026-12-26 143466](08-candidate-surfaces-20261115.md) |

- 旧判断「perf 需要降 paranoid」与「tracefs 只读」的表述以本节为准：perf 已可用（paranoid=-1），tracefs 读也 EACCES（`trace_pipe`/`trace_pipe_raw`）。
