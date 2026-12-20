# 23 - 98260 能不能无 root 提权：机制可行，本机已由 Hyperbreak 实测到 uid=0（2026-12-20）

设备：AMP-AN00 / AY8CUT4C25004074 / 6.1.99-android14-11-g5859fbdbad8c（USB adb，2026-12-20 实测）。
前置：[docs/02](02-98260-64560.md)（98260 触发层与六类载体零命中）、[docs/16](16-root-unlock-reopened-routes-20261219.md)
（root 下 tracefs 可用）、[docs/22](22-43499-no-root-adb-shell-20261220.md)（43499 的 root 硬前提）。
配套：[docs/24](24-hyperbreak-apk-analysis-20261220.md)（Hyperbreak.apk 逆向与 2026-12-15 实测残留）。

## 1. 结论

- **机制上可以**：98260 的触发与回收全部由普通进程可用的系统调用完成，不像 43499 需要
  `CAP_SYS_NICE`（`SCHED_FIFO(99)`）和 `pagemap` PFN。
- **本机已经被实证到 root**：2026-12-15 21:14 Hyperbreak.apk（shell uid 2000）用 98260 链
  `exploit-android-key-ptr` 拿到 `[cred] answer uid=0 euid=0 gid=0 egid=0 r=2000`，随后 rootd
  socket 正常服务（有 19 MB 的 `kallsyms-manager.txt` 落盘为证）。也就是说“98260 方向无 root 提权”
  **不是纸面推演**，本机跑到过 uid=0。
- **但还没走完**：Hyperbreak 的链在 root 之后卡在 `[ksu] zero sig_enforce attempt 1`（清
  `sig_enforce` 以加载 KernelSU 模块）这步，随后系统非正常中止（日志截断成 NUL，详见 docs/24）。
  所以目前是「无 root 到 root 已实证；root 之后到 KernelSU 未完成」。

## 2. 与 43499 的前置对照

| 项 | 43499（已验证闭环） | 98260 |
|---|---|---|
| 触发所需特权 | `SCHED_FIFO(99)` + 同 class `FIFO→RR`，需 `CAP_SYS_NICE` | `timer_create(CLOCK_THREAD_CPUTIME_ID)`/`timer_settime`、non-leader `execve`、`clone(CLONE_VM)+SIGKILL`、`wait4`，shell 域可用 |
| 已知内核页地址 | 需 `pagemap` PFN 换线性别名（无 `CAP_SYS_ADMIN` 时 PFN=0） | 走 cross-cache 回收（`reclaim_stream`/`reclaim_pipe`），不读 pagemap |
| 无 root 观测 | 无（kprobe 自身会踩伪 waiter） | `/proc/slabinfo` 可读；`tracefs` shell 只读（`readtracefs` 组），不能写 `enable` |
| 公开同机理武器化 | 无 | CVE-2026-64560 有完整 PoC（Pixel 10 Pro / 6.6.118，>50%），同一 UAF 对象 |
| 本机结果 | root→root：任意写 + boot_id 泄漏 KASLR（docs/21） | **shell→uid=0 已实证**（Hyperbreak, 2026-12-15）；KSU 加载步崩 |

## 3. USB adb shell 实测（2026-12-20，uid 2000）

- `id`：`uid=2000(shell)`；`CapEff=0`、`CapBnd=0x8000c0`（只有 SETGID/SETUID/SYS_NICE，无 SETFCAP/SETPCAP）；
  `ulimit -r=0`。
- `/proc/slabinfo` **shell 可读**（64560 PoC 的 `wait_timer_slab_drain()` 可在无 root 下用）：
  ```
  posix_timers_cache   248  248  264   31   2   （264B，31 obj / order-1 两页）
  cred_jar            1702 1911  192   21   1   （192B，21 obj / order-0 一页）
  ```
  与 docs/02 实测一致。
- `tracefs`：`/sys/kernel/tracing/events/kmem/kmalloc/enable` 为 `-rw-r----- 1 root readtracefs`
  （0640）。shell 在 `readtracefs` 组里能读、**不能写**（写 `echo 1` → Permission denied）。
  当前该文件=1 是之前 root 会话留下的，shell 打不开也关不掉。→ 无 root 做不了 kmem 分配跟踪。
- `su` 现场：`/data/local/tmp/su` 是一个 68 字节的壳脚本（99491 临时 root 的客户端），当时 root daemon
  没拉起；设备处于 Magisk + LSPosed 状态。

## 4. 之前的“环境死”卡在哪、为什么被推翻

docs/02 的结论是：触发层确定性成立；slab→buddy 能打通，但六类通用载体（IPv6 SRH 四档、anon mmap、
AF_UNIX 16K skb）跨 cache **零命中**；同 cache 重占控制不了 rb_node 三指针；唯一剩余线索是
`cred_jar` 页复用，而它要确认落点需要 `tracefs`/kmem 事件，shell 全 EACCES → 当时判“环境死”。

现在两件事改变了判断：

1. **Hyperbreak 的 98260 链在本机直接走通了 cred 路线**（docs/24）：它不是靠六类通用载体，而是
   `reclaim_stream`（大页流式回收）+ `reclaim_pipe` + `reclaim_and_plant`，把 `k_itimer` 被释放后的
   slab 页还给 buddy、整页被重新分配后直接覆写 cred，用 12 次 attempt 内命中
   （日志：`[stream] hit pfn=...` → `[cred] installed at ...` → `[cred] answer uid=0 ...`）。
   即“没有公开 PoC 之外的可行路线”这一条不成立。
2. **root 只是开发期观测手段，不是最终利用的前置**：root 下 tracefs/kprobe 可用（docs/16），
   可以把 UAF 窗口、回收落点看清楚；但成品（像 64560 PoC、像 Hyperbreak 的 exploit 二进制）
   本身就是普通 shell 进程跑起来的提权链。

## 5. 遗留

- 无 root 的观测上限：`/proc/slabinfo` 可读、`tracefs` 只读；要做尝试内观测需要先把设备
  拉到 root（99491 临时 root 或 Magisk）。
- 后续要做「无 root 提权」只看 98260 这一段即可：Hyperbreak 已证明 cred 覆写这条路在本机成立；
  剩下的是它 root 之后的 `sig_enforce` 清零 / KernelSU 加载为何崩（docs/24 §5），以及能否换成
  43499 的 `boot_id → pipe physrw → cred` 下游或 64560 的 cross-cache 回收链。
