# 更正 2026-12-19（v2）：43499 的真实失败谱系

> 本文取代 [docs/16](16-root-unlock-reopened-routes-20261219.md) 关于 43499 消费阶段的结论，也修正本文 v1 中一条错误判断。
>
> **v1 错在哪里**：v1 写「09:21 真 payload × 4 轮也硬复位」。实际上那次**没有重启**——是连接到了错误网段（用户确认）。真实情况是第 1 轮完整跑完、第 2 轮在准备喷射页阶段进程被杀。

---

## 1. 完整时间线（同一构建 `p2.so`，sha256 db0b75b2…c8db）

| 时间 | 配置 | 结果 | 是否真复位 |
|---|---|---|---|
| 07:07–07:10 | 真 payload，3 轮，`panic_on_oops=0` | 3 轮全部 `consumer-boost-ok nice=1` → `sched_ret=0` → boot_id 不变 | 否 |
| 07:14–07:19 | 毒化 payload（`SLIDE_POISON_LOCK`），3 轮 | 同上，3 轮全部安全返回 | 否 |
| 09:08 | 毒化 payload + 两个 kprobe | 设备复位（新 boot、端口变化） | **是** |
| 09:15 | 毒化 payload，**仅此一项，无 kprobe** | 第 1 轮死在 `consumer-boost-first` 之后 | **是** |
| 09:21 | 真 payload × 4 轮，`panic_on_oops=0` | 第 1 轮**完整跑完**（无写）；第 2 轮 KernelSnitch 重试 5 次后进程消失 | **否**（误判） |

## 2. 三种结局，清清楚楚分开

### 结局 A：消费端安全返回、不写（真 payload 的主流结局）

```
slide stage trigger-ok … EDEADLK rollback left dangling pi_blocked_on
slide stage waiter-requeued ret=-1 errno=110
slide stage owner-chain-lock-returned ret=0 (unblocked by waiter UNLOCK_PI)
slide stage enter-pselect tid=8497 nfds=320 timeout=5s
slide stage consumer-boost-first … pselect_ret=185
slide stage consumer-boost-ok … nice=1
slide stage leak-done … sched_ret=0 sched_errno=0
slide bad leaked pointer=d448dce13748e4ac
```

真 payload 累计 **7 轮**全是这个结局，**一次都没崩**。

### 结局 B：第一次读假 waiter 就杀死整机（只出现在毒化 payload）

```
09:16:01.388 562/565 [*] slide stage consumer-boost-first pid=562 target_tid=563 pselect_ret=182
（此后无任何日志，设备复位）
```

毒化 payload **4 轮中出现 1 轮**。

### 结局 C：准备阶段被系统杀掉（与内核无关）

`slide attempt 2/20 prepare kernel page` → `KernelSnitch mm_struct leak failed` ×5 → 进程消失，日志断在半行。`/proc/8495` 后续被其它进程复用，说明进程已死；设备全程健康（adb 可连、uptime 连续）。

准备阶段会喷射大量 pipe 页（进程 VmSize 十几 GB 量级），连续多轮容易触发 lmkd。**这是用户态被杀，不是内核崩**。

## 3. 可以下结论的部分

1. **毒化值确实会被内核读到**。`0xffff70000000dead` 是 48 位 VA 空洞，除了被当作 fake waiter 的 `lock` 解引用之外没有任何其它路径能碰到它。它一被读就死机 ⇒ 至少在那一次，**盖章确实落到了消费端**。
2. **落点不是稳定的**。同样的代码、同样的参数，毒化 payload 4 轮里 1 轮落上、３轮落空；真 payload 7 轮里没有一轮表现出“写成功”。
3. **失败模式不是 oops，是持锁硬死**。09:15 那轮运行时 `panic_on_oops` 的取值不确定（重启后为 1），但 09:21 那轮已确认是 0 且未崩；结合“无任何 oops 文本、pstore 无后端”这一事实，可以确定：**即使 oops 通道存在，也抓不到这种故障**，因为崩溃线程是带着 `pi_lock` 死住的。
4. **“真 payload 也会吃死”这个说法撤回**。真 payload 至今 0 次引起复位；毒化才会。两者差别只在 `lock` 字段指向一个非法地址还是一个合法页内地址。

## 4. 方法论教训（这是本次真正的收获）

| 教训 | 具体 |
|---|---|
| 端口不可达 ≠ panic | 有三种可能：真复位、换网段/连错网、本机 adb server 重启。**本次因此误判一次**。以后先核对网段是否与上次同一 `/24`，再判 panic |
| 进程消失 ≠ 内核崩 | `/proc/<pid>` 被复用就可确认进程已死；内核崩会伴随 uptime 归零 |
| `panic_on_oops=0` 不是万灵药 | 只能把 oops 变非致命；对**持锁 spin 死锁**完全无效 |
| `pstore` 本机无后端 | 两次真复位后 `/sys/fs/pstore/` 仍为空 ⇒ panic 现场不可事后取回 |
| 唯一可行的现场通道 | `kprobe` + `cat trace_pipe > 文件`（逐行写盘，死机前的事件留在磁盘上）；但探针会放大竞态窗，必须单独作为一档实验 |

## 5. 下一步（不变，但要严格分档）

1. **先补观测**：真 payload + 单个 kprobe（只挂 `rt_mutex_adjust_prio_chain`，打 `task=%x0 next_lock=%x3`）+ `trace_pipe` 落盘。
   目标：确认 `next_lock` 是否等于喷射页里的 `fake_lock`。这是“落点”的直接证据，也能解释为何真 payload 不崩也不写。
2. **再收敛形状**：把假 waiter 降到“一眼能安全退出”的最小字段集（`wait_lock` 可取、`owner == NULL`、`wait_list` 空），先求出“不死”的下界。
3. **最后才接写**：形状稳定后再看 boot_id 移位写。
4. **工程约束**：每轮之间让进程彻底退出（避免 lmkd 杀），轮次不宜过多；每次实验前先确认 `panic_on_oops`、`kptr_restrict` 已由 root 置好，避免变量叠加。

> 附：本轮所有实验**未修改** 99491 的利用代码；按用户确认，四次“连不上”中只有两次是真复位，均发生在 43499 的毒化消费阶段。
