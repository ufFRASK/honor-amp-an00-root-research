# 更正 2026-12-19：43499 的失败模式是「持锁硬死」，不是 oops；盖章是**概率性落点**

> 本文撤回并更正 [docs/16](16-root-unlock-reopened-routes-20261219.md) 中关于 43499 的两条结论。
> 原文写的是「poison 实验 3/3 轮无 oops ⇒ 盖章从未落到 waiter 上」。这个结论**错了**，原因见 §3。

---

## 1. 三次触发的时间线（同一构建 `p2.so`，sha256 db0b75b2…c8db）

| 时间 | 配置 | 结果 |
|---|---|---|
| 07:07–07:19 | 真 payload / 毒化 payload，各 3 轮，`panic_on_oops=0` | 6 轮**全部**正常返回（`consumer-boost-ok nice=1`、`leak-done sched_ret=0`、boot_id 不变） |
| 09:08 | 毒化 payload + kprobe（`rt_mutex_adjust_pi` / `rt_mutex_adjust_prio_chain`） | 设备硬复位 |
| 09:15 | **毒化 payload，仅此一项，无 kprobe** | 第 1 轮硬复位（`panic_on_oops` 因重启回到 1） |
| 09:21 | 真 payload × 4 轮，`panic_on_oops` 已置 0 | 第 1~4 轮内硬复位 |

## 2. 决定性的一行日志

09:15 那轮毒化运行的 flog 最后一行是：

```
09:16:01.388 562/565 [*] slide stage consumer-boost-first pid=562 target_tid=563 pselect_ret=182
```

正常运行紧跟着会打印 `consumer-boost-ok … nice=1`，然后 `leak-done … sched_ret=0`。
这一轮**没有**：设备死在 `sched_setattr` 进内核之后、`rt_mutex_adjust_prio_chain` 之内，也就是**第一次读 fake waiter 的那一步**。

时间上还排除了别的可能：`fake_lock=ffff70000000dead` 在这条链里只被消费一次，而我们给它准备的那个地址是 48 位 VA 空洞，任何解引用都必然失败。

## 3. 三条更正

### 3.1 更正一：不是 oops，是持锁硬死 ⇒ `panic_on_oops` 这条通道对本故障**无效**

原 docs/16 说「root 补上了 oops 通道（`panic_on_oops=0` + dmesg）」。这句话本身没错，但对 43499 **没用**，原因：

- 09:21 那批真 payload 运行时 `panic_on_oops` **确实是 0**（脚本首行可以验证），设备照样硬复位；
- 说明根本不存在「oops → panic」的路径，而是**崩溃线程在持有 `pi_lock`（甚至 `task_rq_lock`）的情况下死住**，其它 CPU 跟着自旋，最终由硬件看门狗复位；
- 这一类故障不会产出 oops 文本，所以历史上「本机拿不到 oops」不是观测手段不够，而是**故障种类根本不对应 oops**。

⇒ 这条也顺带解释了 docs/05 里「六次崩溃位置一致、但无法定位到具体字段」：每一次的证据都在复位瞬间丢掉了。

### 3.2 更正二：盖章是**概率性落点**，不是「从不落点」

同一份二进制、同一组参数：

- 6 轮（07:xx）全部落空 → 消费端读到的是超时后被 `remove_waiter()` 清干净的真锁，`sched_setattr` 正常返回、无写入；
- 4 轮（09:15 / 09:21）全部落上 → 消费端读到伪造 waiter，立刻死锁/故障。

「6 轮全落空」和「5 轮全落上」并存，唯一自洽的解释是**落点取决于时序竞态**（`pi_blocked_on` 是否还指着那份栈内存、栈帧是否仍未被复用），而不是几何常量错。

所以 docs/16 §2.5 的结论「消费端从来没有读到我们盖在栈上的那份 waiter」**撤回**。
正确的表述是：**消费端有时能读到，但一读到就死** —— 也就是说 exploit 已经越过了「触发 + 盖章」两道门，卡在「消费端的假对象形状」。

### 3.3 更正三：真 payload 一样会死，不只是毒化

09:21 跑的是**未毒化**的 `p2.so`（`SLIDE_POISON_LOCK` 未设置，`fake_lock=ffffff88d56084d0` 在自喷射页内），同样硬复位。

⇒ 说明「假 waiter 指向自喷射页」这一套形状本身就会让 `rt_mutex_adjust_prio_chain` 走进死循环（不是坏地址缺页，而是链表/owner 关系自洽性被破坏后原地自旋）。
这才是真正要修的东西：**四轮以前一直没修到，是因为从没跑到「落点」这一分支**。

## 4. 观测手段的硬约束（本次学到的）

| 手段 | 结论 |
|---|---|
| `pstore` / ramoops | 本机**没有后端**：`/sys/fs/pstore/` 为空（两次真实 panic 之后依然为空）⇒ panic 现场无法事后取回 |
| `dmesg` | 复位即丢；`panic_on_oops=0` 对 spin 死锁无效 |
| `kprobe` + `trace_pipe` 落盘 | **唯一可行的路子**：`cat trace_pipe > /data/local/tmp/x.log` 是逐行写盘，死机前的事件会留在磁盘上；但探针本身会放大竞态窗，必须单独作为一档实验、不与其它变量叠加 |
| 端口断线判据 | 本机网络环境稳定，端口在一次 boot 内不变 ⇒ **端口连不上 = 已 panic**，应立即停止后续尝试，避免在「设备其实已经死了」的状态下继续排队命令 |

## 5. 下一步（设备恢复后按序执行，一次只动一个变量）

1. **先补观测**：真 payload + 单个 kprobe（只挂 `rt_mutex_adjust_prio_chain`，打印 `task=%x0 next_lock=%x3`）+ `trace_pipe` 落盘。目标只有一个：确认 `next_lock` 是否等于自喷射页里的 `fake_lock`。这一步本身就是「落点」的直接证据。
2. **再改形状**：若确认落点，把假 waiter 的最小必要字段收敛成「`lock->wait_lock` 可取、`lock->owner == NULL`、`lock->wait_list` 为空」这种一眼就能判定安全退出的形状，先求出「不死」的下界，再逐步加字段。
3. **最后才是写**：形状稳定后再接 boot_id 移位写，用 boot_id 变化作为成功判据。

> 附：本轮所有实验都**没有**触碰 99491 的利用代码，三次复位里只有一次是 99491 本身（用户手动重跑）；其余都是 43499 的消费阶段。
