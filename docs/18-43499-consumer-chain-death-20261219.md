# 18 - 43499 消费端取证：假 waiter 落点正确，假 lock 页内容错位（kp8–kp10）

日期：2026-12-19
设备：AMP-AN00 / AY8CUT4C25004074 / 6.1.99（Image BASE `0xffffffc008000000`）
前置：docs/17 的结论（真 payload 0 崩、毒化 1/4 落点、失败谱系三分类）不变；本篇只回答"消费端到底走到哪一步"。

## 结论摘要

1. **栈上假 waiter 的落点是对的。** 消费端 `sched_setattr(tid, SCHED_BATCH, nice=1)` 确实进入
   `rt_mutex_adjust_pi`，读到 `task->prio=121`、`task->pi_blocked_on=<内核栈地址>`；
   随后以 `orig_lock=0, next_lock=fake_lock, orig_waiter=0, top_task=task` 进入
   `rt_mutex_adjust_prio_chain`。这说明 `waiter->lock` 字段正好读到 stamp 里的 `fake_lock`，
   `waiter->prio(130) != task->prio(121)`，`waiter_equal` 与 `!waiter` 两条早退都没有发生。
2. **链内的 `raw_spin_trylock(&fake_lock->wait_lock)` 返回 1（成功）**，即假 lock 页在
   `fake_lock+0x00` 处读到的 4 字节确实是 0，页是映射的（线性映射，不会缺页）。
3. **但链在 trylock 成功之后、`RB_EMPTY_NODE` 检查（+0x144）之前就死了。**
   同一次运行里 `st5`（+0xf8）17 次、`st6`（+0x144）只有 13 次，最后一对 `st5` 没有配对的 `st6`；
   `rb_erase` 从未以栈地址为 node 触发。约 4 秒后整机被看门狗复位。
4. **死点定位到 `lock->waiters.rb_leftmost` 的读取与解引用**：
   `+0x12c ldr x27,[lock+0x10]` 读到非 0，`+0x134 ldr x8,[x27+0x38]` 解引用垃圾指针；
   此时正持有 `task->pi_lock` + `lock->wait_lock`、关中断，缺页直接 panic → SoC watchdog 复位。
   而 payload 里这两个字段本应是 0。
5. **所以"消费端不写"和"偶发整机 wedge"是同一个根因：假 lock 页的内容不是我们以为的那份 payload。**
   唯一的写原语（`+0x168 bl rb_erase`）根本没有机会执行。

## 直接证据（kp10，pid=400 / tid=401，uptime 557.049）

```
timeout-403 [001] d..1. 557.049383: adjtip: (rt_mutex_adjust_pi+0x0/0x19c)
    task=0xffffff88746212c0 tprio=121 blocked=0xffffffc04e619ca8
timeout-403 [001] d..1. 557.049390: adjchain: (rt_mutex_adjust_prio_chain+0x0/0x8e4)
    task=0xffffff88746212c0 lock=0x0 next=0xffffff8920b384d0 waiter=0x0 top=0xffffff88746212c0
timeout-403 [001] d..3. 557.049396: st5: (rt_mutex_adjust_prio_chain+0xf8/0x8e4)
    res=0x1 lock=0xffffff8920b384d0
```

- `next=0xffffff8920b384d0` 与 exploit 自己打印的 `fake_lock=ffffff8920b384d0` 完全一致；
- `lock=0x0` 是 `rt_mutex_adjust_pi` 传入的 `orig_lock=NULL`；
- `st5` 的 `res=0x1` 是 `raw_spin_trylock` 的返回值（1=拿到锁）；
- 该行之后没有 `st6`（+0x144）、没有 `st7`（+0x168 `bl rb_erase`）、没有 `st8`（+0x184 enqueue），
  `wake_up_state` 也没有来自 `top=0xffffff88746212c0` 的调用。
- 计数：`st5=17`、`st6=13`、`st7=13`、`st8=13`、`adjchain=22`、`adjtip=24875`
  —— 有 4 次链进入都在同一处消失，不是偶发。

kp9（前一轮，同一触发点）独立复现了同样的前半段：

```
timeout-15904 [001] d..1. 1736.980201: adjpi: task=0xffffff8a35ffcb00 tprio=121 blocked=0xffffffc061599ca8
timeout-15904 [001] d..1. 1736.980203: adjchain: task=0xffffff8a35ffcb00 lock=0x0 next=0xffffff8a3fe104d0 waiter=0x0 top=...
```

并在全量 trace 里确认：`node=0xffffffc061599ca8` 的 `rb_erase` 只出现过一次，且是更早
（1736.907700）futex 正常回滚的 `remove_waiter`（root=真实 pi_mutex+8），
**消费端那条链没有产生任何一次以栈地址为 node 的 rb_erase**。

## 真机反汇编对照（rt_mutex_adjust_prio_chain @ `0xffffffc00907fed8`）

用真机 Image（`work/vmlinux/Image`，capstone，BASE `0xffffffc008000000`）核对，关键偏移：

```
+0x074  ldr  x25,[x19,#0x950]   ; waiter = task->pi_blocked_on
+0x08c  ldr  x8,[x25,#0x38]     ; waiter->lock
+0x090  cmp  x27,x8 ; b.ne out  ; next_lock != waiter->lock 早退（未发生）
+0x0dc  ldr  w8,[x19,#0x84]     ; task->prio
+0x0e0  ldr  w9,[x25,#0x44]     ; waiter->prio
+0x0e4  cmp  w9,w8 ; b.eq +0x380; waiter_equal 早退（未发生，130 vs 121）
+0x0f4  bl   raw_spin_trylock(&lock->wait_lock)   ; 返回 1
+0x10c  cmp  x24,x21 ; b.eq     ; lock == orig_lock? (orig_lock=NULL)
+0x114  ldr  x8,[x24,#0x18]     ; lock->owner
+0x120  cmp  x8,top_task        ; owner==top_task → -EDEADLK
+0x12c  ldr  x27,[x24,#0x10]    ; lock->waiters.rb_leftmost  ← 读到非 0（payload 应为 0）
+0x134  ldr  x8,[x27,#0x38]     ; top_waiter->lock  ← 垃圾指针在此解引用 → panic
+0x140  ldr  x8,[x25]           ; waiter->tree_entry.__rb_parent_color
+0x144  cmp  x8,x25             ; RB_EMPTY_NODE（st6，从未到达）
+0x168  bl   rb_erase           ; ← 唯一写原语（st7，从未到达）
+0x184  str  w8,[x25,#0x44]     ; waiter_update_prio
+0x1b4  bl   rb_insert          ; rt_mutex_enqueue
```

这条路径与 6.1.99 源码 `rt_mutex_adjust_prio_chain()` 的 `RT_MUTEX_MIN_CHAINWALK` 分支一一对应：
`orig_waiter==NULL` → 跳过 pi_waiters 检查（`w28=1` requeue 保持），
`rb_leftmost==0` 本应直接跳到 +0x140，我们的运行却停在 +0x134。

## 解释力：为什么"有时安全返回、有时 wedge"

- 假 lock 页的 `wait_lock` 落在 0 上 → trylock 成功 → 继续；
  随后 `rb_leftmost` 落在非 0 垃圾上 → 解引用 → panic（wedge，看门狗复位）。
- 若 `wait_lock` 落在非 0（同样错位但落在别的字节），trylock 失败 → `goto retry` 无限重试，
  消费线程永不返回 → 表现为 `leak-timeout waited_ms=8000 stamped=1`（kp7 attempt2 的形态）。
- 若整页内容恰好让 `rb_leftmost==0` 且 `owner==0`，链会走到 +0x144 并安全返回，
  但那时 `RB_EMPTY_NODE(waiter)` 取决于栈上 w0 是否被 stamp —— 这正是历史上"安全返回但从不写"的形态。

> 注：kp8 曾出现"adjpi 完全没记录"的一轮。相对地，kp9/kp10 两轮都记录到了 adjpi→adjchain→st5。
> 差别在 kp8 的 ring buffer 溢出（entries 985480/1259941，22% 被覆盖）与探针事件在 CPU1 上的去留，
> 以及 `sched_setattr` 与 stamp 的时序竞争；因此现在把"消费端未进 adjust_pi"视为观测假象，
> 真实行为是**进链、死在链内第二步**。

## 待办（按代价从低到高）

1. **核对 skb payload 的页内偏移**：BTF 确认 `struct rt_mutex` size=0x20（`rtmutex@0x0`，即
   wait_lock@0x00、waiters.rb_root@0x08、rb_leftmost@0x10、owner@0x18）。
   需要在触发前用一条已确认可用的回读通道（或把 lock 区写成 4 个互不相同的哨兵后回读）
   验证 `fake_lock+0x00/0x08/0x10/0x18`，而不是只凭 `wait_lock==0` 判定"页是我们的"。
2. 若确认偏移错位：修正 `SKB_DATA_DELTA` / `LOCK_OFF`，或改为在 payload 里同时把
   0x00..0x28 全部清零（对 4/8 字节锁实现都安全）。
3. 若页被复用：spray 后加一次自检，要求 4 个哨兵全部回读一致才允许触发；
   不一致就重喷，宁可不触发也不要进链。
4. 通过后再看 `rb_erase` 是否落地（st7/st6 都出现即证明写原语执行），
   以及 `boot_id` 回读是否拿到 `nfulnl_logger`。

## 复现脚本

- `uar_port/kp8_setup.sh` / `kp8_run.sh`：三探针 + ring buffer + 周期快照（覆盖率校验用）。
- `uar_port/kp9_setup.sh` / `kp9_run.sh`：四探针 + `trace_pipe` 流式落盘 + 读端看门狗。
- `uar_port/kp10_setup.sh` / `kp10_run.sh`：在 `rt_mutex_adjust_prio_chain` 内
  `+0xf8/+0x144/+0x168/+0x184` 四点打点 + `wake_up_state`。
- `uar_port/dis_adjchain*.py`：用真机 Image 复核上述偏移。

## 状态

- 43499：**能稳定进入 rt_mutex_adjust_prio_chain，死在 trylock 成功之后的假 lock 字段解引用**；
  写原语（rb_erase）尚未执行过一次。仍不是可利用状态，也不是"已判死"——根因已收敛到
  假 lock 页内容/偏移这一处，属于可修的参数问题。
- 99491 临时 root 仍是当前唯一 root 通道；每次实验前需重新 fire。
