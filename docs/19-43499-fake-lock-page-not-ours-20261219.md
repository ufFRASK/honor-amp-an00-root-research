# 19 - 43499 最后一环解开：假 lock 页根本不是我们的 payload（kp11 内存取证）

日期：2026-12-19
设备：AMP-AN00 / AY8CUT4C25004074 / 6.1.99
前置：[docs/18](18-43499-consumer-chain-death-20261219.md) 把死点收敛到 `rt_mutex_adjust_prio_chain`
里 `lock->waiters.rb_leftmost` 的解引用。本篇用 kprobe 的 **fetchargs 直接读内存**，
把"假 lock 页里到底是什么"测了出来。

## 方法

在 `rt_mutex_adjust_prio_chain+0xf8`（`bl raw_spin_trylock` 之后的那条指令）挂一条带 10 个
fetchargs 的探针，一次把 `x24`（= fake_lock）指向的 0x50 字节窗口拍下来：

```
p:stv rt_mutex_adjust_prio_chain+0xf8 res=%x0 wl=+0(%x24):u32 \
    q0=+0(%x24):x64 q1=+8(%x24):x64 q2=+0x10(%x24):x64 q3=+0x18(%x24):x64 \
    q4=+0x20(%x24):x64 q5=+0x28(%x24):x64 q6=+0x30(%x24):x64 q7=+0x38(%x24):x64 \
    q8=+0x40(%x24):x64 q9=+0x48(%x24):x64
p:stl rt_mutex_adjust_prio_chain+0x130 lb=%x27 lock=%x24
p:st6 rt_mutex_adjust_prio_chain+0x144 pc=%x8 waiter=%x25
```

fetchargs 是安全读，不会因为地址无意义而 panic；探针点本身在 trylock 之后，所以
`q0` 一定已经被 trylock 写成 1（`res=0x1` 表示抢锁成功）。

## 结果（kp11，同一轮内两次进链）

第一次进链（pid 16825，uptime 880.689108）：

```
stv: res=0x1 wl=1
  q0=0x1                 q1=0xffffffc062a79ca8  q2=0xffffffc062a79ca8
  q3=0xffffff889420b841  q4=0xffffff889420b840  q5=0x1
  q6=0xffffff892d76d400  q7=0x79b5072000        q8=0x99e  q9=0x0
```

第二次进链（pid 16829，uptime 880.760327，同一 task 地址 0xffffff889420b840）：

```
stv: res=0x1 wl=1
  q0=0x1  q1=0x0  q2=0x605  q3=0x42a  q4=0x22
  q5=0x0  q6=0x0  q7=0x624f2ec000  q8=0x624f338cf0  q9=0x624f33e000
stl: lb=0x605 lock=0xffffff89357c84d0
```

（`st6` 计数为 0，`stl` 只有 1 次；`adjtip` 31 次。stl 之后整机复位。）

## 解读

### 第二次（致命）——这页是别人家的用户页

`q2=0x605` 就是 `lock->waiters.rb_leftmost`，链拿它做
`ldr x8,[x27,#0x38]` → 访问 `0x63d`，**内核态访问用户地址（PAN）+ 关中断** → panic → 看门狗复位。
`q7/q8/q9` 是三个用户态指针（`0x624f2ec000`、`0x624f338cf0`、`0x624f33e000`，同一片 320KB 区域），
说明这个物理页当时是**某个进程的用户页**（很可能就是被回收后重新分配的匿名页/page cache），
不是我们 spray 的 skb frag 页。

### 第一次（安全返回）——这页正好是一个活的 futex pi_state

`q1=q2=0xffffffc062a79ca8`（栈地址）、`q3=0xffffff889420b841`（`task|1`）、`q4=0xffffff889420b840`（`task`）
完全符合 `struct futex_pi_state` 内嵌 `struct rt_mutex_base` 的现场：

- `pi_mutex.wait_lock`（q0）被我们的 trylock 抢占成功；
- `pi_mutex.waiters.rb_root.rb_node` = `rb_leftmost` = 0xffffffc062a79ca8（栈上的真 waiter）；
- `pi_mutex.owner` = `task | 1`；
- 紧邻的 `pi_state->owner` = `task`。

于是链走的是：

```
+0x114 ldr x8,[lock+0x18]  → task|1
+0x11c and x8, #~1         → task
+0x120 cmp x8, top_task    → 相等
+0x124 b.eq                → return -EDEADLK
```

**安全返回、不写、不崩**——这就是历史上"consumer 安全返回但从不写"的完整解释。

### 结论

1. **skb payload 从来没有落在 `base + SKB_DATA_DELTA`（base 为 KernelSnitch 泄漏的 32KB 对齐地址，
   `SKB_DATA_DELTA = -0xe80`）这个地址上。** 两次进链读到的 lock 页内容都不是 payload
   （payload 里 `fake_lock+0x00..0x20` 全是 0）。
2. 现有流程对这个"落点"**没有任何校验**：`prepare_good_kernel_page()` 只在 KernelSnitch 失败时重试，
   spray 之后直接进触发阶段。命中与否全靠运气，于是同一份 payload 表现为
   "安全返回 / 静默不写 / grep 到 pi_state / 整机 wedge"四种形态。
3. 因此 docs/17 里"真 payload 0 崩、毒化 1/4 落点"也需要重新理解：那次毒化崩溃更像是
   **碰巧命中了一个真实内核对象**，不是"payload 落点被证明"。

## 修法（两条，按工程代价排序）

### A. 把假 lock 搬到 waiter 的内核栈上（推荐，去掉对 reclaim 的依赖）

pselect 盖章已经把 0x58 字节的假 waiter 写到 waiter 线程内核栈的确定位置，而且这段内容
完全由我们控制。`fake_lock` 完全可以指向同一栈帧里一段"读出为 0"的区域，例如

```
fake_lock = waiter_addr + 0x40   /* wake_state/prio(0)、deadline(0)、ww_ctx(0) 三个 0 字 */
```

这样：

- `wait_lock` 读到 0 → trylock 成功（不再依赖任何内核页）；
- `waiters.rb_root`/`rb_leftmost` 读到 0 → 链直接走到 `+0x140` 的 `RB_EMPTY_NODE` 检查；
- `owner` 读到 0 → 不触发 `-EDEADLK`；
- `rb_erase` 真正执行，写的是 `waiter->tree_entry` 里的 `SLIDE_LOGGERS_0_1` /
  `SLIDE_RANDOM_BOOT_ID_DATA` —— 这才是目标写原语；
- 之后 `rt_mutex_enqueue` 只会写到栈上 `+0x48..0x58` 附近，属于未使用的栈空间。

唯一要复核的是 `+0x18`（`owner`）落在 `waiter+0x58` 之后，需要确认该处栈内容为 0；
可以在 pselect 里多盖一个字，或把 `fake_lock` 改成 `waiter+0x38` 之类的组合再算。
另外要确认链返回后 waiter 线程的栈帧没有被这些写操作破坏。

### B. 保留内核页方案，但先验证 reclaim 命中

在触发前做一次"安全写入 + 可回读"的自检：

1. 用 `fake_fops`/`configfs_write_once` 之类的写通道（如果已可用）向 `fake_lock` 写哨兵，
   再用 recv/ashmem 回读；
2. 或者用我们已验证可用的 kprobe fetchargs（研究阶段）直接 dump `fake_lock` 窗口，
   确认 `q1..q4 == 0` 再触发；
3. 未命中就重喷（重新 `prepare_kernel_page`），绝不进链——因为进链 = 50% 概率复位。

## 状态

- 43499：**几何与盖章全对、链能稳定进入、写原语位置已知**；唯一失败原因是假 lock 页未被 payload 命中。
  方案 A 不需要内核页 reclaim，是最短路径。
- kp11 两次进链分别演示了"撞上真 pi_state → 安全返回"和"撞上用户页 → 复位"，
  与 docs/17/18 的所有历史形态完全自洽。
