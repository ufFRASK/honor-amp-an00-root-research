# 进度汇报（截至 2026-12-26）

> 本页集中记录各条线的完整进度与当前状态，README 顶部只保留一句摘要。
> 每条的判据与实验细节见对应 docs 页。**2026-12-26 整理**：原 docs/16（2026-12-19 拿到临时 root 后逐条复测）已并入文末；
> 原 docs/11、12 并入 [docs/09](09-99491-temp-root-magisk.md)；原 docs/17–22 并入 [docs/03](03-43499-carrier.md)；
> 原 docs/23–26 并入 [docs/02](02-98260-64560.md)。
> **2026-12-26 静态评估**：六 CVE 候选批次（43284 / 53361 / 97935 / 98937 / 99235 / 145930）与后续方向九项（AwesomeHyper 新仓）已完成纯静态深核，结论并入 [docs/08](08-candidate-surfaces-20261115.md) 与 [docs/10](10-tested-vuln-matrix.md) §2b；本机 **98937 确认 shell 可达（仅 KASLR slide）**，**143466 记为 P0 新链候选（未上机）**，详见文末「2026-12-26 静态评估与后续方向」节。

## 1. 一句话现状

**99491 仍是本机唯一的「临时 root + Caffeine 修改版 Magisk」通道（su 弹窗、Zygisk-Next、LSPosed 可用）；43499 已在 2026-12-20 跑通终局（任意写 + boot_id 泄漏 KASLR，需已有 root）；98260 已能以 adb shell 无 root 直接拿到 `uid=0(root)`，并由 MagicRoot.apk v1.0.5 在 2026-12-20 走通「98260 → g264-cga 复刻模块 → KernelSU LKM live + su」；AVB/FEC 改机路线判死。**

## 2. 各线状态

| 线路 | 状态 | 关键结论 | 文档 |
|---|---|---|---|
| CVE-2026-99491（HID wacom 兄弟设备 `touch_input` UAF） | ✅ 已利用 | 本机取得临时 root（半持久，重启失效）；real_cred 伪造 + su daemon，SELinux permissive | [docs/09](09-99491-temp-root-magisk.md) |
| Caffeine 修改版 Magisk（30.7 / 30700） | ✅ 可用 | `nsenter -t 1 -m` 进 init 挂载命名空间启动；sepolicy 先于 magiskd；`zygisk=0` 交给 Zygisk-Next；su 走管理器弹窗 | [docs/09 §2026-12-06](09-99491-temp-root-magisk.md) |
| Zygisk-Next 1.5.3（880） | ✅ 可用 | 事后重启 zygote 后注入成功（`hook status: 3`、`preloaded 1/1`） | [docs/09 §2026-12-06](09-99491-temp-root-magisk.md) |
| LSPosed 2.2.x | ⚠️ 有条件可用 | 事后重启 zygote 时若配置里有启用模块，所有应用进程会在注入阶段卡死（10 s `start timeout`）→ 黑屏 2~3 分钟；规避：重启前暂存模块配置，开机后 `4-enable-modules.sh` 恢复 | [docs/09 §2026-12-13](09-99491-temp-root-magisk.md) |
| Vector v2.2（JingMatrix） | ❌ 同样不可用 | 与 LSPosed 同源，黑屏重现 | [docs/09 §2026-12-13](09-99491-temp-root-magisk.md) |
| CVE-2026-98260（POSIX CPU timer UAF） | ✅ 无 root 已利用 | 2026-12-20：adb shell 直接跑 `run6157_full.sh` 拿到 `uid=0(root)`（rootd su）；MagicRoot.apk 用 98260 + `g264-cga` 复刻模块把 KernelSU 起起来（`kernelsu` LKM live、`/system_ext/bin/su`、ksud 3.3.1）；per-boot | [docs/02](02-98260-64560.md) |
| CVE-2026-43499（futex PI 栈上假 waiter） | ✅ 已跑通（需 root 前置） | 2026-12-20 终局：伪 waiter 盖章 → 已知页假 lock → `rt_mutex_adjust_prio_chain` → `rb_erase` 写 `&random_table[4].data` → `boot_id` 泄漏 `nfulnl_logger` → 解出 `_text`；无 root 纯 adb shell 走不通 | [docs/03](03-43499-carrier.md)、[docs/04](04-excluded-hypotheses.md) |
| KernelSU / LKM late-load | ✅ 已走通（MagicRoot 1.0.5） | 98260 写原语清 `sig_enforce` → `ko_slide_patch` 打本 boot slide → `insmod ksm-g5859.ko`（精简复刻模块，su_compat/kernel_umount NOT_SUPPORTED）→ su overlay；`sig_enforce` 目前 N 未还原 | [docs/02 §2026-12-20（四）](02-98260-64560.md) |
| AVB / FEC 改 system | ❌ 不可行 | 内核 `CONFIG_DM_VERITY_FEC=y` 但运行时**无任何 `*-fec` dm 设备**；vbmeta 为 23 条 chain 的重链式结构；另有厂商私有 `patch_hn-verity` | [docs/13](13-avb-fec-feasibility.md) |
| CVE-2026-98937（perf callchain 权限绕过） | ✅ 可用（仅信息泄漏，未上机） | `exclude_kernel=1` + `exclude_callchain_kernel=0` 缺陷在树（`core.c:12298-12302`）、`perf_event_paranoid=-1`；产出 2 MiB 粒度 KASLR slide；MagicRoot `targets.conf` 需补 g5859 行 | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |
| CVE-2026-143466（`IPV6_ADDRFORM` stale `pinet6`） | ◐ 可推进（P0 新链候选，未上机） | 6.1.99 根因/转换链逐行吻合；纯 socket 入口、不依赖 tracefs；`sock_ofree` kCFI hash `0x50ad483a` 与 13 槽余数已在本机 `Image`/BTF 核实；待 `addrform_probe` + `perf_slide_probe`/`perf_regs_probe` 只读验证包 | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md) |
| 2026-12-26 静态评估批次（六 CVE + 后续方向九项） | 已评估（未上机） | 除 98937 可用、143466 可推进外：97935/99235/99163/99490/90329/99489 缺陷在树但 tracefs 封死或需大改；80770 公开链窗口在 6.1 不成立；43284/145930/53361/64366/80775/80521 不可用或不适用 | [docs/10 §2b](10-tested-vuln-matrix.md) |

## 3. 时间线

| 日期 | 事件 |
|---|---|
| 2026-11-14 ~ 11-20 | 43499 载波与伪造 waiter 实验；六次崩溃、六个假设被否；确认无 oops 通道 |
| 2026-11-15 | 候选面批次（eventpoll / kgsl / f2fs / perf / 厂商私有）逐面判据 |
| 2026-12-05 | 98260 当时收口；99491 打通临时 root；userspace Magisk 阶段汇报 |
| 2026-12-06 | 改用 Caffeine 修改版 Magisk，init 命名空间启动链路成型（docs/09 §2026-12-06） |
| 2026-12-12 ~ 12-13 | LSPosed 黑屏定位：6 组对照实验锁定“事后重启 zygote + 有启用模块”的组合；同步生成 rootkit 与 TUTORIAL（docs/09 §2026-12-13） |
| 2026-12-14 | AVB/FEC 路线只读验证并判死（docs/13） |
| 2026-12-19 | 临时 root 下重开各线：43499 三项前提证实；KernelSU 从“会冻结”改判为“签名强制硬死”；UAR（CVE-2026-143204）判死（docs/15、文末 2026-12-19 节） |
| 2026-12-19 ~ 12-20 | 43499 消费端取证（kp8–kp11）→ 已知内核页假 lock → 终局：任意写 + `boot_id` 泄漏 KASLR 成功（docs/03 后半） |
| 2026-12-20 | 98260 无 root 可行性确认（Hyperbreak 12-15 残留日志）；13:20 adb shell 复现 `uid=0(root)`；下午 MagicRoot.apk v1.0.5 用 98260 + `g264-cga` 起 KernelSU（docs/02 后半） |
| 2026-12-26 | 纯静态评估（未连 USB）：六 CVE 候选批次（98937 确认 shell 可达，43284/53361/145930 判死，97935/99235 被 tracefs 封死）；ExtractKit 9.770 / 上游 / woshigenm / AwesomeHyper 仓库扫描；后续方向九项深核 → **143466 记为 P0 新链候选**（docs/08 2026-12-26 三节、docs/10 §2b） |

## 4. 当前使用流程（每次开机）

```
A. 99491 + Magisk 路线（99491 临时 root，半持久）
1) 提权 99491（oneclick / deploy.sh 菜单 2、4）
2) 1-activate.sh          激活 Magisk
3) 3-apply.sh             重启 zygote（LSPosed 模块配置被暂存为 *.hold）
4) 4-enable-modules.sh    桌面正常后恢复模块，新启动的应用即加载

B. 98260 + KernelSU 路线（MagicRoot.apk v1.0.5，per-boot）
打开 MagicRoot → 一键运行 → 98260 拿 root、清 sig_enforce、insmod g264-cga 模块、起 su overlay
（结束后 /data/local/tmp/magic 自动清理；重启后需重跑）
```

⚠️ 第 4 步之后不要再重启 zygote；再重启需重走 3 → 4。

## 5. 已知限制

- 全部效果随重启消失（临时 root / per-boot late-load），需按上面流程重跑。
- 提权会改写内核对象（伪造 cred / uhid 锚点），长时间挂着 root 有延迟 panic 风险；建议用完即重启。
- LSPosed 的注入卡死未定位到源码级函数：dex2oat 包装器与注入 socket 两者尚无直接栈证据（设备未开 pstore）。
- 98260 的 KernelSU 模块是精简复刻版（su_compat / kernel_umount NOT_SUPPORTED），依赖 sucompat 的功能会缺失；`sig_enforce` 在 MagicRoot 跑完后当前是 N（重启恢复 Y）。
- 本机 `/apex/com.android.art/bin` 位于 quota 卷，与 LSPosed 的 dex2oat 包装器强相关，是当前最可疑的触发点。

## 6. 下一步（可选）

1. 为 LSPosed 注入卡死补一份线程栈证据（需在黑屏期间抓 `lspd` 状态，考虑用 magisk 服务拉起脱离 adbd 的采样进程）。
2. 摸清 HONOR 私有 `patch_hn-verity` 与 `*-verity` dm 设备的关系，作为 AVB 线的前置知识储备（只读）。
3. 98260 + KernelSU 路线：让 `sig_enforce` 在链结束时稳定还原为 Y；评估完整版 KernelSU 模块（或补齐 sucompat/kernel_umount）的可行性。
4. **CVE-2026-143466 只读验证包（P0，待连 USB）**：`addrform_probe`（先子后父安全顺序）→ `/proc/slabinfo` `TCPv6` 步长与 `/proc/vmstat` 基线 → `perf_slide_probe`（98937 bypass）与 `perf_regs_probe`（`PERF_SAMPLE_REGS_INTR`，`x18 - 0xffffffc00a09d140 == slide` 自校验、`x19` 稳定内核栈地址）；三项全过后再做 `selinux_state.enforcing` 单发可逆减法。详见 [docs/08](08-candidate-surfaces-20261115.md) 2026-12-26 九项深核。


---

## 2026-12-19 拿到临时 root 后逐条复测（原 docs/16）

> 场景：本机已通过 CVE-2026-99491 取得**临时 root**（`uid=0`，SELinux `Permissive`，仅在本次 boot 有效）。
> 本文回答一个问题：**这些 root 权限能不能把此前「判死」的漏洞线重新打开**？
> 结论：能打开**观测与前提验证**，但两条主线的判死理由**没有被推翻，反而被换成更硬的证据**；另有一条线（KernelSU LKM）由「会冻结」改判为**签名强制导致的硬死**。

---

### 0. 结论速览

| 路线 | 旧判（2026-11 ~ 12） | 本次（有 root 后）复测结论 | 关键判据 |
|---|---|---|---|
| CVE-2026-99491（临时 root 通道） | 已成立 | **仍成立**，但存活期短：Honor `root_monitor_tee` 检出后 su daemon 数分钟内即消失 | dmesg `rootagent-ca: root_monitor_tee_init: … device is rooted!` |
| CVE-2026-43499（futex PI 栈上假 waiter） | 「无 oops 通道」→ 结案 | **前提全部证实、结论升级**：三项未验证常量全部对；但新增 poison 实验证明**盖章根本没落到 waiter 上** | 见 §2；3/3 轮无 oops |
| KernelSU / LKM late-load | 「7 次冻结」→ 死 | **改判为硬死**：`CONFIG_MODULE_SIG_FORCE=y`，未签名模块一律 `ENOKEY` | `insmod: … Key was rejected by service`；dmesg `Loading of unsigned module is rejected` |
| CVE-2026-98260（POSIX CPU timer UAF） | 卡 tracefs「SELinux 全拒」 | **阻塞解除**：tracefs/kprobe 实测可写可用；但利用本体（载体）仍未完成 | `kprobe_events` 写入成功并实际产出事件 |
| UAR（CVE-2026-143204） | 判死（640 次无 `rmem=0`） | 不受 root 影响，维持判死 | docs/15 |

---

### 1. root 新带来的三样东西（此前都没有）

| 能力 | 实测输出 | 对研究的意义 |
|---|---|---|
| 读 `/proc/cmdline`、`/proc/bootconfig` | 全文可读 | 可以**定案**内核命令行参数 |
| 读 `/proc/iomem` 的 `Kernel code` | `a8010000-a9c3ffff : Kernel code` | 可以**定案**内核物理装载地址 |
| 读 `dmesg` + 写 `panic_on_oops` | `echo 0 > /proc/sys/kernel/panic_on_oops` 成功；dmesg 8000+ 行 | **补上了 43499 缺失的 oops 通道**（oops 不再触发 panic 重启） |

另外 `kptr_restrict` 可置 0（读 `/proc/kallsyms` 拿到当次 KASLR），`/sys/kernel/tracing` 可写。

---

### 2. CVE-2026-43499：三项「未验证前提」全部被证实——但结论更糟

`_assess_43499_root/DIAGNOSIS.md` 曾把失败归因为三条**没有验证过的运行时属性**。本次全部拿到硬证据：

#### 2.1 `randomize_kstack_offset` 在运行期确实是关的（δ=0 成立）

- `/proc/cmdline` 全文（含 bootconfig 合并项）**没有** `randomize_kstack_offset`；
- `/proc/bootconfig` 共 36 行，`grep -i -e randomize_kstack -e kstack` **零命中**；
- 静态配置：`CONFIG_RANDOMIZE_KSTACK_OFFSET=y` 且 `# CONFIG_RANDOMIZE_KSTACK_OFFSET_DEFAULT is not set`。

⇒ 使能路径（cmdline / bootconfig / 编译默认）三条全否 ⇒ 静态键为 false ⇒ **两次系统调用的栈偏移差 δ 恒为 0**。

#### 2.2 `P0_KERNEL_PHYS_LOAD` 常量正确

```
a8010000-a9c3ffff : Kernel code
aa080000-aa72ffff : Kernel data
```
⇒ `_text` 物理装载基址 = `0xa8000000`，与 `target.h` 现值一致（旧值 `0x80000000` 确为错）。同时 `0xa8000000 - 0x80000000 = 0x28000000` 与运行时打印的 `delta=0000000028000000` 吻合，别名算式 `alias = PAGE_OFFSET + delta + img_off` 经手算复核正确。

#### 2.3 栈帧几何用 capstone 在**真机 Image** 上复核，完全正确

`work/vmlinux/Image`（与本机 `uname -r` 同版本 g5859fbdbad8c）反汇编：

```
__arm64_sys_pselect6   sub sp, sp, #0x90
core_sys_select        sub sp, sp, #0x1c0 ; add x0, sp, #0x50 ; mov w2,#0x100 ; bl memset
                       add x20, sp, #0x50  (in)  → out=in+size → ex=+2s → res_in=+3s → res_out=+4s
__arm64_sys_futex      sub sp, sp, #0x80
futex_wait_requeue_pi  sub sp, sp, #0x1b0 ; add x0, sp, #0x98 ; mov w2,#0x58 ; bl memset
```

⇒ `B = S - 0x90 - 0x1c0 + 0x50 = S - 0x200`，`waiter = S - 0x80 - 0x1b0 + 0x98 = S - 0x198`，`shift = 0x68/8 = 13`。
**exploit 里的几何常量、shift、res 位图映射逐项正确。**

#### 2.4 复跑现场（v1 构建，sha256 db0b75b2…c8db）

```
slide stage cmp-requeue-pi … ret=-1 errno=35        ← 每次 100% 命中 CVE 触发点
slide stage trigger-ok … EDEADLK rollback left dangling pi_blocked_on
slide fdset layout … nfds=320 words_per_set=5 shift=13 …
slide stage enter-pselect tid=… nfds=320 timeout=5s
slide stage consumer-boost-first … pselect_ret=194 pselect_errno=0
slide stage consumer-boost-ok … nice=1
slide stage leak-done … sched_ret=0 sched_errno=0
slide bad leaked pointer=104db9e11685454b              ← boot_id 未变 = 写没发生
```

触发层、盖章调用、消费调用**三步都成功返回**，唯一缺的就是「写」。

#### 2.5 新增决定性实验：poison-lock 判定「盖章有没有落点」

给 `slide.c` 增加 `SLIDE_POISON_LOCK=<hex>`：把假 waiter 的 `lock` 字段（waiter+0x38）
换成**不可规范地址** `0xffff70000000dead`（48 位 VA 空洞，必然翻译失败）。

判定逻辑：

- 若盖章**落点正确**，消费端 `rt_mutex_adjust_prio_chain` 的 `[783] raw_spin_trylock(&lock->wait_lock)`
  必然解引用该地址 ⇒ 缺页 oops ⇒ `panic_on_oops=0` 下 dmesg 里能看到该地址（这正是此前缺的 oops 通道）；
- 若盖章**没落点**，chain 读到的是超时后已被 `remove_waiter()` 清空的真锁 ⇒ 不 oops、不写、立即返回。

实测（3 轮，逐轮相同）：

```
slide fdset layout … fake_lock=ffff70000000dead
consumer-boost-first … pselect_ret=182
consumer-boost-ok … nice=1
leak-done … sched_ret=0 sched_errno=0
```

**没有任何 oops，`sched_setattr` 照常返回 0。**

⇒ 结论：**消费端从来没有读到我们盖在栈上的那份 waiter**。
结合 §2.1–2.3（δ=0 成立、物理常量正确、帧几何正确），
「δ 随机 / 常量写错」这两种解释**全部被排除**；故障锁定在
「`task->pi_blocked_on` 所指的那份 waiter 与 pselect 栈帧不是同一块内存」这一环。

#### 2.6 已打通的下一步观测手段（本次未跑完）

root 让 `tracefs` 可用，`kprobe` 实测能挂：

```
echo 'p:adjpi rt_mutex_adjust_prio_chain task=%x0 next_lock=%x3' >> kprobe_events   # 成功
echo 'p:adjpifn rt_mutex_adjust_pi task=%x0' >> kprobe_events                      # 成功
```

只要在消费窗口内抓到 `adjpi` 事件并读出 `next_lock`：
是 `ffff7000…dead` ⇒ 盖章确实被读到（故障在更后面）；是真锁地址 ⇒ 盖章没落点（与 poison 结论一致）。
把这一步跑完即可把 §2.5 的结论从「推断」变成「直接观测」。

---

### 3. KernelSU / LKM late-load：从「会冻结」改判为「签名强制 → 硬死」

此前记录是「7 次冻结」，本次用 root 直接把原因定死：

```
# /sys/module/module/parameters/sig_enforce
Y
# insmod /data/local/tmp/ksu-now.ko allow_shell=1
insmod: failed to load /data/local/tmp/ksu-now.ko: Key was rejected by service   (ENOKEY)
# dmesg
[ 1163.720605] (0)[7946:insmod] Loading of unsigned module is rejected
```

静态配置对应：

```
CONFIG_MODULE_SIG=y
CONFIG_MODULE_SIG_FORCE=y          ← 关键
CONFIG_MODULE_SIG_ALL=y
CONFIG_MODULE_SIG_HASH="sha512"
CONFIG_MODULE_SIG_KEY="honor_signing_key.pem"
```

- `sig_enforce` 是 `module_param(..., 0444)` + `bool_enable_only`：**只读、且只能置 1 不能置 0**，root 无法关；
- `CONFIG_MODULE_SIG_FORCE=y` 意味着即使关得掉 sysfs 参数，`finit_module` 仍然走强制校验；
- 模块本身没有问题是前提：`ksm-g5859-base.ko` 的 `vermagic` 与本机完全一致
  （`6.1.99-android14-11-g5859fbdbad8c SMP preempt mod_unload modversions aarch64`），
  `name=kernelsu`，用 `ko_slide_patch` 按当次 slide 打补丁后仍被拒（`abs_symbols=225`、`_printk` 解析正常）。

⇒ **在不具备内核任意写的前提下，这台机器上不可能加载任何未签名模块。**
而「内核任意写」正是 43499 / 98260 要拿的东西 ⇒ 该路线与那两条线**互为前提，不可独立成立**。

附带纠正一个旧印象：`/data/adb/ksu`、`/data/adb/modules`（15 个模块）、`ksud 3.3.1` 都能正常操作，
是因为 `ksud` 在 **built-in / userspace** 模式下工作（`ksud debug info` 明确 `lkm: false`），
**不代表内核驱动曾经加载过**。

---

### 4. CVE-2026-98260：tracefs 阻塞确认解除

旧判死理由之一是「cred_jar 分配跟踪需要 tracefs，本机 SELinux 全拒」。root 下实测：

```
echo 1 > /sys/kernel/tracing/events/kmem/kmalloc/enable      → OK
echo 1 > /sys/kernel/tracing/events/kprobes/enable           → OK，并实际产出事件
```

⇒ 98260 的**测量前提已经具备**（可做 `kmem_cache_alloc` + `call_site` 过滤、可挂 kprobe 观测 `k_itimer` 生命周期）。
但本次**没有**推进利用本体：`_assess_98260/ASSESSMENT.md` 里的载体选择（`k_itimer` 悬垂节点 → cred 覆写）
仍需要单独的开发与上机循环，不能靠 root 直接跳过。状态从「环境死」改为「**可继续**」。

---

### 5. 操作层面新发现（会影响后续排障）

1. **临时 root 存活期很短**：Honor 的 TEE 侧 `root_monitor_tee` 会检出 root 并上报
   （`rootagent-ca: … device is rooted! ro secure: 1`），实测 su daemon 在数分钟到十几分钟内消失，
   需要重跑 `/data/local/tmp/fire99491.sh` 重新点亮。
2. **`/dev/mem` 与 `/proc/kcore` 不要碰**：本次一次 `head -c 64 /dev/mem` 直接把设备打重启（uptime 归零），
   重启会连带丢掉 99491 root。若要读内核内存，用 kprobe/tracefs 这类有防护的通道。
3. **adb 在本机很脆**：每次 Shell 调用都会重启 adb server，首连经常 `offline` / `(no serial number)`；
   `adb reconnect offline` 反而会把序列号搞丢。稳定做法是循环 `adb wait-for-device` + 直接 `adb shell`，
   且脚本一律推到设备上用 `sh` 跑，避免 PowerShell 把 `|`、引号弄坏。
4. **`/sdcard/Download` 偶发不可写**：exploit 的 flog 会回退到 `/data/local/tmp/log_*.txt`，取日志两处都要看。

---

### 6. 下一步（按收益排序）

1. **把 §2.6 的 kprobe 观测跑完**：抓 `rt_mutex_adjust_prio_chain` 的 `next_lock`，直接判定「盖章是否被读到」，
   从而把 43499 的结论从「推断」升级为「观测」；若确认没读到，接着用 kprobe 读 `task->pi_blocked_on`
   看它到底指向哪个地址（这一步能一次性分清「悬垂指针没建立」和「栈帧错位」）。
2. **98260 继续**：用已打通的 tracefs/kprobe 做 `k_itimer` 生命周期跟踪，先确认
   `posix_cpu_timer` 的 UAF 窗口在本机确实成立，再选载体。
3. **43499 的 KASLR 泄漏阶段可以直接跳过**：有 root 时 `/proc/kallsyms` 就能给出 slide，
   真正需要验证的是「主路线（fops 劫持）」而不是泄漏；但主路线与泄漏阶段共用同一套 pselect 盖章，
   所以顺序上仍应先解决 §6.1。

---

### 7. 本次改动与产物

| 项 | 说明 |
|---|---|
| `exploit/src/slide.c` | 新增 `SLIDE_POISON_LOCK=<hex>`（仅诊断用，默认不生效），并把 layout 日志改为打印实际使用的 lock 值 |
| 构建 | `python v1/build_v1.py` → `v1/preload.so` 180400 B，sha256 `db0b75b2091bb75a0ab895ef16a89fe4967b854fad4cdc36ad325ac33008c8db`，ELF64 AArch64 ET_DYN |
| 设备产物 | `ksu-now.ko`（ko_slide_patch 后）、`kp_adjpi.sh` / `kp2.sh`（kprobe 观测）、`run_poison.sh` |
| 复现命令 | `LD_PRELOAD=/data/local/tmp/p2.so SLIDE_POISON_LOCK=0xffff70000000dead /system/bin/id` |

---

## 2026-12-26 静态评估与后续方向（纯静态，未上机）

> 本轮不连 USB、不上机；方法：官方 cveawg 记录 → 公开仓源码/docs/profile → 本机厂商源码（`AMP-AN00_Code_Opensource.tar.gz` 抽取件）+ `kernel_config_extracted` + `kallsyms` + 原始 BTF（`btf_exact.py`）+ `Image` 反汇编/kCFI 核验 → shell（uid 2000 / `u:r:shell:s0` / Enforcing）可达性。详细判据并入 [docs/08](08-candidate-surfaces-20261115.md) 的 2026-12-26 三节，矩阵并入 [docs/10](10-tested-vuln-matrix.md) §2b。

### 1. 六 CVE 候选批次（43284 / 53361 / 97935 / 98937 / 99235 / 145930）

- **唯一 shell 可达项：CVE-2026-98937**（`perf/core` 对 `exclude_callchain_kernel=0` 漏校验，`core.c:12298-12302` 修复不在树；`perf_event_paranoid=-1`）→ ✅ 可用，仅 2 MiB 粒度 KASLR slide，无写原语；可作通用 slide oracle（MagicRoot `kaslr-98937/targets.conf` 需补 g5859 行：`6.1.99-android14-11-g5859fbdbad8c 0xffffffc008010000 0xffffffc0090b0000 0xffffffc008000000 0xffffffc0081003c4 0xffffffc00a6d89d0`）。
- **缺陷在树、tracefs 封死**：97935（命名 hist trigger 先注册后校时钟）、99235（`field_var_hist` UAF）→ ◐ 仅复测，不移植；ExtractKit 9.770 可离线标定/forge g5859 档，留作 Permissive 窗口研究。
- **判死/不适用**：43284 DirtyFrag（6.1 `__ip_append_data` 无 `MSG_SPLICE_PAGES` 分支 + `USER_NS=n`）、53361（旧同步 GC，6.1.99 不在 6.1.141–6.1.183）、145930 DirtyWrap（`CONFIG_TLS is not set`）。

### 2. 后续方向九项（AwesomeHyper 新仓深核）

| CVE | 判定 | 一句话 |
|---|---|---|
| **143466**（`IPV6_ADDRFORM` stale `pinet6`） | ✅ **可推进 / P0 首选** | 6.1.99 根因/转换链逐行吻合；纯 socket 入口、不依赖 `/dev/uhid` 与 tracefs；`cred_chain_final.c` 零 tracefs（perf 98937 + `REGS_INTR` + `getuid` cred）；`sock_ofree` kCFI hash `0x50ad483a`、`sk_omem_alloc=+0x148`、`TCPv6` 槽距 2520 下 13 槽余数全在 `kmalloc-2k` 可控区（本机 BTF/反汇编核实） |
| 99490（Wacom `shared->pen` UAF） | ◐ P2 备选 | 缺陷在树（`< 6.1.193`）；仓内自带 6.1.157 HONOR 适配（`layout=61`），本机 BTF 大部一致但 `wacom.hdev=0x3d0`；引擎寻址中枢是 tracefs `kmem` → shell 被拒，需重写寻址层 |
| 90329（hid-nintendo 失败探测 `hidraw` UAF） | ◐ P3 备选 | 窗口在 6.1.99 源码成立（`< 6.1.188`）；但公开链 slide/`H`/`memstart_pfn`/页 `P` PFN/cred 五处全走 tracefs，且伪造链表终止必须嵌入 `H` 地址，非机械移植 |
| 80770（hid-nintendo `joycon_ctlr` UAF） | ◐ 上游在树 / ✖ 公开链不成立 | 公开链依赖 6.18 专有顺序（先 `devres_release_group` 释放 `ctlr`、后 `hid_close_report`）；本机 6.1 `hid_device_probe` 先 `hid_close_report` 再清 `driver`、`devres_release_all` 在其后 → 窗口不存在；还需 tracefs `kmem:kfree` watcher |
| 99163（tracefs synth stack 字段） | ◐ 环境封死 / P4 | 缺陷在树（`6.1.43 ≤ v < 6.1.191`）；只读字符串 oracle，全程需 tracefs 写/读 → 全 EACCES |
| 99489（Wacom `data->dev` 悬垂读） | ◐ 环境封死 / P4 | 缺陷在树（`< 6.1.193`）；本机 `sibling->dev.driver_data=0x1978`、`device_type=wacom+0x2e0`；公开 oracle 靠 tracefs 找重占槽地址，只读且慢 |
| 64366（Wacom kfifo OOB） | ✖ 不适用 | 官方 `< 6.15` unaffected；本机 `kfifo_alloc(...,361)` 容量 512 B、`wacom_raw_event` 丢弃 `size>361` → 空 fifo `kfifo_skip` 不可达（源码反证） |
| 80775（futex 私有 hash） | ✖ 不适用 | 6.17+ 新代码不在树；本机全局 `futex_queues`，无 `futex_hash_allocate`/`phash` |
| 80521（AF_UNIX SCC GC） | ✖ 不适用 | 官方 6.1 区间 `6.1.141 ≤ v < 6.1.189`，本机 6.1.99 低于下限；旧同步 GC |

### 3. 下一步（连 USB 后，P0 143466 的只读验证包）

1. `addrform_probe`（保留先 `close(child)` 后 `close(conv)` 的安全顺序）→ 预期 `ADDRFORM_PROBE_OK`；**不要先跑 `stale_close_probe.c`**（先释放父再关子，`PANIC_ON_OOPS=1` 下有残余 panic 风险）。
2. 采集 `/proc/slabinfo` 的 `TCPv6`/`TCP`/`kmalloc-2k` 行（`objsize`/`objperslab`/`pagesperslab`）与 `/proc/vmstat` 的 `nr_slab_unreclaimable` 基线，复核 `S=2520` 与 13 槽余数表。
3. `perf_slide_probe`（98937 bypass 算唯一 slide）→ `perf_regs_probe`（`PERF_SAMPLE_REGS_INTR`：`x18 - 0xffffffc00a09d140 == slide` 且 `x19` 为稳定内核栈地址）——**关键生死判据**；不通过则暂停 143466 原语移植，转 99490/90329 评估。
4. 三项全过后再移植 `cred_chain_final.c`（本机 g5859 常量），先 `selinux_state.enforcing` 单发 `delta=1` 可逆验证，再走 16 步自身 `cred` 减法；收尾用本地 ExtractKit `ek-loader` + 匹配本机 6.1.99-g5859 的 LKO（绝不用参考仓捆绑的 6.12/6.18 LKO）。

### 4. 仓库对照要点（ExtractKit 9.770 / woshigenm / AwesomeHyper）

- ExtractKit 9.770 现役六链（53361、99235、99491、143204、98260、97935）**没有 43284/98937/145930**，也没有任何 6.1.99-g5859 档；对六 CVE 的可达性结论无改变。
- 可迁移增量：① `calibrate-98260.py` 已在本机 Image+kallsyms 产出 `ek98260-g5859fbdbad8c.profile`（17 键，`static_timer_site=0xffffffc0083897c0`、`selinux_state=0xffffffc00a6d89d0`、`off_task_cred=0x838` 等，与 `ConfigGen.kt` 遗留 g5859 值一致）；② `ek-loader`/`ek-extractko`/`ksu_stage.sh`/`ek_finalize.sh` 后提权装载/收尾流水线 + 已生成的本机全符号表 `ek-g5859fbdbad8c.ksyms`（102,266 符号）；③ `linux_kernel_index.tsv` 含 AMP-AN00 官方 OTA 行（9.0.0.189=664193/8963745685 等）。
- `woshigenm` / `AwesomeHyper` 其余仓库无 6.1.99 档；`MagicRoot` v1.0.6 的 `targets.conf` 仍无 g5859 行需自补；`woshigenm/OTA-payload-extract` 可用于从官方 OTA 抽 boot.img。
