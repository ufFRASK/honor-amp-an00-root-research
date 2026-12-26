# 进度汇报（截至 2026-12-27）

> 本页集中记录各条线的完整进度与当前状态，README 顶部只保留一句摘要。
> 每条的判据与实验细节见对应 docs 页。**2026-12-26 整理**：原 docs/16（2026-12-19 拿到临时 root 后逐条复测）已并入文末；
> 原 docs/11、12 并入 [docs/09](09-99491-temp-root-magisk.md)；原 docs/17–22 并入 [docs/03](03-43499-carrier.md)；
> 原 docs/23–26 并入 [docs/02](02-98260-64560.md)。
> **2026-12-26 静态评估**：六 CVE 候选批次（43284 / 53361 / 97935 / 98937 / 99235 / 145930）与后续方向九项（AwesomeHyper 新仓）已完成纯静态深核，结论并入 [docs/08](08-candidate-surfaces-20261115.md) 与 [docs/10](10-tested-vuln-matrix.md) §2b。
> **2026-12-27 真机实测**：2026-12-26 深夜 ~ 12-27 凌晨无人值守上机，把候选批次与后续方向九项全部测到决定性结果 —— **143466 / 97935 / 99235 / 99490 / 90329 五条新拿到 `uid=0`（full CapEff + Permissive）**；99163 只读 kread 实测通过、98937 实测采到内核 IP；99489 归档为非 root 线、80770 静态否定；其余 root 复核结论不变。详见文末「2026-12-26 深夜 ~ 12-27 凌晨 真机实测」节。

## 1. 一句话现状

**本机已实测拿到 `uid=0` 的通道增至 8 条 CVE：99491（临时 root + Caffeine 修改版 Magisk，半持久）、98260（纯 adb shell 无 root → uid=0，MagicRoot 起 KernelSU，per-boot）、43499（任意写 + boot_id 泄漏 KASLR，需 root 前置），以及 2026-12-27 新跑通的 143466（纯 socket `IPV6_ADDRFORM`，P0 新链兑现）、99490（Wacom `shared->pen` UAF）、90329（hid-nintendo `hidraw` UAF，自包含 SELinux 窗口）、97935 / 99235（tracefs hist UAF）；99163（只读 kread）与 98937（2 MiB KASLR slide）为已实测只读原语；AVB/FEC 改机与 99489/80770 等归档判死。**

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
| CVE-2026-98937（perf callchain 权限绕过） | ✅ 可用（仅信息泄漏，已实测） | `exclude_kernel=1` + `exclude_callchain_kernel=0` 缺陷在树（`core.c:12298-12302`）、`perf_event_paranoid=-1`；2026-12-27 实测 shell 采到 6000 条内核 IP 样本；产出 2 MiB 粒度 KASLR slide，无写原语；作 143466 的 slide 来源；MagicRoot `targets.conf` 需补 g5859 行 | [docs/08 2026-12-26](08-candidate-surfaces-20261115.md)、文末 12-27 节 |
| CVE-2026-143466（`IPV6_ADDRFORM` stale `pinet6`） | ✅ 已利用成功（2026-12-27 实测） | 本机 g5859 移植版 `cred_chain_g5859`（K=480 S=4060）：uid=2000 → `LEAK_OK pt_regs/slide` → `CRED_OK` → 16 项 `*_OK` → `ALL_OK` → `PARKED`；`ROOT_CMD` 写 proof（uid=0、full caps、Permissive）；**必须 `VMTRIG=1`**；需已有 Permissive 窗口（perf `REGS_INTR`） | 文末 12-27 节 |
| CVE-2026-99490（Wacom `shared->pen` UAF） | ✅ 已利用成功（2026-12-27 实测） | canary（worktouch 竞态 1024 喷涂 `WORKTOUCH_RACE=ok`）→ `P3_SELINUX`（enforcing 1↔0）→ `P3_ZERO`（`sig_enforce=N`，仅本 boot）→ `P3_CRED`（uid=0、CapInh/Prm/Eff full）→ proof；需 Permissive 窗口（tracefs 寻址） | 文末 12-27 节 |
| CVE-2026-90329（hid-nintendo 失败探测 `hidraw` UAF） | ✅ 已利用成功（2026-12-27 实测） | boot #4 第 3 次尝试 `CRED-RACE-HIT`：uid=2000 身份、起始 enforce=1 跑通，`blk_mq_dispatch_wake` 伪造等待队列同时减 `cred->cap_effective` lo/hi 与 `selinux_state.enforcing` → `uid=0`、full cap、`ENFORCE=0`、无 Oops；需 root 辅助 `run_as_shell` 提 `RLIMIT_NOFILE` 32768→131072 + tracefs trigger 已开启 | 文末 12-27 节 |
| CVE-2026-97935（tracing 命名 hist trigger UAF） | ✅ 已利用成功（2026-12-27 实测） | uid=2000 → `LEAK_OK` → `UAF_RESULT` → `CAP_EFF=0x1ffffffffff` → `CRED_ALL_OK` → `EK97935_ROOT_WINDOW` → proof；自生成 g5859 profile + split-rss writer（helper fault 66 页 + 主线程 `MADV_DONTNEED`）；引擎 `PARKED pid=14440`；需 Permissive 窗口 | 文末 12-27 节 |
| CVE-2026-99235（tracing hist `field_var_hist` UAF） | ✅ 已利用成功（2026-12-27 实测） | uid=2000 → 三发 hist：`h2a` 翻 `selinux_state.enforcing` → permissive、`h2b` 改 cred（`uid=0 euid=0`）→ exec `/system/bin/sh` 写 proof；需 Permissive 窗口 | 文末 12-27 节 |
| CVE-2026-99163（tracefs 合成事件字段混淆） | ✅ 可用（只读 kread，已实测） | Permissive/root 下用 `kread_nosu` 流程把 `linux_banner` 运行时指针读回 `Linux version 6.1.99-android14-11-g5859fbdbad8c ...`；非 root 原语 | 文末 12-27 节 |
| CVE-2026-99489（Wacom `data->dev` 悬垂读 oracle） | ❌ 非 root 线（归档） | 只读 4 字节侧信道、无写原语/提权；公开 harness 强依赖 tracefs 定位且常量面向非 6.1.99 档；本机已有 98499/98937 泄漏，无增量价值 | [docs/08](08-candidate-surfaces-20261115.md) §6 |
| CVE-2026-80770（hid-nintendo `joycon_ctlr` devres UAF） | ❌ 静态否定（归档） | 6.1.99 失败路径先 `hid_close_report` 再清 `driver`、`devres_release_all` 在其后 → 公开链 6.18 专有窗口不存在；还需 tracefs kfree watcher；root 取样复核不变 | [docs/08](08-candidate-surfaces-20261115.md) §5 |
| 不可用/不适用复核（43284 / 145930 / 53361 / 64366 / 80775 / 80521） | ❌ 结论不变 | 2026-12-27 用 root 取样复核，仍为不可用/不适用（无 kTLS / 旧同步 GC / 版本下限外 / 代码不在 / 源码反证） | [docs/10 §2b](10-tested-vuln-matrix.md) |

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
| 2026-12-26 深夜 ~ 12-27 凌晨 | **真机实测全部候选**（无人值守，网络 adb）：143466（VMTRIG=1 后 `ALL_OK`+`PARKED`）、97935、99235、99490 四阶段、90329（boot #4 第 3 次尝试 `CRED-RACE-HIT`）五条新拿到 `uid=0`；99163 只读 kread 通过；98937 实采内核 IP；多次 90329 探索中一次 panic 重启（boot #4 起 `panic_on_oops=0`）；99489/80770 归档、其余复核不变（文末 12-27 节） |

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

---

## 2026-12-26 深夜 ~ 12-27 凌晨 真机实测（候选批次与后续方向九项全部出决定性结果）

> 无人值守整夜上机（AMP-AN00 / `6.1.99-android14-11-g5859fbdbad8c`，user build，arm64 4K，`CONFIG_ARM64_VA_BITS=39`；shell `uid=2000`、`u:r:shell:s0`）。起点：boot #3 上由 99491 `exp --mode=real_cred` 拿到的临时 root + Permissive。深夜 USB 掉线后按临时变更改为**网络 adb `192.168.2.201:46333`**（不再响铃、仍尽量少重启；此后未再重启）。本仓库不含任何二进制/profile 原件，下表只记结论与证据文件位置（本地产物在 `_assess_20261226/overnight/`，不入库）。

### 1. 最终结果总表（全部候选）

| CVE | 最终结果 | 关键实测数据 | 证据（本地） |
|---|---|---|---|
| **143466** | ✅ **root**（per-boot） | `cred_chain_g5859` 以 uid=2000 跑通：`LEAK_OK pt_regs=0xffffff80013b8b80 slide=0x2a03600000` → `CRED_OK` → `UID_OK`…`BSET1_OK`（16 项）→ `ALL_OK` → `PARKED`；`ROOT_CMD` 写 `root_proof.txt`（uid=0、full caps、Permissive）；**必须 `VMTRIG=1`**；跑在 99491 的 Permissive 窗口（`ALREADY_PERMISSIVE`）（perf `REGS_INTR` 在 Enforcing 被 SELinux 拒） | `logs/dry1.log`、`logs/143466_dry480.log`、`logs/143466_run_real.log`、`root_proof.txt` |
| **99490** | ✅ **root** | 四阶段全过：canary（`1024` 喷涂、`WORKTOUCH_RACE=ok`）→ `P3_SELINUX`（`enforcing` 0→1→0）→ `P3_ZERO`（`sig_enforce` 1→0，proof `SIG_ENFORCE=N`，仅本 boot）→ `P3_CRED`（`ROOT_UID=0`、CapInh/Prm/Eff full）→ `ROOT_CMD` 写 proof（`FINALIZER_DONE`，`ENFORCE=0`，`SLIDE=0x19ca600000`）；需 Permissive 窗口（tracefs 寻址） | `logs/test_99490_{canary,selinux,selinux2,zero,cred}.log`、`99490_proof.txt` |
| **90329** | ✅ **root**（自包含 SELinux 窗口） | boot #4（slide `0x23d6400000`）以 **uid=2000 shell 身份、起始 enforce=1、CapEff=0** 运行；第 **3** 次尝试 `CRED-RACE-HIT`（`P=0xffffff88802e6000`、`binds=32998`、`enforce=Some('0')`、`CapEff=0xffffffffffffffff`）→ `ROOT_CMD` 写 proof（`Uid 0`、`CapPrm/CapEff 0x000001ffffffffff`、`ENFORCE=0`、`SIG_ENFORCE=Y`、`FINALIZER_DONE`）；无 kernel Oops；需 root 辅助 `run_as_shell` 提 `RLIMIT_NOFILE`（32768→131072）且 tracefs trigger 已预热 | `logs/90329_boot4_cred_attempt.log`、`logs/90329_boot4_cred_loop.status`、`logs/90329_boot4_root_dmesg.log`、`90329_proof.txt` |
| **97935** | ✅ **root** | uid=2000 → `LEAK_OK` → `UAF_RESULT` → `CAP_EFF=0x1ffffffffff` → `CRED_ALL_OK` → `EK97935_ROOT_WINDOW` → `FINALIZER_DONE`（`Uid 0`、`Enforce: Permissive`、`SLIDE=0x2a03600000`）；引擎 `PARKED pid=14440`；自生成 g5859 profile；6.1.99 `SPLIT_RSS_COUNTING` 下用「helper 线程 fault 66 页 + 主线程 `MADV_DONTNEED`」writer；需 Permissive 窗口 | `logs/test_97935c.log`、`ek97935_proof.txt` |
| **99235** | ✅ **root** | uid=2000 → 三发 hist：`h2a` 翻 `selinux_state.enforcing`（permissive）、`h2b` 改 cred（`uid=0 euid=0`）→ exec `/system/bin/sh` 写 proof（`SLIDE=0x19ca600000`、`FINALIZER_DONE`）；`SIGCLEAR=skipped_no_symbol`；需 Permissive 窗口 | `logs/test_99235c.log`、`ek99235_proof.txt` |
| **99163** | ✅ 只读 kread（非 root） | Permissive/root 下 `kread_nosu` 流程把 `linux_banner` 运行时指针读回整串 `Linux version 6.1.99-android14-11-g5859fbdbad8c …`；遇坏页会 fault，需 `panic_on_oops=0` | `logs/test_99163.log` |
| **98937** | ✅ 只读 slide（非 root） | shell 采样 6000 条内核 IP 样本（`K ffffffdf…`），`perf_event_paranoid=-1`；仅 2 MiB 粒度 KASLR slide | `logs/perf_slide_shell.log`、`logs/test_143466_perf_{slide,regs}.log` |
| 99489 | ❌ 归档（非 root 线） | 只读 4 字节侧信道 oracle，无写/提权；公开 harness 硬依赖 tracefs 寻址、常量面向非 6.1.99 档；本机已有 98499/98937 泄漏，无增量价值 | 静态判据见 docs/08 §6 |
| 80770 | ❌ 归档（静态否定） | 6.1.99 失败路径先 `hid_close_report` 再清 `driver`、`devres_release_all` 在其后 → 6.18 专有 `joycon_ctlr` UAF 窗口不存在；还需 tracefs kfree watcher；root 取样复核不变 | docs/08 §5 |
| 43284 / 145930 / 53361 / 64366 / 80775 / 80521 | ❌ 结论不变 | root 取样复核：仍不可用/不适用（无 `MSG_SPLICE_PAGES`+`USER_NS=n` / 无 kTLS / 旧同步 GC / `< 6.15` 不适用 / 无 `futex_hash_allocate` / 低于 6.1.141 下限） | `logs/root_sample.log` |

**统计**：本夜新增 5 条真机 `uid=0` 通道（143466、99490、90329、97935、99235）——累计 **8 条 CVE** 在本机实测拿到 root（连同 99491、98260、43499）；只读原语 2 条（99163、98937）；非 root/否定归档 2 条（99489、80770）；其余负项结论不变。

### 2. 关键工程手段（为什么之前「环境封死」的几条能跑通）

1. **Permissive 窗口作为 tracefs/perf 前置**：99491 `exp --mode=real_cred` 本身从 shell 可达，拿到临时 root 的同时把 `selinux_state.enforcing` 置 0；此后 shell 身份进程即可写 tracefs（hist trigger/synthetic events/triggers）并用 `perf_event_open(exclude_kernel=0)`。因此 97935 / 99235 / 99490 / 99163 / 143466 的「Enforcing 下 EACCES」只是**首次起步**障碍，一旦 99491 打开窗口即全部可测；docs/10 旧「环境封死」为此前静态阶段的保守判定。
2. **143466 的 `VMTRIG=1`**：首跑未加 VMTRIG，在喷插座阶段（order-3 页未回 buddy）约 3 秒后 panic 重启；加 `VMTRIG=1`（等 order-3 页回 buddy）后一次跑通。
3. **90329 的 fd 预算与身份切换**：`cve90329` 的 `cred` 门控要求运行进程 `CapEff==0` 且起始 `enforce=1`，而 shell 的 `RLIMIT_NOFILE` 硬上限仅 32768 → 先前 bind spray 在 20762 被截断、`H` 无法被 `unix_address` 重占。做法：root 父进程 `run_as_shell` 先把子进程 rlimit 提到 131072、设 15 个 shell 组并降 `uid=2000`，再写回 `enforce=1` 后 exec；同时 `PREFILL=12000`、`MAX_BINDS=50000`，命中时 `binds=32998`。命中路径：伪造 `blk_mq_dispatch_wake` 的三个 hctx 等待队列被 `wake_up` 触发，对 `cred->cap_effective` lo/hi 与 `selinux_state.enforcing` 做原子减 → enforce 0 + full CapEff，随后 `ROOT_CMD` 写 proof；`KEEP_PERMISSIVE=1` 保留 Permissive。循环脚本还处理「部分命中」（enforce=0 但未全中 → `su` 写回 1 重试）并抓 dmesg Oops。
4. **安全护栏**：root 设 `panic_on_oops=0`（仅本 boot）；root 侧 `dmesg -c` 连续落盘（`root_dmesg.log`，1.6 MB）避免 Oops 证据被冲掉；shell 侧每轮 `dmesg` 计数增量抓取。pstore 在本机始终为空、`/proc/last_kmsg` 不存在，panic 只能靠 `cmdline` 的 `reboot_reason=AP_S_PANIC` 与日志断点确认。
5. **per-boot 量**：KASLR slide、`panic_on_oops`、`sig_enforce` 重启即变；每 boot 需从 root/99491 重取 slide（本夜实测到 `0x2a03600000`（143466/97935 那轮）与 `0x19ca600000`（99490/99235 那轮），boot #4 为 `0x23d6400000`）并重跑 99491 起链。

### 3. 重启与恢复事件

- **2026-12-26 22:0x**：143466 首跑（无 VMTRIG）约 3 秒 panic → 重启；Magisk/su 丢失；99491 exp 重新起链（`real_cred`）并加 `VMTRIG=1` 后成功（`ALL_OK`+`PARKED`），保留 Gorilla 父进程。
- **2026-12-27 01:46**：90329 cred 循环约第 12/13 次尝试时内核 panic → 重启进入 boot #4（当次 `panic_on_oops=1`；pstore 空；cmdline `reboot_reason=AP_S_PANIC … OnFailurePanic`）。04:28 以 99491 重新拿到 root + Permissive 并设 `panic_on_oops=0`；boot #4 slide = `0x23d6400000`。此后至收尾无重启。
- **约 05:04**：USB adb 掉线（手机仍在线、同 boot）；su daemon 失效。按新策略改用网络 adb `192.168.2.201:46333`；重新 fire 99491（一次起链在 Wacom anchor `EV_MSC` 探针处失败、属瞬时；05:28 一次成功，slide 未变）；05:32 启动 90329 循环，第 3 次尝试命中，全程无 Oops。
- 收尾设备状态：boot #4 在线；SELinux **Permissive**（`enforce=0`）；`panic_on_oops=0`；`su -c id` 返回 `uid=0 context=u:r:shell:s0`；`sig_enforce=Y`（99490 的 `N` 仅 boot #3 有效）；遗留 parked 进程（3 个 `exp` 与 1 个 zombie `run_as_shell`）未杀，保持 su/持页链。

### 4. 对「在 adb 下如何利用这些漏洞获取 root」的结论（按前置条件分层）

- **A. 纯 adb shell（无 root、Enforcing）可直接起步 → root**：`CVE-2026-99491`（`exp --mode=real_cred` 无 tracefs 路线：临时 root + 修改版 Magisk + `su` daemon，并打开 Permissive 窗口，是其余链条的总入口）；`CVE-2026-98260`（MagicRoot `run6157_full`：uid=2000 → `uid=0`，可装 KernelSU LKM，per-boot）。
- **B. 需要已有 root（或其 Permissive 窗口）才能起步 → root**：`143466`（`cred_chain_g5859`，`VMTRIG=1`，需 Permissive 供 perf `REGS_INTR`）、`90329`（uid=2000 身份 + enforce=1 门控；需 root 辅助提 nofile + 预热 tracefs；自包含 enforce→0 窗口）、`99490`、`97935`、`99235`（均需 Permissive 窗口写 tracefs）；`43499`（任意写 + KASLR，本身需 root 前置）。
- **C. 只读原语（非 root）**：`99163`（tracefs 字符串 kread）、`98937`（perf → 2 MiB KASLR slide）。归档：`99489`（只读 oracle）、`80770`（静态否定）、及负项。
- 各条的精确命令、二进制与 profile 属本地利用件（不入库）；复现入口见 [docs/09](09-99491-temp-root-magisk.md)（99491）与 [docs/02](02-98260-64560.md)（98260）。

### 5. 产物清单（本地工作区，不入库）

- `overnight/`：`90329_proof.txt`、`99490_proof.txt`、`ek97935_proof.txt`、`ek99235_proof.txt`、`root_proof.txt`、`STATE.md`。
- `overnight/logs/`：`143466_run_real.log`、`143466_dry480.log`、`dry1.log`、`test_99490_*.log`、`test_97935c.log`、`test_99235c.log`、`90329_boot4_cred_attempt.log`、`90329_boot4_cred_loop.status`、`90329_boot4_root_dmesg.log`、`test_99163.log`、`perf_slide_shell.log`、`root_sample.log`、`config.gz` 等。
