# 24 - Hyperbreak.apk 逆向：98260 链、KernelSU 启动方式与 2026-12-15 那轮为什么“后面不行”（2026-12-20）

设备：AMP-AN00 / AY8CUT4C25004074 / 6.1.99-android14-11-g5859fbdbad8c。
样本：工作目录 `Hyperbreak.apk`（闭源，无公开仓库）。**本仓库不收录 APK、.so 或设备日志原件**，
下面只给结论、路径、哈希与摘录。

## 1. 样本信息

- 包名 `org.hyperbreak`，versionName **2.1.10**，minSdk 34，targetSdk 37；设备上安装于
  **2026-12-15 21:13:47**（早于 21:14 的 98260 运行）。
- manifest 权限：`INTERNET`、`QUERY_ALL_PACKAGES`、`DUMP`、`INTERACT_ACROSS_USERS_FULL`、`WAKE_LOCK`；
  带 FileProvider（含 shizuku / stellar 的 provider）。
- `lib/arm64-v8a/`：`libhb-jailbreak.so`（= `assets/hb-jailbreak`，843,904 B，Rust）、
  `libhb-tools.so`（= `assets/hb-tools`）、`libhb-status.so`（= `assets/hb-status`）、`libhbdiag.so`、
  `libhyperbreak_core.so`（JNI `NativeCoreJni`）。
- APK 内含 725 个条目；`assets/magicroot/` 是一整套 “MagicRoot” shell/二进制工具链；
  `assets/` 另有按内核 build 存的配置与 exploit 二进制（如 `cve98260-g5859fbdbad8c.json`、
  `profile-gki-6.1.99-g5859fbdbad8c.json`、`magicroot/98260-g5859/exploit-android-key-ptr`）。

`libhyperbreak_core.so` 的 JNI 导出：`matchProfileFromConfig`、`parseJailbreakConfig`、`parseProfile`、
`parseKallsyms`、`solveSlide`、`parseBtf`、`parseKprobeSamples`、`inspectSusfsKo`、`diagnose`、`bench`、
`profileConfLines` 等——app 侧负责“选 profile + 算符号/滑移”，真正执行在 native。

## 2. 本机（g5859）命中的配置

`assets/cve98260-g5859fbdbad8c.json` 与 `assets/profile-gki-6.1.99-g5859fbdbad8c.json`：

```json
{"id":"cve98260-g5859fbdbad8c","profile_id":"cve98260-g5859fbdbad8c",
 "kernel_release":"6.1.99-android14-11-g5859fbdbad8c","build_token":"g5859fbdbad8c",
 "engine":"k61157","kind":"CVE61157","scheme":"6.1.99"}
```

`assets/jailbreak_config.toml` 里列了 59 个内核 profile（6.1.x / 6.6.x / 6.12.x / 6.18.x 多条）。
本机 build token `g5859fbdbad8c` 精确命中。

## 3. g5859 走的是哪条链

`assets/magicroot/run.sh`（98 KB）里对 g5859 的选择是：

- `CHAIN=98260`（`MAGICROOT_CHAIN=98260`、`MAGICROOT_ENABLE_98260=1`）
- `PROFILE_6157=upstream` → 执行 `assets/magicroot/98260/run6157_full.sh`（104 KB）
- `select/6157-g5859.txt` 列出该 build 需要的资产：`98260-g5859/exploit-android-key-ptr`、
  `98260-g5859/target.sh`、`61157/g264/ko_slide_patch`、`61157/g264/ksm-g264-base.ko`、
  `61157/ksud`、`61157/su-g264/*` 等。
- `assets/magicroot/98260-g5859/target.sh`：模型 `AMG-AN00 AMP-AN00 AMP-AN10`，
  root socket `/data/local/tmp/pc98260-root.sock`，`EXPECTED_MEMSTART_PFN=0x80000`。

另有 `hb-jailbreak`（Rust）自带的一套多引擎流程（字符串里见 `t98260_plant`、`t98260-hold`、
`t61269_plant` 等、`ksud late-load --kmi %s --allow-shell --package-name %s`、
`/sys/module/kernelsu/initstate` 等）；本机 12-15 那轮实际跑的是 MagicRoot 的 `run.sh` →
`run6157_full.sh`（`stage.log` 的 `STAGE_MARK=CHAIN_98260_PRE` 为证）。

## 4. 98260 链（run6157_full.sh）与 exploit 二进制做了什么

### 4.1 脚本层（run6157_full.sh）

1. 预检：`"$BIN" --check --quick > 98260-check-quick.json`；完整 `--check > 98260-check.json`
   （包含 trigger 校验、slide 测量）。
2. 起 exploit（detached，stdout/err 追加到 `98260.log`），每隔 30s tail，等 root socket
   `/data/local/tmp/pc98260-root.sock`（最长 240s）。
3. `verify_su`（写 `98260-verify.raw` / `98260-verify.log`）→ `reboot-watch`（仅当
   `MAGICROOT_REBOOT_WATCH=1`，本机没开）。
4. 用 rootd su 加载 KernelSU：`cat /proc/kallsyms`（`kptr_restrict=0`）→ `kallsyms-manager.txt`
   → `syms-manager-runtime.txt` → `ko_patch` 打补丁（从 KernelSU 管理器 APK 抽出的
   `ko-kernelsu.ko`，即 `lib/arm64-v8a/libksud.so`，vermagic `6.1.166-dirty`）→ `insmod` →
   `ksud debug su` 探测 → `am force-stop` 管理器后拉起；另有 `ksm-g5859-base.ko` 回退路径
   （`ko_slide_patch`）。
5. 载入结束（成功或失败）把 `sig_enforce` 写回 1。

### 4.2 exploit 二进制 `98260-g5859/exploit-android-key-ptr`

- 2,327,648 B，`sha256=25678da88f3769c63c6866f4d61700bb0126279f2033b3b3823eb945da323ba5`；
  **符号表 + DWARF 调试信息未剥离**（源文件：`uaf_plant_61258.c`、`rootd.c`、`stubs.c`）。
- 关键函数：`measure_slide`、`one_uaf`(0xa84)、`reclaim_stream`、`blind_reclaim_stream`、
  `reclaim_pipe`、`reclaim_and_plant`、`cred_child`、`pc98260_run_rootd`、
  `pc98260_try_ksu_install`（4 字节，就是 `ret` 桩）、`sig_enforce_value`、`read_enforce`、
  `start_child_ksu`。
- 日志格式串（与设备 `98260.log` 一一对应）：`[cred] answer %s`、`[child-cred] %s`、
  `[ksu] sig_enforce before=%c`、`[ksu] zero sig_enforce attempt %d target=%#lx`、
  `[ksu] sig_enforce now=%c`、`[ksu] attempt %d missed`、`98260_SIG_ENFORCE_CLEARED=%d`。

### 4.3 main 的流程（按反汇编核对）

1. `measure_slide()` 得 KASLR slide（日志 `[slide] 0x187d400000`）；`cred_child` fork 出子进程，
   父子用 pipe 通信。
2. 父进程反复：`one_uaf(0)` → UAF + 回收 + `reclaim_and_plant(默认目标=cred 相关地址)` →
   `ask_child()` 让子进程回报 `getuid/geteuid/getgid/getegid` 与 `/proc/self/status` 的 `Uid:` 字段；
   子进程输出 `[child-cred] uid=.. euid=.. gid=.. egid=.. r=..`，父进程打印 `[cred] answer ...`。
   判定成功（`uid==0 && euid==0`）后进入 KSU 阶段。
3. 若环境变量 `PC98260_KSU_SIG` 非 0：
   - `sig_enforce_value()` 读 `/sys/module/module/parameters/sig_enforce`；打印
     `[ksu] sig_enforce before=Y`。
   - 若仍为强制（`Y`/`1`），循环 attempt：把 `sig_enforce` 的内核地址（`slide + 0xffffffc00a43d3e0`）
     作为参数调 **同一条** `one_uaf(target)`（`reclaim_stream(x, target)` / `reclaim_pipe(x, target)` /
     `reclaim_and_plant(x, target)`），再重读 sysfs；命中 0 即打印 `98260_SIG_ENFORCE_CLEARED=1`，
     否则 `[ksu] attempt %d missed` 继续。
   - 清零完成后：`[cred] child=%d holding pages` → `start_child_ksu()`（向子进程 pipe 写 `'k'`）→
     子进程打印 `[child-cred] starting KSU install`、调 `pc98260_try_ksu_install`（空桩）→
     `pc98260_run_rootd()`（监听 `pc98260-root.sock`）；父进程 `pause()` 持有页面不退出。
4. 也就是说：**exploit 本体只负责“把 cred 改成 uid=0 + 把 sig_enforce 清零 + 留一个 rootd su 套接字”**；
   KernelSU 模块的补丁与 `insmod` 是脚本用 rootd su 做的。
   `sig_enforce` 是 `module_param(sig_enforce, bool_enable_only, 0444)`，root 通过 sysfs 关不掉
   （docs/16 的“硬死”）；Hyperbreak 绕法就是 **用 98260 的写原语直接改内核 .data 里的该变量**。

## 5. 2026-12-15 21:14 那轮：设备上的直接证据

`/data/local/tmp/magic` 残留（`ls -lat` 时间戳 21:14–21:15）与断点：

| 文件 | 大小 | 状态 |
|---|---|---|
| `98260.log` | 11285 B | 正文 242 行到 `[ksu] zero sig_enforce attempt 1 target=0xffffffd88783d3e0` 结束，**其后 885 字节全是 0x00** |
| `stage.log` | 108 B | 只有 `STAGE_MARK=CHAIN_98260_PRE time=2026-12-15 21:14:07 uptime=439 boot_id=b9df5962-...` |
| `.hb-attempt` | 37 B | `b9df5962-7840-4725-9c15-5a3d54a0aa2f`（该 boot 的 boot_id，per-boot 标记） |
| `.hb-manager-lkm` | 273 B | `source=/data/app/.../me.weishu.kernelsu-.../base.apk!lib/arm64-v8a/libksud.so`；`vermagic=6.1.166-dirty SMP preempt mod_unload modversions aarch64`；`sha256=27d45be8...`；`bytes=413296` |
| `ko-kernelsu.ko` | 413296 B | 完整 ELF（就是上面从管理器 APK 抽出的模块） |
| `kallsyms-manager.txt` | 19.3 MB | **全 0** |
| `syms-manager-runtime.txt` | 5.3 MB | **全 0** |
| `98260-check.json` | 327 B | **全 0**（被清零前是完整 check JSON） |
| `98260-verify.log` / `.raw` | 41 B | **全 0** |
| `reboot-watch.sh` | 2565 B | 脚本在，但 `reboot-watch/` 目录不存在（`MAGICROOT_REBOOT_WATCH` 未开） |
| `marks/` | — | 空 |

`98260.log` 关键行（原样摘录，节选）：

```
[id] uid=2000 euid=2000 gid=2000
[slide] 0x187d400000
[cred] attempt 5/12 task=0xffffff8004f692c0
[uaf] captured=2048 chosen=0xffffff8032c88948 raw=249856
[stream] page_freed=1 pfn=0xb2c88 order=1 cpu=0 (0 ms, 0 iter)
[stream] hit pfn=0xb2c88
[cred] installed at 0xffffff8032c884b8
[child-cred] uid=4294967168 euid=0 gid=0 egid=0 r=2000
...
[cred] answer uid=0 euid=0 gid=0 egid=0 r=2000
[child-cred] uid=0 euid=0 gid=0 egid=0 r=2000
[ksu] sig_enforce before=Y
[ksu] zero sig_enforce attempt 1 target=0xffffffd88783d3e0
<之后 885 字节 0x00>
```

解读：

1. **提权本身成功**：`[cred] answer uid=0 euid=0 gid=0 egid=0 r=2000`（`r=` 是
   `/proc/self/status` 的 `Uid:` 首字段，仍为 2000，说明这次 cred 覆写并不完整——euid 等字段为 0，
   real uid 行未完全对齐——但已足够让后续以 euid=0 运行）。此前 attempt 5 的
   `uid=4294967168`（0xffffff80）是半命中。
2. **rootd 已经起来**：`kallsyms-manager.txt`/`syms-manager-runtime.txt` 只在 `verify_su` 通过后由
   脚本用 `$SU -c 'cat /proc/kallsyms'` 生成（该脚本里唯一产出点，run6157_full.sh L999–1064）。
   所以执行已经越过 `verify_su`，进入 `try_manager_ko_6157` 的 manager-KO 补丁段。
3. **停在哪里**：`[ksu] zero sig_enforce attempt 1 target=...` 是 exploit main 在调用
   `one_uaf(sig_enforce 地址)` 之前打印的；之后没有 `[ksu] sig_enforce now=...`，也没有
   `attempt 2 missed`/`98260_SIG_ENFORCE_CLEARED=1`。同时 `98260-manager-ko-patch.log`
   （脚本在 `ko_patch` 前 `: >` 创建的）在 magic 目录里并不存在 → 脚本在进入 `ko_patch` 之前就断了。
   最可能：**exploit 在清零 `sig_enforce` 的第 1 次 `one_uaf(target)` 里触发内核 oops/panic，
   设备立即复位**；未 flush 的新写入（check.json / verify / 19 MB kallsyms / 5 MB syms / 98260.log
   尾段）在重启后读回为 0（ext4 延迟分配未落盘），与看到的“全 0 文件”完全吻合。
4. 这轮之后设备上再无第二次 `98260.log` 写出（所有 mtime 停在 12-15 21:15）；
   `/data/local/tmp/HyperBreak` 目录 mtime 09:57 只是今天打开 app 留下的空壳/临时文件。

## 6. “后面就不行了”的几种解释与判别

- **就是第 5 节那次崩**：98260 cred 成功 → sig_enforce 清零时崩/复位 → KernelSU 没加载成。
  证据最硬（日志截断 + 全 0 文件）。注意每次重启后 `sig_enforce` 恢复为 Y，而该设备后续没有再成功
  跑完 98260 链（**12-15 之后再无 `98260.log`**），所以“后面不行”= 重试没走过 cred/sig_enforce 段，
  或每轮都停在 `sig_enforce` 清零。
- **per-boot 逻辑**：`.hb-attempt` 记录 boot_id（b9df5962-…）。这属于 12-15 那个 boot；
  之后设备多次重启（boot_id 已变），该标记不再匹配。另外注意：**我们用 43499 实验把本机
  `boot_id` 改写成 `482a2966-d2ff-ffff-5847-4d2a80ffffff`（docs/21 泄漏步骤的副作用）**，
  重跑 Hyperbreak 前最好知道这一点（它的 per-boot 判定读的也是 `/proc/sys/kernel/random/boot_id`）。
- **环境变化**：设备现在是 Magisk + LSPosed（docs/14/docs/22），并同时装了多个 KSU 管理器
  （`me.weishu.kernelsu`、`me.yuki.fina`、`com.resukisu.resukisu`、`com.sukisu.nova` 等）——app 的
  `ko-kernelsu.ko` 是从某个管理器 APK 的 `lib/arm64-v8a/libksud.so` 抽的（12-15 选的是
  `me.weishu.kernelsu`，vermagic 6.1.166-dirty）；管理器换了/更新了会改变被抽的模块与 vermagic。
  另外 `sig_enforce` 清零走的内核写是 98260 的 UAF 原语，和 Magisk 无关，但 KSU 模块与 Magisk 是否
  兼容（双方都在改内核态/zygote 注入面）是另一回事。
- **可否绕开**：既然真正的目标只是“把 sig_enforce 写 0 然后加载模块”，而 exploit 已经提供
  rootd su，也可以不走它内置的 `[ksu] zero sig_enforce` 循环——改由脚本层用已验证的写通道
  （如 43499 的 `rb_erase` 两次写，或者给 exploit 的 `one_uaf` 换其它落点）清零，再 `insmod`。

## 7. 关键资产与哈希（APK 内）

| 资产 | 大小 | sha256 |
|---|---|---|
| `assets/magicroot/98260-g5859/exploit-android-key-ptr` | 2,327,648 | `25678da88f3769c63c6866f4d61700bb0126279f2033b3b3823eb945da323ba5` |
| `assets/magicroot/98260/run6157_full.sh` | ~104 KB | `8746a05a7901b4b05a807445725faa652907554eabb41013ebd6a7106d01e1da` |
| `assets/hb-jailbreak`（= `lib/arm64-v8a/libhb-jailbreak.so`） | 843,904 | `03ea0bbb2c48af4534e1714fdca5a265e2acbc6f25893bf2adfe97e51e6b4978` |
| 设备 `ko-kernelsu.ko`（管理器 APK `libksud.so`） | 413,296 | `27d45be86a68e03aa9d8e103fe229c66245f5c3ddccd236e52272131ad156f0e` |

（`exploit-android-key-ptr` 未剥离符号：`llvm-objdump -t` 有完整函数表与 DWARF，可直接定位
`one_uaf` / `reclaim_stream` / `cred_child` / `sig_enforce_value` / `start_child_ksu` 等；
`one_uaf(target)` 的实现在 `uaf_plant_61258.c`。）
