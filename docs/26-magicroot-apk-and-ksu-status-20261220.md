# 26 - MagicRoot.apk 分析 + KernelSU 现状：98260 后由 g264-cga 复刻模块起 KSU（2026-12-20 13:4x）

设备：AMP-AN00 / AY8CUT4C25004074 / 6.1.99-android14-11-g5859fbdbad8c（USB adb）。
前置：[docs/24](24-hyperbreak-apk-analysis-20261220.md)（Hyperbreak.apk 与 12-15 崩点）、
[docs/25](25-98260-shell-to-root-repro-20261220.md)（98260 只取 root 的复现）。

## 0. 现状快照（2026-12-20 13:51，uptime 746s ≈ boot 13:39）

用户用 MagicRoot.apk（`com.aoki.magicroot` v1.0.5 / vc 12，13:34:56 安装）跑完并打开了 KernelSU。实测：

| 项 | 值 |
|---|---|
| boot | boot_id `6a55a58e-c3c5-42d6-8d04-e9c56462b996`（重启后恢复的真实值），SELinux **Enforcing** |
| root | `/system_ext/bin/su -c id` → `uid=0(root) ... context=u:r:ksu:s0`（KernelSU 的 su，`su -c 'id; echo SU_OK'` 直接可用） |
| LKM | `/proc/modules`：`kernelsu 237568 3 - Live 0xffffffe2f4cf1000 (OE)`；`/sys/module/kernelsu` initstate=live、coresize=237568、taint=OE |
| 哪个 ko | `/proc/kallsyms` 共 **1603** 个 `[kernelsu]` 符号（`do_grant_root`、`do_get_info`、`ksu_ioctl_handlers`、`$d.0/$x.1`…），与 APK 内 `assets/g264/ksm-g5859-base.ko` 的符号表一致；vermagic = `6.1.99-android14-11-g5859fbdbad8c ...` → **就是 g264-cga 复刻模块**（slider 打补丁后的 `ksm-g5859.ko`） |
| ksud | `/data/adb/ksud` 4,990,848 B（13:40，= `assets/61157/ksud`）；`ksud --version` → `ksud 3.3.1 (uapi: 5)`、`Kernel Version: 32680`；`ksud module list` 能列出模块（Zygisk Next 等） |
| su 通道 | `/data/adb/ksu/bin/su` 417,984 B（= `assets/su-g264/su_lkm`）+ `/data/adb/m6shell/su-wrapper/state` 三条 overlay：`1|overlay|/system_ext/bin|...`、`1644|...`、`2273|...`（pid 1/zygote setns 挂 tmpfs-overlay，把 su 放到 `/system_ext/bin/su`） |
| KSU features | `su_compat [NOT_SUPPORTED]`、`kernel_umount [NOT_SUPPORTED]`、`sulog [ENABLED]`、`adb_root [DISABLED]` → 精简“CGA 复刻”模块，不是官方全功能 KSU |
| sig_enforce | 当前 **N**（模块载入时被 98260 写 0，之后没还原回 Y；重启会恢复 Y） |
| 残留 | `/data/local/tmp/magic` 已被 APK 清理；`/data/local/tmp/.yt-slide` = `<boot_id> 0x22ea200000`（13:40）；`/data/local/tmp/pc98260-root.sock` 与 `exploit-android-key-ptr` 进程（10388/10394）仍在 |

## 1. MagicRoot.apk 是什么

- 61.5 MB、309 条目；`com.aoki.magicroot` v1.0.5（versionCode 12）；纯 Kotlin 壳 + shell 编排，
  `assets/` 直接就是一整条 “magicroot” 工具链；Hyperbreak.apk 里的 `assets/magicroot/` 就是它的子集。
- 权限含 `QUERY_ALL_PACKAGES`、`INTERACT_ACROSS_USERS_FULL`、`DUMP`、`INTERNET`、`WAKE_LOCK` 等。
- 入口 `assets/run.sh`（96 KB）；工作目录 `/data/local/tmp/magic`；注释写明“成功后由 APK 自动清理整个目录”。

## 2. 本机（g5859）实际走的链路

1. `run.sh` 按内核串匹配：`6.1.99-android14-11-g5859fbdbad8c*` → `CHAIN=98260`、`PROFILE_6157=upstream`
   → 跑 `98260/run6157_full.sh`（MagicRoot 1.0.5 版：92,616 B，与 Hyperbreak 12-15 那份 104,751 B / 哈希不同）。
2. `run6157_full.sh`：`K6157=1`、`G7D=0`、`PROFILE_LOCAL=6157` → `G264_BASE=$D/g264/ksm-g5859-base.ko`
   （`assets/g264/` 里有 `ksm-g5859-base.ko` 418,176 B，vermagic 正好是本机 6.1.99-…-g5859fbdbad8c）。
3. 98260：`98260-g5859/exploit-android-key-ptr`（sha256 `25678da8…`，与 Hyperbreak 同一二进制，带符号 + DWARF）
   → UAF → stream 回收 → cred 覆写 → uid=0 → rootd 套接字 `/data/local/tmp/pc98260-root.sock`。
   默认 `MAGICROOT_98260_KSU=1` → `PC98260_KSU_SIG=1` → exploit 用同一条 `one_uaf(target)` 把
   `sig_enforce` 写 0（也就是 12-15 崩的那一步；今天这版跑过去了，现状 `sig_enforce=N` 可证）。
4. **g264-cga 分支**（脚本 1114–1262 行，g7d 之外的 6.1.x 都走这里，含 6.1.99）：
   - `g264/ko_slide_patch ksm-g5859-base.ko ksm-g5859.ko $SLIDE`（要求 `abs_symbols=225`、`stub_quads=220`、
     尺寸不变，并核对 `_printk` 与本地 kallsyms 一致）；
   - `insmod ksm-g5859.ko allow_shell=1 force_feature=su_compat:0`（通过 rootd su；模块 late-load 后
     切 SELinux enforcing，rootd 被切断）；
   - 判据 `/sys/module/kernelsu` 存在 + `ksud debug su` 能回 `uid=0` → `KSU_OK=1`、`KSU_METHOD=g264-cga`。
5. `su-g264/setup_su_app.sh`：装 `/data/adb/ksud`、`/data/adb/ksu/bin/su`，铺 `/data/local/tmp/route/m6/`
   （`su_optional.sh`、`su_overlay_helper`、`su_forward`），用 overlayfs 把 su 映射到 `/system_ext/bin/su`
   （CGA 模块没有 sucompat，只能这样给 shell/zygote 提供 `su`）；
6. 打开 `me.weishu.kernelsu` 管理器（`monkey -p ... LAUNCHER`）；
7. EXIT trap → `sig_restore_6157`（g264-cga 用 `ksud debug su` 跑 `sigparam 1`）→ 收尾 `exit 0`，APK 清理 magic 目录。

## 3. 与 12-15 Hyperbreak 那轮的区别

- 同一枚 98260 exploit、同一内核；区别在 scripts/资产版本：
  - Hyperbreak（旧）：`run6157_full.sh` 104,751 B，KSU 交接走 `try_manager_ko_6157`
    （从管理器 APK 抽 libksud.so 当 LKM 模板，vermagic 6.1.166-dirty），日志截断在
    `[ksu] zero sig_enforce attempt 1`，之后 kallsyms/verify 等文件重启后全 0。
  - MagicRoot 1.0.5（新）：`run6157_full.sh` 92,616 B，改用 `g264-cga` 复刻模块（vermagic 精确匹配）
    + `ko_slide_patch` + `insmod`，并新增 `find su provider`、`soft_reboot.lock` 防护、
    `restore_enforcing_after_fail`、`sig_restore_6157` 等收尾。
- 结果：新版把 KSU 模块 load 起来了（LKM live、ksud 通道可用、`su -c id` 为 uid=0）。

## 4. 需要留意的点

- `sig_enforce` 现在是 **N**：模块签名强制被关着（重启恢复）；脚本的 EXIT trap 想在结束前写回 1
  但实测没成功（可能 APK 在 trap 前已结束脚本并清理了 `/data/local/tmp/magic`，`sigparam` 不存在；
  或者 `ksud debug su` 通道没返回 `sig_enforce=Y`）。
- root 是 per-boot late-load：重启后 `kernelsu` 不在 `/proc/modules`，需要重跑 MagicRoot。
- 当前 SELinux Enforcing；rootd socket 与 exploit 进程仍在（勿杀）。
- 模块是精简“复刻”版（su_compat/kernel_umount 不支持），行为不同于官方 KernelSU；
  管理器能打开、模块列表能读，但依赖 sucompat 的功能会缺失。
