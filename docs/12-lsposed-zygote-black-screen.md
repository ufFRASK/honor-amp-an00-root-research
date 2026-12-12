# LSPosed / Vector 在「事后重启 zygote」时导致黑屏的定位（2026-12-13）

> 本页记录 AMP-AN00 上「启用 LSPosed 后系统黑屏 2~3 分钟、强制重启才能恢复」的完整排查结论与规避方案。
> 结论与 [docs/11](11-magisk-boot-chain.md) 的启动链路配合使用：链路本身没问题，问题出在**重启 zygote 的时机**上。

## 1. 现象

- Caffeine 修改版 Magisk 激活后，为让 Zygisk-Next 注入，必须重启一次 zygote。
- 只要 LSPosed（`zygisk_lsposed`）参与了注入，重启 zygote 后：
  - 屏幕长时间停在开机第二屏（或直接黑屏），2~3 分钟进不了桌面；
  - 无线 adb 在 framework 重启期间短暂不可达（adbd 随框架一起重启），取证窗口很短；
  - 最终多为系统自行重启（部分机型装了自动救砖模块时会表现为「panic 后自动重启」）。
- 用 Caffeine 管理器自带「激活模块」则能正常开机、Zygisk 正常，但 LSPosed 显示未激活。

## 2. 对照实验（全部在真机完成）

| # | 条件 | 结果 |
|---|---|---|
| A | Zygisk-Next 在、`zygisk_lsposed` 启用 | ❌ 黑屏，42 个进程全部 `start timeout` |
| B | Zygisk-Next 在、`zygisk_lsposed` **disable** | ✅ 正常进桌面 |
| C | 杀掉 `zn-daemon` 后重启 zygote（完全无 Zygisk） | ✅ 正常进桌面 |
| D | `zygisk_lsposed` 启用，但**所有 Xposed 模块 app 冻结** | ❌ 仍然黑屏 |
| E | 启用 `zygisk_lsposed`，但把 `modules_config.db`（模块配置）**清空**（零模块） | ✅ 正常进桌面 |
| F | 换成 Vector（JingMatrix v2.2 / 3080，同为 Zygisk 模块） | ❌ 同样黑屏 |

由此排除：**与具体 Xposed 模块无关**（D）、**与 Zygisk-Next 无关**（B/C）、**不是 LSPosed 与 Vector 的实现差异**（F）。
唯一决定因素是「重启 zygote 时 LSPosed 的模块配置里是否有启用的模块」（E）。

## 3. 证据链（logcat，一次黑屏的完整时序）

```
00:37:02 zn-daemon64: ** new zygote process: 16842 /system/bin/app_process64 name=zygote
00:37:03 zn-daemon64: zygote 16842 hook status: 3
00:37:03 zn-daemon64: ** inject success for 16842
00:37:06 zn-daemon64: nscleaner for zygote started
00:37:06 zn-daemon64: [zn-zygisk-loader64,0,16842,16842]preloaded 1/1 modules
00:37:07 LSPosedService: LSPSystemServerService: starting new bridge
00:37:28 LSPosedService: system restarted...
00:37:28 LSPosed : mount dex2oat /apex/com.android.art/bin/dex2oat64
00:37:28 LSPosed : mount dex2oat /apex/com.android.art/bin/dex2oat32
00:37:35 LSPosed : cleanup dex2oat wrapper in zygote 16842 ns
00:37:38 起  Zygote: Forked child process ...（systemui / launcher / settings / phone ...）
00:38:28 LSPosed : Failed with Broken pipe(32): write
```

- 新 zygote 注入成功（`hook status: 3`），LSPosed 只在**新** zygote 里重新安装注入通道；
- 它把 `/apex/com.android.art/bin/dex2oat{64,32}` 换成自己的包装器（用来编译 Xposed 模块代码）；
- 之后每个新 fork 的应用进程都卡在「还没打印任何 ART 日志」的阶段，10 秒后被 AMS 以 `start timeout` 杀掉；
- 系统侧表现：`mSystemBooted=false`、`windows=0`、`com.android.systemui` 偶发启动后 7 秒内消失 → 全黑。

旁证：该机型 `/apex/com.android.art/bin` 位于 quota 卷（`installd: Found quota mount /dev/block/dm-29 at /apex/com.android.art/bin/dex2oat64`），
与 LSPosed 的 dex2oat 包装器强相关；零模块时不会走到这条路径，因此不触发。

## 4. 为什么「之前成功过一次」

那次成功只说明**守护进程起来了**：管理器显示「已激活」，system_server 里能看到模块 hook 记录。
但 LSPosed 对**普通应用进程**的模块注入从未成功过——一旦有模块进入注入路径，就是第 3 节的黑屏。
Caffeine 管理器「激活模块」之所以能开机，是因为它没有在 LSPosed 有模块配置的情况下重启 zygote。

## 5. 规避方案（已实装到 rootkit）

思路：**让新 zygote 以「零模块」启动**，桌面起来后再把模块配置还给 LSPosed。

| 步骤 | 动作 |
|---|---|
| 1 | 提权（99491） |
| 2 | `1-activate.sh` 激活 Magisk |
| 3 | `3-apply.sh`（委托 `2-fixzygisk.sh`）：先把 `/data/adb/lspd/config/modules_config.db*` 改名为 `*.hold` 并 `pkill lspd`，再 `kill -9 zygote64` |
| 4 | 桌面正常后跑 `4-enable-modules.sh`：把 `*.hold` 改回原名、重启 `lspd` |
| 5 | 打开目标应用即加载模块（模块只对之后启动的进程生效） |

要点与坑：

- **第 4 步之后不要再重启 zygote**：再重启会重新触发注入卡死，需要重走 3 → 4。
- 暂存/恢复的是 `modules_config.db`，因此 scope（作用域勾选）一并保留，不需要手动重选应用。
- `3-apply.sh` 已改为「只重启 zygote、不重复激活 magiskd」：重复激活会让 magiskd 重建 worker 并对已挂载路径二次 bind（`bind_mount ... ENOENT`、`symlink ... EEXIST`），属于另一条独立的软砖诱因。
- `1-activate.sh` 增加幂等保护：同 boot 已激活则只补 `--service` 并打印 `[skip]`，不再重复全套激活。

## 6. 取证过程中遇到的两个坑

| 坑 | 说明 |
|---|---|
| `Frosty` 模块 | 默认 `ENABLE_LOG_KILLING=1`，把 `/system/bin/logcat`、`logd` 替换成 `exit 0` 的空壳，导致所有 `logcat` 抓取都是 0 字节；需 `touch /data/adb/modules/<Frosty 模块目录>/disable` 或改配置后才能取证 |
| `RescueBrick` 模块 | 自动救砖：黑屏超时后会主动重启设备，容易与「内核 panic」混淆；排查期间建议 disable |

## 7. 未解决 / 边界

- 根因仍未定位到 LSPosed 源码级具体函数（阻塞点落在 dex2oat 包装器还是注入 socket 尚无直接栈证据，设备未开 pstore）。
- 该规避方案要求每次开机执行「重启 zygote → 恢复模块」两步，属于本方案的结构性代价：Magisk 是**开机后**才起来的，无法在 boot 阶段完成注入。
- Vector 同样受影响，不建议作为 LSPosed 的替代品。
