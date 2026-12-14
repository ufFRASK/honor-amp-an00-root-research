# 进度汇报（截至 2026-12-14）

> 本页集中记录各条线的完整进度与当前状态，README 顶部只保留一句摘要。
> 每条的判据与实验细节见对应 docs 页。

## 1. 一句话现状

**99491 链路已在本机落地为「临时 root + Caffeine 修改版 Magisk」，su 弹窗、Zygisk-Next、LSPosed 均实测可用；98260 与 43499 均已收口（不是漏洞不成立，而是本机环境无法把它变成可控写并观测）；AVB/FEC 改机路线经只读验证判定不可行。**

## 2. 各线状态

| 线路 | 状态 | 关键结论 | 文档 |
|---|---|---|---|
| CVE-2026-99491（HID wacom 兄弟设备 `touch_input` UAF） | ✅ 已利用 | 本机取得临时 root（半持久，重启失效）；real_cred 伪造 + su daemon，SELinux permissive | [docs/09](09-99491-temp-root-magisk.md) |
| Caffeine 修改版 Magisk（30.7 / 30700） | ✅ 可用 | `nsenter -t 1 -m` 进 init 挂载命名空间启动；sepolicy 先于 magiskd；`zygisk=0` 交给 Zygisk-Next；su 走管理器弹窗 | [docs/11](11-magisk-boot-chain.md) |
| Zygisk-Next 1.5.3（880） | ✅ 可用 | 事后重启 zygote 后注入成功（`hook status: 3`、`preloaded 1/1`） | [docs/11](11-magisk-boot-chain.md) |
| LSPosed 2.2.x | ⚠️ 有条件可用 | 事后重启 zygote 时若配置里有启用模块，所有应用进程会在注入阶段卡死（10 s `start timeout`）→ 黑屏 2~3 分钟；规避：重启前暂存模块配置，开机后 `4-enable-modules.sh` 恢复 | [docs/12](12-lsposed-zygote-black-screen.md) |
| Vector v2.2（JingMatrix） | ❌ 同样不可用 | 与 LSPosed 同源，黑屏重现 | [docs/12](12-lsposed-zygote-black-screen.md) |
| CVE-2026-98260（POSIX CPU timer UAF） | ❌ 环境死 | 触发层成立；cred_jar 载体依赖 tracefs 分配跟踪，本机 SELinux 全拒 | [docs/02](02-98260-64560.md) |
| CVE-2026-43499（futex PI 栈上假 waiter） | ❌ 结案 | 载波几何与盖章已验证；消费阶段六次崩溃、六个假设全被否；本机无 oops 通道 | [docs/03](03-43499-carrier.md)、[docs/04](04-excluded-hypotheses.md) |
| AVB / FEC 改 system | ❌ 不可行 | 内核 `CONFIG_DM_VERITY_FEC=y` 但运行时**无任何 `*-fec` dm 设备**；vbmeta 为 23 条 chain 的重链式结构；另有厂商私有 `patch_hn-verity` | [docs/13](13-avb-fec-feasibility.md) |

## 3. 时间线

| 日期 | 事件 |
|---|---|
| 2026-11-14 ~ 11-20 | 43499 载波与伪造 waiter 实验；六次崩溃、六个假设被否；确认无 oops 通道 |
| 2026-11-15 | 候选面批次（eventpoll / kgsl / f2fs / perf / 厂商私有）逐面判据 |
| 2026-12-05 | 98260 收口；99491 打通临时 root；userspace Magisk 阶段汇报 |
| 2026-12-06 | 改用 Caffeine 修改版 Magisk，inv 命名空间启动链路成型（docs/11） |
| 2026-12-12 ~ 12-13 | LSPosed 黑屏定位：6 组对照实验锁定“事后重启 zygote + 有启用模块”的组合（docs/12）；同步生成 rootkit 与 TUTORIAL |
| 2026-12-14 | AVB/FEC 路线只读验证并判死（docs/13）；docs/12 与 docs/13 同步至本仓库 |

## 4. 当前使用流程（每次开机）

```
1) 提权 99491（oneclick / deploy.sh 菜单 2、4）
2) 1-activate.sh          激活 Magisk
3) 3-apply.sh             重启 zygote（LSPosed 模块配置被暂存为 *.hold）
4) 4-enable-modules.sh    桌面正常后恢复模块，新启动的应用即加载
```

⚠️ 第 4 步之后不要再重启 zygote；再重启需重走 3 → 4。

## 5. 已知限制

- 全部效果随重启消失（临时 root），需按上面流程重跑。
- 提权会改写内核对象（伪造 cred / uhid 锚点），长时间挂着 root 有延迟 panic 风险；建议用完即重启。
- LSPosed 的注入卡死未定位到源码级函数：dex2oat 包装器与注入 socket 两者尚无直接栈证据（设备未开 pstore）。
- 本机 `/apex/com.android.art/bin` 位于 quota 卷，与 LSPosed 的 dex2oat 包装器强相关，是当前最可疑的触发点。

## 6. 下一步（可选）

1. 为 LSPosed 注入卡死补一份线程栈证据（需在黑屏期间抓 `lspd` 状态，考虑用 magisk 服务拉起脱离 adbd 的采样进程）。
2. 摸清 HONOR 私有 `patch_hn-verity` 与 `*-verity` dm 设备的关系，作为 AVB 线的前置知识储备（只读）。
3. 在可读 pstore 的机型上接续 43499 的消费阶段定位。
