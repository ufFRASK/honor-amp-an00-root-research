# AVB / FEC 缺陷路线在本机的可行性验证（2026-12-14）

> 背景：社区流传一条「利用 dm-verity FEC 不被 hashtree 保护」的绕过思路，声称可在 BL 锁定、AVB 绿标的设备上直接修改 system 镜像并安装 Magisk（参考 [FEC_defect-System-Install_Magisk](https://github.com/andy1337/FEC_defect-System-Install_Magisk/)）。
> 本页记录在 **AMP-AN00** 上对该思路做的**只读**验证与结论。

## 1. 该思路的前提链

1. AVB 用 vbmeta 里的公钥验签体 + 校验分区哈希；大型分区改用 dm-verity（4 KiB 分块 + 哈希树）。
2. dm-verity 单字节损坏即整块 EIO，因此引入 **FEC（前向纠错）**：哈希校验失败时用分区尾部的 FEC 块修复数据并继续挂载。
3. FEC 块本身**不在哈希树覆盖范围内**，也无 FEC 保护 FEC；配合内核 `ignore_corruption` 语义，数据被改后仍可正常挂载。
4. 于是可以改 system 镜像（erofs inode 重定向）→ 劫持 init / 改 `.rc` / 换 SELinux policy → 得到“开机即 root”。

关键前提是第 2 步：**FEC 必须真的启用**。

## 2. 本机基线（`ro.boot.*`）

| 项 | 值 |
|---|---|
| `ro.boot.veritymode` | `enforcing` |
| `ro.boot.verifiedbootstate` | `green` |
| `ro.boot.flash.locked` / `vbmeta.device_state` | `1` / `locked` |
| `ro.boot.vbmeta.avb_version` / `size` | `1.2` / `73152` |
| 根挂载 | `/` ← `dm-15 (system-verity)`，**erofs**，ro |
| fstab（system/vendor/product/odm/system_ext…） | 只有 `avb`，**无 `fec` / `force_fec`** |

## 3. 关键判据：缺少 `*-fec` 设备

内核能力是有的：

```
CONFIG_DM_VERITY=y
CONFIG_DM_VERITY_FEC=y
CONFIG_EROFS_FS=y
CONFIG_EROFS_FS_ZIP=y
```

但运行时**没有为任何分区创建 FEC 设备**。Android 的 `fs_mgr` 只要启用 FEC，就必定为对应分区创建一个 `<name>-fec` 的 dm-linear 设备（FEC 区在分区尾部，需单独映射后作为 `fec_dev` 传给 dm-verity）。本机 `dm-*` 全量名称：

```
system_a  product_a  system_ext_a  vendor_a  vendor_dlkm_a  system_dlkm_a  odm_a
product_h_a  ai_model_a  cust_a  preas_a  preavs_a  version_a  preload_a
patch_hn-verity  system-verity  system_ext-verity  product-verity
product_h-verity  ai_model-verity  vendor-verity  vendor_dlkm-verity
system_dlkm-verity  odm-verity  cust-verity  preas-verity  preavs-verity
version-verity  preload-verity  userdata  hyperhold
```

**没有任何 `*-fec`**；`dmesg` 中也无 verity/FEC 相关输出（30 条 `fec` 匹配全是 `effec**tive**`）。

## 4. 旁证：本机的 verity 结构非标准

- **vbmeta 是重度链式结构**：`vbmeta_a` 内有 23 条 chain 描述符（`boot`、`eng_system`、`vbmeta_system`、`vbmeta_vendor`、`vbmeta_odm` …），每条带 1024 字节公钥（aux block 25152 字节中仅 24088 为描述符）；
- `vbmeta_system_a` 只有属性/链，**不含哈希树描述符**（desc 区仅 640 字节）——即 system 的 verity 元数据并非来自标准 vbmeta 位置；
- 存在厂商私有层 **`patch_hn-verity`**（hn = HONOR），说明 HONOR 在标准 dm-verity 之上又加了自己的映射；
- 启动容错敏感：`bootfail.boot_detector_enabled=1`、`OnFailurePanic` —— 改 system 失败基本直接 panic 并计入恢复计数。

即使将来出现类似 FEC 的绕过，也必须先逆向 `patch_hn-verity` 这一层。

## 5. 结论

**该 FEC 缺陷路线在本机（AMP-AN00 / 6.1.99-android14-11 / MagicOS 9）不成立**：FEC 内核能力存在但未启用，攻击链的第 2 步前提缺失。结合 vbmeta 链式结构与厂商私有 `patch_hn-verity`，“改 system 装 Magisk 实现开机即 root”的收益/风险比不可接受，**不推荐继续**。

现阶段可行路径仍为：
- 99491 临时 root + Caffeine 修改版 Magisk（[docs/09](09-99491-temp-root-magisk.md) 2026-12-06 节）；
- LSPosed 按 [docs/09](09-99491-temp-root-magisk.md)（2026-12-13 节）的两步流程（重启 zygote 时零模块 → 开机后 `4-enable-modules.sh` 恢复）。

## 6. 复现（全部只读）

```sh
# 1) AVB 状态
getprop ro.boot.veritymode; getprop ro.boot.verifiedbootstate; getprop ro.boot.flash.locked
# 2) 内核能力
zcat /proc/config.gz | grep -E "DM_VERITY|EROFS"
# 3) 是否创建了 FEC 设备（判据）
cat /sys/block/dm-*/dm/name | sort
# 4) fstab 是否有 fec 标记
cat /vendor/etc/fstab.qcom | grep -E "^system|^vendor"
# 5) 根挂载
grep " / " /proc/mounts
```
