# G7615V2 免拆刷机与不死恢复（离线实施，实机未验）

状态：**离线代码完成，未连接设备、未刷机、未实机验证。** 本文是实机
阶段的操作契约；每一步的预期输出与红线先于动手确认，任一检查不符
立即停下，不要绕路、不要盲试入口。

## 机型事实（审计结论）

- ZTE ZXHN G7615V2，ZX279133（133s 安全启动），vid=77，HW V2.0，
  512MiB RAM / 256MiB SPI-NAND。**不是 ZX279132**，一代 G7615 的
  工具/BootWeb/DTS 一律不可用。
- 分区：u-boot 0/3MiB（env @0x280000）、others 3MiB/2MiB、
  parameter tags 5MiB/2MiB、wlan 7MiB/2MiB、usercfg 9MiB/8MiB、
  dbus（电信）/preplugin（联通）0x01100000/6MiB、
  kernel1 0x01700000/48MiB、kernel2 0x04700000/48MiB、
  framework/framework1/plugin_data 后段，尾 1MiB BBT @0x0ff00000。
- 统一 UBI 形态为 **bootweb-184**（UBI @0x04700000/184MiB）：
  AV5 的 185 形态会侵入尾 BBT，禁止套用。
- 双 WAN 为可选功能，默认单 WAN；不限定主路由/光猫/备用机定位。

## 红线

1. mtd0（u-boot）严禁擦写；133s 熔丝验签，损坏通常只能拆机编程器救。
2. 前 23MiB 校准/身份分区与尾 BBT 只读保留；parameter tags 含
   SN/LOID/BOSA 校准，永不写他机备份。
3. env 是单点：改前完整备份，bootcmd 必须保留 `; zxboot` 回落尾，
   先验证回落行为再改主路径。
4. AV5/V2 镜像互拒：vid（104/77）、ih_name
   （`G7615AV5 BootWeb`/`G7615V2 BootWeb`）、sysupgrade CONTROL
   BOARD、分区名（middle/dbus）四重校验，任一不符拒绝。
5. PHY 批次（RTL8226B/8221B vs ZX279051）未定版前不写死 DTS
   compatible；现 DTS 用通用 C45 compatible，实机确认批次后评估。

## 实机阶段顺序（主人放行后）

1. **只读定版**：Telnet 登录权限/写保护、`/proc/mtd` 实测分区序、
   `/proc/cmdline` 的 vid 与 root 槽位、双槽版本、env 安全字段
   （身份/凭证打码）、dbus 内容清单。任一与上表不符停下汇报。
2. **全分区备份**并回拉校验哈希，尤其 u-boot/env、others、
   parameter tags、wlan、usercfg、dbus、双 kernel 槽。
3. **按键验证**：devmem 验 Reset gpio1.9 按下/释放 bit9 翻转
   （`0x10d10054` 低有效）；WPS/WLAN 按键 GPIO 未知，不猜引脚。
4. **零写验证优先**：内存 initramfs 验证，或受控空闲槽范式
   （写空闲 kernel 槽 + env bootcmd 绕 zxboot 私有验签链，
   保留 zxboot 回落）。N30 的 bootm 绕签行为须先实测确认，
   不得假设与 P1N7/P1N25 相同。
5. **BootWeb 双验收**：先 uboothook 变体（正常启动 + 按键进
   恢复台），后 native 变体（网口/PHY/LED/按键）。双验收未完
   不宣称不死恢复。
6. **固件验收**：V2 sysupgrade（bootweb-184 事务）、PON 注册、
   可选双 WAN（lan1 从 br-lan **取消勾选**，不是禁用）。

## 工具对应

- BootWeb 镜像：CI 四格产物 `bootweb-g7615v2-{uboothook,native}.uImage`
  + `zx_bootweb_ctl-g7615v2`（bootweb-hardening/）。
- 安装器：`bootweb-hardening/bootweb/install_from_telnet.py --board g7615v2`
  （身份 vid=77 + dbus 分区 + ih_name + board marker 四重校验，
  强制备份后才安装；实机未验）。
- **硬前置（2026-12-27 实机定版）**：电信版 dbus 挂载 jffs2 rw
  于 `/usr/local/ct`。运行安装器前必须停相关服务并
  `umount /usr/local/ct`，确认 mount 表无 mtdblock8；安装器
  检测到驻留分区仍挂载会拒绝（不自动 umount、不杀进程）。
  umount 失败停下查占用，不强写。
- 设备侧：`zte-boot` 运行时识别机型，跨机型 BootWeb 更新互拒。
- AV5 工具 `flash_g7615av5.py` 对 V2 必须拒绝（机型/布局校验），
  不得改名套用。
