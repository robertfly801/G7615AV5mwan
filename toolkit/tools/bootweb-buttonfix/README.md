# G7615AV5 BootWeb 按键修复研究（2026-12-22）

## 根源（反汇编实证）

BootWeb uImage（`tools/bootweb-g7615av5.uImage`，62,748 字节，load/entry 0x8f000000）
每次开机都由 U-Boot 从 middle 分区加载运行：bootcmd 先 `bootm` BootWeb，
它读 ZXBW 状态块决定进恢复台/原厂/ZWRT，正常模式下还有 3 秒
"Hold Reset button within 3s for Web recovery..." 窗口（VA 0x8f008bf8 起的循环，
每 10ms 轮询、累计按住 50×10ms=0.5s 判定按下）。

但轮询调用的 button_read()（VA 0x8f000b3c）是空桩：

    0x8f000b3c: mov w0, wzr
    0x8f000b40: ret

永远返回 0（未按下），所以按键入口从未工作过，与 README 说法一致。

## 硬件参数（源码核对）

- Reset 键：gpio1 pin 9，GPIO_ACTIVE_LOW
  （fxfall/ZWRT `zx279133-zte-g7615av5.dts` keys/button-reset；
  WPS=gpio2.15，WLAN=gpio3.0）
- gpio1 基址 0x10d10040（`zx279133.dtsi`）
- GPIO 寄存器：DIR=0x00（1=输出），DATA=0x14，SET=0x18，CLEAR=0x1c
  （`target/linux/zte/patches-7.3/120-gpio-zx279133.patch`）
- 故按键状态 = bit9 of `*(volatile uint16_t *)0x10d10054`，0=按下。

## 补丁

`patch_bootweb_button.py` 在 3 秒循环调用点（VA 0x8f008c30）内联读 GPIO，
替代空桩调用；代价是去掉该窗口的 LED 闪烁（纯装饰）。重算 uImage
data CRC 与 header CRC。产物 `bootweb-g7615av5-buttonfix.uImage`，
SHA256 1a9783bbc9282414916eba9a229eb1fcce06fa9d03f12859e9bebb1a3b48be62，
反汇编与 CRC 已验证。**未实机验证。**

## 刷入方式（设备恢复管理面之后）

任选其一：
1. SSH：`zte-boot update-bootweb bootweb-g7615av5-buttonfix.uImage`
2. BootWeb 页面自更新入口（页面有 BootWeb 更新按钮）

刷前备份 middle 分区。刷后验收：断电，按住 Reset 上电并保持，
3 秒窗口内累计按住 0.5s 应进 BootWeb（192.168.1.1）；
不按则正常进 ZWRT。

## 未验证风险

- pinctrl mux：gpio1.9 在 U-Boot 阶段是否已切到 GPIO 功能。
  BootWeb 自身用 gpio1.7/10/11 驱动 LED 移位寄存器，推测 mux 已就绪，
  但 Reset 脚未实测。验证法：系统恢复后 SSH 里
  `devmem 0x10d10054 16` 按住/松开 Reset 看 bit9 是否翻转；
  若不翻转需在补丁里加 pinctrl 配置（需先查 pinctrl 寄存器表）。
- DIR 位：默认应为输入；若 bit9 恒定，查 `devmem 0x10d10040 16` bit9。

## 配套：系统内长按 Reset 恢复出厂

BootWeb 按键修好后解决"开机进恢复台"；系统已启动但配置损坏
（如本次 br-lan 被禁用）时，长按 Reset 应能 firstboot。
ZWRT 的 gpio-keys 已有 reset 事件，建议在 +mwan3 固件 overlay 加
`/etc/hotplug.d/button/` 处理脚本：reset 长按 ≥5s 执行
`firstboot -y && reboot`。待主人批准后并入自动编译仓库，
并在实机验证 $BUTTON/$ACTION/$SEEN 取值。
