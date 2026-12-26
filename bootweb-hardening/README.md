# BootWeb 硬化集成（G7615AV5 / G7615V2 双机型档）— 双 eth 候选

状态：**已入仓（bootweb-hardening/），未刷机、未实机验证，不得直接刷入生产设备。**
替换现二进制补丁前须完成：TTL 恢复管理面 → devmem 验证按键 GPIO →
备份 residence 分区（AV5 middle / V2 dbus）→ 主人批准 → 按键进恢复台与正常启动双验收。

以 czghzh/BootWeb@7e8e2c6afd4b 为骨架（GPL-2.0，见 LICENSE 与
PROVENANCE.md），移植现二进制 G7615AV5 机型完善（DTS217 FDT 变换、
bootcmd、单机型锁板、ih_name 精确绑定、LED 全 SR 映射），修复审计
Critical/Required：物理按键确认门控（全部破坏性操作与 backup）、
严格 HTTP 统一解析（根除双空格 stale-buffer）、单上传所有者、
sysupgrade CONTROL/机型/fwtool metadata 强校验、raw UBI 结构预验、
rebuild 好块下限前置、flash 逐页回读+坏块 remap、OEM 三路互锁、
env/ZXBW fail-closed、ECC 不可纠传播。设计与剩余风险见 DESIGN.md。

## 构建

机型档（编译期选择，board_g7615av5.h / board_g7615v2.h 单源）×
双 eth 候选 = 4 构建，同一共享逻辑（见 DESIGN.md 与 ETH-HOOK.md）：

- `bootweb-g7615av5-{native,uboothook}.uImage`：AV5，统一 UBI 185MiB，
  LED 移位寄存器，ih_name `G7615AV5 BootWeb`。
- `bootweb-g7615v2-{native,uboothook}.uImage`：V2（vid=77），统一 UBI
  184MiB（尾 1MiB BBT 保留，185 形态会侵入 BBT 不可用），LED 直连
  GPIO（电信实测表），Reset 单键门控，ih_name `G7615V2 BootWeb`。
- native = 原生 ZX279133 驱动（PINMUX/PHY 未经实机验证）；
  uboothook = 借 U-Boot eth0，不初始化 PINMUX/PHY/NPPT。
- 跨机型自更新由 ih_name 精确比较互拒；跨 eth 变体允许（仍需物理门控）。

需要 aarch64-linux-gnu-gcc（CI 同款，.github/workflows/bootweb.yml
四格矩阵）：

    make -C bootweb clean all
    python3 tools/check_artifact.py --board g7615av5 --variant native \
        --elf bootweb/bootweb-g7615av5-native.elf \
        bootweb/bootweb-g7615av5-native.uImage
    python3 tools/check_artifact.py --board g7615v2 --variant uboot-hook \
        --elf bootweb/bootweb-g7615v2-uboothook.elf \
        bootweb/bootweb-g7615v2-uboothook.uImage

本地无交叉 GCC 时可用 clang --target=aarch64-linux-gnu + ld.lld
验证编译/链接；正式产物以 CI GCC 构建为准。两版均未实机验证。

## 测试

    tests/run_tests.sh            # 含 generic 候选实物 FDT/sysupgrade 断言
    python3 tools/check_artifact.py --self-test   # 门禁反例（含空桩形态）

主机测试计数口径：AV5 轮 test_http_parse 30、test_gate 37、
test_eth_hook 55、test_image_check 25、test_fdt_patch 22；V2 合成轮
test_fdt_patch 13、test_image_check 20（216→184 变换、错机型源尺寸
与 CONTROL 互拒）。artifact 门禁 self-test 20 例，含双向错变体、
双向错机型与折叠常量形态拒绝。

## 目录

- bootweb/ 裸机源码 + ctl/（设备侧工具）+ install_from_telnet.py
- bootweb/board.h 机型分发；board_g7615av5.h/board_g7615v2.h 机型契约单一来源
- bootweb/{http_parse,gate,image_check,fdt_patch,eth_hook_logic}.h 纯逻辑头（主机可测）
- bootweb/eth_backend.h 变体选择；eth_zx279133_hw.h 原生驱动；
  eth_uboot_hook.h U-Boot hook 后端；ETH-HOOK.md 协议证据与实机顺序
- tests/ 主机测试；tools/ artifact 门禁；CI 在仓库 .github/workflows/bootweb.yml（机型×eth 四格矩阵）

## 未决（实机）

双机型双 eth 候选均未实机（先测 uboothook，顺序/判定/回退见
ETH-HOOK.md）、PINMUX1 常量、LED SR11 语义（AV5）/直连极性（V2）、
按键 pinmux/方向、V2 dbus 占用与 OEM root mtdblock13、
RAM magic 跨 reset 存活、DHCP/网口速率、hook 槽位在本机 U-Boot
版本命中与 eth0 物理口——见 DESIGN.md「eth / LED 决策」与文末
下一阶段设计。env/ZXBW/BootWeb 双副本、
backup manifest、签名验证为下一阶段，不得宣称已解决。
