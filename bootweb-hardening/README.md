# BootWeb 硬化集成（G7615AV5 单机型）— 双 eth 候选

状态：**已入仓（bootweb-hardening/），未刷机、未实机验证，不得直接刷入生产设备。**
替换现二进制补丁前须完成：TTL 恢复管理面 → devmem 验证按键 GPIO →
备份 middle → 主人批准 → 按键进恢复台与正常启动双验收。

以 czghzh/BootWeb@7e8e2c6afd4b 为骨架（GPL-2.0，见 LICENSE 与
PROVENANCE.md），移植现二进制 G7615AV5 机型完善（DTS217 FDT 变换、
bootcmd、单机型锁板、ih_name 精确绑定、LED 全 SR 映射），修复审计
Critical/Required：物理按键确认门控（全部破坏性操作与 backup）、
严格 HTTP 统一解析（根除双空格 stale-buffer）、单上传所有者、
sysupgrade CONTROL/机型/fwtool metadata 强校验、raw UBI 结构预验、
rebuild 好块下限前置、flash 逐页回读+坏块 remap、OEM 三路互锁、
env/ZXBW fail-closed、ECC 不可纠传播。设计与剩余风险见 DESIGN.md。

## 构建

双 eth 候选，同一共享逻辑（见 DESIGN.md「eth / LED 决策」与
ETH-HOOK.md 协议记录/实机顺序）：

- `bootweb-g7615av5-native.uImage`：原生 ZX279133 驱动，
  PINMUX/PHY 魔数未经本机验证。
- `bootweb-g7615av5-uboothook.uImage`：借 U-Boot eth0，
  不初始化 PINMUX/PHY/NPPT。

需要 aarch64-linux-gnu-gcc（CI 同款，见 .github/workflows/bootweb.yml
双变体矩阵）：

    make -C bootweb clean all
    python3 tools/check_artifact.py --variant native \
        --elf bootweb/bootweb-native.elf \
        bootweb/bootweb-g7615av5-native.uImage
    python3 tools/check_artifact.py --variant uboot-hook \
        --elf bootweb/bootweb-uboothook.elf \
        bootweb/bootweb-g7615av5-uboothook.uImage

本地无交叉 GCC 时可用 clang --target=aarch64-linux-gnu + ld.lld
验证编译/链接；正式产物以 CI GCC 构建为准。两版均未实机验证。

## 测试

    tests/run_tests.sh            # 含 generic 候选实物 FDT/sysupgrade 断言
    python3 tools/check_artifact.py --self-test   # 门禁反例（含空桩形态）

主机测试计数口径：test_http_parse 30、test_gate 37、test_eth_hook
55、test_image_check 25、test_fdt_patch 21，合计 168（generic 候选
实物路径；合成模式 30/37/55/20/12=154）。artifact 门禁 self-test
17 例，含双向错变体与折叠常量形态拒绝。

## 目录

- bootweb/ 裸机源码 + ctl/（设备侧工具）+ install_from_telnet.py
- bootweb/board.h 机型契约单一来源（model/ih_name/bootcmd/兜底）
- bootweb/{http_parse,gate,image_check,fdt_patch,eth_hook_logic}.h 纯逻辑头（主机可测）
- bootweb/eth_backend.h 变体选择；eth_zx279133_hw.h 原生驱动；
  eth_uboot_hook.h U-Boot hook 后端；ETH-HOOK.md 协议证据与实机顺序
- tests/ 主机测试；tools/ artifact 门禁；CI 在仓库 .github/workflows/bootweb.yml（双变体矩阵）

## 未决（实机）

双 eth 候选均未实机（先测 uboothook，顺序/判定/回退见
ETH-HOOK.md）、PINMUX1 常量、LED SR11 语义、按键 pinmux/方向、
RAM magic 跨 reset 存活、DHCP/网口速率、hook 槽位在本机 U-Boot
版本命中与 eth0 物理口——见 DESIGN.md「eth / LED 决策」与文末
下一阶段设计。env/ZXBW/BootWeb 双副本、
backup manifest、签名验证为下一阶段，不得宣称已解决。
