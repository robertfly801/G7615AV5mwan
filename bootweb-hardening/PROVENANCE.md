# Provenance

- 上游：https://github.com/czghzh/BootWeb
- 钉版 commit：7e8e2c6afd4b174580030658791108553bd66ce6
- 引入日期：2026-12-25
- 许可证：GPL-2.0（上游 README 声明 GPL v2.0，多数源文件带
  `SPDX-License-Identifier: GPL-2.0`；本树附完整 GPL-2.0 文本 LICENSE，
  补齐缺失文件的 SPDX 标识。不宣称 or-later。）
- 引入范围：bootweb 裸机源码（main/hw/ubi_flash/eth_httpd/webui/start.S/
  bootweb.ld/eth_zx279133_hw.h）、ctl/zx_bootweb_ctl.c、mkimage_standalone.py、
  install_from_telnet.py。未引入：ZX279131/132 与其他机型路径、
  windows/macos flasher。
- 现二进制对照：toolkit bootweb-g7615av5.uImage
  SHA256 50733d11ac01b25ce84fb8f631845090b9ea8f81fe3461bae76dddc4f306df9c
  （G7615AV5 单机型分叉，逆向结论见审计报告附录）。自其移植的逻辑：
  DTS217 FDT 变换规则、bootcmd 机型适配形态（末段改为 RAM magic 进
  Web）、ih_name `G7615AV5 BootWeb` 精确绑定、单机型写死、LED 全 SR
  映射。未移植：按键空桩、env 重写条件。
- eth U-Boot hook 变体（2026-12-25 双候选）：协议事实（gd 偏移、
  eth_device 字段偏移、recv 指令模式、调用约定）由上述二进制反汇编
  恢复，证据表见 ETH-HOOK.md；实现（eth_uboot_hook.h /
  eth_hook_logic.h / start.S hook 汇编）为按协议事实新写的原创代码，
  未复制二进制代码，且多处 fail-closed 加强与二进制不同（槽位范围/
  初值/事后校验、RX 重入保护、state 不回写、失败诊断循环）。
- 本地修改清单：见 DESIGN.md 各节与 git 式逐文件注释；要点为物理确认
  门控、HTTP 统一严格解析、镜像强校验、OEM 互锁、env/ZXBW fail-closed、
  ECC 传播、板型锁 G7615AV5、双 eth 变体（native / uboot-hook，
  eth_backend.h 编译期选择）。
- 分发说明：本树为公开仓 G7615AV5mwan 的候选集成内容；分发含修改版
  BootWeb/ctl 的固件或工具包时，须同仓提供对应源码与构建说明（GPL-2.0）。
