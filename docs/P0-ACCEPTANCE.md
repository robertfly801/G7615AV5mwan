# P0 修复与实机验收清单（2026-12-22）

状态口径：代码已入仓并过 CI gates ≠ 实机验通。设备当前失联待 TTL
恢复，以下每项在台架/恢复后逐项验收，全部通过前不发正式版
（docs/RELEASE.md 恢复链阻断项）。

## 已修复（提交见 git log，编号为审计编号）
- C1/H7 布局单一描述 zte_layout.sh + preinit fail-closed + DTS chosen 握手
- C3/C4/H8 sysupgrade 布局前置判定 + 事务化单槽升级 + LEB 预算
- C2 zte-boot OEM 互锁（BootWeb 网页侧无源码，未闭合）
- C5 legacy 刷机本地预检 + 精确几何 + sysupgrade -T 前置
- H1 Reset gpio1.9 + WPS/WLAN + 长按 ≥5s factoryreset
- H2 BootWeb 按键补丁入仓（toolkit/tools/bootweb-buttonfix/，未实机验证）
- N-02 failsafe 驱动内建 + lan2
- N-01/N-05 配置自愈 + br-lan ports 修复
- S-01/S-02 无开放 WiFi / 空密码 SSH 关 / LuCI HTTPS（ssl 门禁）
- S-03 autosamba/automount 默认收紧
- S-04 Prism 控制 API 强制 secret + CORS 关

## 未闭合缺口（不假装完成）
1. BootWeb uImage 无源码：C2 网页侧互锁、H6 API 鉴权、H7 patcher 侧
   校验、H2 trial 回落均无法实现；须补源码或可复现构建（P1/P2）。
2. 首启向导（luci-app-zte-setup）未做：当前为有线首设，LuCI 空密码
   登录在设密前仍存在于有线 LAN（P1）。
3. Prism ctrl_listen 默认 0.0.0.0 靠 secret 鉴权；loopback+反代另行立项。
4. 统一布局正式 DTS 变体（H7 根治期）未做，需先验证多配置 FIT。

## 实机验收顺序
1. TTL 恢复后：devmem 0x10d10054 16 按住/松开 Reset，bit9 翻转；
   WPS 0x10d10094 bit15、WLAN 0x10d100d4 bit0 同测。
2. 备份 middle 分区 → 刷 BootWeb 按键补丁 → 按住 Reset 上电进
   BootWeb；不按正常启动。
3. 候选固件刷机后：短按重启、长按 ≥5s factoryreset；failsafe
   lan2 ping/telnet；故意禁用 br-lan/清空 ports/lan 改 dhcp 各重启
   一次自愈；lan1 作 wan2 与改网段不被改动。
4. sysupgrade：正常保配置升级、超尺寸镜像检查期拒绝、注入写失败
   hold 不重启、kernel1 头部 CRC 升级前后一致。
5. 安全：首启无开放 SSID、随机 key 双频一致、SSH 空密码被拒、
   LuCI https+301、插 USB 无 guest 共享、Prism 9090 无 secret 401。
6. zte-boot oem 在统一布局被拒且 ZXBW 不变。
