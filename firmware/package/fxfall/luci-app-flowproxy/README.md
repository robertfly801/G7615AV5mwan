# luci-app-flowproxy (ZWRT)

面向 ZWRT（ZTE ZX279133 / ZX279132）的旁路由透明分流插件，支持规则分流、双栈 IPv6 策略、DNS 转发、内存去广告与离线自动切回直连。

本项目基于 [@0x5826](https://github.com/0x5826) 的 [`0x5826/openwrt-packages-extras`](https://github.com/0x5826/openwrt-packages-extras) 中的 `luci-app-flowproxy` 二次开发，针对中兴平台的 NPU 硬件流表卸载和低开销运行需求做了重构。

## 功能概览

- **透明分流**：基于 `nftables`（`fw4`）将指定流量导向旁路由，国内/Apple/Microsoft 365/私有网段及白名单设备直连。
- **硬件卸载协同**：直连与回程数据面配合中兴 NPU（`fw4` 硬件流表卸载）转发，降低 CPU 占用。
- **双栈 IPv6**：支持 IPv6 直连、智能双栈（国内直连 + 过滤代理域名 AAAA）与双栈分流。
- **DNS 与去广告**：内置 `flowproxy-dns`，在 CPU 内存中完成域名分流、去广告（支持 AdGuard/ABP、hosts、dnsmasq、纯域名列表及 CNAME 追踪拦截）和 RFC 2308 负缓存；去广告运行在 CPU 内存（`tmpfs`），不占用 NPU 流表。
- **健康检测与自愈**：`guard.sh` 定时巡检旁路由与节点连通性，离线时自动切回直连和本机 DNS。

## 相对上游的主要改动

上游原版为 `1.0.3-r2` 纯脚本包（`LUCI_PKGARCH:=all`），ZWRT 分支当前为 `2.0.0-r7`，主要变更如下：

- **原生 C 组件（`src/`）**：新增 `flowproxy-engine`、`flowproxy-dns`、`flowproxy-health`，替代高频脚本逻辑；NPU 路径由 SE-DDR 迁移至 FPSM v4。
- **分流与去广告（`r1`–`r7`）**：
  - 增加双栈 IPv6 策略、Apple / Microsoft 365 服务 IP 分流与域名直连预热。
  - 增加内存哈希表去广告引擎，支持 CNAME 伪装追踪拦截、NXDOMAIN SOA 负缓存、64 KiB arena 批分配编译，并修复 `address=/dom/#` 误判放行及行尾注释解析问题。
  - 修复非对称 `ct-invalid` 在 `ct_fastpath` 下触发异常 `NFT_BREAK` 的问题。
- **低 CPU 抖动优化（`r6`）**：
  - `guard.sh` 改用 `nft -t list table` 跳过大集合序列化，增加配置指纹缓存与零 fork 读取，精简 `socks5` 探活冗余 `arping`。实测单周期 fork 数 `81 → 9`，守护进程 CPU 占用下降约 90%。
  - `update_service_ips.sh` 在精简版 `curl` 固件下自动回退至 `uclient-fetch` / `wget`，支持失败重试并在下载失败时保留已有规则文件。
- **LuCI 25.12 适配**：统一弹窗、通知与响应式交互，重写界面文案与中英文翻译。

## 目录结构

```text
luci-app-flowproxy/
├── Makefile                    # OpenWrt 包定义与安装/清理脚本
├── README.md                   # 插件说明与上游致谢
├── htdocs/                     # LuCI 前端视图 (flowproxy.js)
├── po/                         # i18n 模板与中文翻译
├── root/                       # UCI 默认配置、init.d、分流与守护脚本、RPCD 接口
└── src/                        # C 引擎 (flowproxy-engine / dns / health)
```

## 上游致谢

- **原始项目**：[`0x5826/openwrt-packages-extras`](https://github.com/0x5826/openwrt-packages-extras)（作者 [@0x5826](https://github.com/0x5826)）— 感谢原作者提供了 `fw4` 透明分流、DNS 协同、故障切换与现代 LuCI 架构设计。
- **基础生态**：[OpenWrt](https://openwrt.org/) / [ImmortalWrt](https://immortalwrt.org/)、[LuCI](https://github.com/openwrt/luci)、[Netfilter / nftables](https://netfilter.org/)、[iproute2](https://wiki.linuxfoundation.org/networking/iproute2)、[iputils](https://github.com/iputils/iputils)、[cURL](https://curl.se/) 以及各公开 GeoIP / Chnroute / AdBlock 规则维护者。

## 问题反馈

本目录为 **[fxfall/ZWRT](https://github.com/fxfall/ZWRT)** 维护的定制版本，非上游官方构建。

- ZWRT 固件中的问题请提交到 **[fxfall/ZWRT Issues](https://github.com/fxfall/ZWRT/issues)**，勿因本分支改动打扰上游作者。
- 通用 OpenWrt 设备请直接使用上游 [`0x5826/openwrt-packages-extras`](https://github.com/0x5826/openwrt-packages-extras)。

## 开源协议与引用说明

- **上游代码**：版权归原作者 `@0x5826` 及 [`0x5826/openwrt-packages-extras`](https://github.com/0x5826/openwrt-packages-extras) 所有（当前上游根目录未附带独立 `LICENSE` 文件，若后续补充以上游声明为准）。
- **ZWRT 修改部分**：脚本与 C 代码遵循 [GPL-2.0-only](https://www.gnu.org/licenses/old-licenses/gpl-2.0.html)，LuCI 界面与适配层参考 [Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0)。
- **二次分发**：请保留上游 `0x5826/openwrt-packages-extras` 与 `fxfall/ZWRT` 的署名链接，标注自行修改内容，并遵守对应许可证要求。
- **免责声明**：本软件按“现状”（AS IS）提供，不作任何明示或暗示担保，仅用于合法的网络路由治理与学习研究，使用风险由使用者自行承担。
