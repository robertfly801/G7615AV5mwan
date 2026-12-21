# G7615AV5mwan

ZTE ZXHN G7615AV5（移动版 vid=104）ZWRT Full 固件自动编译：上游
[vhu231/ZWRT-G7615AV5](https://github.com/vhu231/ZWRT-G7615AV5) /
[vhu231/ZWRT-Mod](https://github.com/vhu231/ZWRT-Mod) 发布正式版后，
自动按其 Stage 2 Full 配方复刻编译，并注入
[dl12345/mwan3](https://github.com/dl12345/mwan3)（mwan3-nft）+
[dl12345/luci-app-mwan3](https://github.com/dl12345/luci-app-mwan3)，
产物发布到本仓库 Releases（pre-release，未实机验证）。

- 触发：每天 11:17（Asia/Shanghai）轮询上游正式版，有新版才编；
  也可在 Actions 页手动触发，可指定上游 tag / 强制重编。
- 唯一增量是 mwan3-nft 相关包；每次构建会与官方 Full manifest
  做包名对照，差异文件随 Release 发布。
- 本仓库不含任何个人配置与凭证；固件刷机参数不在仓库内。
- 刷机前核对 SHA256SUMS，保留 BootWeb 恢复路径。
