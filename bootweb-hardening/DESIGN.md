# BootWeb 硬化集成设计（G7615AV5 / G7615V2 双机型档）

状态：第一阶段离线实施，未刷机、未实机验证。骨架 czghzh/BootWeb@7e8e2c6afd4b，
移植现二进制（G7615AV5 机型分叉）的完善逻辑，修复审计 Critical/Required。
审计依据：`g7615av5-audit/BOOTWEB-SOURCE-AUDIT-2026-12-25.md`（含逆向附录）。

## 布局契约（单一来源：bootweb/board.h + hw.h 分区常量）

- 机型：G7615AV5（ZX279133，vid=104）与 G7615V2（ZX279133，vid=77），
  均 256MiB SPI-NAND。编译期锁板（board_g7615av5.h/board_g7615v2.h），
  跨机型 ih_name/CONTROL/ZXBW nibble 互拒。V2 差异：统一 UBI 184MiB
  （blocks 568..2039，尾 BBT 保留）、residence 分区名 dbus、LED 直连
  GPIO 电信实测表、Reset 单键、OEM root mtdblock13（实机待确认）。
  无运行时板型识别；其他 SoC/机型代码路径不进入本树。
- middle @0x01100000/6MiB：前 512KiB BootWeb uImage 槽（bootcmd 固定读
  0x1100000 长度 0x40000），ZXBW 状态在后半最后一个好块。
- 统一 UBI @0x04700000/185MiB（blocks 568..2047）；kernel1 @0x01700000/48MiB
  只读保留，写保护白名单仅 env(20-23)/middle(136-183)/UBI(568-2047)。
- 固件 DTS 契约：DTS217（partition@1700000 kernel + partition@2700000 ubi
  217MiB，layout-id g7615av5-dts217-patchable-v1）由 BootWeb 在启动前变换为
  185：删 @1700000/@7700000/@a300000/@cf00000，目标 @2700000 或 @4700000 的
  reg 改写为 <0x04700000 0x0b900000>，更新 FIT crc32/sha1。已是 185 的 DTB
  视为已满足契约（no-op 成功）；无法识别/变换失败的 FIT 不得启动，停 Web。
- bootcmd 单一定义（board.h BOOTWEB_BOOTCMD_KV，二进制机型适配全文）：
  `mw.l 0x8c000000 0; mtd read spi-nand0 0x8e000000 0x1100000 0x40000;
  bootm 0x8e000000; setenv bootargs; bootm 0x8c000000#config-1;
  run bootcmd_fallback`
  与二进制差异仅末段：二进制为 `run bootcmd_orig`（FIT 失败自动进 OEM，
  绕互锁）。本设计 bootcmd_fallback 默认安全值
  `mw.l 0x8df00000 0x5742585a; reset`（写 RAM magic 复位进 Web）；
  只有互锁放行+物理确认的 OEM 请求才把它改写为 `run bootcmd_orig`
  一次，BootWeb 在该次启动返回前把 flash 中恢复安全值（U-Boot RAM
  env 中本轮仍为授权值，故 OEM 仍可达；下一轮起恢复安全）。FIT 加载
  失败时 BootWeb 直接进 Web 不返回，bootcmd 末段只兜 bootm 阶段失败。
  RAM 跨 warm reset 存活是**待实机假设**（FORCE_WEB_MAGIC_ADDR
  0x8df00000 与现二进制一致，已指令级复核：VA 0x8f008ba0
  `movz w8,#0x8df0,lsl #16` 后 `ldr w8,[x8]` 与 0x5742585a 比较、
  命中后清零该址；按键补丁只改 0x8f008c30 起 7 条指令，未触此处。
  此前文档误记二进制为 0x8eef0000，已更正。地址一致已证，
  跨 reset 存活仍未实机确认）。
  若实机证明 RAM 不存活，备选安全值改为重读 BootWeb 的二级 bootcmd，
  同样待实机。残余窗口：OEM 授权后若 ZXBW 保存失败已回滚 env；
  env 已授权但设备在 OEM 启动前断电，下一轮 ensure 会把 flash 恢复
  安全值，但该轮 U-Boot RAM env 仍含授权值，bootm 失败仍可能进 OEM
  一次——靠 FIT 加载失败不返回 + 互锁状态在 Web 明示兜底，记录在案。
- bootcmd_orig 兜底：保留源码自包含形态
  `setenv bootargs …vid=104…root=/dev/mtdblock12…; zxboot`，不采用二进制
  仅 `zxboot`（OEM bootargs 来源未证）。存量 orig 若含 setenv bootargs
  且 vid=104 且无 mtdblock13 则保留，否则换兜底并计 need_orig。

## 威胁模型

恢复台开启期间设备可能仍接家庭 LAN。攻击者：LAN 内任意主机、被攻陷
IoT、诱导浏览器发跨站请求的恶意站点。攻击者无物理按键、无 TTL。
目标：未授权刷机/下载身份分区/切 OEM/卸载恢复台/借浏览器触发。
物理在场者是唯一可信确认方。

## 物理确认门控（bootweb/gate.h 纯状态机 + eth_httpd 接线）

- 破坏性操作（rebuild/flash/update_bootweb/restore/boot_oem/
  restore_oem_boot）与**全部** backup（不做敏感分区分类，避免分类
  遗漏；GET /api/backup 直接 403，须 POST /api/arm_backup）一律先
  ARM 后执行：
  1. 请求到达只登记 pending（操作、参数、上传长度与缓冲 CRC32、发起方
     MAC+IP），返回 202 与提示，不执行、不发令牌。owner 只绑 IP 可被
     LAN 内伪造源 IP 平凡冒充（回复按 MAC 寻址），故 MAC+IP 双绑；
     MAC 伪造/CAM 劫持与 HTTP 明文嗅探为残余风险。
  2. 30 秒内物理按住任一恢复键 ≥1 秒（服务端主循环轮询按键，LED 快闪
     提示），状态转 CONFIRMED 并生成一次性令牌。
  3. 发起方轮询 /api/gate_status，确认后才拿到令牌（非 owner 只见
     pending 操作、不见令牌，便于机主按键前核对）；带令牌 POST
     /api/execute?token=xxxxxxxx 才真正执行（backup 亦走 execute，
     响应为文件流），令牌单次使用、30 秒过期、绑定发起方 MAC+IP
     与 pending 内容 CRC，执行前复核缓冲 CRC 未被后续上传改动；
     authorize 连续失败 5 次作废 pending，令牌派生计数跨过期保留。
- 令牌不出现在未确认的页面/响应中；页面 confirm() 不构成门控。
- 会话授权（2026-12-31 实机反馈：每操作重复按键、完成无明确
  提示）：首次物理确认同时开启 10 分钟固定时长会话（不因使用
  延长），绑定确认方 MAC+IP；会话内同 owner 的后续操作自动
  确认，仍逐 op 发放单次令牌并绑定 op/上传 CRC，异 MAC+IP
  不沾。页面蓝条明示授权剩余时间，每操作有成功/失败大横幅；
  owner cancel 或 owner 连续 5 次 authorize 失败撤销会话，
  异 owner 失败不计数（防 LAN 远程杀会话）。到期前已确认的
  操作可在其 30 秒确认窗内执行（宽限语义，测试钉住）。
  扩大面如实记录：10 分钟内持有同 MAC+IP 者（含 MAC 伪造/
  CAM 劫持、同一电脑其他进程/用户、页面关闭后会话仍存活）
  可无按键执行全部操作（含 backup 身份分区、boot_oem/
  restore_oem、update_bootweb），且不再有机主按键前核对
  pending 的机会。取舍理由：恢复台为网线直连短时窗口，
  一次确认证明本人在场；逐 op 重复按键实测导致误判与误触。
- 操作进度与结果恢复（2026-12-31 实机反馈：刷机 execute 连接
  中断后页面停在「请求失败」、无从判断刷完没有）：服务端保存
  最近操作状态（idle/running/done/failed、阶段、百分比、结果
  消息、序号），GET /api/op_status 只读返回。rebuild/flash/
  restore/自更新循环经 bw_progress_report 上报写入+回读校验
  进度并节流泵送网络，页面轮询显示实时进度；运行中除
  op_status/gate_status 外一律 409，防重复点击与嵌套执行。
  execute 连接中断后页面自动轮询 op_status 恢复结果，刷新
  页面亦显示最近结果；上传进度由 XHR 显示。
  op_status 未授权可读（op/阶段/百分比/结果 msg/seq，无令牌/
  身份/内容），与 gate_status 暴露面一致，残余记录。运行中
  GET / 仍可达以便刷新恢复，/api/info 仍拒绝。执行连接槽位
  全程保留（RST 只标记 dead、淘汰跳过），已准入上传 body 在
  运行中丢弃不写共享缓冲，execute 预检上传所有者。
- 同一时刻至多一个 pending、一个上传所有者；新 ARM 覆盖旧 pending
  须同发起方（MAC+IP），否则拒绝。无认证 arm 本身可被 LAN 主机
  反复占用造成 DoS（每 30 秒过期），本质不可根除，记录残余；
  pending 操作对所有人可见（不含令牌）供机主核对后再按键。
- reboot 不设门控（无破坏性且便于恢复流程），但仍要求同源 Host
  校验。OEM 授权/reboot 后设 15 秒硬重启期限（不依赖 FIN），
  期限内拒绝新 arm；rebuild/flash/restore 开始前先撤销 OEM env
  选择器（revoke_oem_selector），撤销失败中止操作。
- OEM 单次进入回不去恢复台（2026-12-31 AV5 实机：进原厂后
  Telnet reboot 仍回原厂，按住 Reset 上电 SoC 不启动、松开
  才亮）：设计上 boot_oem 执行时已把 flash env 恢复安全
  fallback 并清 OEM_ONCE，下次启动无 FIT 应停 Web；实测回
  OEM 说明引导链已被改。最可能根源是 OEM/zxboot 运行时
  改写 env bootcmd，把 BootWeb 移出链（状态清除/选择器
  恢复失败按代码应停 Web，可排除）；未取证前不宣称已证，
  下次实机在 OEM Telnet 读 env bootcmd/bootcmd_fallback
  原文与 ctl status 定版。修法分层：页面已明示警告且刷机
  流程不用 OEM 进入做验收；恢复路径为 Telnet 重跑安装器；
  若证实 OEM 改 env，BootWeb 在链外无法自愈，须靠安装器/
  ctl 检测或移除 OEM 单次进入入口。按住 Reset 上电是 SoC
  复位保持，不是可用拦截手段。

## 上传与 HTTP 解析（bootweb/http_parse.h 纯函数）

请求行与头部统一解析一次，上传识别与 dispatch 共用结果：
- 请求行严格 `METHOD SP PATH SP HTTP/1.x`，单空格分隔；多空格、制表符、
  缺版本、路径超长一律 400，不进入 dispatch（根除双空格 stale-buffer）。
- Content-Length：至多一个、纯十进制、无溢出（>上限即拒）、无尾随垃圾；
  Transfer-Encoding 出现即拒；header 总长 >4095 明确 431 并关连接。
- Host 必须为 192.168.1.1（可带 :80），Origin/Referer 若出现须同源；
  这是 CSRF/rebinding 的补充层，不替代物理门控。
- dispatch 执行上传类操作前强制 is_upload && body_got==content_len &&
  owner==本连接；上传缓冲单所有者，其他连接的上传请求 409。
- 连接层：tuple 匹配须 MAC 一致；已有连接收到 SYN 永不重置
  （重传回 SYN-ACK、其余忽略，防伪造 SYN 绕过驱逐保护杀上传/
  备份并悬挂 owner）；数据须 ESTAB 后才 dispatch；FIN 且上传未
  完成立即释放 owner；上传有绝对期限（120 秒 + 256KiB/s 预算、
  上限 15 分钟，不因活动刷新），慢速滴流不能无限占用缓冲。
- 响应缓冲按连接隔离（json/msg 移入 conn 结构），杜绝跨连接串话。

## 镜像校验（bootweb/image_check.h 纯函数）

- sysupgrade tar：逐成员验 ustar 魔数、header checksum、八进制尺寸；
  CONTROL 必须存在且 BOARD 精确等于 zte_g7615av5；kernel/root/CONTROL
  各恰一份，重复拒绝；未知成员拒绝（防夹带）；kernel 为 FIT 魔数且
  totalsize 与成员长一致；root 为 SquashFS：魔数、s_major=4、block_size
  为 2 的幂且 block_log 一致、bytes_used ≤ 成员长且 ≥ 96。
- raw UBI：擦除前全量预验——每 PEB 的 EC 魔数/版本/CRC、VID 魔数/CRC、
  image_seq 全一致、vtbl 双副本至少一份 CRC 有效且含 kernel 与 rootfs
  卷、卷 LEB 连续性。任一失败在擦除前拒绝。
- rebuild：好块计数与下限检查前置到擦除前。
- flash 写后校验：每 PEB 逐页回读与源镜像逐字节比对（EC 页比合成
  头、VID/数据页比源、全 FF 页须读回 FF）；写/擦/回读失败的块跳过、
  同一逻辑 PEB 在下一好块重试（remap 上限与好块余量 fail-closed）；
  尾部块只留目标 seq 的干净空 PEB，失败块跳过并记录，不谎报干净。
  成本是整镜像多读一遍，恢复台场景正确性优先于刷写时长。
  写/校验失败块 remap 前必须擦除中和并全页回读 FF（残留重复 LEB
  的 VID sqnum 可能胜过新副本）；尾块清理失败同样中和；无法中和
  则整次 flash 失败，绝不报成功。
- sysupgrade 尾随 fwtool metadata（真实候选实物形态）：tar 结束标记
  后允许零填充 + JSON metadata（须含 "board": "zte_g7615av5"）+
  16 字节 FWx0 trailer（type=1、size 合理、恰在 EOF）；其余尾随
  垃圾拒绝。fwtool CRC 覆盖范围未证，不验 CRC，CONTROL 与成员结构
  为绑定校验。
- BootWeb 自更新：ih_name 16 字节精确 `G7615AV5 BootWeb`（board.h
  单源），其余 uImage 校验保留；签名/allowlist 本阶段不做（无密钥
  基础设施），靠物理门控兜底，列为剩余风险。uImage 占用块范围内
  任一坏块即拒绝自更新（bootcmd 固定线性读 0x40000，坏块压缩移位
  会使镜像错位，fail-closed）；逐块擦/写/回读。不做试写预检：
  新镜像更小时其后一块可能含现行镜像尾部，试写擦除会先截断
  现行 BootWeb。A/B 双槽列下一阶段设计。

## OEM 互锁

统一 UBI 已重建（ZXBW_FLAG_UBI_REBUILT）时：
- 自动路径：FIT 加载/变换失败停 Web，永不自动 OEM（main + bootcmd
  RAM magic 末段双保险）。
- /api/boot_oem 与 /api/restore_oem_boot 直接拒绝并明示原因，不登记
  pending。
- 仅当 mtd7..mtd10 全部 restore 完成才允许 OEM 路径：完成位图为
  RAM 态（g_restore_done_mask），四分区须在同一 BootWeb 会话内
  全部 restore 才清 UBI_REBUILT flag；单分区 restore 不清 flag；
  重启后位图清零、互锁重新武装（有意设计：宁可重做四分区，不让
  跨会话的部分还原拼凑放行）。mask 时机：rebuild/flash 在首次
  擦除前清 mask，restore 在擦除前清本分区位、成功再置——失败的
  rebuild/flash/restore 不得留下陈旧完成位拼凑放行。
- RAM 互锁闩锁（g_oem_latch_bits）：HARD 位在 rebuild/flash 开始
  擦除、标志落盘失败、选择器回滚失败时置位，仅当标志状态 durably
  落盘或四分区还原完成清 flag 后解除；RESTORE 位在单分区重写
  期间置位、该分区校验成功解除，且不得解除预存 HARD 位。
  ZXBW 状态不可读时互锁按拒绝处理（main 停 Web）。

## env / ZXBW 原子性（本阶段范围与剩余风险）

- env：满足契约（bootcmd 全文一致、orig 有效、.flags 存在且在
  bootcmd 之后）绝不重写；重复键（bootcmd/bootcmd_orig/.flags 任一
  出现两次）或条目 >128 或未终止条目一律 fail-closed 报错不写；
  RAM magic 进 Web 时跳过 env 写（沿用源码，不学二进制）。
- ZXBW：保存失败显式处理——OEM_ONCE 清除失败时不进 OEM、停 Web；
  BOOTWEB 清除失败仍进 Web 但串口明示；rebuild/flash/restore 后的
  flag 保存失败须在响应 msg 中报错并置 RAM 硬闩锁（见 OEM 互锁）。
  状态加载区分 absent（状态页全 FF，首装）与 corrupt（魔数/CRC/
  板型不符或读错）：重建状态时 corrupt 默认置 UBI_REBUILT 保守
  拦截并回填身份（ptag/ethaddr），absent 才允许 flag 清零；
  裸机与 ctl 同语义，禁止 memset 静默清互锁/身份。选择器回滚
  结果必须检查，失败明示并闩锁。
- 双副本（env 备用块提交、ZXBW 双槽序号、BootWeb A/B）本阶段**不
  实现**，设计见文末，列为下一阶段；不得宣称单副本断电风险已解决。

## ECC / restore / backup

- NAND 不可纠 ECC 传播为读失败（nand_read_page 返回 -2），备份/env/
  ZXBW/FIT 读取路径据此报错，不再静默产出坏数据。坏块标记读取
  （OOB）不受影响。注意：已擦除页的 ECC 状态各厂商不同，读全 FF 页
  若报不可纠会误伤——实现上仅当数据页非全 FF 时才把不可纠判失败，
  全 FF 页放行（擦除态无数据可损）。
- backup 格式不变（好块拼接裸数据），全部走物理门控；execute 前
  对整分区做 ECC/IO 预检（backup_preflight），预检不过不消费令牌；
  流式传输中途读失败以 RST 中止（客户端见截断，不冒充完整文件）；
  同时至多一条 backup 流。响应头 Content-Disposition +
  X-BootWeb-Board 仅为元信息，不是 manifest。manifest 格式（机型/
  分区/坏块表/哈希）列下一阶段，兼容说明：旧备份仍可 restore
  （大小校验 + 新增内容校验见下）。
- restore 内容校验：mtd7(kernel2) 须 OEM 头魔数或 FIT 魔数二选一
  命中；其余分区拒绝全 FF/全 00 的明显误选文件；长度规则不变。
  完整 manifest 校验待下一阶段。

## eth / LED 决策

- eth 双候选（2026-12-25 主人批准离线双备测）：编译期变体
  （Makefile 双目标，uboothook 目标加 `-DBOOTWEB_ETH_UBOOT_HOOK=1`；
  产物
  `bootweb-g7615av5-native.uImage` /
  `bootweb-g7615av5-uboothook.uImage`），共用同一共享栈/gate/
  互锁/FDT/校验逻辑，后端接口 `bw_eth_init/poll/send/phy_poll/
  tx_reclaim/link_up`（eth_backend.h）。ih_name 两版相同精确
  绑定；变体标识为独立 marker 字符串
  （`BOOTWEB_ETH_VARIANT=native|uboot-hook`）供 artifact 门禁与
  /api/info `eth` 字段区分，**不是机型校验**，自更新跨变体
  允许（切换候选正是目的）且仍过物理门控。
  - native：源码 ZX279133 NPPT/PHY 驱动（eth_zx279133_hw.h），
    PINMUX1 整组写 + TOPCRM + PHY/CHIP201 复位在 gpio_init；
    魔数未经本机验证。
  - uboot-hook：借 U-Boot eth0 收发（eth_uboot_hook.h +
    eth_hook_logic.h 纯逻辑），协议逆向证据与失败模式见
    ETH-HOOK.md；gpio_init 不写 PINMUX1、不复位 PHY，后端不碰
    NPPT/MDIO。artifact 门禁以 ELF 常量/符号清单做烟雾检查
    （hook 版无原生驱动硬件基址常量形态、native 版反之，错变体
    双向拒绝，已构造反例实测）——清单是证据不是证明：TOPCRM
    （NAND 时钟/soc_reset）与 GPIO 基址两版合法共用，门禁不
    声称覆盖；常量亦可被算术构造绕过清单，源码审查才是主据。
  - gpio_init 在 main.c 无条件执行，正常启动（FIT）路径也跑：
    native 版每次开机都重写 PINMUX1/TOPCRM/PHY 复位，hook 版
    每次开机只做 SR+按键方向。eth 后端 init 本身只在 Web 模式。
  - gpio_init 差异清单：native 多 PINMUX1 六寄存器、TOPCRM
    0x38 时钟位、PHY_RST/CHIP201_RST 输出高、SR_RESET 输出高；
    hook 版全部不做（U-Boot 已 mux/复位 eth0，重写正是要避开
    的未验硬件风险；二进制同样不碰）。两版共同：LED SR
    data/clk/latch + shadow flush、按键三 pin 方向设输入
    （仅方向位不写 pinmux；若垫未 mux 到 GPIO 读数静态，
    devmem 翻转前置验证，两版同风险）。二进制另设 pin0 输入
    用途不明，不复制。nand_init 的 TOPCRM SPIFC 时钟写两版
    都有，与 eth pinmux 无关。
  - 实机顺序：先 uboothook 后 native，判定标准/失败形态对照/
    middle 备份回退见 ETH-HOOK.md「双候选实机测试顺序」。
    两版均未实机验证，不得宣称任一可用。
- LED：采用二进制全 SR 映射（机型实测形态）：FAULT/LOS=SR9、
  WAN=SR10、POWER=SR11、PON=SR8、WLAN=SR2；不驱动直连
  GPIO_LED_POWER/FAULT（pin49/50）。SR_RESET 仅 native 版驱动
  高（源码形态），hook 版不驱动（与二进制一致）；SR11 语义与
  SR_RESET 差异的实际 LED 表现待实机确认。
- pinmux：PINMUX1 常量出处无上游注释，仅 native 版保留，
  标注待与原厂 U-Boot/DTS 逐位对照。

## 下一阶段设计（未实现，勿宣称完成）

- env 双副本：blocks 21-23 中选备用块先写新 env 并回读，校验后在
  主块写提交标记；U-Boot 实际读哪块须实机确认其坏块重定位语义，
  未确认前不实施。
- ZXBW 双槽：middle 后半两块轮换写、序号递增、CRC 有效取新者。
- BootWeb A/B：middle 前半分 A/B 两槽各 256KiB，bootcmd 需能按
  ZXBW 槽位选择读址——bootcmd 是静态字符串，槽位切换须改 env
  bootcmd 读址或引入二级选择，设计未定，待实机 U-Boot 能力确认。
- backup manifest 格式与 restore 强校验；BootWeb 签名验证；
  UBI 扫描完整 attach 语义（image_seq/vtbl 最新副本/stale PEB）——
  现扫描未实现完整 attach，不得宣称已解决。
 - 已实施的 P1：DHCP 只服务首个真正索取地址的客户端 MAC
  （DISCOVER/REQUEST 才锁定，RELEASE/INFORM 等杂包不锁定；直连
  恢复语义，换电脑须重启 BootWeb；若误插家庭 LAN，首个索取
  地址的设备会被 offer 192.168.1.100，属直连设计取舍，勿接
  生产 LAN 开恢复台）；TCP RST 仅接受 seq 在接收窗口内；ISS 由
  timer+peer+MAC xorshift 派生（裸机熵弱，仅防平凡预测）；ctl OEM
  互锁与裸机对齐、status 实查 middle uImage 魔数+ih_name 才报
  installed、tcp-send 可限对端 IP；installer 强制备份不可跳、
  备份文件 0600、口令参数化无默认、推送文件与 zx_recv 均设备侧
  SHA256 复核、tcp-send 限 installer 本机 IP、清理时删 iptables
  规则、--zx-recv 显式必填。installer 残余风险：Telnet 明文、
  设备侧 sha256sum 存在性假设（缺失则 fail-closed 中止）；优先
  SSH/TTL 安装路径。
- 独立审查（2026-12-25，code_review）7 项 Required 已全部修复：
  gate MAC+IP 双绑、同 tuple SYN 不重置、restore mask 时机、
  失败块中和、状态 absent/corrupt 区分、OEM 选择器撤销+重启
  硬期限、FIN 释放+上传绝对期限。Optional 已随批：DHCP 锁定
  时机、ESTAB 才 dispatch、pending 可见、authorize 失败作废、
  restore FF 页回读、去试写预检、load 地址 board.h 单源、
  installer/ctl 收紧。未做（needs_validation/下一阶段）：raw UBI
  kernel/rootfs LEB0 魔数校验（须真实 ubinize 镜像确认偏移，
  防误拒）、bootcmd_orig 严格形态（须存量原厂 orig 样本）、
  ctl/裸机 env 解析细节对齐（ctl 更严，fail-closed 方向）、
  ZXBW 结构体/managed keys 双份收单源。
- 本地构建证据：第一阶段单变体（2026-12-25，clang 23.1.8
  --target=aarch64-linux-gnu + ld.lld）uImage 85914 字节、双构建
  SHA256 一致 72debe33…9504。双变体阶段同工具链重测见 README
  「构建」与 ETH-HOOK.md；CI 以 gcc-aarch64-linux-gnu 双变体
  矩阵复现（仓库 .github/workflows/bootweb.yml，双变体矩阵）。
  GCC 构建哈希与两版实机行为均未验证。
