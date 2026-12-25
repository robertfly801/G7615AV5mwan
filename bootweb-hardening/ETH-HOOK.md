# U-Boot eth hook 协议记录（G7615AV5）

逆向对象：分发二进制 `bootweb-g7615av5.uImage`，62,748 B，
SHA256 `50733d11ac01b25ce84fb8f631845090b9ea8f81fe3461bae76dddc4f306df9c`，
uImage 头 64 B，load/entry `0x8f000000`，VA = 0x8f000000 + (fileoff - 64)。
方法：去头后 `aarch64-linux-gnu-objdump -D -b binary -m aarch64
--adjust-vma=0x8f000000` 全量反汇编逐指令核对（2026-12-25，两路独立
逆向结论一致）。置信度：**已证** = 本二进制指令直接证明；
**推测** = U-Boot 通用结构外部对照，非本二进制证据，运行时有校验兜底
或实机待验。实现：`bootweb/eth_uboot_hook.h` +
`bootweb/eth_hook_logic.h`（纯逻辑，主机测试 `tests/test_eth_hook.c`）。

总览：它**不遍历 gd 的 eth 设备链表**，而是全 RAM 扫描找内嵌名
`"eth0\0"` 的结构体，再在 `dev->recv` 函数体内做指令模式匹配，解码
出一个函数指针变量槽位；轮询时把 RX 回调地址写入该槽、调
`recv(dev)`、再清零。init/send/recv 全部经跳板以恢复 x18=gd 的方式
调用。不初始化 PINMUX/PHY/NPPT，借 U-Boot 已初始化的 eth0。

## 协议表

### 入口与调用约定

| 项 | 结论 | 证据 VA | 置信 |
|---|---|---|---|
| 保存区 | x19–x28、x29/x30、x18、sp 存 .data `0x8f00f450`（x18/sp 在 +96），BSS 之外不清零；切私有栈 `0x8f0ac440`；返回恢复全部并 ret 至 x30 | 0x8f000000–0x80 | 已证 |
| gd 来源 | 保存的 x18，经 `get_saved_gd` 取出存入 gd 槽 `0x8f078fc0` | 0x8f00016c、0x8f00673c | 已证（x18=gd 为 U-Boot arm64 约定，行为与之一致） |
| 跳板 | `trampoline(fn, a0..a5, &gd槽)`：x1–x6 左移为 x0–x5，`ldr x18,[&gd槽]`，`blr fn`，x0 原样返回；返回后不恢复 x18（自身代码不依赖 x18） | 0x8f000178–0x1bc | 已证 |
| RX 包装 | 栈存/恢复 x18，透传 x0/x1 给协议入口；不切栈（回调在 BootWeb 私有栈上） | 0x8f0001c0–0x1d8 | 已证 |
| SMC reset | x0=0x84000009，smc #0，前后存/恢复 x18 | 0x8f0001dc | 已证 |

硬化实现对应：`start.S` 的 `uboot_saved_gd` / `uboot_call` /
`uboot_rx_wrapper`（仅 hook 变体编译）。C 代码 `-ffixed-x18`，
`uboot_call` 返回后 x18=gd 不恢复，与二进制一致；RX 包装恢复
调用方 x18，保护 U-Boot recv 上下文。

### gd 校验

| 项 | 结论 | 证据 VA | 置信 |
|---|---|---|---|
| gd 区间 | gd ∈ [0x9e000000, 0xa0000000)：`cmp gd-0xa0000000, #0xfffffffffdffffff; b.hi 通过` | 0x8f006750–0x770 | 已证 |
| gd+112 | relocaddr，同区间校验，日志 `invalid U-Boot relocaddr=0x%lx off=0x%lx` | 0x8f006788–0x79c | 已证 |
| gd+152 | 「off」，仅要求非零；外部对照为 `gd->reloc_off` | 0x8f006790、0x67a0 | 已证传值/字段名推测 |
| gd+0 | 作为 init 第二参数传入；外部对照为 `gd->bd`，与旧式 `init(dev,bd)` 吻合 | 0x8f006b7c–0x90 | 已证传值/语义推测 |
| eth 链表头 | 未使用，无任何 gd 链表字段读取 | 全函数 | 已证 |

硬化实现：同区间 + 8 B 对齐要求（`bw_hook_gd_valid`）；
gd+152 仍只查非零（语义未证，不假装更强校验）。

### eth_device 发现（RAM 扫描，非链表）

| 项 | 结论 | 证据 VA | 置信 |
|---|---|---|---|
| 扫描范围 | 0x9e000000 起、步长 8、至 0x9fffff98（32 MiB 全扫） | 0x8f0067a4–0x7fc | 已证 |
| name | +0 内嵌字符串，逐字节比 `65 74 68 30 00`（"eth0\0"） | 0x8f0067b8–0x7ec | 已证 |
| ethaddr | +20，6 字节 | 0x8f006afc–0xb58 | 已证 |
| state | +40，s32；==2 跳过 init，init 成功后强制写 2；其余值一律走 init。枚举名（ETH_STATE_ACTIVE=2）未证 | 0x8f006ad8、0x6b64、0x6bb4 | 已证/枚举名推测 |
| init/send/recv | +48 / +56 / +64 函数指针 | 0x8f006b78、0x7838、0x69bc | 已证 |
| +72 | 另一指针，仅范围校验从不调用；推测 halt（旧式顺序 init/send/recv/halt），也可能是 next，二进制无法区分 | 0x8f00683c–0x84c | 推测 |
| 指针校验 | +48/+56/+64/+72 四指针均须 ∈ [relocaddr, relocaddr+0x400000)；任一不合格继续扫描，首个全合格者胜出 | 0x8f0067a8–0x874 | 已证 |
| 未校验 | state 初值、ethaddr 内容、dev 本体除扫描范围外无校验；扫描读遍 32 MiB，靠板级内存图全为 DDR | — | 已证 |

硬化实现：同扫描窗与四指针校验（`bw_hook_find_eth0`，纯逻辑，
合成内存主机测试）；另加函数指针 4 B 对齐。扫描窗是板级契约：
[0x9e000000,0xa0000000) 在本机为 DDR/U-Boot 重定位区，实机以串口
打印的 gd/reloc/eth0/hook 四值复核。+72 仍只校验不用（语义未证，
不调用、不假装保证）；state 只读不回写（见下）。

### Hook 槽位扫描（核心）

在 `recv` 函数体内找指令序列，解码 ADRP+LDR 目标地址即槽位。
日志：`U-Boot eth0 @ 0x%lx (state=%d, reloc=0x%lx, recv=0x%lx,
hook=0x%lx)`、`ERROR: RX hook slot not found in eth0->recv`。

| 项 | 结论 | 证据 VA | 置信 |
|---|---|---|---|
| 外层扫描 | i=0..8171（0x1fec 条，recv 起 32,688 B 内逐指令） | 0x8f006850–0x8f4 | 已证 |
| 模式 1 LDR | `insn[i]` 为 `LDR Xt,[Xn,#imm12*8]`（ubfx #22,#10 == 0x3e5） | 0x8f006884–0x894 | 已证 |
| 模式 2 CBNZ | `insn[i+1]` 为 `CBNZ Xt,label`（顶字节 0xb5、Rt 相同）；跳转目标不校验 | 0x8f006898–0x8b0 | 已证 |
| 模式 3 BLR | `insn[i+2..i+16]` 内有 `BLR Xt`（mask 0xfffffc1f == 0xd63f0000、Rn==Rt）；不查中间 ret/分支 | 0x8f0068b8–0x8e0 | 已证 |
| 模式 4 ADRP 回溯 | i=0 放弃；否则向前最多 8 条（i-1..i-8）找 ADRP 且 Rd == LDR 的 Rn | 0x8f0068fc–0x93c | 已证 |
| 槽位解码 | `hook = (adrp_pc & ~0xfff) + (sign_extend21(imm) << 12) + imm12*8` | 0x8f006a9c–0xad4 | 已证 |
| 槽位语义 | U-Boot 侧函数指针变量：recv 代码 `Xt=*slot; if(Xt) Xt(buf,len)`；变量名二进制不可知 | 模式语义 | 推测（形态已证） |
| 写入 | 轮询前 `*slot = RX包装地址`，recv 返回后 `*slot = 0`，无条件清、不保存原值；非指令改写 | 0x8f0069c4–0x9f4 | 已证 |
| Cache | 写入/清除无 dc/ic/dsb（数据指针非代码，同核可见） | 全段扫描 | 已证 |
| 多命中/部分命中 | 首个完整命中即停；ADRP 回溯失败则 i++ 继续 | 0x8f006920、0x693c | 已证 |
| 零命中 | hook=0，打印 eth0 行后报 hook not found，清 dev 进无 eth 主循环 | 0x8f006b38–0x6bc4 | 已证 |
| 槽位校验 | **hook 地址零范围校验**（仅判零）；不查 *slot 初值——初值非零则轮询永远跳过 recv，静默无 RX | 0x8f006af0、0x6994 | 已证（缺陷） |

硬化实现加强（`bw_hook_find_slot` + 后端）：
- 槽位须 8 B 对齐且 ∈ [relocaddr, 0xa0000000)，否则该命中作废、
  继续扫描（二进制误命中即向任意地址写回调指针）；
- 模式寄存器排除 x18（gd）/x29/x30/sp；
- init 时 *slot 初值必须为 0，非零即拒绝并日志（不偷不覆盖未知
  handler；二进制静默无 RX）；
- 每轮 poll 前查 *slot==0、recv 后查 *slot 仍为本包装才清零，
  被改动则禁用后端并日志（不盲清）；
- 写入/清除后 `dsb sy`（二进制无；数据指针同核可见，dsb 为
  保守序保证，成本可忽略）。
未加强项（如实记录）：CBNZ 跳转目标、BLR 窗口内 ret/分支、多命中
取首个、ADRP 与 LDR 间基址寄存器被覆写、CBNZ 与 BLR 间 Rt 被
覆写、模式命中在 recv 本体之后的后续函数内（32 KiB 扫描越过
recv）、槽位落在文本页内——与二进制一致或同级。理由：跳转/调度
形态随编译器版本变化，过度约束可能拒掉本机真实 recv；槽位
范围+初值+事后校验已封住误写后果（最近一条写基址寄存器的
ADRP 为裁决者，其槽位越界则该候选作废、不回退旧 ADRP——独立
审查 R1 修复，有回归测试）。实机串口 hook 地址与预期区间对照
是最终判据；若 hook 地址可疑而 RX 不通，按失败形态表 dump recv
回来扩模式，不现场猜。

### RX 回调

| 项 | 结论 | 证据 VA | 置信 |
|---|---|---|---|
| 签名 | `void cb(void *buf /*x0*/, int len /*w1*/)`，返回值无定义 | 0x8f0001c0、0x6354 | 已证（U-Boot 是否用返回值推测为否） |
| 长度过滤 | len ∈ [14,1536]，越界静默丢弃；buf 为空不检查 | 0x8f006358–0x36c | 已证 |
| 缓冲 | 整帧拷入静态缓冲再解析；首帧日志 `First RX frame received (%d bytes)` | 0x8f006384–0x63c4 | 已证 |
| 重入 | 无保护；单一全局 RX 缓冲。send 不轮询故二进制内不会嵌套 | 全段 | 已证 |

硬化实现：buf NULL 检查、len [14,1536]、bounce 拷贝后
`process_eth_frame(0, bounce, len)`、重入标志（嵌套回调丢弃计数，
防 send 路径意外重入覆盖缓冲/连接状态）。len 是否含 FCS、buf
所有权/对齐、一次 recv 回调几帧——二进制按「不含 FCS、同步消费」
处理且 ARP/IPv4 偏移自洽，属推测，实机以首帧日志+ARP/HTTP 通断
验证。

### send / recv / init

| 项 | 结论 | 证据 VA | 置信 |
|---|---|---|---|
| send | `eth_tx_send(buf,len)` 无 port；len [14,1536] 过滤；拷贝 TX 缓冲、<60 零填充至 60；跳板 `send(dev,txbuf,padded,0,0,0)`；rc 被忽略 | 0x8f0077b8–0x854 | 已证 |
| recv 轮询 | 主循环每迭代：dev/hook 非空且 *hook==0 时写包装→跳板 `recv(dev,0,0,0,0,0)`→清槽；rc 完全忽略；一帧/多帧取决于驱动回调 | 0x8f00699c–0x69f8 | 已证 |
| init | 发现+hook 成功后一次，state==2 跳过；MAC 先同步（见下）；跳板 `init(dev,*gd,0,0,0,0)`，恒打印 `U-Boot eth0->init rc=%d`；rc<0 清 dev 进无 eth 循环；rc>=0 写 state=2 | 0x8f006b60–0x6bbc | 已证 |
| MAC | init 前：dev ethaddr 非零→采用为 g_mac；全零→身份 MAC 写入 dev+20 | 0x8f006af8–0x6b5c | 已证 |

硬化实现：send 同拷贝/填充/约定，rc<0 计数+限频日志（前 3 次）
并上抛 -1（共享栈忽略返回值，与原生版一致），嵌套 send 丢弃
（TX bounce 重入守卫）；recv rc<0 且零帧时限频日志（前 3 次，
旧式 recv 无包返负常见，热循环刷串口会拖慢 poll/gate 采样）；
init/send/recv 函数指针 init 时缓存已校验值，poll/send 不再
从可变 dev 结构体重复读取；
init rc 同判据但**不回写 state=2**（驱动拥有状态机，本地
ready 标志跟踪；若驱动未自行置位，下次进 Web 会重走 init，
与二进制 state!=2 路径相同）；MAC 采用加单播检查（组播则写
身份 MAC 并日志，全零写身份 MAC 不日志）。边角：state==2 且
ethaddr 组播/全零时只改结构体不 re-init，硬件过滤可能与
g_mac 不一致；init 也可能改写 enetaddr 使已采用 MAC 过期——
二进制基本同形，实机以 ARP 源 MAC 与 info 对照观察。忙轮询节奏与共享主循环一致（每迭代
一次 poll），不加延时——驱动对轮询间隔的容忍度实机观察。

### 失败模式

二进制所有 eth 失败汇入同一主循环：LED9 每 350 ms 翻转、50 ms
扫空连接表、无退出路径，实际无限挂起闪灯（Reset 按键又是空桩，
只能断电）。硬化版失败路径：后端 init 返回 -1 并串口日志具体
原因（invalid gd / relocaddr / eth0 not found / hook not found /
slot occupied / init rc），服务器留在诊断循环——LED 闪烁、gate
按键轮询、重启截止处理都活着，不崩溃、不误写、不自动落 OEM。
正常启动路径（FIT）不初始化 eth 后端，Web eth 失败不影响系统
启动，可从运行系统或 TTL 换另一变体候选。注意 gpio_init 在
main.c 无条件执行、正常启动也跑：native 版每次开机重写
PINMUX1/TOPCRM/PHY 复位（未验魔数的影响面不止 Web 模式），
hook 版每次开机只做 LED SR+按键方向——这也是先测 hook 的
理由之一。失败即本会话终局：init 失败/槽位被占后不重试 eth，
插线晚于开机或瞬时失败须重启 BootWeb 才恢复（fail-closed
取舍，诊断日志指明原因）。

## 双候选实机测试顺序（两版均未实机验证）

前置（不变）：TTL 恢复管理面 → devmem 验按键 GPIO 翻转 →
备份 middle 整分区（6,291,456 B）到电脑并校验哈希 → 主人批准
刷入。任一候选刷入后先验正常启动，再验按键进恢复台；失败用
middle 备份回退（运行系统 `zte-boot update-bootweb` 或 TTL），
不盲试。

1. **先测 uboothook 版**（`bootweb-g7615av5-uboothook.uImage`）：
   理由是它不重写 PINMUX/PHY，硬件触碰最小，且借用的是本机
   U-Boot 已跑通 eth0 的同一路线；原生版魔数未经本机验证，
   风险面更大，放第二。
   判定标准（串口+网线直连 PC）：
   - 串口出现 `U-Boot eth0 @ 0x... (state=, reloc=, recv=, hook=)`
     四值均在 [0x9e000000,0xa0000000) 且 hook 8 B 对齐；
     state=2 跳过 init，或 `eth0->init rc>=0`；
   - PC 插 LAN 口（记录哪个物理口通、协商速率），DHCP 得
     192.168.1.100 或静态同网段后 ARP 通；
   - `First RX frame received` 日志出现；
   - http://192.168.1.1/ 打开，/api/info 中 `eth` 为
     `uboot-hook`、version 为 `v2.0-uboot-hook`；
   - gate 全流程：发起 backup（只读）→ LED 快闪 → 按住按键
     1 s 确认 → 下载成功；取消路径亦验一次；
   - 正常启动进系统、再次按键进恢复台，二次进入仍通
     （验 state/槽位无残留污染）。
   失败形态对照：invalid gd/reloc = 入口 x18 假设不成立；
   eth0 not found = 扫描窗/指针窗与本机 U-Boot 布局不符；
   hook not found = recv 指令形态与模式不符（记录 recv 地址，
   TTL dump recv 前 32 KiB 回来扩模式，不现场猜）；slot
   occupied = 槽位初值非零（记录原值）；init rc<0 = 驱动状态
   问题；有 eth0 行但无 First RX = 物理口/速率/回调契约问题，
   先换口换线再下结论。
2. **hook 不通再测 native 版**（`bootweb-g7615av5-native.uImage`）：
   同前置与回退。判定：各 LAN 口逐个插 PC 验 DHCP/HTTP（记录
   2.5G 口与千兆口协商速率）、info `eth` 为 `native`、gate
   backup 全流程、正常启动+二次进台。native 若某口不通而
   其他通，记录口位映射与速率，不当场改魔数。
3. 任一版通过全部判定才算该候选实机成立；另一版保留为备选
   产物。两版 ih_name 相同，自更新可跨变体切换（仍过物理
   门控），变体标识不是机型校验。
4. 两版都不通：回退 middle 备份恢复现二进制补丁救砖链，
   带串口日志回来分析，不在现场改偏移/魔数盲刷。

## 未解问题（实机/外部证据）

1. dev+72 是 halt 还是 next（从不调用；不用即无风险）。
2. hook 槽变量真实身份与回调完整契约（FCS、buf 所有权、回调
   次数）——实机首帧+ARP/HTTP 验证。
3. gd+0 是否确为 bd_t*、init 第二参数驱动是否真用——只传值，
   与二进制一致。
4. 扫描窗与 reloc+4MiB 函数窗的板级依据——实机四值复核；
   若 eth0 结构体落在 reloc+4MiB 外函数指针窗会误拒，日志
   形态为 eth0 not found，届时以实测地址扩窗并记录依据。
5. state 其余值语义、state=1/3 时 init 可重入性——二进制一律
   重 init，硬化版相同，实机观察。
6. eth0 对应物理口与速率（单 dev，可能是某 LAN 口或交换机
   上行）——逐口实测记录。
7. 假 eth0 候选：32 MiB 扫描首个全合格者胜出，RAM 中残留的
   结构体副本（函数指针为真值拷贝）可能抢先被选中并对其调
   init；二进制同行为。state/enetaddr 合理性检查或偏好
   state==2 的选择策略须有实机证据再改，不盲改；实机串口
   eth0 地址与预期对照，地址可疑先怀疑此项。
8. 按键 pinmux：hook 版只设 GPIO 方向不写 pinmux，若 U-Boot
   未把按键垫 mux 到 GPIO 则读数静态、gate 无法确认——
   devmem 翻转验证在刷入前先行（前置步骤），不通则两版按键
   路径都须重新评估（native 版 PINMUX1 整组写是否含按键垫
   亦未证）。
