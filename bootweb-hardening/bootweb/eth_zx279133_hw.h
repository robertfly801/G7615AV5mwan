/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Native ZX279133 eth driver from czghzh/BootWeb, G7615AV5 paths only.
 * DECISION POINT (DESIGN.md): the distributed binary instead hooks
 * U-Boot eth and never touches pinmux/PHY/NPPT. This native driver
 * is retained for phase 1 and is NOT device-verified; do not mix
 * the two routes. Verify on device (all 4 ports, 2.5G LAN1) or
 * replace with a ported U-Boot hook before production use.
 */
#ifndef BOOTWEB_ETH_ZX279133_HW_H
#define BOOTWEB_ETH_ZX279133_HW_H

#define BW_NR_PORTS		4

/*
 * Bare-metal IDM/BMU DDR memory map for ZX279133 U-Boot 2021.01:
 * U-Boot relocates itself & DTB into 0x9ee40000..0x9f76ffff, while its
 * EL3 uncached IDM DDR window (idm_ddr_base) spans 0x9f770000..0x9fbb8000.
 * Keep all BootWeb buffers & rings strictly inside 0x9f7a0000..0x9fb38000.
 */
#define ZX33_NORM_BUF_PA	0x9f7a0000UL	/* 512  * 0x900  = 0x120000 */
#define ZX33_TX_BUF_PA		0x9f8c0000UL	/* 256  * 0x900  = 0x090000 */
#define ZX33_JUMBO_BUF_PA	0x9f950000UL	/* 64   * 0x3f00 = 0x0fc000 */
#define ZX33_BPPE0_PA		0x9fa50000UL	/* 4096 * 4      = 0x004000 */
#define ZX33_BPPE1_PA		0x9fa54000UL	/* 4096 * 4      = 0x004000 */
#define ZX33_TX_DESC_PA		0x9fa58000UL	/* 4 * 1024 * 32 = 0x020000 */
#define ZX33_RX_DESC_PA		0x9fa78000UL	/* 24* 1024 * 32 = 0x0c0000 */
#define ZX33_RING_BYTES		0x000e8000UL	/* 0x9fa50000 .. 0x9fb38000 */
#define ZX33_BUF_END_PA		0x9fa50000UL

#define ZX33_NORM_CNT		512U
#define ZX33_JUMBO_CNT		64U
#define ZX33_NORM_STRIDE	0x900U
#define ZX33_JUMBO_STRIDE	0x3f00U
#define ZX33_BP_RING_SIZE	4096U
#define ZX33_RX_RING_DEPTH	1024U
#define ZX33_TX_RING_DEPTH	1024U
#define ZX33_TX_BUF_SLOTS	256U
#define ZX33_RX_OFFSET		0x40U
#define ZX33_TX_OFFSET		0x80U

#define ZX33_MDIO_WDATA		0x04U
#define ZX33_MDIO_RDATA		0x08U
#define ZX33_MDIO_C45REG	0x0cU
#define ZX33_MDIO_STAT		0x10U
#define ZX33_MDIO_CMD		0x14U

#define ZX33_SMAC_BASE(m)	(NPPT_BASE + 0x40000UL * ((uintptr_t)(m) + 1UL))
#define ZX33_XMAC_BASE(id)	(NPPT_BASE + 0x140000UL + ((uintptr_t)(id) << 18))
#define ZX33_XPCS_BASE(id)	(XPCS_BASE + ((uintptr_t)(id) << 24))
#define ZX33_NPPT_RST_REG	(NPPT_BASE + 0x2c0004UL)
#define ZX33_NPPT_RST_XMAC(id)	(1U << (10U + (uint32_t)(id)))
#define ZX33_NPPT_RST_IDM	(1U << 29)

#define CHIP201_XMAC_REG(id, off)	((((uint32_t)(id) + 7U) << 16) + ((off) >> 2))
#define CHIP201_XPCS_REG(id, off)	(((uint32_t)(id) << 23) + (off))
#define CHIP201_SERDES201_BASE		0x070000U
#define CHIP201_SERDES051_BASE		0x080000U
#define CHIP201_PCS_LINK_REG		0x0b0021U

#define MIN_LAN1_TPID		0x0703U

static inline uint32_t nppt_r(uint32_t off)
{
	return mmio_r32(NPPT_BASE + off);
}

static inline void nppt_w(uint32_t off, uint32_t val)
{
	mmio_w32(NPPT_BASE + off, val);
}

static inline uint32_t idm_r(uint32_t off)
{
	return mmio_r32(IDM_BASE + off);
}

static inline void idm_w(uint32_t off, uint32_t val)
{
	mmio_w32(IDM_BASE + off, val);
}

static inline void reg_set_clr(uintptr_t addr, uint32_t set, uint32_t clr)
{
	mmio_w32(addr, (mmio_r32(addr) & ~clr) | set);
}

static inline void zx33_dma_mb(void)
{
	__asm__ volatile("dsb sy" ::: "memory");
}

/* Logical ports 0..3 -> LAN1..LAN4 */
static uint8_t g_np_port[BW_NR_PORTS] = { 5, 2, 3, 4 };
static uint8_t g_phy_addr[BW_NR_PORTS] = { 1, 11, 12, 13 };
static int g_phy_state[BW_NR_PORTS];
static int g_has_chip201;
static int g_lan1_sds_mode = -1;
static uint32_t g_rx_idx[24];
static uint32_t g_tx_idx;
static uint32_t g_tx_inflight;
static uint16_t g_tx_done_last;
static uint32_t g_bp0_prod;
static uint32_t g_bp1_prod;
static uint8_t g_rx_bounce[2048];

/* ---------- MDIO0 (Clause-22 + MMD indirect) ---------- */
static int mdio_read_reg(int addr, int reg)
{
	uint32_t i, val;

	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 mmio_r32(MDIO_BASE + ZX33_MDIO_CMD) & ~0x4000U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_STAT, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_C45REG, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 0x5800U | (((uint32_t)addr & 0x1fU) << 5) | ((uint32_t)reg & 0x1fU));
	for (i = 0; i < 4000U; i++) {
		if (mmio_r32(MDIO_BASE + ZX33_MDIO_STAT) & 1U)
			break;
		udelay(5);
	}
	val = mmio_r32(MDIO_BASE + ZX33_MDIO_RDATA) & 0xffffU;
	mmio_w32(MDIO_BASE + ZX33_MDIO_STAT, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 mmio_r32(MDIO_BASE + ZX33_MDIO_CMD) & ~0x4000U);
	return (i < 4000U) ? (int)val : -1;
}

static int mdio_write_reg(int addr, int reg, uint16_t val)
{
	uint32_t i;

	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 mmio_r32(MDIO_BASE + ZX33_MDIO_CMD) & ~0x4000U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_STAT, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_C45REG, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_WDATA, val);
	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 0x5400U | (((uint32_t)addr & 0x1fU) << 5) | ((uint32_t)reg & 0x1fU));
	for (i = 0; i < 4000U; i++) {
		if (mmio_r32(MDIO_BASE + ZX33_MDIO_STAT) & 1U)
			break;
		udelay(5);
	}
	mmio_w32(MDIO_BASE + ZX33_MDIO_STAT, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 mmio_r32(MDIO_BASE + ZX33_MDIO_CMD) & ~0x4000U);
	return (i < 4000U) ? 0 : -1;
}

static int mdio_read_mmd(int addr, int devad, uint16_t reg)
{
	if (mdio_write_reg(addr, 13, (uint16_t)(devad & 0x1f)) != 0 ||
	    mdio_write_reg(addr, 14, reg) != 0 ||
	    mdio_write_reg(addr, 13, (uint16_t)(0x4000U | (devad & 0x1f))) != 0)
		return -1;
	return mdio_read_reg(addr, 14);
}

static int mdio_write_mmd(int addr, int devad, uint16_t reg, uint16_t val)
{
	if (mdio_write_reg(addr, 13, (uint16_t)(devad & 0x1f)) != 0 ||
	    mdio_write_reg(addr, 14, reg) != 0 ||
	    mdio_write_reg(addr, 13, (uint16_t)(0x4000U | (devad & 0x1f))) != 0)
		return -1;
	return mdio_write_reg(addr, 14, val);
}

/* ---------- SSP0 & Chip_201 (LAN1 2.5G companion) ---------- */
#define ZX33_SSP_COM_CTRL	(SSP0_BASE + 0x04UL)
#define ZX33_SSP_FMT_CTRL	(SSP0_BASE + 0x08UL)
#define ZX33_SSP_DR		(SSP0_BASE + 0x0cUL)
#define ZX33_SSP_FIFO_CTRL	(SSP0_BASE + 0x10UL)
#define ZX33_SSP_FIFO_SR	(SSP0_BASE + 0x14UL)

static int ssp0_xfer4(const uint8_t tx[4], uint8_t rx[4])
{
	uint32_t i, rx_cnt = 0;

	for (i = 0; i < 2000U; i++) {
		if (!(mmio_r32(ZX33_SSP_COM_CTRL) & (1U << 4)))
			break;
		udelay(1);
	}
	if (i >= 2000U)
		return -1;

	for (i = 0; i < 32U; i++) {
		if (!((mmio_r32(ZX33_SSP_FIFO_SR) >> 5) & 0x1fU))
			break;
		(void)*(volatile uint8_t *)ZX33_SSP_DR;
	}

	mmio_w32(ZX33_SSP_FMT_CTRL, 0x78U);
	mmio_w32(ZX33_SSP_FIFO_CTRL, 0x0770U);

	for (i = 0; i < 4U; i++)
		*(volatile uint8_t *)ZX33_SSP_DR = tx ? tx[i] : 0U;

	mmio_w32(ZX33_SSP_COM_CTRL, 0x02U);

	for (i = 0; i < 2000U && rx_cnt < 4U; i++) {
		if ((mmio_r32(ZX33_SSP_FIFO_SR) >> 5) & 0x1fU) {
			uint8_t b = *(volatile uint8_t *)ZX33_SSP_DR;
			if (rx)
				rx[rx_cnt] = b;
			rx_cnt++;
		} else {
			udelay(1);
		}
	}
	if (rx_cnt < 4U) {
		mmio_w32(ZX33_SSP_COM_CTRL, 0U);
		return -1;
	}

	for (i = 0; i < 2000U; i++) {
		if (!(mmio_r32(ZX33_SSP_FIFO_SR) & (1U << 4)))
			break;
		udelay(1);
	}
	for (i = 0; i < 2000U; i++) {
		if (mmio_r32(ZX33_SSP_COM_CTRL) & (1U << 4))
			break;
		udelay(1);
	}
	mmio_w32(ZX33_SSP_COM_CTRL, 0U);
	for (i = 0; i < 2000U; i++) {
		if (!(mmio_r32(ZX33_SSP_COM_CTRL) & (1U << 4)))
			break;
		udelay(1);
	}
	return 0;
}

static void chip201_encode_cmd(uint32_t addr, int is_write, uint8_t cmd[4])
{
	addr &= 0x1ffffffU;
	cmd[0] = (uint8_t)((addr >> 17) & 0xffU);
	cmd[1] = (uint8_t)((addr >> 9) & 0xffU);
	cmd[2] = (uint8_t)((addr >> 1) & 0xffU);
	cmd[3] = (uint8_t)(((addr & 1U) << 7) | (is_write ? 0x40U : 0x00U));
}

static int chip201_read(uint32_t addr, uint32_t *val)
{
	uint8_t cmd[4], rx[4] = { 0 };

	chip201_encode_cmd(addr, 0, cmd);
	if (ssp0_xfer4(cmd, NULL) != 0 || ssp0_xfer4(NULL, rx) != 0)
		return -1;
	*val = be32_r(rx);
	return 0;
}

static int chip201_write(uint32_t addr, uint32_t val)
{
	uint8_t cmd[4], data[4];

	chip201_encode_cmd(addr, 1, cmd);
	be32_w(data, val);
	if (ssp0_xfer4(cmd, NULL) != 0 || ssp0_xfer4(data, NULL) != 0)
		return -1;
	return 0;
}

static int chip201_modify(uint32_t addr, uint32_t set, uint32_t clr)
{
	uint32_t val = 0;

	if (chip201_read(addr, &val) != 0)
		return -1;
	return chip201_write(addr, (val & ~clr) | set);
}

static int chip201_poll_reg(uint32_t addr, uint32_t mask, uint32_t match, uint32_t timeout_ms)
{
	uint32_t loops = timeout_ms * 20U + 1U;
	uint32_t val = 0, i;

	for (i = 0; i < loops; i++) {
		if (chip201_read(addr, &val) != 0)
			return -1;
		if ((val & mask) == match)
			return 0;
		udelay(50);
	}
	return -1;
}

static const uint32_t g_zx33_serdes_10g[49] = {
	0xe0000004U, 0x50a840a3U, 0x013e8687U, 0x0210c073U,
	0x00000048U, 0x00000000U, 0x00ff8000U, 0x00238020U,
	0x80000400U, 0x00020000U, 0x0c633830U, 0x00000e46U,
	0x00000020U, 0x00002000U, 0x00000000U, 0x00ff0000U,
	0x05a85100U, 0x00000000U, 0x4f042b2aU, 0x60002200U,
	0x34000003U, 0x00000100U, 0x00000080U, 0x00000000U,
	0x200554a8U, 0x67748091U, 0x01000000U, 0x40003b00U,
	0xa9004000U, 0x10670002U, 0x000000daU, 0xf20000c8U,
	0x10371037U, 0x01000200U, 0x00020001U, 0x10000000U,
	0x00084008U, 0x802dc000U, 0x000000ffU, 0x55555500U,
	0x55555555U, 0x00555555U, 0x30000818U, 0x40002000U,
	0x0000000cU, 0x01000000U, 0x00000080U, 0x00010000U,
	0x00000000U,
};

static const uint32_t g_c201_serdes051_2p5g[49] = {
	0x00000004U, 0x000040a0U, 0x00008009U, 0x1f500000U,
	0x00000004U, 0x00194000U, 0x00000000U, 0x00000220U,
	0x80000000U, 0x00000000U, 0x00000010U, 0x00000421U,
	0x00000000U, 0x00000000U, 0x00000000U, 0x00000000U,
	0x04a85100U, 0x00000000U, 0x04040b2aU, 0x80002200U,
	0x00000604U, 0x00000100U, 0x00000080U, 0x00000000U,
	0x200554a8U, 0x3de49092U, 0x01000000U, 0xc0003700U,
	0xa9004000U, 0x10108000U, 0x000000daU, 0xf20000c8U,
	0x10371037U, 0x01000200U, 0x00020001U, 0x10000000U,
	0x00002000U, 0x00000000U, 0x000000ffU, 0x33333300U,
	0x33333333U, 0x00333333U, 0x20000818U, 0x0000201cU,
	0x0000000cU, 0x01000000U, 0x00000080U, 0x00010000U,
	0x00000000U,
};

static int chip201_serdes051_init(int is_2p5g)
{
	uint32_t i;

	for (i = 0; i < 49U; i++) {
		uint32_t val = g_c201_serdes051_2p5g[i];
		if (!is_2p5g) {
			switch (i) {
			case 1: val = 0x0000c0a0U; break;
			case 2: val = 0x00008007U; break;
			case 3: val = 0x19100000U; break;
			case 5: val = 0x00190000U; break;
			case 7: val = 0x00000420U; break;
			case 18: val = 0x01040b2aU; break;
			case 19: val = 0x62002200U; break;
			case 20: val = 0x00000001U; break;
			default: break;
			}
		}
		if (chip201_write(CHIP201_SERDES051_BASE + i * 4U, val) != 0)
			return -1;
	}
	if (chip201_modify(CHIP201_SERDES051_BASE + 0x54U, 1U, 0U) != 0)
		return -1;
	if (is_2p5g)
		chip201_poll_reg(CHIP201_SERDES051_BASE + 0xccU, 0x7U, 0x7U, 50U);
	else
		chip201_poll_reg(CHIP201_SERDES051_BASE + 0xccU, 0x2U, 0x2U, 50U);
	chip201_poll_reg(CHIP201_SERDES051_BASE + 0xe4U, 0x2U, 0x2U, 50U);
	mdelay(2);
	return 0;
}

static int chip201_xmac3_config(int is_2p5g, int speed, int duplex, int enable_mac)
{
	uint32_t xmac_speed, spd_bits;

	if (chip201_modify(CHIP201_XMAC_REG(3, 0x010), 0U, 1U) != 0 ||
	    chip201_modify(CHIP201_XMAC_REG(3, 0x000), 0U, 1U) != 0 ||
	    chip201_serdes051_init(is_2p5g) != 0)
		return -1;

	chip201_modify(CHIP201_XPCS_REG(3, 0x7c0000), 0U, (1U << 12));
	chip201_modify(CHIP201_XPCS_REG(3, 0x7e0000), 0U, (1U << 2) | (1U << 3) | (1U << 8) | (1U << 9) | (1U << 13));
	chip201_modify(CHIP201_XPCS_REG(3, 0x7e0004), 0U, (1U << 0) | (1U << 3) | (1U << 4) | (1U << 8));
	chip201_modify(CHIP201_XPCS_REG(3, 0x0e0000), 0U, (1U << 2) | (1U << 9) | (1U << 10) | (1U << 13));

	if (is_2p5g) {
		chip201_write(CHIP201_XPCS_REG(3, 0x0c001c), 0x0eU);
		chip201_modify(CHIP201_XPCS_REG(3, 0x040000), 0U, (1U << 13));
		chip201_modify(CHIP201_XPCS_REG(3, 0x040000), (1U << 11), 0U);
		udelay(200);
		chip201_modify(CHIP201_XPCS_REG(3, 0x040000), 0U, (1U << 11));
		xmac_speed = 6U;
	} else {
		if (speed == 1) {
			spd_bits = 0x2000U;
			xmac_speed = 4U;
		} else if (speed == 0) {
			spd_bits = 0x0000U;
			xmac_speed = 7U;
		} else {
			spd_bits = 0x0040U;
			xmac_speed = 3U;
		}
		if (duplex)
			spd_bits |= (1U << 8);
		chip201_write(CHIP201_XPCS_REG(3, 0x0c001c), 0x01U);
		chip201_modify(CHIP201_XPCS_REG(3, 0x0e0010), 0U, 1U);
		chip201_modify(CHIP201_XPCS_REG(3, 0x040000), 0U, (1U << 13));
		chip201_modify(CHIP201_XPCS_REG(3, 0x0c0000), 0U, (1U << 13));
		chip201_modify(CHIP201_XPCS_REG(3, 0x7c0000), spd_bits, 0x2060U | (1U << 8));
		chip201_modify(CHIP201_XPCS_REG(3, 0x0c0000), (1U << 11), 0U);
		chip201_poll_reg(CHIP201_XPCS_REG(3, 0x0e0040), (0x7U << 2), 0U, 20U);
		chip201_modify(CHIP201_XPCS_REG(3, 0x0c0000), 0U, (1U << 11));
		chip201_modify(CHIP201_XPCS_REG(3, 0x7e0004), (2U << 1), 0x6U);
		chip201_modify(CHIP201_XPCS_REG(3, 0x7c0000), 0U, (1U << 12));
		chip201_modify(CHIP201_XPCS_REG(3, 0x7e0004), (1U << 0), (1U << 4));
		chip201_modify(CHIP201_XPCS_REG(3, 0x7e0000), (1U << 9), 0U);
		chip201_modify(CHIP201_XPCS_REG(3, 0x7c0000), (1U << 12), 0U);
	}

	chip201_write(CHIP201_XMAC_REG(3, 0x000), 0x00010000U | (xmac_speed << 29));
	chip201_modify(CHIP201_XMAC_REG(3, 0x500),
		       duplex ? (1U << 24) : 0U,
		       duplex ? 0U : (1U << 24));
	chip201_write(CHIP201_XMAC_REG(3, 0x010), 0x3e8000c6U);
	chip201_write(CHIP201_XMAC_REG(3, 0x020), 0x80000001U);
	chip201_write(CHIP201_XMAC_REG(3, 0x280), 0x00000002U);
	chip201_modify(CHIP201_XMAC_REG(3, 0x3400), 0x200U, 0U);

	if (enable_mac) {
		chip201_modify(CHIP201_XMAC_REG(3, 0x010), 1U, 0U);
		chip201_modify(CHIP201_XMAC_REG(3, 0x000), 1U, 0U);
	}
	return 0;
}

static void np_reset_bits(uint32_t mask)
{
	uint32_t v = mmio_r32(ZX33_NPPT_RST_REG);
	mmio_w32(ZX33_NPPT_RST_REG, v & ~mask);
	udelay(400);
	mmio_w32(ZX33_NPPT_RST_REG, v | mask);
	udelay(100);
}

static int chip201_trunk_init(void)
{
	uintptr_t xmac0 = ZX33_XMAC_BASE(0);
	uintptr_t xpcs0 = ZX33_XPCS_BASE(0);
	uint32_t i, v;

	reg_set_clr(NPPT_BASE + 0x0024UL, 0U, ~0xfc7fffffU);
	for (i = 0; i < 1000U; i++) {
		if (!(mmio_r32(xpcs0 + 0x0c0000UL) & (1U << 15)) &&
		    !(mmio_r32(xpcs0 + 0x7c0000UL) & (1U << 15)))
			break;
		udelay(20);
	}
	reg_set_clr(xpcs0 + 0x7e0004UL, 0U, (1U << 3) | (1U << 8));
	np_reset_bits(ZX33_NPPT_RST_XMAC(0));

	reg_set_clr(xmac0 + 0x010UL, 0U, 1U);
	reg_set_clr(xmac0 + 0x000UL, 0U, 1U);

	reg_set_clr(TOPCRM_BASE + 0x70UL, 0U, (1U << 4) | (1U << 5));
	mdelay(2);
	reg_set_clr(TOPCRM_BASE + 0x70UL, (1U << 4) | (1U << 5), 0U);
	mdelay(2);

	for (i = 0; i < 49U; i++)
		mmio_w32(SERDES_BASE + i * 4U, g_zx33_serdes_10g[i]);
	reg_set_clr(SERDES_BASE + 0x54UL, 1U, 0U);
	for (i = 0; i < 400U; i++) {
		if (mmio_r32(SERDES_BASE + 0xd0UL) & 1U)
			break;
		udelay(50);
	}
	for (i = 0; i < 400U; i++) {
		if (mmio_r32(SERDES_BASE + 0xe4UL) & 2U)
			break;
		udelay(50);
	}
	mdelay(2);

	reg_set_clr(xpcs0 + 0x7c0000UL, 0U, (1U << 12));
	reg_set_clr(xpcs0 + 0x7e0000UL, 0U, (1U << 2) | (1U << 3) | (1U << 8) | (1U << 9) | (1U << 13));
	reg_set_clr(xpcs0 + 0x7e0004UL, 0U, (1U << 0) | (1U << 3) | (1U << 4) | (1U << 8));
	reg_set_clr(xpcs0 + 0x0e0000UL, 0U, (1U << 2) | (1U << 9) | (1U << 10) | (1U << 13));
	mmio_w32(xpcs0 + 0x0c001cUL, 0U);
	reg_set_clr(xpcs0 + 0x0c0000UL, (1U << 11), 0U);
	udelay(200);
	reg_set_clr(xpcs0 + 0x0c0000UL, 0U, (1U << 11));
	reg_set_clr(xpcs0 + 0x0e0014UL, (1U << 4), 0U);

	mmio_w32(xmac0 + 0x000UL, 0x00010000U);
	reg_set_clr(xmac0 + 0x500UL, 0U, (1U << 24));
	mmio_w32(xmac0 + 0x010UL, 0x3e8000c6U);
	mmio_w32(xmac0 + 0x020UL, 0x80000001U);
	mmio_w32(xmac0 + 0x280UL, 0x00000002U);
	reg_set_clr(xmac0 + 0x3400UL, 0x200U, 0U);
	reg_set_clr(NPPT_BASE + 0x343f0UL, 0U, (1U << 4));
	for (i = 0; i < 200U; i++) {
		if (nppt_r(0x342a4U) & 1U)
			break;
		udelay(50);
	}
	nppt_w(0x342c0U, 1U);

	chip201_modify(CHIP201_XMAC_REG(2, 0x010), 0U, 1U);
	chip201_modify(CHIP201_XMAC_REG(2, 0x000), 0U, 1U);
	chip201_poll_reg(CHIP201_XPCS_REG(2, 0x0c0000), (1U << 15), 0U, 20U);
	chip201_poll_reg(CHIP201_XPCS_REG(2, 0x7c0000), (1U << 15), 0U, 20U);
	chip201_modify(CHIP201_XPCS_REG(2, 0x7e0004), 0U, (1U << 3) | (1U << 8));

	for (i = 0; i < 49U; i++) {
		uint32_t val = (i == 6U) ? 0x0b016000U : g_zx33_serdes_10g[i];
		chip201_write(CHIP201_SERDES201_BASE + i * 4U, val);
	}
	chip201_modify(CHIP201_SERDES201_BASE + 0x54U, 1U, 0U);
	chip201_poll_reg(CHIP201_SERDES201_BASE + 0xd0U, 1U, 1U, 50U);
	chip201_poll_reg(CHIP201_SERDES201_BASE + 0xe4U, 2U, 2U, 50U);
	mdelay(2);

	chip201_modify(CHIP201_XPCS_REG(2, 0x7c0000), 0U, (1U << 12));
	chip201_modify(CHIP201_XPCS_REG(2, 0x7e0000), 0U, (1U << 2) | (1U << 3) | (1U << 8) | (1U << 9) | (1U << 13));
	chip201_modify(CHIP201_XPCS_REG(2, 0x7e0004), 0U, (1U << 0) | (1U << 3) | (1U << 4) | (1U << 8));
	chip201_modify(CHIP201_XPCS_REG(2, 0x0e0000), 0U, (1U << 2) | (1U << 9) | (1U << 10) | (1U << 13));
	chip201_write(CHIP201_XPCS_REG(2, 0x0c001c), 0U);
	chip201_modify(CHIP201_XPCS_REG(2, 0x0c0000), (1U << 11), 0U);
	udelay(200);
	chip201_modify(CHIP201_XPCS_REG(2, 0x0c0000), 0U, (1U << 11));

	chip201_write(CHIP201_XMAC_REG(2, 0x000), 0x00010000U);
	chip201_modify(CHIP201_XMAC_REG(2, 0x500), 0U, (1U << 24));
	chip201_write(CHIP201_XMAC_REG(2, 0x010), 0x3e8000c6U);
	chip201_write(CHIP201_XMAC_REG(2, 0x020), 0x80000001U);
	chip201_write(CHIP201_XMAC_REG(2, 0x280), 0x00000002U);
	chip201_modify(CHIP201_XMAC_REG(2, 0x3400), 0x200U, 0U);

	reg_set_clr(SERDES_BASE + 0x54UL, 1U, 0U);
	mdelay(5);
	chip201_modify(CHIP201_SERDES201_BASE + 0x54U, 1U, 0U);
	mdelay(5);

	reg_set_clr(xmac0 + 0x010UL, 1U, 0U);
	reg_set_clr(xmac0 + 0x000UL, 1U, 0U);
	chip201_modify(CHIP201_XMAC_REG(2, 0x010), 1U, 0U);
	chip201_modify(CHIP201_XMAC_REG(2, 0x000), 1U, 0U);

	for (i = 0; i < 20U; i++) {
		v = 0U;
		if ((nppt_r(0x0084U) & 1U) &&
		    chip201_read(CHIP201_PCS_LINK_REG, &v) == 0 && (v & 1U))
			break;
		mdelay(5);
	}
	return 0;
}

static int chip201_init(void)
{
	uint32_t chiptype = 0, xpcs2_id = 0;

	if (chip201_read(0x00004cU, &chiptype) != 0 ||
	    chip201_read(CHIP201_XPCS_REG(2, 0x0c0004), &xpcs2_id) != 0)
		return -1;
	if ((chiptype == 0U && xpcs2_id == 0U) ||
	    (chiptype == 0xffffffffU && xpcs2_id == 0xffffffffU))
		return -1;

	g_has_chip201 = 1;
	if (chip201_trunk_init() != 0)
		return -1;

	chip201_poll_reg(CHIP201_XPCS_REG(3, 0x0c0000), (1U << 15), 0U, 20U);
	chip201_poll_reg(CHIP201_XPCS_REG(3, 0x7c0000), (1U << 15), 0U, 20U);
	chip201_modify(CHIP201_XPCS_REG(3, 0x7e0004), 0U, (1U << 3) | (1U << 8));
	return chip201_xmac3_config(1, 3, 1, 0);
}

/* ---------- SMAC1..3 + RED + PPU + IDM ---------- */
static void smac_sopc_ack(int m)
{
	uint32_t i;
	uint32_t st_off = 0x34294U + (uint32_t)m * 4U;
	uint32_t wr_off = 0x342b0U + (uint32_t)m * 4U;

	for (i = 0; i < 200U; i++) {
		if (nppt_r(st_off) & 1U) {
			udelay(1000);
			nppt_w(wr_off, 1U);
			return;
		}
		udelay(100);
	}
}

static void smac_set_half_mode(int m, int full_duplex)
{
	uint32_t v = nppt_r(0x343f0U);
	if (full_duplex)
		v &= ~(1U << m);
	else
		v |= (1U << m);
	nppt_w(0x343f0U, v);
}

static void smac_init_port(int m)
{
	uintptr_t base = ZX33_SMAC_BASE(m);
	uint32_t uni_off = ((uint32_t)m + 5U) * 4U;

	nppt_w(uni_off, nppt_r(uni_off) & 0xfc7fffffU);
	mmio_w32(base + 0x000U, 0x00ba2203U);
	np_reset_bits(1U << m);
	mmio_w32(base + 0x000U, 0x00ba2200U);
	mmio_w32(base + 0x004U, 0x3fffU);
	mmio_w32(base + 0x008U, 0x80000001U);
	mmio_w32(base + 0xb00U, mmio_r32(base + 0xb00U) | 0x200U);
	mmio_w32(base + 0x0e0U, 0x00011200U);
	mmio_w32(base + 0xd00U, mmio_r32(base + 0xd00U) | 0x2U);
	mmio_w32(base + 0xd30U, mmio_r32(base + 0xd30U) | 0x20U);
	smac_set_half_mode(m, 1);
	smac_sopc_ack(m);
	mmio_w32(base + 0x000U, mmio_r32(base + 0x000U) & ~0x3U);
}

static void smac_config_speed(int m, int speed, int duplex)
{
	uintptr_t base = ZX33_SMAC_BASE(m);
	uint32_t cfg = mmio_r32(base) & ~0x3U;
	uint32_t old_full = cfg & (1U << 13);

	if (speed == 2) {
		cfg &= ~(1U << 15);
		if (duplex)
			cfg |= (1U << 13);
		else
			cfg &= ~0xa000U;
	} else {
		cfg |= (1U << 15);
		if (speed == 1)
			cfg |= (1U << 14);
		else
			cfg &= ~(1U << 14);
		if (duplex)
			cfg |= (1U << 13);
		else
			cfg &= ~(1U << 13);
	}

	if ((cfg & (1U << 13)) != old_full) {
		np_reset_bits(1U << m);
		mmio_w32(base + 0x000U, cfg);
		smac_set_half_mode(m, duplex);
		mmio_w32(base + 0x004U, 0x3fffU);
		mmio_w32(base + 0x008U, 0x80000001U);
		mmio_w32(base + 0xb00U, mmio_r32(base + 0xb00U) | 0x200U);
		mmio_w32(base + 0x0e0U, 0x00011200U);
		if (duplex) {
			reg_set_clr(base + 0xd00U, 0x2U, 0U);
			reg_set_clr(base + 0xd30U, 0x20U, 0U);
		} else {
			reg_set_clr(base + 0xd00U, 0U, 0x2U);
			reg_set_clr(base + 0xd30U, 0U, 0x20U);
		}
		smac_sopc_ack(m);
	} else {
		mmio_w32(base + 0x000U, cfg);
	}
	mmio_w32(base + 0x000U, cfg | 0x3U);
}

static uint32_t red133_in_q_cfg(uint32_t q)
{
	if (q < 0x010U)
		return (0x1000U << 14) | 0x0060U;
	if (q < 0x040U && !(q & 0x7U))
		return (0x1000U << 14) | 0x0040U;
	if (q < 0x140U)
		return (0x0800U << 14) | 0x0008U;
	if (q >= 0x140U && q <= 0x160U && !(q & 0x7U))
		return (0x1400U << 14) | 0x0240U;
	if (q <= 0x167U)
		return (0x0400U << 14) | 0x0008U;
	if (q == 0x16bU)
		return (0x0800U << 14) | 0x00c0U;
	if (q <= 0x180U)
		return (0x0400U << 14) | 0x000cU;
	if (q <= 0x186U)
		return (0x0200U << 14) | 0x0008U;
	if (q <= 0x18cU)
		return 0U;
	if (q == 0x190U)
		return (0x0800U << 14) | 0x0040U;
	return (0x0400U << 14) | 0x0008U;
}

static uint32_t red133_out_q_cfg(uint32_t q)
{
	if (q >= 0x187U && q <= 0x18cU)
		return 0x0e000020U;
	if (q >= 0x18dU && q <= 0x18fU)
		return 0x000007ffU;
	return 0U;
}

static void red133_write(uint32_t cmd, uint32_t d1c, uint32_t d20, uint32_t d24, uint32_t d28)
{
	uint32_t i;

	for (i = 0; i < 5000U; i++) {
		if (nppt_r(0x20018U) & 1U)
			break;
		udelay(1);
	}
	nppt_w(0x20014U, cmd);
	nppt_w(0x20028U, d28);
	nppt_w(0x20024U, d24);
	nppt_w(0x20020U, d20);
	nppt_w(0x2001cU, d1c);
}

struct zx33_ppu_insn {
	uint32_t hi;
	uint32_t lo;
};

static void ppu133_write_group(uint32_t grp, const struct zx33_ppu_insn *insns, size_t count)
{
	uint32_t i, slot;

	for (i = 0; i < 2000U; i++) {
		if (mmio_r32(PPU_INS_BASE + 0xd04U) & 1U)
			break;
		udelay(1);
	}
	for (slot = 0; slot < 4U; slot++) {
		size_t idx = (size_t)grp * 4U + slot;
		uint32_t lo = (idx < count) ? insns[idx].lo : 0x00000040U;
		uint32_t hi = (idx < count) ? insns[idx].hi : 0x00180000U;
		mmio_w32(PPU_INS_BASE + 0xd0cU + slot * 8U, lo);
		mmio_w32(PPU_INS_BASE + 0xd0cU + slot * 8U + 4U, hi);
	}
	mmio_w32(PPU_INS_BASE + 0xd00U, grp);
	for (i = 0; i < 2000U; i++) {
		if (mmio_r32(PPU_INS_BASE + 0xd00U) & 1U)
			break;
		udelay(1);
	}
}

static void spa_set_port_attr(uint32_t entry)
{
	uint32_t port = entry >> 21;
	uint32_t bit0 = (entry >> 20) & 1U;
	uint32_t mode4 = (entry >> 16) & 0xfU;
	uint32_t pc = entry & 0xffffU;
	uint32_t i, val;

	nppt_w(0x8054U, (port << 20) | 0x08000000U);
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	val = (nppt_r(0x805cU) & 0xff000000U) | bit0 | (pc << 1) | (mode4 << 15);
	if (port == 15U)
		val &= ~(1U << 31);
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	nppt_w(0x8054U, port << 20);
	nppt_w(0x805cU, val);
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
}

static void spa_set_port_cfg1(uint32_t port)
{
	uint32_t i, val;

	nppt_w(0x8054U, (port << 20) | 0x08000001U);
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	val = (nppt_r(0x805cU) & ~0x00000fffU) | 0x0000088fU;
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	nppt_w(0x8054U, (port << 20) | 0x01U);
	nppt_w(0x805cU, val);
}

static void spa_set_pkt_filter(uint32_t port)
{
	uint32_t i, val;

	nppt_w(0x8054U, (port << 20) | 0x0800000aU);
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	val = (nppt_r(0x805cU) & 0xf0000000U) | 0x0fffc00cU;
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	nppt_w(0x8054U, (port << 20) | 0x0aU);
	nppt_w(0x805cU, val);
}

static void spa_write_pkt_type(uint32_t idx, uint32_t val)
{
	uint32_t i;

	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
	nppt_w(0x8054U, 0x04000000U | (idx & 0x1ffU));
	nppt_w(0x805cU, val);
	for (i = 0; i < 2000U; i++) {
		if (nppt_r(0x8058U) & 1U)
			break;
		udelay(1);
	}
}

static void tx_reclaim(void)
{
	uint16_t done = (uint16_t)(idm_r(0x084U) & 0xffffU);
	uint16_t delta = (uint16_t)(done - g_tx_done_last);

	if (delta) {
		g_tx_done_last = done;
		if (delta <= g_tx_inflight)
			g_tx_inflight -= delta;
		else
			g_tx_inflight = 0U;
	}
}

static void rtl8221b_serdes_setup(int addr, int arm_loopback)
{
	int i, val;

	mdio_write_mmd(addr, 30, 0x75f3U,
		       (uint16_t)((uint32_t)mdio_read_mmd(addr, 30, 0x75f3U) & ~1U));
	val = mdio_read_mmd(addr, 30, 0x697aU);
	if (val >= 0)
		mdio_write_mmd(addr, 30, 0x697aU, (uint16_t)((uint32_t)val & ~0x3fU));
	if (arm_loopback) {
		val = mdio_read_mmd(addr, 31, 0xa400U);
		if (val >= 0)
			mdio_write_mmd(addr, 31, 0xa400U, (uint16_t)((uint32_t)val | (1U << 14)));
		for (i = 0; i < 50; i++) {
			mdelay(10);
			val = mdio_read_mmd(addr, 31, 0xa434U);
			if (val >= 0 && (val & (1 << 2)))
				break;
		}
		val = mdio_read_mmd(addr, 31, 0xa400U);
		if (val >= 0)
			mdio_write_mmd(addr, 31, 0xa400U, (uint16_t)((uint32_t)val & ~(1U << 14)));
	}
	val = mdio_read_mmd(addr, 30, 0x75b5U);
	if (val >= 0)
		mdio_write_mmd(addr, 30, 0x75b5U, (uint16_t)(((uint32_t)val & ~0x0007U) | 0x0008U));
}

static void phy_poll_lan1(void)
{
	int addr = g_phy_addr[0];
	int bmsr, physr, sds_raw, spd, dpx, is_2p5g, key;

	if (!g_has_chip201)
		return;

	mdio_read_reg(addr, 0x01);
	bmsr = mdio_read_reg(addr, 0x01);
	if (bmsr < 0 || !(bmsr & 0x0004)) {
		if (g_phy_state[0] != -1) {
			g_phy_state[0] = -1;
			g_lan1_sds_mode = -1;
			chip201_modify(CHIP201_XMAC_REG(3, 0x010), 0U, 1U);
			chip201_modify(CHIP201_XMAC_REG(3, 0x000), 0U, 1U);
		}
		return;
	}

	physr = mdio_read_reg(addr, 0x1a);
	if (physr < 0)
		return;
	dpx = (physr & 0x0008) ? 1 : 0;
	switch (physr & 0x0630) {
	case 0x0000: spd = 0; break; /* 10M */
	case 0x0010: spd = 1; break; /* 100M */
	case 0x0020: spd = 2; break; /* 1000M */
	case 0x0210: spd = 3; break; /* 2500M */
	default: spd = 2; break;
	}

	sds_raw = mdio_read_mmd(addr, 30, 0x7580U);
	if (sds_raw >= 0) {
		int m = sds_raw & 0x1f;
		if (m == 0x02 || m == 0x12 || m == 0x16)
			is_2p5g = (m != 0x02);
		else if (g_lan1_sds_mode >= 0)
			is_2p5g = g_lan1_sds_mode;
		else
			is_2p5g = (spd == 3);
	} else {
		is_2p5g = (spd == 3);
	}

	key = (is_2p5g << 8) | (spd << 4) | dpx;
	if (key != g_phy_state[0]) {
		int opt = mdio_read_mmd(addr, 30, 0x697aU);
		if (opt >= 0 && (opt & 0x3f) != 0)
			rtl8221b_serdes_setup(addr, 0);
		chip201_xmac3_config(is_2p5g, spd, dpx, 1);
		g_phy_state[0] = key;
		g_lan1_sds_mode = is_2p5g;
		bprintf("[BootWeb] LAN1 link up (%s %s)\n",
			spd == 3 ? "2500M" : (spd == 2 ? "1000M" : (spd == 1 ? "100M" : "10M")),
			dpx ? "full" : "half");
	}
}

static void phy_poll_once(void)
{
	int i;

	phy_poll_lan1();	/* G7615AV5 LAN1 = Chip201 + RTL8221B */

	for (i = 1; i < BW_NR_PORTS; i++) {
		int p1e, st;

		p1e = mdio_read_reg(g_phy_addr[i], 0x1e);
		mdio_write_reg(g_phy_addr[i], 0x1e, 0U);
		mdio_read_reg(g_phy_addr[i], 0x1a);
		udelay(50);
		st = mdio_read_reg(g_phy_addr[i], 0x1a);
		if (p1e >= 0)
			mdio_write_reg(g_phy_addr[i], 0x1e, (uint16_t)p1e);

		if (st < 0 || !(st & 0x40)) {
			if (g_phy_state[i] != -1) {
				g_phy_state[i] = -1;
				mmio_w32(ZX33_SMAC_BASE(i),
					 mmio_r32(ZX33_SMAC_BASE(i)) & ~0x3U);
			}
			continue;
		}
		{
			int key = st & 0x380;
			if (key != g_phy_state[i]) {
				int spd = (st >> 8) & 0x3;
				int dpx = (st >> 7) & 0x1;
				if (spd != 3) {
					smac_config_speed(i, spd, dpx);
					g_phy_state[i] = key;
					bprintf("[BootWeb] LAN%d link up (%s %s)\n",
						i + 1,
						spd == 2 ? "1000M" : (spd == 1 ? "100M" : "10M"),
						dpx ? "full" : "half");
				}
			} else {
				mmio_w32(ZX33_SMAC_BASE(i),
					 mmio_r32(ZX33_SMAC_BASE(i)) | 0x3U);
			}
		}
	}
}

static void zx_eth_hw_init(const uint8_t mac[6])
{
	static const struct zx33_ppu_insn ppu_insns[62] = {
		{ 0x07000000U, 0x18280523U }, { 0x07004000U, 0x18100523U },
		{ 0x0707c000U, 0x18500523U }, { 0x02900000U, 0x80014005U },
		{ 0x0107f000U, 0x00000520U }, { 0x04000000U, 0x0000029bU },
		{ 0x04000008U, 0x0000011bU }, { 0x040000f8U, 0x0000051bU },
		{ 0x00180000U, 0x00000000U }, { 0x00000000U, 0x00000000U },
		{ 0x07010000U, 0x18600523U }, { 0x0704c000U, 0x18680523U },
		{ 0x07024000U, 0x18d80523U }, { 0x0504a026U, 0x00000522U },
		{ 0x07014000U, 0x18380527U }, { 0x01050000U, 0x0000052fU },
		{ 0x00000000U, 0x00000000U }, { 0x05028224U, 0x40000520U },
		{ 0x0505002cU, 0x8000052dU }, { 0x02900050U, 0x4002a020U },
		{ 0x020500a0U, 0x000101efU }, { 0x00000000U, 0x00000000U },
		{ 0x0700c000U, 0x18100523U }, { 0x07014000U, 0x18500527U },
		{ 0x0707c000U, 0x18400527U }, { 0x00000000U, 0x00000000U },
		{ 0x0500ce4cU, 0x00000528U }, { 0x01013000U, 0x00000520U },
		{ 0x05014048U, 0x0000052fU }, { 0x0507a4a0U, 0x0000052dU },
		{ 0x0107d800U, 0x06002821U }, { 0x00000000U, 0x00000000U },
		{ 0x04000000U, 0x0000029bU }, { 0x04000018U, 0x0000011bU },
		{ 0x04000028U, 0x0000051fU }, { 0x040000f8U, 0x0000041fU },
		{ 0x0707c000U, 0x18480527U }, { 0x00000000U, 0x00000000U },
		{ 0x0507809cU, 0x0000052bU }, { 0x05079c94U, 0x00000521U },
		{ 0x0507e69fU, 0x40000522U }, { 0x00000000U, 0x00000000U },
		{ 0x040000f8U, 0x0000049fU }, { 0x00180000U, 0x00000000U },
		{ 0x07000000U, 0x18280523U }, { 0x07004000U, 0x18100523U },
		{ 0x0707c000U, 0x18500523U }, { 0x07010000U, 0x18380523U },
		{ 0x01000400U, 0x1e000525U }, { 0x01004e03U, 0x26000528U },
		{ 0x0107f000U, 0x00000520U }, { 0x02900026U, 0x400ec466U },
		{ 0x01012000U, 0x02000520U }, { 0x00000000U, 0x00000000U },
		{ 0x04000020U, 0x0000039bU }, { 0x04000000U, 0x0000029bU },
		{ 0x04000008U, 0x0000011bU }, { 0x040000f8U, 0x0000051bU },
		{ 0x00180000U, 0x00000000U }, { 0x00000000U, 0x00000000U },
		{ 0x00000000U, 0x00000000U }, { 0x00000000U, 0x00000000U },
	};
	static const uint32_t port_attrs[9] = {
		0x0010002cU, 0x0031002cU, 0x0052002cU, 0x0073002cU,
		0x0094002cU, 0x00b5002cU, 0x00d6002cU, 0x00f7002cU,
		0x01f80000U,
	};
	static const uint32_t filter_ports[9] = { 0, 1, 2, 3, 4, 5, 6, 7, 15 };
	static const uint32_t pon_pkt_types[4] = { 0x100U, 0x180U, 0x101U, 0x181U };
	static const uint32_t cpu_pkt_types[4] = { 0x000U, 0x080U, 0x001U, 0x081U };
	uint32_t i, q, v, grp;
	uint8_t *bp0 = (uint8_t *)ZX33_BPPE0_PA;
	uint8_t *bp1 = (uint8_t *)ZX33_BPPE1_PA;

	/* Enable TopCRM / LSP1 / GEPHY clocks & MDIO0 / SSP0 */
	mmio_w32(TOPCRM_BASE + 0x44U, mmio_r32(TOPCRM_BASE + 0x44U) | 0x311U);
	mmio_w32(TOPCRM_BASE + 0x48U, mmio_r32(TOPCRM_BASE + 0x48U) | 0x1fd7U);
	mmio_w32(LSP1CRPM_BASE + 0x04U, 0x0001381bU);
	mmio_w32(LSP1CRPM_BASE + 0x14U, 0x3010181bU);
	udelay(100);

	v = mmio_r32(0x15600018UL);
	if ((v & 0x1ffU) != 0x1ffU) {
		mmio_w32(0x15600018UL, v | 0x1ffU);
		mdelay(5);
	}
	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 mmio_r32(MDIO_BASE + ZX33_MDIO_CMD) & ~0xc000U);
	(void)mmio_r32(MDIO_BASE + ZX33_MDIO_STAT);
	mmio_w32(MDIO_BASE + ZX33_MDIO_STAT, 0U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_CMD,
		 (mmio_r32(MDIO_BASE + ZX33_MDIO_CMD) | 0x1000U) & ~0x2000U);
	mmio_w32(MDIO_BASE + ZX33_MDIO_C45REG, 0U);

	/* Stop SIPC TX/RX and mask IDM IRQs */
	nppt_w(0x04000U, 2U);
	idm_w(0x040U, 0xffffffffU);

	/* Deassert PPS resets and poll parser / smmu0 */
	v = mmio_r32(PPS_BASE + 0x000cUL);
	if ((v & 0x7abffU) != 0x7abffU) {
		mmio_w32(PPS_BASE + 0x000cUL, v | 0x7abffU);
		mdelay(2);
	}
	for (i = 0; i < 800U; i++) {
		if ((mmio_r32(PPS_BASE + 0x040008UL) & 0x1fU) == 0x1fU &&
		    (mmio_r32(PPS_BASE + 0x048084UL) & 0x1U) == 0x1U)
			break;
		udelay(25);
	}

	if (nppt_r(0x2c0004U) != 0xffffffffU) {
		nppt_w(0x2c0004U, 0xffffffffU);
		udelay(100);
	}
	for (i = 0; i < 800U; i++) {
		if ((nppt_r(0x0080U) & 0x1fdU) == 0x1fdU)
			break;
		udelay(25);
	}

	reg_set_clr(NPPT_BASE + 0x2c0014UL, 0x01ffffffU, 0U);
	reg_set_clr(NPPT_BASE + 0x2c0018UL, 0x0fffffffU, 0U);
	nppt_w(0x0068U, 0x28000800U);
	nppt_w(0x20078U, 0x000005eeU);
	nppt_w(0x10000U, 0x0aU);
	nppt_w(0x10040U, 0x01010101U);
	reg_set_clr(NPPT_BASE + 0x14000UL, 1U, 0U);
	for (q = 0; q < 4U; q++)
		reg_set_clr(NPPT_BASE + 0x0034UL + q * 4U, 0x40000U, 0U);
	reg_set_clr(NPPT_BASE + 0x004cUL, 0x10000U, 0U);
	reg_set_clr(NPPT_BASE + 0x00d0UL, 0x410U, 0U);
	reg_set_clr(NPPT_BASE + 0x00d4UL, 0x410U, 0U);

	/* QMG ERAM init (BMU=0 on-chip SMCT SRAM mode, 5 engines = 0x1f) */
	nppt_w(0x3c000U, 0U);
	nppt_w(0x24060U, 0x50005000U);
	nppt_w(0x24014U, 0x4bb84fa0U);
	nppt_w(0x24018U, 0U);
	nppt_w(0x24020U, 0x800007d0U);
	nppt_w(0x24000U, 0x1fU);
	for (i = 0; i < 1000U; i++) {
		if ((nppt_r(0x24004U) & 0x1fU) == 0x1fU)
			break;
		udelay(10);
	}

	/* TM / RED tables (ZX279133 BMU=0 SMCT mode) */
	nppt_w(0x20004U, 0x000000fcU);
	nppt_w(0x200ecU, 0x0000017eU);
	nppt_w(0x20040U, 0x00001f40U);
	nppt_w(0x20044U, 0x0fff0fffU);
	nppt_w(0x20048U, 0x0fff0fffU);
	nppt_w(0x20050U, 0x0000ffffU);
	nppt_w(0x20060U, 0x10003fffU);
	nppt_w(0x20064U, 0x00003fffU);
	nppt_w(0x20068U, 0x00010001U);
	nppt_w(0x2006cU, 0x0000ffffU);
	nppt_w(0x20070U, 0x0600ffffU);
	nppt_w(0x20074U, 0x14007fffU);
	nppt_w(0x20084U, 0x7fff7fffU);
	nppt_w(0x20088U, 0xffff7fffU);
	nppt_w(0x2024cU, 0x000a0001U);
	nppt_w(0x20010U, 0x00100110U);
	for (q = 0; q < 6U; q++) {
		nppt_w(0x20260U + q * 4U, 0x00140100U);
		nppt_w(0x20354U + q * 4U, 0x00100110U);
		nppt_w(0x20368U + q * 4U, 0x00000100U);
	}
	nppt_w(0x20278U, 0x70006000U);
	nppt_w(0x20344U, 0x00007fffU);
	nppt_w(0x20348U, 0x01903fffU);
	nppt_w(0x2034cU, 0x02587fffU);

	for (q = 0U; q <= 0x190U; q++)
		red133_write(q, red133_out_q_cfg(q), 0U, 0U, 0U);
	for (q = 0U; q <= 0x190U; q++) {
		uint32_t cfg = red133_in_q_cfg(q);
		red133_write(0x00800000U | q, cfg,
			     cfg ? 0xf0000000U : 0U,
			     cfg ? 0xffffffffU : 0U,
			     cfg ? 0x000fffffU : 0U);
	}
	for (q = 0U; q <= 0x190U; q++)
		red133_write(0x01000000U | q, 0x00003fffU, 0x3fff0000U, 0x3fff3fffU, 0x00003fffU);

	/* SSCH & SOPC & USCH */
	nppt_w(0x2c004U, 0x0ee6b280U);
	nppt_w(0x2c024U, 0x00000814U);
	nppt_w(0x2c028U, 0x00000400U);
	nppt_w(0x2c064U, 0x00000000U);
	reg_set_clr(NPPT_BASE + 0x2c000UL, 0x3003U, 0U);
	nppt_w(0x343d0U, 0x00000808U);
	nppt_w(0x343c4U, 0U);

	reg_set_clr(NPPT_BASE + 0x28000UL, 0x0cU, 0x73U);
	nppt_w(0x28004U, 0x0ee6b280U);
	nppt_w(0x28024U, 0x14U);
	nppt_w(0x28028U, 0x400U);

	/* PPU (ZX279133 has 3072 instruction groups = 12288 instructions) */
	reg_set_clr(PPS_BASE + 0x001cUL, 0U, (1U << 3));
	reg_set_clr(PPS_BASE + 0x09043cUL, 0x6U, 0U);
	for (grp = 0U; grp < 3072U; grp++)
		ppu133_write_group(grp, ppu_insns, 62U);
	for (i = 0U; i < 9U; i++)
		spa_set_port_attr(port_attrs[i]);
	for (i = 0U; i < 4U; i++)
		spa_write_pkt_type(pon_pkt_types[i], 0x00f2802cU);
	for (i = 0U; i < 4U; i++)
		spa_write_pkt_type(cpu_pkt_types[i], 0x00f28000U);

	for (i = 0U; i < 64U; i++) {
		uint32_t t;
		for (t = 0; t < 2000U; t++) {
			if (mmio_r32(PPU_CFG_BASE + 0xd0U) & 1U)
				break;
			udelay(1);
		}
		mmio_w32(PPU_CFG_BASE + 0xd8U, 0U);
		mmio_w32(PPU_CFG_BASE + 0xd4U, i);
	}
	for (i = 0; i < 200U; i++) {
		if (mmio_r32(PPU_CFG_BASE + 0xd0U) & 1U)
			break;
		udelay(10);
	}

	/* SDET, TPID, SPA pkt filters & ZX279133 half-size SMCT thresholds */
	nppt_w(0x2040U, 0x0fa0000cU);
	nppt_w(0x2044U, 0x3e80000cU);
	for (i = 0U; i < 4U; i++)
		nppt_w(0x8284U + i * 4U, 0x81008100U);
	for (i = 0U; i < 9U; i++) {
		spa_set_port_cfg1(filter_ports[i]);
		spa_set_pkt_filter(filter_ports[i]);
	}
	nppt_w(0xc008U, 0x00000009U);
	nppt_w(0xc000U, 0x00001fdfU);
	nppt_w(0xc004U, 0x00001fffU);
	nppt_w(0xc028U, 0x1fff1fffU);
	nppt_w(0xc02cU, 0x1fff1fffU);
	nppt_w(0xc030U, 0x1fff1fffU);
	nppt_w(0xc034U, 0x1fff1fffU);
	nppt_w(0xc038U, 0x1fff1c00U);
	for (i = 0U; i < 8U; i++)
		nppt_w(0xc03cU + i * 4U, 0x1fff1fffU);
	nppt_w(0xc05cU, 0x00001fffU);
	nppt_w(0xc060U, 0x1fff1fffU);

	/* Prepare uncached IDM buffers & rings in 0x9f7a0000..0x9fb38000 */
	bw_memset((void *)ZX33_BPPE0_PA, 0, ZX33_RING_BYTES);
	for (i = 0U; i < ZX33_BP_RING_SIZE; i++)
		be32_w(bp0 + i * 4U,
		       (uint32_t)(ZX33_NORM_BUF_PA + (i & (ZX33_NORM_CNT - 1U)) * ZX33_NORM_STRIDE));
	for (i = 0U; i < ZX33_BP_RING_SIZE; i++)
		be32_w(bp1 + i * 4U,
		       (uint32_t)(ZX33_JUMBO_BUF_PA + (i & (ZX33_JUMBO_CNT - 1U)) * ZX33_JUMBO_STRIDE));
	g_bp0_prod = ZX33_NORM_CNT;
	g_bp1_prod = ZX33_JUMBO_CNT;
	zx33_dma_mb();

	/* Reset IDM so ring indices & BP FIFOs start cleanly at 0 */
	idm_w(0x040U, 0xffffffffU);
	np_reset_bits(ZX33_NPPT_RST_IDM);
	idm_w(0x040U, 0xffffffffU);
	idm_w(0x044U, 0x00ffffffU);
	idm_w(0x048U, 0U);
	idm_w(0x04cU, 0U);
	idm_w(0x050U, 0U);

	v = (idm_r(0x000U) & 0x800fffffU) | 0x01ff0007U;
	idm_w(0x000U, v);

	idm_w(0x054U, 0x06060606U);
	idm_w(0x058U, 0x00060606U);
	idm_w(0x05cU, 0x07070707U);
	idm_w(0x060U, 0x07070707U);
	idm_w(0x3fcU, 0x00000f49U);
	idm_w(0x0bcU, 0U);
	idm_w(0x2c8U, (idm_r(0x2c8U) & 0xc0ffffffU) | 0x12000000U);
	idm_w(0x124U, ZX33_RX_OFFSET);
	idm_w(0x10cU, 0x100U);
	idm_w(0x110U, 0x100U);
	idm_w(0x010U, 0x20U);
	for (i = 0x014U; i <= 0x034U; i += 4U)
		idm_w(i, 0x00010001U);
	idm_w(0x038U, 0x1000U);
	idm_w(0x070U, 0x3e8U);
	idm_w(0x090U, 0U);
	idm_w(0x094U, 0U);

	idm_w(0x104U, (uint32_t)ZX33_BPPE0_PA);
	idm_w(0x108U, (uint32_t)ZX33_BPPE1_PA);
	zx33_dma_mb();
	idm_w(0x100U, ZX33_NORM_CNT);
	idm_w(0x100U, (ZX33_JUMBO_CNT << 16));
	idm_w(0x0c0U, 0U);
	idm_w(0x000U, idm_r(0x000U) & 0x8fffffffU);
	idm_w(0x00cU, 0x04000000U);
	idm_w(0x004U, (uint32_t)ZX33_TX_DESC_PA);
	idm_w(0x008U, (uint32_t)ZX33_RX_DESC_PA);
	zx33_dma_mb();

	nppt_w(0x8300U, ((uint32_t)mac[2] << 24) | ((uint32_t)mac[3] << 16) |
			((uint32_t)mac[4] << 8) | mac[5]);
	nppt_w(0x8304U, ((uint32_t)mac[0] << 8) | mac[1]);

	for (q = 0; q < 24U; q++)
		g_rx_idx[q] = 0U;
	g_tx_done_last = (uint16_t)(idm_r(0x084U) & 0xffffU);
	g_tx_idx = 0U;
	g_tx_inflight = 0U;

	/* G7615AV5 port-to-NP/PHY mapping (compile-time locked board) */
	g_np_port[0] = 5; g_np_port[1] = 2; g_np_port[2] = 3; g_np_port[3] = 4;
	g_phy_addr[0] = 1; g_phy_addr[1] = 11; g_phy_addr[2] = 12; g_phy_addr[3] = 13;

	g_has_chip201 = 0;
	g_lan1_sds_mode = -1;
	/* G7615AV5: Init SMAC1..3 for 1G LAN2..4 */
	for (i = 1U; i < BW_NR_PORTS; i++) {
		smac_init_port((int)i);
		g_phy_state[i] = -1;
	}
	g_phy_state[0] = -1;

	/* Hardware reset & init Chip_201 + RTL8221B (LAN1 2.5G) + internal GEPHYs */
	gpio_set_output(GPIO_CHIP201_RST, 0);
	gpio_set_output(GPIO_PHY_RST, 0);
	mdelay(25);
	gpio_set_output(GPIO_CHIP201_RST, 1);
	gpio_set_output(GPIO_PHY_RST, 1);
	mdelay(150);

	if (chip201_init() == 0) {
		rtl8221b_serdes_setup(g_phy_addr[0], 1);
		mdio_write_mmd(g_phy_addr[0], 31, 0xd040U,
			       (uint16_t)(((uint32_t)mdio_read_mmd(g_phy_addr[0], 31, 0xd040U) & ~(1U << 5)) | 1U));
		mdio_write_mmd(g_phy_addr[0], 31, 0xd032U,
			       (uint16_t)((uint32_t)mdio_read_mmd(g_phy_addr[0], 31, 0xd032U) | 0x00a7U));
		{
			int bmcr = mdio_read_reg(g_phy_addr[0], 0x00);
			if (bmcr >= 0 && (bmcr & 0x0800))
				mdio_write_reg(g_phy_addr[0], 0x00,
					       (uint16_t)(((uint32_t)bmcr & ~0x0800U) | 0x1200U));
		}
	}

	/* Enable SIPC TX+RX+clk */
	nppt_w(0x04000U, 3U);

	/* Wake internal GEPHYs (11, 12, 13) if BMCR_PDOWN is set */
	for (i = 1U; i < BW_NR_PORTS; i++) {
		int bmcr = mdio_read_reg(g_phy_addr[i], 0x00);
		if (bmcr >= 0 && (bmcr & 0x0800))
			mdio_write_reg(g_phy_addr[i], 0x00,
				       (uint16_t)(((uint32_t)bmcr & ~0x0800U) | 0x1200U));
	}
	phy_poll_once();
}

static void eth_tx_port(int port, const uint8_t *frame, uint32_t len)
{
	uint32_t pad_len = (len < 60U) ? 60U : len;
	uint32_t tx_len, slot;
	int tries = 0;
	uintptr_t buf_base;
	uint8_t *dst, *d;
	uint16_t lf;

	if (len > 1536U || port < 0 || port >= BW_NR_PORTS)
		return;
	if (port == 0 && !g_has_chip201)
		return;

	while (g_tx_inflight >= 64U && tries++ < 50000) {
		tx_reclaim();
		if (g_tx_inflight >= 64U)
			udelay(5);
	}
	tx_reclaim();
	if (g_tx_inflight >= 120U)
		return;

	slot = g_tx_idx & (ZX33_TX_BUF_SLOTS - 1U);
	buf_base = ZX33_TX_BUF_PA + (uintptr_t)slot * ZX33_NORM_STRIDE;
	dst = (uint8_t *)(buf_base + ZX33_TX_OFFSET);

	if (port == 0 && g_has_chip201) {
		/* Prepend Chip_201 4-byte miniolt tag (0x0703, 0x0000) after src MAC */
		bw_memcpy(dst, frame, 12U);
		dst[12] = (uint8_t)(MIN_LAN1_TPID >> 8);
		dst[13] = (uint8_t)(MIN_LAN1_TPID & 0xffU);
		dst[14] = 0U;
		dst[15] = 0U;
		bw_memcpy(dst + 16U, frame + 12U, len - 12U);
		if (pad_len > len)
			bw_memset(dst + 4U + len, 0, pad_len - len);
		tx_len = pad_len + 4U;
	} else {
		bw_memcpy(dst, frame, len);
		if (pad_len > len)
			bw_memset(dst + len, 0, pad_len - len);
		tx_len = pad_len;
	}

	d = (uint8_t *)(ZX33_TX_DESC_PA + (uintptr_t)g_tx_idx * 32UL);
	bw_memset(d, 0, 32U);
	le32_w(d + 0, (uint32_t)buf_base);
	lf = (uint16_t)((tx_len & 0x3fffU) << 1);
	d[4] = (uint8_t)(lf & 0xffU);
	d[5] = (uint8_t)(lf >> 8);
	d[6] = (uint8_t)ZX33_TX_OFFSET;
	d[7] = 0x0fU;
	d[10] = (uint8_t)(0x40U | (g_np_port[port] & 0x3fU));
	zx33_dma_mb();

	g_tx_idx = (g_tx_idx + 1U) & (ZX33_TX_RING_DEPTH - 1U);
	idm_w(0x080U, 1U << 17);
	g_tx_inflight++;
}

static void eth_tx_send(int port, const uint8_t *frame, uint32_t len)
{
	if (port >= 0 && port < BW_NR_PORTS) {
		eth_tx_port(port, frame, len);
		return;
	}
	{
		int p, sent = 0;
		for (p = 0; p < BW_NR_PORTS; p++) {
			if (g_phy_state[p] != -1) {
				eth_tx_port(p, frame, len);
				sent = 1;
			}
		}
		if (!sent)
			eth_tx_port(2, frame, len);
	}
}

static void idm_release_rx(uint32_t q, uint32_t cnt)
{
	while (cnt > 0U) {
		uint32_t step = (cnt > 0x7ffU) ? 0x7ffU : cnt;
		uint32_t i;
		for (i = 0; i < 5000U; i++) {
			if (!(idm_r(0x088U) & 0x80000000U))
				break;
		}
		idm_w(0x088U, (q << 12) | step);
		cnt -= step;
	}
}

static int np_port_to_logical(int src_hw_port)
{
	int i;
	for (i = 0; i < BW_NR_PORTS; i++) {
		if ((int)g_np_port[i] == src_hw_port)
			return i;
	}
	return -1;
}

static void eth_poll_rx_queue(uint32_t q, uint32_t cnt,
			      uint32_t *norm_cnt, uint32_t *jumbo_cnt)
{
	uint8_t *ring = (uint8_t *)(ZX33_RX_DESC_PA + (uintptr_t)q * 0x8000UL);
	uint32_t k;

	for (k = 0; k < cnt; k++) {
		uint8_t *d;
		uint32_t buf_pa, pkt_len;
		int is_jumbo, src_hw_port;

		zx33_dma_mb();
		d = ring + (size_t)g_rx_idx[q] * 32U;
		buf_pa = le32_r(d + 0);
		if (buf_pa == 0U) {
			uint32_t scan;
			for (scan = 1U; scan < ZX33_RX_RING_DEPTH; scan++) {
				uint32_t cand = (g_rx_idx[q] + scan) & (ZX33_RX_RING_DEPTH - 1U);
				uint8_t *dc = ring + (size_t)cand * 32U;
				uint32_t pa = le32_r(dc + 0);
				if (pa != 0U) {
					g_rx_idx[q] = cand;
					d = dc;
					buf_pa = pa;
					break;
				}
			}
		}
		g_rx_idx[q] = (g_rx_idx[q] + 1U) & (ZX33_RX_RING_DEPTH - 1U);
		pkt_len = le16_r(d + 4) & 0x3fffU;
		is_jumbo = (d[5] >> 6) & 1;
		src_hw_port = d[6] & 0x3f;
		le32_w(d + 0, 0U);

		if (!is_jumbo && pkt_len >= 14U && pkt_len <= 2048U &&
		    buf_pa >= ZX33_NORM_BUF_PA && buf_pa < ZX33_TX_BUF_PA) {
			int rx_port = np_port_to_logical(src_hw_port);
			const uint8_t *src_frm = (const uint8_t *)(uintptr_t)(buf_pa + ZX33_RX_OFFSET);
			if (rx_port == 0 && g_has_chip201 && pkt_len >= 18U &&
			    be16_r(src_frm + 12) == MIN_LAN1_TPID) {
				bw_memcpy(g_rx_bounce, src_frm, 12U);
				bw_memcpy(g_rx_bounce + 12U, src_frm + 16U, pkt_len - 16U);
				process_eth_frame(rx_port, g_rx_bounce, pkt_len - 4U);
			} else if (rx_port >= 0) {
				bw_memcpy(g_rx_bounce, src_frm, pkt_len);
				process_eth_frame(rx_port, g_rx_bounce, pkt_len);
			}
		}

		if (buf_pa >= ZX33_NORM_BUF_PA && buf_pa < ZX33_BUF_END_PA) {
			if (!is_jumbo) {
				uint32_t idx = g_bp0_prod;
				uint8_t *slot = (uint8_t *)(ZX33_BPPE0_PA + (uintptr_t)idx * 4U);
				be32_w(slot, buf_pa);
				g_bp0_prod = (idx + 1U) & (ZX33_BP_RING_SIZE - 1U);
				(*norm_cnt)++;
			} else {
				uint32_t idx = g_bp1_prod;
				uint8_t *slot = (uint8_t *)(ZX33_BPPE1_PA + (uintptr_t)idx * 4U);
				be32_w(slot, buf_pa);
				g_bp1_prod = (idx + 1U) & (ZX33_BP_RING_SIZE - 1U);
				(*jumbo_cnt)++;
			}
		}
	}
	zx33_dma_mb();
	idm_release_rx(q, cnt);
}

static void eth_poll_rx(void)
{
	int pair;
	uint32_t norm_cnt = 0, jumbo_cnt = 0;

	for (pair = 11; pair >= 0; pair--) {
		uint32_t reg = idm_r(0x0c4U + (uint32_t)pair * 4U);
		uint32_t c1 = reg >> 16;
		uint32_t c0 = reg & 0xffffU;

		if (c1)
			eth_poll_rx_queue((uint32_t)pair * 2U + 1U, c1, &norm_cnt, &jumbo_cnt);
		if (c0)
			eth_poll_rx_queue((uint32_t)pair * 2U, c0, &norm_cnt, &jumbo_cnt);
	}

	if (norm_cnt || jumbo_cnt)
		zx33_dma_mb();
	while (norm_cnt >= 0x3ffU) {
		idm_w(0x100U, 0x3ffU);
		norm_cnt -= 0x3ffU;
	}
	while (jumbo_cnt >= 0x3ffU) {
		idm_w(0x100U, 0x03ff0000U);
		jumbo_cnt -= 0x3ffU;
	}
	if (norm_cnt || jumbo_cnt)
		idm_w(0x100U, (jumbo_cnt << 16) | norm_cnt);
}

#endif /* BOOTWEB_ETH_ZX279133_HW_H */
