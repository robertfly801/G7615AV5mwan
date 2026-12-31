/* SPDX-License-Identifier: GPL-2.0 */
#ifndef BOOTWEB_HW_H
#define BOOTWEB_HW_H

#include <stdint.h>
#include <stddef.h>
#include "board.h"
#include "eth_backend.h"

/* Memory map */
#define FIT_LOAD_ADDR		0x8c000000UL
#define FIT_MAX_SIZE		0x01f00000UL /* 31 MiB */
/* Single source in board.h; the env fallback string derives from it. */
#define FORCE_WEB_MAGIC_ADDR	((unsigned long)BOOTWEB_FORCE_WEB_MAGIC_ADDR)
#define FORCE_WEB_MAGIC		((uint32_t)BOOTWEB_FORCE_WEB_MAGIC)

#define UPLOAD_BUF_ADDR		0x90000000UL
#define UPLOAD_MAX_SIZE		(96UL * 1024 * 1024)
#define RESTORE_MAX_SIZE	(100UL * 1024 * 1024) /* matches UI text; binary value */
#define SYNTH_UBI_ADDR		0x96000000UL
#define SYNTH_UBI_MAX_SIZE	(108UL * 1024 * 1024)

/* SoC MMIO bases */
#define SYSCTRL_BASE		0x10e00000UL
#define LSP0CRPM_BASE		0x10d00000UL
#define UART0_BASE		0x10d0d000UL
#define SPIFC_BASE		0x10d0f000UL
#define GPIO_BASE		0x10d10000UL
#define TOPCRM_BASE		0x10e10000UL
#define PINMUX1_BASE		0x10e20000UL
#define LSP1CRPM_BASE		0x14f00000UL
#define MDIO_BASE		0x14f01000UL
#define EFUSE_BASE		0x14f0d000UL
#define PON_BASE		0x17000000UL
#define PP_BASE			0x18000000UL
#define PPU_CFG_BASE		0x18080000UL
#define PPU_INS_BASE		0x18090000UL
#define NPPT_BASE		0x19000000UL
#define IDM_BASE		0x19280000UL
#define SW_BASE			0x1a000000UL

/* G7615AV5 (ZX279133) GPIOs & 16-bit shift-register LED expander.
 * LED mapping follows the distributed G7615AV5 binary (all shift
 * register): FAULT/LOS=SR9, WAN=SR10, POWER=SR11, PON=SR8, WLAN=SR2.
 * Upstream source drove POWER/FAULT via direct GPIO49/50 instead;
 * one of the two mappings is wrong for this board, SR11 semantics
 * need on-device confirmation (DESIGN.md). */
#define SR_GPIO_PIN(n)		(0x100U | (uint32_t)(n))
#define GPIO_SR_DATA		23U
#define GPIO_SR_CLK		26U
#define GPIO_SR_LATCH		27U
#define GPIO_SR_RESET		28U

#define GPIO_BTN_RESET		25U	/* gpio1.9, both boards */
#if BOARD_LED_SHIFT_REGISTER
#define GPIO_BTN_LED		47U	/* gpio2.15 (WPS button) */
#define GPIO_BTN_WLAN		48U	/* gpio3.0 */
#define GPIO_LED_WLAN		SR_GPIO_PIN(2)
#define GPIO_LED_PON		SR_GPIO_PIN(8)
#define GPIO_LED_LOS		SR_GPIO_PIN(9)
#define GPIO_LED_FAULT		SR_GPIO_PIN(9)
#define GPIO_LED_WAN		SR_GPIO_PIN(10)
#define GPIO_LED_POWER		SR_GPIO_PIN(11)
#else
/* G7615V2 direct-GPIO LEDs, active-low, telecom measured table
 * (fxfall/ZWRT#414, #639): power gpio1.6, wlan gpio1.13, wps gpio0.6;
 * net (broadband) gpio1.12, los gpio1.11, lan1 gpio4.2. The PON
 * registration lamp is PWM3, not driven here; GPIO_LED_PON below is
 * the net lamp pin. #639 measured WPS button gpio0.0 and WLAN switch
 * gpio1.14 in Linux, but pinmux here is unverified and Reset alone
 * suffices: gate stays Reset-only, other buttons not probed. */
#define GPIO_BTN_LED		0xffffffffU
#define GPIO_BTN_WLAN		0xffffffffU
#define GPIO_LED_WLAN		29U	/* gpio1.13 */
#define GPIO_LED_PON		28U	/* gpio1.12 */
#define GPIO_LED_LOS		27U	/* gpio1.11 */
#define GPIO_LED_FAULT		27U
#define GPIO_LED_WAN		66U	/* gpio4.2 lan1 */
#define GPIO_LED_POWER		22U	/* gpio1.6 */
#endif
#define GPIO_PHY_RST		16U	/* gpio1.0 */
#define GPIO_CHIP201_RST	35U	/* gpio2.3 */

#define SSP0_BASE		0x14f05000UL
#define PPS_BASE		0x18000000UL
#define SERDES_BASE		0x16100000UL
#define XPCS_BASE		0x1a000000UL

/* SPI-NAND geometry (256 MiB, 2K page, 64 pages/block = 128 KiB) */
#define NAND_PAGE_SIZE		2048U
#define NAND_OOB_SIZE		64U
#define NAND_PAGES_PER_BLK	64U
#define NAND_BLOCK_SIZE		(NAND_PAGE_SIZE * NAND_PAGES_PER_BLK)
#define NAND_TOTAL_BLOCKS	2048U

/* Partition boundaries (128 KiB block indices), G7615AV5 only */
#define MTD1_UBOOT_START_BLK	0U
#define MTD1_UBOOT_NR_BLKS	24U	/* 0x00000000..0x00300000 */
#define MTD1_ENV_START_BLK	20U	/* 0x00280000 = u-boot + 0x280000 */
#define MTD1_ENV_NR_BLKS	4U	/* block 20 + bad-block spares 21..23 */

#define MTD3_PTAG_START_BLK	40U	/* 0x00500000 */
#define MTD3_PTAG_NR_BLKS	16U	/* 0x00200000 */

#define MTD6_MW_START_BLK	136U	/* 0x01100000 middle */
#define MTD6_MW_NR_BLKS		48U	/* 0x00600000 = 6 MiB */

#define KERNEL1_START_BLK	184U	/* 0x01700000 */
#define FIRST_RESTORABLE_MTD_IDX 7U	/* kernel2..plugin_data */

#define MTD8_K2_START_BLK	568U	/* 0x04700000 */
#define MTD8_K2_NR_BLKS		384U	/* 0x03000000 = 48 MiB */

#define UBI_PART_START_BLK	568U	/* 0x04700000 */
#define UBI_PART_NR_BLKS	BOARD_UBI_NR_BLKS
#define UBI_PART_MAX_BLKS	UBI_PART_NR_BLKS
#define UBI_DEFAULT_SEQ		0x5a584257U

#define BOOTWEB_VERSION		"v2.0-" BOOTWEB_ETH_VARIANT
#define BOOTWEB_MAX_UIMAGE_SIZE	0x40000U /* 256 KiB (matches U-Boot nand read 0x40000) */

/* Boot state in mtd6 */
#define ZXBW_STATE_MAGIC	0x5742585aU /* "ZXBW" LE */
#define ZXBW_STATE_VERSION	1U
#define ZXBW_MODE_OWRT		0U
#define ZXBW_MODE_OEM_ONCE	1U
#define ZXBW_MODE_BOOTWEB	2U
#define ZXBW_FLAG_UBI_REBUILT	0x01U
#define ZXBW_BOARD_MASK		0xf0U
#define ZXBW_BOARD_THIS		BOARD_ZXBW_NIBBLE

struct zxbw_state {
	uint32_t magic;
	uint32_t version;
	uint32_t mode;
	uint8_t  mac[6];
	uint8_t  mac_valid;
	uint8_t  reserved0;
	char     sn[32];
	uint32_t crc32; /* standard IEEE 802.3 CRC32 over bytes [0..51] */
};

struct mtd_info_entry {
	const char *name;
	uint32_t offset;
	uint32_t size;
};

/* Assembly helpers (start.S) */
void dcache_clean_range(const void *addr, size_t len);
void dcache_inval_range(void *addr, size_t len);
void dcache_clean_inval_range(void *addr, size_t len);
void icache_inval_all(void);
uint64_t read_cntfrq(void);
uint64_t read_cntpct(void);

/* MMIO helpers */
static inline uint32_t mmio_r32(uintptr_t addr)
{
	return *(volatile uint32_t *)addr;
}

static inline void mmio_w32(uintptr_t addr, uint32_t val)
{
	*(volatile uint32_t *)addr = val;
}

static inline uint16_t be16_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return ((uint16_t)b[0] << 8) | b[1];
}

static inline uint32_t be32_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) |
	       ((uint32_t)b[2] << 8) | b[3];
}

static inline void be32_w(void *p, uint32_t v)
{
	uint8_t *b = (uint8_t *)p;
	b[0] = (uint8_t)(v >> 24);
	b[1] = (uint8_t)(v >> 16);
	b[2] = (uint8_t)(v >> 8);
	b[3] = (uint8_t)v;
}

static inline uint16_t le16_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}

static inline uint32_t le32_r(const void *p)
{
	const uint8_t *b = (const uint8_t *)p;
	return (uint32_t)b[0] | ((uint32_t)b[1] << 8) |
	       ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}

static inline void le32_w(void *p, uint32_t v)
{
	uint8_t *b = (uint8_t *)p;
	b[0] = (uint8_t)v;
	b[1] = (uint8_t)(v >> 8);
	b[2] = (uint8_t)(v >> 16);
	b[3] = (uint8_t)(v >> 24);
}

/* libc-free utility functions (hw.c) */
void *bw_memcpy(void *dst, const void *src, size_t n);
void *bw_memset(void *s, int c, size_t n);
int bw_memcmp(const void *a, const void *b, size_t n);
size_t bw_strlen(const char *s);
int bw_strcmp(const char *a, const char *b);
int bw_strncmp(const char *a, const char *b, size_t n);
void bw_strlcpy(char *dst, const char *src, size_t dstsz);

/* Timer / UART / GPIO / Reset (hw.c) */
void timer_init(void);
void udelay(uint32_t us);
void mdelay(uint32_t ms);
uint64_t get_time_ms(void);

void uart_putc(char c);
void uart_puts(const char *s);
void uart_flush(void);
void bprintf(const char *fmt, ...);
int bsnprintf(char *buf, size_t sz, const char *fmt, ...);

void gpio_init(void);
int gpio_get(uint32_t pin);
int recovery_button_pressed(void);
void gpio_set_output(uint32_t pin, int high);
void led_set(uint32_t pin, int on);
void soc_reset(void);

/* CRC32 & SHA1 (hw.c) */
uint32_t crc32_ieee(const void *data, size_t len);
uint32_t crc32_ubi_raw(uint32_t init, const void *data, size_t len);
void sha1_sum(const void *data, size_t len, uint8_t out[20]);

/* SPI-NAND (hw.c) */
int nand_init(uint8_t id_out[4]);
int nand_block_is_bad(uint32_t block);
/* Returns 0 ok, -1 I/O error, -2 uncorrectable ECC on a non-erased
 * page (data in buf must not be trusted). Erased all-FF pages pass. */
int nand_read_page(uint32_t block, uint32_t page, uint8_t *buf);
int nand_erase_block(uint32_t block);
int nand_write_page(uint32_t block, uint32_t page, const uint8_t *buf);
int nand_read_mtd_range(uint32_t mtd_idx, uint32_t offset, uint8_t *out, uint32_t len);
const struct mtd_info_entry *get_mtd_table(uint32_t *count);
const char *hw_get_model_name(void);

/* UBI & Flash manager (ubi_flash.c) */
int uboot_env_ensure_order(void);
/* oem_authorized=1 only from an interlock-approved OEM request:
 * writes bootcmd_fallback=run bootcmd_orig for one boot. */
int uboot_env_ensure_order_ex(int oem_authorized);
int zxbw_ubi_rebuilt(void);	/* 1 flag set, 0 clear, -1 unreadable */
int bootweb_oem_allowed(char *msg_buf, size_t msg_sz);
int zxbw_load_state(struct zxbw_state *st);
int zxbw_load_state_ex(struct zxbw_state *st); /* 0 ok, 1 absent, -1 corrupt */
int zxbw_save_state(const struct zxbw_state *st);
void zxbw_get_identity(uint8_t mac[6], char sn[32]);
void ubi_invalidate_cache(void);
void ubi_get_status(int *ubi_ready, int *fw_ok, uint32_t *bad_cnt,
		    uint32_t *kernel_bytes, uint32_t *avg_ec);
/* Progress sink (eth_httpd): updates /api/op_status and pumps
 * the network so the page sees live write/verify progress and
 * can recover the result after a dropped execute connection. */
void bw_progress_report(const char *phase, uint32_t done,
			uint32_t total);
int ubi_rebuild_partition(char *msg_buf, size_t msg_sz);
int mtd8_check_ubi(uint32_t *bad_cnt, uint32_t *kernel_bytes, uint32_t *avg_ec);
int mtd8_load_fit_to_ram(uintptr_t dst_addr, uint32_t *out_size);
int mtd8_flash_image(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz);
int validate_bootweb_uimage(const uint8_t *img, size_t img_len,
			    uint32_t *ih_size_out, char *msg_buf, size_t msg_sz);
int bootweb_self_update(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz);
int mtd_restore_partition(uint32_t mtd_idx, const uint8_t *img, size_t img_len,
			  char *msg_buf, size_t msg_sz);
int oem_k1_is_valid(void);
int bootweb_boot_oem_once(char *msg_buf, size_t msg_sz);
int bootweb_restore_oem_boot(char *msg_buf, size_t msg_sz);

/* Ethernet & HTTP recovery server (eth_httpd.c) */
void bootweb_server_run(const uint8_t mac[6], const char *sn);

#endif
