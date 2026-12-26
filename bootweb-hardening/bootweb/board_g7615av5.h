/* SPDX-License-Identifier: GPL-2.0 */
/*
 * board_g7615av5.h — G7615AV5 single source of truth for board identity strings.
 *
 * Every consumer (bare-metal BootWeb, ctl, mkimage invocation, CI artifact
 * gate) must derive these from here or from a file generated from here.
 * Do not copy the literals elsewhere; a second copy is how the upstream
 * tree ended up with "ZX133 BootWeb" in the image and "G7615AV5 BootWeb"
 * in the toolkit.
 */
#ifndef BOOTWEB_BOARD_G7615AV5_H
#define BOOTWEB_BOARD_G7615AV5_H

#define BOARD_MODEL_NAME	"ZXHN G7615AV5 (256MB)"
#define BOARD_IDENTITY_FALLBACK	"ZTE-G7615AV5"
#define BOARD_SYSUPGRADE_BOARD	"zte_g7615av5"	/* CONTROL BOARD= value */
#define BOARD_VID		104

/* uImage ih_name: exact 16-byte field, NUL-padded. Validation compares
 * the full 16 bytes, not a prefix. */
#define BOOTWEB_IH_NAME		"G7615AV5 BootWeb"
#define BOOTWEB_IH_NAME_LEN	16U	/* strlen, excluding NUL padding */

/* uImage load/entry address (U-Boot bootm standalone entry). */
#define BOOTWEB_LOAD_ADDR	0x8f000000U

/*
 * BootWeb bootcmd (env KV form). Machine-adapted form recovered from the
 * distributed G7615AV5 binary: `mtd read spi-nand0` + explicit FIT
 * `#config-1`. The tail differs from that binary on purpose: instead
 * of `run bootcmd_orig` (FIT failure auto-boots OEM over a unified
 * UBI), it runs bootcmd_fallback, whose default value writes RAM
 * magic and resets into Web recovery. Only an interlock-approved,
 * physically confirmed OEM request rewrites bootcmd_fallback to
 * `run bootcmd_orig` for one boot; BootWeb restores the safe value in
 * flash before returning for that boot (U-Boot RAM env still holds
 * the authorized value for the current boot). RAM survival across
 * warm reset is an unverified on-device assumption (DESIGN.md).
 */
#define BOOTWEB_BOOTCMD_KV \
	"bootcmd=mw.l 0x8c000000 0; mtd read spi-nand0 0x8e000000 0x1100000 0x40000; " \
	"bootm 0x8e000000; setenv bootargs; bootm 0x8c000000#config-1; " \
	"run bootcmd_fallback"

/* OEM fallback kept self-contained (source form), not the binary's bare
 * `zxboot`: where OEM bootargs would come from in that form is unproven. */
#define BOOTWEB_OEM_FALLBACK \
	"setenv bootargs console=ttyAMA0,115200n8 patch=9ff70000 earlyprintk=pl011,0x10d0d000 " \
	"swiotlb=128 vid=104 pcie_pme=nomsi root=/dev/mtdblock12 ro rootfstype=jffs2 mem=512M; zxboot"

#define BOOTWEB_OEM_BOOTARGS_KV \
	"bootargs=console=ttyAMA0,115200n8 patch=9ff70000 earlyprintk=pl011,0x10d0d000 " \
	"swiotlb=128 vid=104 pcie_pme=nomsi root=/dev/mtdblock12 ro rootfstype=jffs2 mem=512M;"

/*
 * RAM force-Web magic: numeric value and the env string below derive
 * from these two defines only (hw.h aliases them for the bare-metal
 * check in main.c). Address/magic verified against the distributed
 * binary at VA 0x8f008ba0 (movz w8,#0x8df0,lsl #16; ldr; cmp
 * 0x5742585a); survival across warm reset is still on-device pending.
 */
#define BOOTWEB_FORCE_WEB_MAGIC_ADDR	0x8df00000
#define BOOTWEB_FORCE_WEB_MAGIC		0x5742585a	/* "ZXBW" LE */
#define BOOTWEB_STR_(x)			#x
#define BOOTWEB_STR(x)			BOOTWEB_STR_(x)

/* bootcmd_fallback values (env KV form), single source. */
#define BOOTWEB_FALLBACK_SAFE_KV \
	"bootcmd_fallback=mw.l " BOOTWEB_STR(BOOTWEB_FORCE_WEB_MAGIC_ADDR) \
	" " BOOTWEB_STR(BOOTWEB_FORCE_WEB_MAGIC) "; reset"
#define BOOTWEB_FALLBACK_OEM_KV \
	"bootcmd_fallback=run bootcmd_orig"

/* Board geometry / IO (single source; hw.h and fdt_patch.h derive). */
#define BOARD_ID "g7615av5"
#define BOARD_MARKER "BOOTWEB_BOARD=g7615av5"
#define BOARD_UBI_NR_BLKS 1480U
#define BOARD_UBI_MIN_GOOD 1400U
#define BOARD_FDT_SRC_UBI_SIZE 0x0d900000U
#define BOARD_FDT_DST_UBI_SIZE 0x0b900000U
#define BOARD_LED_SHIFT_REGISTER 1
#define BOARD_ZXBW_NIBBLE 0x50U
#define BOARD_OEM_ROOT_MTDBLOCK 12
#define BOARD_VID_NEEDLE "vid=104"
#define BOARD_OEM_ROOT_FORBIDDEN "mtdblock13"
#define BOARD_MODEL_TOKEN "G7615AV5"
#define BOARD_MIDDLE_NAME "middle"
#define BOARD_MIDDLE_NAME_ALT "middleware"
#define BOARD_FOREIGN_TOKEN "G7615V2"

#endif /* BOOTWEB_BOARD_G7615AV5_H */
