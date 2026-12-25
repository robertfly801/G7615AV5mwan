/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Ethernet backend selection (compile time).
 *
 * Two candidates, identical shared stack/gate/interlock logic:
 *   native     - ZX279133 NPPT/PHY driver (eth_zx279133_hw.h).
 *                PINMUX/PHY constants unverified on the target.
 *   uboot-hook - borrow U-Boot eth0 send/recv (eth_uboot_hook.h),
 *                the route the distributed G7615AV5 binary uses.
 *                No PINMUX/PHY/NPPT initialisation at all.
 *
 * Select with -DBOOTWEB_ETH_UBOOT_HOOK=1 (Makefile uboothook target);
 * default is native.  The variant marker string is embedded in the
 * image for the artifact gate and shown on the info page.  It is
 * NOT a board/model check: self-update validation stays bound to
 * the exact ih_name in board.h, and cross-variant self-update is
 * intentionally allowed (switching candidates is the point), still
 * behind the physical gate.
 */
#ifndef BOOTWEB_ETH_BACKEND_H
#define BOOTWEB_ETH_BACKEND_H

#include <stdint.h>

#ifdef BOOTWEB_ETH_UBOOT_HOOK
#define BOOTWEB_ETH_VARIANT		"uboot-hook"
#define BOOTWEB_ETH_VARIANT_MARKER	"BOOTWEB_ETH_VARIANT=uboot-hook"
#else
#define BOOTWEB_ETH_VARIANT		"native"
#define BOOTWEB_ETH_VARIANT_MARKER	"BOOTWEB_ETH_VARIANT=native"
#endif

/*
 * Backend interface, defined static by the selected backend header
 * included from eth_httpd.c (same inclusion model as the original
 * native driver header):
 *
 *   int  bw_eth_init(uint8_t mac[6]);
 *        mac is the identity MAC on entry and the effective MAC on
 *        success (hook backend adopts U-Boot ethaddr when valid).
 *        Returns 0 on success, negative on failure; on failure the
 *        server stays in its diagnostic loop (LED + button poll),
 *        it does not crash or fall through to OEM boot.
 *   void bw_eth_poll(void);            RX poll, one main-loop tick
 *   int  bw_eth_send(int port, const uint8_t *frame, uint32_t len);
 *        port is the logical port (hook: single device, ignored).
 *        Frame is copied/padded by the backend; caller buffer may
 *        be reused on return.  0 ok, negative dropped/failed.
 *   void bw_eth_phy_poll(void);        periodic link maintenance
 *   void bw_eth_tx_reclaim(void);      TX completion reclaim
 *   int  bw_eth_link_up(void);         1 up, 0 down, -1 unknown
 */

#endif /* BOOTWEB_ETH_BACKEND_H */
