/* SPDX-License-Identifier: GPL-2.0 */
/*
 * U-Boot eth hook backend (Makefile uboothook target).
 *
 * Borrows U-Boot's already-initialised eth0 instead of driving the
 * ZX279133 NPPT/PHY directly: no PINMUX, no PHY reset, no NPPT
 * registers are touched.  Protocol recovered from the distributed
 * G7615AV5 binary; full evidence table in ETH-HOOK.md.  Pure
 * validation/matching logic lives in eth_hook_logic.h (host-tested).
 *
 * Differences from the binary, all fail-closed strengthenings:
 *  - hook slot address range/alignment checked, original value
 *    must be 0 (binary: unchecked, non-zero silently killed RX);
 *  - slot content verified after recv returns; unexpected change
 *    disables the backend instead of blindly clearing;
 *  - RX buf NULL/length checked, bounce copy, reentrancy guard
 *    (binary: no NULL check, no guard);
 *  - send/recv/init return codes logged/counted (binary ignored);
 *  - eth state field is read but never written back (binary forced
 *    state=2; desync risk if the driver owns the state machine);
 *  - any discovery failure returns an error and the server stays
 *    in its diagnostic loop with LED/button alive (binary hung in
 *    an LED loop with no exit).
 *
 * Included from eth_httpd.c after process_eth_frame is declared,
 * same model as eth_zx279133_hw.h.
 */
#ifndef BOOTWEB_ETH_UBOOT_HOOK_H
#define BOOTWEB_ETH_UBOOT_HOOK_H

#include "eth_hook_logic.h"

/* start.S (hook variant only): saved U-Boot x18/gd, call trampoline
 * that restores x18=gd around a U-Boot function call, and the RX
 * callback wrapper that preserves the caller's x18. */
extern uintptr_t uboot_saved_gd(void);
extern long uboot_call(void *fn, void *a0, long a1, long a2, long a3,
		       long a4, long a5, void *gd);
extern void uboot_rx_wrapper(void);

static uint8_t *g_hook_dev;
static volatile uintptr_t *g_hook_slot;
static void *g_hook_gd;
/* Function pointers cached at init after validation: poll/send
 * never re-read them from the (mutable) device struct. */
static void *g_hook_send_fn;
static void *g_hook_recv_fn;
static int g_hook_ready;
static int g_hook_rx_busy;
static int g_hook_tx_busy;
static uint32_t g_hook_recv_rc_logs;
static uint32_t g_hook_rx_frames;
static uint32_t g_hook_rx_dropped;
static uint32_t g_hook_tx_fail;
static uint8_t g_hook_rx_bounce[1600];
static uint8_t g_hook_tx_bounce[1600];

static uintptr_t hook_rd64(const uint8_t *p)
{
	return (uintptr_t)bw_hook_rd64le(p);
}

static void hook_dsb(void)
{
	__asm__ volatile("dsb sy" ::: "memory");
}

/* RX callback entry, reached via uboot_rx_wrapper (x18 preserved
 * there).  Signature matches the slot's call site: cb(buf, len).
 * Runs synchronously inside U-Boot recv() on the BootWeb stack;
 * the frame is copied before dispatch because buf ownership/life
 * beyond the callback is unproven. */
void bw_hook_rx_entry(void *buf, int len)
{
	if (buf == NULL || len < 14 || len > 1536) {
		g_hook_rx_dropped++;
		return;
	}
	if (g_hook_rx_busy) {
		/* Nested callback (e.g. send path re-entering recv):
		 * drop rather than overwrite the bounce buffer and
		 * corrupt connection/upload state mid-dispatch. */
		g_hook_rx_dropped++;
		return;
	}
	g_hook_rx_busy = 1;
	bw_memcpy(g_hook_rx_bounce, buf, (size_t)len);
	g_hook_rx_frames++;
	if (g_hook_rx_frames == 1U)
		bprintf("[BootWeb] First RX frame received (%d bytes)\n", len);
	process_eth_frame(0, g_hook_rx_bounce, (uint32_t)len);
	g_hook_rx_busy = 0;
}

static int bw_eth_init(uint8_t mac[6])
{
	uintptr_t gd = uboot_saved_gd();
	uintptr_t reloc, recv_fn, slot = 0;
	uint64_t field152;
	size_t off = 0;
	uint8_t *dev;
	int state, i, mac_nonzero = 0;

	g_hook_ready = 0;
	g_hook_dev = NULL;
	g_hook_slot = NULL;

	if (!bw_hook_gd_addr_valid(gd)) {
		/* Checked before any gd dereference, including the
		 * struct extent (gd+152 read must stay in-window). */
		bprintf("[BootWeb] ERROR: invalid U-Boot gd=0x%lx\n",
			(unsigned long)gd);
		return -1;
	}
	reloc = hook_rd64((const uint8_t *)gd + BW_GD_RELOCADDR_OFF);
	field152 = bw_hook_rd64le((const uint8_t *)gd + BW_GD_FIELD152_OFF);
	if (!bw_hook_gd_valid(gd, reloc, field152)) {
		bprintf("[BootWeb] ERROR: invalid U-Boot relocaddr=0x%lx off=0x%lx\n",
			(unsigned long)reloc, (unsigned long)field152);
		return -1;
	}

	/* Bounded scan of the U-Boot RAM window for "eth0" with all
	 * four function pointers inside [reloc, reloc+4MiB).  This
	 * window is DDR on this board (board contract, ETH-HOOK.md);
	 * the scan never leaves it. */
	if (bw_hook_find_eth0((const uint8_t *)BW_HOOK_RAM_LO,
			      (size_t)(BW_HOOK_RAM_HI - BW_HOOK_RAM_LO),
			      reloc, &off) != 0) {
		bprintf("[BootWeb] ERROR: U-Boot eth0 device not found (gd=0x%lx reloc=0x%lx)\n",
			(unsigned long)gd, (unsigned long)reloc);
		return -1;
	}
	dev = (uint8_t *)(BW_HOOK_RAM_LO + off);
	recv_fn = hook_rd64(dev + BW_ETH_RECV_OFF);
	state = (int)(int32_t)(uint32_t)bw_hook_rd64le(dev + BW_ETH_STATE_OFF);

	if (bw_hook_find_slot((const uint32_t *)recv_fn, BW_HOOK_SCAN_INSNS,
			      recv_fn, reloc, &slot) != 0) {
		bprintf("[BootWeb] U-Boot eth0 @ 0x%lx (state=%d, reloc=0x%lx, recv=0x%lx, hook=0x%lx)\n",
			(unsigned long)(uintptr_t)dev, state,
			(unsigned long)reloc, (unsigned long)recv_fn,
			(unsigned long)0);
		bprintf("[BootWeb] ERROR: RX hook slot not found in eth0->recv\n");
		return -1;
	}
	bprintf("[BootWeb] U-Boot eth0 @ 0x%lx (state=%d, reloc=0x%lx, recv=0x%lx, hook=0x%lx)\n",
		(unsigned long)(uintptr_t)dev, state,
		(unsigned long)reloc, (unsigned long)recv_fn,
		(unsigned long)slot);

	if (*(volatile uintptr_t *)slot != 0U) {
		/* Someone else owns the RX handler.  The binary would
		 * silently never receive; refuse instead of stealing
		 * or overwriting an unknown handler. */
		bprintf("[BootWeb] ERROR: RX hook slot already occupied (0x%lx), refusing\n",
			(unsigned long)*(volatile uintptr_t *)slot);
		return -1;
	}

	/* MAC: adopt U-Boot ethaddr when it is a usable unicast
	 * address (ARP/IPv4 source must match what U-Boot programmed
	 * into the MAC); otherwise push the identity MAC into the
	 * device struct so init programs it. */
	for (i = 0; i < 6; i++)
		if (dev[BW_ETH_ENETADDR_OFF + i] != 0U)
			mac_nonzero = 1;
	if (mac_nonzero && (dev[BW_ETH_ENETADDR_OFF] & 1U) == 0U) {
		bw_memcpy(mac, dev + BW_ETH_ENETADDR_OFF, 6);
	} else {
		if (mac_nonzero)
			bprintf("[BootWeb] U-Boot ethaddr unusable, using identity MAC\n");
		bw_memcpy(dev + BW_ETH_ENETADDR_OFF, mac, 6);
	}

	if (state != BW_ETH_STATE_ACTIVE) {
		long rc = uboot_call((void *)hook_rd64(dev + BW_ETH_INIT_OFF),
				     dev,
				     (long)hook_rd64((const uint8_t *)gd +
						     BW_GD_BD_OFF),
				     0, 0, 0, 0, (void *)gd);

		bprintf("[BootWeb] U-Boot eth0->init rc=%d\n", (int)rc);
		if (rc < 0)
			return -1;
		/* Deliberately no state=2 write-back: the driver owns
		 * its state field; local readiness is tracked here. */
	}

	g_hook_dev = dev;
	g_hook_slot = (volatile uintptr_t *)slot;
	g_hook_gd = (void *)gd;
	g_hook_send_fn = (void *)hook_rd64(dev + BW_ETH_SEND_OFF);
	g_hook_recv_fn = (void *)recv_fn;
	g_hook_ready = 1;
	return 0;
}

static void bw_eth_poll(void)
{
	long rc;

	if (!g_hook_ready || g_hook_dev == NULL || g_hook_slot == NULL)
		return;
	if (*g_hook_slot != 0U) {
		bprintf("[BootWeb] ERROR: RX hook slot taken over (0x%lx), eth disabled\n",
			(unsigned long)*g_hook_slot);
		g_hook_ready = 0;
		return;
	}
	*g_hook_slot = (uintptr_t)uboot_rx_wrapper;
	hook_dsb();
	rc = uboot_call(g_hook_recv_fn,
			g_hook_dev, 0, 0, 0, 0, 0, g_hook_gd);
	if (*g_hook_slot == (uintptr_t)uboot_rx_wrapper) {
		*g_hook_slot = 0;
	} else {
		bprintf("[BootWeb] ERROR: RX hook slot changed during recv (0x%lx), eth disabled\n",
			(unsigned long)*g_hook_slot);
		g_hook_ready = 0;
	}
	hook_dsb();
	if (rc < 0 && g_hook_rx_frames == 0U &&
	    g_hook_recv_rc_logs < 3U) {
		/* Rate-limited: legacy recv returning negative on
		 * no-packet is common, and bprintf blocks on the
		 * UART FIFO in the hot poll loop. */
		g_hook_recv_rc_logs++;
		bprintf("[BootWeb] eth0->recv rc=%d (no frames yet)\n", (int)rc);
	}
}

static int bw_eth_send(int port, const uint8_t *frame, uint32_t len)
{
	uint32_t padded;
	long rc;

	(void)port;	/* single U-Boot device */
	if (!g_hook_ready || g_hook_dev == NULL || frame == NULL)
		return -1;
	if (len < 14U || len > 1536U)
		return -1;
	if (g_hook_tx_busy)
		return -1;	/* nested send would overwrite TX bounce;
				 * TCP retransmits, ARP re-asks */
	g_hook_tx_busy = 1;
	padded = (len < 60U) ? 60U : len;
	bw_memcpy(g_hook_tx_bounce, frame, len);
	if (padded > len)
		bw_memset(g_hook_tx_bounce + len, 0, padded - len);
	rc = uboot_call(g_hook_send_fn,
			g_hook_dev, (long)(uintptr_t)g_hook_tx_bounce,
			(long)padded, 0, 0, 0, g_hook_gd);
	g_hook_tx_busy = 0;
	if (rc < 0) {
		g_hook_tx_fail++;
		if (g_hook_tx_fail <= 3U)
			bprintf("[BootWeb] eth0->send rc=%d len=%u\n",
				(int)rc, padded);
		return -1;
	}
	return 0;
}

static void bw_eth_phy_poll(void)
{
	/* Link/PHY state belongs to U-Boot's driver; nothing to poll
	 * without touching the hardware this variant avoids. */
}

static void bw_eth_tx_reclaim(void)
{
	/* send() is synchronous from our side (bounce buffer reused
	 * only after it returns); no reclaim queue. */
}

static int bw_eth_link_up(void)
{
	return g_hook_ready ? -1 : 0;	/* -1: unknown, driver-owned */
}

#endif /* BOOTWEB_ETH_UBOOT_HOOK_H */
