/* SPDX-License-Identifier: GPL-2.0 */
#include "hw.h"

static uint32_t g_bootm_magic_once = 0x4f4e4345U; /* in .data, reloaded once per bootm */

/*
 * Boot decision order (fail-closed):
 *  1. RAM magic (previous FIT boot failed -> safe fallback reset):
 *     Web recovery, env untouched.
 *  2. ZXBW state unreadable: Web recovery (OEM interlock unknown).
 *  3. One-shot BOOTWEB flag: clear it, Web recovery.
 *  4. Button window (Reset gpio1.9 / WLAN gpio3.0 / LED-WPS
 *     gpio2.15, active-low, 50 ms continuous within 3 s): Web
 *     recovery; cancels any pending OEM authorization.
 *  5. OEM_ONCE: only if the OEM interlock allows it. The safe
 *     fallback selector is restored in flash before returning;
 *     U-Boot RAM env still holds the one-boot OEM selector.
 *     Any failure here goes to Web, never to OEM.
 *  6. Normal: enforce env boot contract (no rewrite when already
 *     satisfied), load FIT (FDT patch failure is fatal), return
 *     for `bootm #config-1`. FIT load failure stops in Web; it
 *     never auto-boots OEM over a unified UBI.
 */
int bootweb_main(int argc, char *const argv[])
{
	uint8_t nand_id[4];
	uint8_t mac[6];
	char sn[32];
	struct zxbw_state st;
	int state_ok;
	int ram_force_web = (mmio_r32(FORCE_WEB_MAGIC_ADDR) == FORCE_WEB_MAGIC);

	(void)argc;
	(void)argv;

	/* U-Boot bootm may call standalone ep twice on some versions */
	if (g_bootm_magic_once != 0x4f4e4345U)
		return 0;
	g_bootm_magic_once = 0U;

	timer_init();
	gpio_init();

	/* FIT buffer starts invalid; only a verified load fills it.
	 * Invalidate before any early return so bootcmd can never
	 * bootm a stale FIT from a previous boot. */
	mmio_w32(FIT_LOAD_ADDR, 0U);
	dcache_clean_range((void *)FIT_LOAD_ADDR, 64U);

	if (nand_init(nand_id) != 0) {
		/* Returning would let bootcmd fall through to the
		 * fallback selector; stopping in Web (eth may still
		 * work) is the fail-closed, diagnosable state. */
		static const uint8_t fallback_mac[6] =
			{ 0x02, 0x76, 0x15, 0x00, 0x00, 0x05 };
		bprintf("[BootWeb] SPI-NAND init failed -> Web recovery\n");
		bw_memcpy(mac, fallback_mac, 6);
		bw_strlcpy(sn, BOARD_IDENTITY_FALLBACK, sizeof(sn));
		bootweb_server_run(mac, sn);
		return 0;
	}

	bprintf("\n[BootWeb] %s BootWeb %s (NAND ID=%02x %02x %02x)\n",
		hw_get_model_name(), BOOTWEB_VERSION, nand_id[0], nand_id[1], nand_id[2]);

	state_ok = (zxbw_load_state(&st) == 0);
	zxbw_get_identity(mac, sn);

	if (ram_force_web) {
		mmio_w32(FORCE_WEB_MAGIC_ADDR, 0U);
		dcache_clean_range((void *)FORCE_WEB_MAGIC_ADDR, 64U);
		bprintf("[BootWeb] RAM magic detected (previous FIT boot failed) -> Web recovery\n");
		bootweb_server_run(mac, sn);
		return 0;
	}

	if (!state_ok) {
		bprintf("[BootWeb] ZXBW state unreadable -> Web recovery (OEM interlock unknown)\n");
		bootweb_server_run(mac, sn);
		return 0;
	}

	if (st.mode == ZXBW_MODE_BOOTWEB) {
		bprintf("[BootWeb] One-shot BootWeb flag -> Web recovery\n");
		st.mode = ZXBW_MODE_OWRT;
		if (zxbw_save_state(&st) != 0)
			bprintf("[BootWeb] warn: clearing BOOTWEB flag failed; next boot returns to Web\n");
		bootweb_server_run(mac, sn);
		return 0;
	}

	/* Button window: board recovery buttons, active-low
	 * (AV5 Reset/WLAN/LED-WPS; V2 Reset only). */
	{
		uint64_t t0 = get_time_ms();
		uint32_t low_ms = 0;
		int pressed_btn = -1;
		int enter_web = 0;

		bprintf("[BootWeb] Hold Reset / WLAN / LED button within 3s for Web recovery...\n");
		while ((get_time_ms() - t0) < 3000ULL) {
			uint64_t elapsed = get_time_ms() - t0;
			int btn = recovery_button_pressed();
			led_set(GPIO_LED_FAULT, ((elapsed / 80ULL) & 1ULL) ? 1 : 0);
			if (btn >= 0) {
				low_ms += 10U;
				pressed_btn = btn;
				if (low_ms >= 50U) {
					enter_web = 1;
					break;
				}
			} else {
				low_ms = 0;
				pressed_btn = -1;
			}
			mdelay(10);
		}
		led_set(GPIO_LED_FAULT, 0);
		if (enter_web) {
			bprintf("[BootWeb] Button GPIO %d pressed -> Web recovery\n",
				pressed_btn);
			if (st.mode == ZXBW_MODE_OEM_ONCE) {
				/* Physical intercept cancels OEM authorization. */
				st.mode = ZXBW_MODE_OWRT;
				if (zxbw_save_state(&st) != 0)
					bprintf("[BootWeb] warn: cancelling OEM_ONCE failed\n");
				if (uboot_env_ensure_order_ex(0) < 0)
					bprintf("[BootWeb] warn: restoring safe fallback failed\n");
			}
			bootweb_server_run(mac, sn);
			return 0;
		}
	}

	if (st.mode == ZXBW_MODE_OEM_ONCE) {
		char msg[160];
		if (!bootweb_oem_allowed(msg, sizeof(msg))) {
			bprintf("[BootWeb] OEM_ONCE blocked by interlock -> Web recovery\n");
			st.mode = ZXBW_MODE_OWRT;
			if (zxbw_save_state(&st) != 0)
				bprintf("[BootWeb] warn: clearing blocked OEM_ONCE failed\n");
			if (uboot_env_ensure_order_ex(0) < 0)
				bprintf("[BootWeb] warn: restoring safe fallback failed\n");
			bootweb_server_run(mac, sn);
			return 0;
		}
		/* Restore safe selector in flash first; this boot's RAM
		 * env still authorizes OEM exactly once. */
		if (uboot_env_ensure_order_ex(0) < 0) {
			bprintf("[BootWeb] OEM_ONCE: safe-selector restore failed -> Web recovery\n");
			bootweb_server_run(mac, sn);
			return 0;
		}
		st.mode = ZXBW_MODE_OWRT;
		if (zxbw_save_state(&st) != 0) {
			/* Clearing failed: booting OEM now could repeat
			 * OEM every boot. Stop in Web instead. */
			bprintf("[BootWeb] OEM_ONCE: clearing flag failed -> Web recovery\n");
			bootweb_server_run(mac, sn);
			return 0;
		}
		bprintf("[BootWeb] One-shot OEM boot authorized; returning with invalid FIT\n");
		return 0;
	}

	/* Normal OpenWrt boot. */
	if (uboot_env_ensure_order_ex(0) < 0) {
		bprintf("[BootWeb] U-Boot env contract cannot be enforced -> Web recovery\n");
		bootweb_server_run(mac, sn);
		return 0;
	}

	{
		uint32_t fit_sz = 0;
		uint64_t t_start = get_time_ms();
		if (mtd8_load_fit_to_ram(FIT_LOAD_ADDR, &fit_sz) != 0) {
			/* Never auto-OEM: unified UBI tail would be
			 * formatted by OEM. Stop in Web with reason. */
			bprintf("[BootWeb] No bootable OpenWrt FIT -> Web recovery (OEM auto-boot disabled)\n");
			mmio_w32(FIT_LOAD_ADDR, 0U);
			dcache_clean_range((void *)FIT_LOAD_ADDR, 64U);
			bootweb_server_run(mac, sn);
			return 0;
		}
		bprintf("[BootWeb] Loaded OpenWrt FIT (%u bytes) to 0x%08x in %u ms\n",
			fit_sz, (unsigned)FIT_LOAD_ADDR,
			(unsigned)(get_time_ms() - t_start));
		led_set(GPIO_LED_POWER, 1);
		led_set(GPIO_LED_PON, 1);
	}

	return 0;
}
