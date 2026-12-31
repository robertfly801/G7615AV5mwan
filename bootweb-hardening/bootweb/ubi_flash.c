/* SPDX-License-Identifier: GPL-2.0 */
#include "hw.h"
#include "fdt_patch.h"
#include "image_check.h"

#define UBI_EC_MAGIC		0x55424923U /* "UBI#" */
#define UBI_VID_MAGIC		0x55424921U /* "UBI!" */
#define UBI_LAYOUT_VOL_ID	0x7fffefffU
#define UBI_LEB_SIZE		(NAND_BLOCK_SIZE - 2U * NAND_PAGE_SIZE) /* 126976 */
#define UBI_VTBL_RECS		128U
#define UBI_VTBL_REC_SZ		172U
#define UBI_VID_DYNAMIC		1U
#define UBI_VTBL_AUTORESIZE	0x01U

#define FDT_MAGIC		0xd00dfeedU
#define FDT_BEGIN_NODE		1U
#define FDT_END_NODE		2U
#define FDT_PROP		3U
#define FDT_NOP			4U
#define FDT_END			9U

#define UBI_PART_FRONT_BLKS	MTD8_K2_NR_BLKS
/* Rebuild floor: distributed binary uses 1400 good blocks of 1480;
 * upstream source used 1380. Keep the stricter binary value. */
#define UBI_PART_MIN_GOOD	BOARD_UBI_MIN_GOOD

/* OEM interlock state: which OEM partitions (mtd7..10) have been
 * restored in this Web session. RAM-only by design (DESIGN.md):
 * a reboot re-arms the interlock until all four are restored again
 * or the flag is cleared by a completed set. */
int oem_k1_is_valid(void);
static uint32_t g_restore_done_mask;	/* bits 0..3 = mtd7..10 */

/* RAM interlock latch bits: set the moment a destructive operation
 * starts erasing OEM/UBI territory. HARD (rebuild/flash/flag-save
 * or rollback failure) clears only when the ZXBW flag state is
 * durably saved to match reality, or all four OEM partitions are
 * restored and the flag cleared. RESTORE (one partition being
 * rewritten) clears when that partition verifies again; it must
 * never clear a pre-existing HARD latch (e.g. failed rebuild then
 * single-partition restore). Covers partial operations where the
 * on-flash flag alone would wrongly allow OEM in this session. */
#define OEM_LATCH_HARD		0x1U
#define OEM_LATCH_RESTORE	0x2U
static uint32_t g_oem_latch_bits;

int zxbw_ubi_rebuilt(void)
{
	struct zxbw_state st;
	if (zxbw_load_state(&st) != 0)
		return -1;
	return (st.reserved0 & ZXBW_FLAG_UBI_REBUILT) ? 1 : 0;
}

int bootweb_oem_allowed(char *msg_buf, size_t msg_sz)
{
	int rebuilt;
	if (g_oem_latch_bits != 0U) {
		if (msg_buf != NULL)
			bsnprintf(msg_buf, msg_sz,
				  "安全拦截：本会话内刷机/重建/还原未完整落盘（或互锁标志写入失败），拒绝进入原厂系统；请完成刷机或四分区还原后重试");
		return 0;
	}
	rebuilt = zxbw_ubi_rebuilt();
	if (rebuilt < 0) {
		if (msg_buf != NULL)
			bsnprintf(msg_buf, msg_sz,
				  "安全拦截：BootWeb 状态不可读，拒绝进入原厂系统");
		return 0;
	}
	if (rebuilt) {
		if (msg_buf != NULL)
			bsnprintf(msg_buf, msg_sz,
				  "安全拦截：统一 UBI 已重建，原厂系统会格式化尾部区域并破坏当前系统；请先逐个还原 mtd7~mtd10 四个分区（同一会话内全部完成）后再进入原厂");
		return 0;
	}
	if (!oem_k1_is_valid()) {
		if (msg_buf != NULL)
			bsnprintf(msg_buf, msg_sz,
				  "安全拦截：原厂 kernel1 内核头无效，无法引导原厂系统");
		return 0;
	}
	return 1;
}

static int find_state_block(uint32_t *blk_out)
{
	int b;
	/* Search backwards in rear half of mtd6 (e.g. block 51 @ 0x660000, or block 183 @ 0x16e0000) */
	for (b = (int)(MTD6_MW_START_BLK + MTD6_MW_NR_BLKS - 1);
	     b >= (int)(MTD6_MW_START_BLK + (MTD6_MW_NR_BLKS / 2U)); b--) {
		if (!nand_block_is_bad((uint32_t)b)) {
			*blk_out = (uint32_t)b;
			return 0;
		}
	}
	return -1;
}

/*
 * Load ZXBW state. Returns 0 ok, 1 absent (state page fully erased:
 * first install, no state was ever written), -1 corrupt/unreadable.
 * The distinction matters: recreating state after corruption must
 * default to the conservative interlock (UBI_REBUILT set), while a
 * genuine first install may start with the flag clear. Silently
 * memset-ing over corruption would clear the OEM interlock and the
 * device identity.
 */
int zxbw_load_state_ex(struct zxbw_state *st)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t blk = 0, i;
	int all_ff = 1;

	bw_memset(st, 0, sizeof(*st));
	st->magic = ZXBW_STATE_MAGIC;
	st->version = ZXBW_STATE_VERSION;
	st->mode = ZXBW_MODE_OWRT;

	if (find_state_block(&blk) != 0)
		return -1;
	if (nand_read_page(blk, 0, pg) != 0)
		return -1;
	for (i = 0; i < NAND_PAGE_SIZE; i++) {
		if (pg[i] != 0xffU) {
			all_ff = 0;
			break;
		}
	}
	if (all_ff)
		return 1;

	{
		const struct zxbw_state *disk = (const struct zxbw_state *)pg;
		uint32_t calc;
		if (disk->magic != ZXBW_STATE_MAGIC || disk->version != ZXBW_STATE_VERSION)
			return -1;
		calc = crc32_ieee(disk, offsetof(struct zxbw_state, crc32));
		if (calc != disk->crc32)
			return -1;
		/* Board-locked build: state written for another model is
		 * not ours to interpret. Zero mask = legacy, accepted. */
		if ((disk->reserved0 & ZXBW_BOARD_MASK) != 0U &&
		    (disk->reserved0 & ZXBW_BOARD_MASK) != ZXBW_BOARD_THIS)
			return -1;
		bw_memcpy(st, disk, sizeof(*st));
		if (st->mode > ZXBW_MODE_BOOTWEB)
			st->mode = ZXBW_MODE_OWRT;
	}
	return 0;
}

int zxbw_load_state(struct zxbw_state *st)
{
	return zxbw_load_state_ex(st) == 0 ? 0 : -1;
}

/*
 * Build a fresh state when none could be loaded. conservative=1
 * (corrupt/unreadable) sets UBI_REBUILT so OEM stays blocked until
 * the four OEM partitions are restored; identity is backfilled from
 * parameter_tags/ethaddr/fallback so it is not lost with the state.
 */
static void zxbw_fresh_state(struct zxbw_state *st, int conservative)
{
	uint8_t mac[6];
	char sn[32];
	bw_memset(st, 0, sizeof(*st));
	st->mode = ZXBW_MODE_OWRT;
	if (conservative)
		st->reserved0 |= ZXBW_FLAG_UBI_REBUILT;
	zxbw_get_identity(mac, sn);
	bw_memcpy(st->mac, mac, 6);
	st->mac_valid = 1;
	bw_strlcpy(st->sn, sn, sizeof(st->sn));
}

int zxbw_save_state(const struct zxbw_state *st_in)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	struct zxbw_state st;
	uint32_t blk = 0;

	if (find_state_block(&blk) != 0)
		return -1;

	bw_memcpy(&st, st_in, sizeof(st));
	st.magic = ZXBW_STATE_MAGIC;
	st.version = ZXBW_STATE_VERSION;
	st.reserved0 = (uint8_t)((st.reserved0 & ~ZXBW_BOARD_MASK) |
				 ZXBW_BOARD_THIS);
	st.crc32 = crc32_ieee(&st, offsetof(struct zxbw_state, crc32));

	bw_memset(pg, 0xff, sizeof(pg));
	bw_memcpy(pg, &st, sizeof(st));

	if (nand_erase_block(blk) != 0)
		return -1;
	if (nand_write_page(blk, 0, pg) != 0)
		return -1;

	/* Read back verify */
	bw_memset(pg, 0, sizeof(pg));
	if (nand_read_page(blk, 0, pg) != 0)
		return -1;
	if (bw_memcmp(pg, &st, sizeof(st)) != 0)
		return -1;
	return 0;
}

static int parse_hex_byte(const char *s, uint8_t *out)
{
	int i;
	uint8_t v = 0;
	for (i = 0; i < 2; i++) {
		char c = s[i];
		v <<= 4;
		if (c >= '0' && c <= '9')
			v |= (uint8_t)(c - '0');
		else if (c >= 'a' && c <= 'f')
			v |= (uint8_t)(c - 'a' + 10);
		else if (c >= 'A' && c <= 'F')
			v |= (uint8_t)(c - 'A' + 10);
		else
			return -1;
	}
	*out = v;
	return 0;
}

static int read_ptag_identity(uint8_t mac[6], int *mac_ok, char sn[32])
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t b, pos;

	*mac_ok = 0;
	sn[0] = '\0';

	for (b = 0; b < MTD3_PTAG_NR_BLKS; b++) {
		uint32_t blk = MTD3_PTAG_START_BLK + b;
		if (nand_block_is_bad(blk))
			continue;
		if (nand_read_page(blk, 0, pg) != 0)
			continue;
		if (bw_memcmp(pg, "TAGH", 4) != 0)
			continue;
		pos = 20U;
		{
			int got_200 = 0;
			while (pos + 6U <= NAND_PAGE_SIZE) {
				uint16_t tag = le16_r(pg + pos);
				uint16_t alen = le16_r(pg + pos + 4U);
				uint32_t step = (6U + alen + 3U) & ~3U;
				if (tag == 0xffffU || alen == 0U || pos + 6U + alen > NAND_PAGE_SIZE)
					break;
				if (tag == 0x0100U && alen == 6U && (pg[pos + 6U] & 1U) == 0U) {
					bw_memcpy(mac, pg + pos + 6U, 6U);
					*mac_ok = 1;
				} else if (tag == 0x0200U && alen > 0U && alen < 32U) {
					bw_memcpy(sn, pg + pos + 6U, alen);
					sn[alen] = '\0';
					got_200 = 1;
				} else if (!got_200 && tag == 0x0300U && alen > 0U && alen < 32U) {
					bw_memcpy(sn, pg + pos + 6U, alen);
					sn[alen] = '\0';
				}
				if (!step)
					break;
				pos += step;
			}
		}
		return (*mac_ok || sn[0]) ? 0 : -1;
	}
	return -1;
}

static int read_uboot_ethaddr(uint8_t mac[6])
{
	static uint8_t env_pg[NAND_PAGE_SIZE];
	uint32_t env_blk = MTD1_ENV_START_BLK;
	uint32_t pg;
	int i;

	/* Scan first 4 pages of U-Boot env block for "ethaddr=xx:xx:xx:xx:xx:xx" */
	for (pg = 0; pg < 4; pg++) {
		if (nand_read_page(env_blk, pg, env_pg) != 0)
			break;
		for (i = 0; i + 25 < (int)NAND_PAGE_SIZE; i++) {
			if ((i == 0 || env_pg[i - 1] == 0) &&
			    bw_memcmp(&env_pg[i], "ethaddr=", 8) == 0) {
				const char *m = (const char *)&env_pg[i + 8];
				int k, ok = 1;
				for (k = 0; k < 6; k++) {
					if (parse_hex_byte(m + k * 3, &mac[k]) != 0) {
						ok = 0;
						break;
					}
					if (k < 5 && m[k * 3 + 2] != ':') {
						ok = 0;
						break;
					}
				}
				if (ok && (mac[0] & 1U) == 0)
					return 0;
			}
		}
	}
	return -1;
}

void zxbw_get_identity(uint8_t mac[6], char sn[32])
{
	struct zxbw_state st;
	uint8_t ptag_mac[6];
	char ptag_sn[32];
	int ptag_mac_ok = 0;
	int st_ok;

	bw_memset(&st, 0, sizeof(st));
	ptag_sn[0] = '\0';
	st_ok = (zxbw_load_state(&st) == 0);
	if (st_ok && st.mac_valid) {
		bw_memcpy(mac, st.mac, 6);
	} else {
		read_ptag_identity(ptag_mac, &ptag_mac_ok, ptag_sn);
		if (ptag_mac_ok) {
			bw_memcpy(mac, ptag_mac, 6);
		} else if (read_uboot_ethaddr(mac) != 0) {
			mac[0] = 0x02; mac[1] = 0x76;
			mac[2] = 0x15;
			mac[3] = 0x00; mac[4] = 0x00; mac[5] = 0x05;
		}
	}

	if (st_ok && st.sn[0]) {
		bw_strlcpy(sn, st.sn, 32);
	} else {
		if (!ptag_sn[0]) {
			uint8_t dummy[6];
			int dummy_ok = 0;
			read_ptag_identity(dummy, &dummy_ok, ptag_sn);
		}
		if (ptag_sn[0]) {
			bw_strlcpy(sn, ptag_sn, 32);
		} else {
			bw_strlcpy(sn, BOARD_IDENTITY_FALLBACK, 32);
		}
	}
}

static int parse_ec_hdr(const uint8_t *ec, uint64_t *ec_out, uint32_t *seq_out)
{
	uint32_t magic = be32_r(ec + 0);
	uint8_t ver = ec[4];
	uint32_t vid_off = be32_r(ec + 16);
	uint32_t data_off = be32_r(ec + 20);
	uint32_t crc = be32_r(ec + 60);

	if (magic != UBI_EC_MAGIC || ver != 1)
		return -1;
	if (vid_off != NAND_PAGE_SIZE || data_off != 2U * NAND_PAGE_SIZE)
		return -1;
	if (crc32_ubi_raw(0xffffffffU, ec, 60) != crc)
		return -1;

	if (ec_out)
		*ec_out = ((uint64_t)be32_r(ec + 8) << 32) | be32_r(ec + 12);
	if (seq_out)
		*seq_out = be32_r(ec + 24);
	return 0;
}

static int parse_vid_hdr(const uint8_t *vid, uint32_t *vol_id, uint32_t *lnum,
			 uint8_t *vol_type, uint8_t *copy_flag,
			 uint32_t *data_size, uint32_t *data_crc, uint64_t *sqnum)
{
	uint32_t magic = be32_r(vid + 0);
	uint8_t ver = vid[4];
	uint32_t crc = be32_r(vid + 60);

	if (magic != UBI_VID_MAGIC || ver != 1)
		return -1;
	if (crc32_ubi_raw(0xffffffffU, vid, 60) != crc)
		return -1;

	*vol_type = vid[5];
	*copy_flag = vid[6];
	*vol_id = be32_r(vid + 8);
	*lnum = be32_r(vid + 12);
	*data_size = be32_r(vid + 20);
	*data_crc = be32_r(vid + 32);
	*sqnum = ((uint64_t)be32_r(vid + 48) << 32) | be32_r(vid + 52);
	return 0;
}

static int find_kernel_vol_from_vtbl(const uint8_t *vtbl, uint32_t *vol_id_out)
{
	uint32_t i;
	for (i = 0; i < UBI_VTBL_RECS; i++) {
		const uint8_t *rec = vtbl + i * UBI_VTBL_REC_SZ;
		uint32_t crc = be32_r(rec + 168);
		uint32_t res_pebs = be32_r(rec + 0);
		uint16_t nlen = be16_r(rec + 14);
		if (crc32_ubi_raw(0xffffffffU, rec, 168) != crc)
			continue;
		if (res_pebs == 0 || nlen == 0 || nlen > 127)
			continue;
		if (nlen == 6 && bw_memcmp(rec + 16, "kernel", 6) == 0) {
			*vol_id_out = i;
			return 0;
		}
	}
	return -1;
}

/* ---------- Bad-block cache & 1612-block UBI scanner ---------- */
static uint8_t s_bad_inited;
static uint8_t s_bad_blk[UBI_PART_MAX_BLKS];

static uint16_t g_k_peb[UBI_PART_MAX_BLKS];
static uint64_t g_k_sq[UBI_PART_MAX_BLKS];

static uint32_t g_vid_vol[UBI_PART_MAX_BLKS];
static uint32_t g_vid_lnum[UBI_PART_MAX_BLKS];
static uint64_t g_vid_sq[UBI_PART_MAX_BLKS];

struct ubi_status_cache {
	int valid;
	int ubi_ready;
	int fw_ok;
	uint32_t bad_cnt;
	uint32_t kernel_bytes;
	uint32_t avg_ec;
	uint32_t active_seq;
};
static struct ubi_status_cache s_ubi_cache;

static int is_part_block_bad(uint32_t idx)
{
	if (!s_bad_inited) {
		uint32_t i;
		for (i = 0; i < UBI_PART_NR_BLKS; i++)
			s_bad_blk[i] = nand_block_is_bad(UBI_PART_START_BLK + i) ? 1U : 0U;
		s_bad_inited = 1;
	}
	return s_bad_blk[idx] ? 1 : 0;
}

void ubi_invalidate_cache(void)
{
	s_ubi_cache.valid = 0;
}

static int scan_ubi_kernel_fast(uint32_t *k_vol_out, uint32_t *k_lebs_out)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t i;
	uint16_t vtbl_peb[2] = { 0xffff, 0xffff };
	uint64_t vtbl_sq[2] = { 0, 0 };
	uint32_t k_vol = 0;
	int have_vtbl = 0;

	for (i = 0; i < UBI_PART_NR_BLKS; i++) {
		g_k_peb[i] = 0xffff;
		g_k_sq[i] = 0;
		g_vid_vol[i] = 0xffffffffU;
	}

	/* Single-pass scan: read VID header (page 1) across all good blocks */
	for (i = 0; i < UBI_PART_NR_BLKS; i++) {
		uint32_t blk = UBI_PART_START_BLK + i;
		uint32_t vid_vol = 0, lnum = 0, dsz = 0, dcrc = 0;
		uint8_t vtype = 0, cflag = 0;
		uint64_t sq = 0;

		if (is_part_block_bad(i))
			continue;
		if (nand_read_page(blk, 1, pg) != 0)
			continue;
		if (parse_vid_hdr(pg, &vid_vol, &lnum, &vtype, &cflag,
				  &dsz, &dcrc, &sq) != 0)
			continue;

		g_vid_vol[i] = vid_vol;
		g_vid_lnum[i] = lnum;
		g_vid_sq[i] = sq;

		if (vid_vol == UBI_LAYOUT_VOL_ID && lnum < 2) {
			if (vtbl_peb[lnum] == 0xffff || sq >= vtbl_sq[lnum]) {
				vtbl_peb[lnum] = (uint16_t)blk;
				vtbl_sq[lnum] = sq;
				have_vtbl = 1;
			}
		}
	}

	if (!have_vtbl)
		return -1;

	/* Read vtbl from LEB 0 or LEB 1 (fits in 11 pages: 128*172 = 22016 B) */
	{
		static uint8_t vtbl_buf[11 * NAND_PAGE_SIZE];
		int v_ok = 0;
		for (i = 0; i < 2; i++) {
			uint32_t p;
			if (vtbl_peb[i] == 0xffff)
				continue;
			v_ok = 1;
			for (p = 0; p < 11; p++) {
				if (nand_read_page(vtbl_peb[i], 2 + p,
						   vtbl_buf + p * NAND_PAGE_SIZE) != 0) {
					v_ok = 0;
					break;
				}
			}
			if (v_ok && find_kernel_vol_from_vtbl(vtbl_buf, &k_vol) == 0)
				break;
			v_ok = 0;
		}
		if (!v_ok)
			return -1;
	}

	/* Resolve k_vol PEB map entirely in memory from single-pass cache */
	{
		uint32_t max_lnum = 0;
		int any = 0;
		for (i = 0; i < UBI_PART_NR_BLKS; i++) {
			uint32_t lnum;
			uint64_t sq;
			if (g_vid_vol[i] != k_vol)
				continue;
			lnum = g_vid_lnum[i];
			sq = g_vid_sq[i];
			if (lnum >= UBI_PART_NR_BLKS)
				continue;
			if (g_k_peb[lnum] == 0xffff || sq >= g_k_sq[lnum]) {
				g_k_peb[lnum] = (uint16_t)(UBI_PART_START_BLK + i);
				g_k_sq[lnum] = sq;
				if (!any || lnum + 1 > max_lnum)
					max_lnum = lnum + 1;
				any = 1;
			}
		}
		if (!any)
			return -1;
		if (k_vol_out)
			*k_vol_out = k_vol;
		if (k_lebs_out)
			*k_lebs_out = max_lnum;
	}
	return 0;
}

static int verify_kernel_fit_header(uint32_t *kernel_bytes_out)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t k_vol = 0, k_lebs = 0, total_sz;

	if (kernel_bytes_out)
		*kernel_bytes_out = 0;
	if (scan_ubi_kernel_fast(&k_vol, &k_lebs) != 0)
		return -1;
	if (g_k_peb[0] == 0xffff)
		return -1;
	if (nand_read_page(g_k_peb[0], 2, pg) != 0)
		return -1;
	if (be32_r(pg) != FDT_MAGIC)
		return -1;
	total_sz = be32_r(pg + 4);
	if (total_sz < 64 || total_sz > FIT_MAX_SIZE)
		return -1;
	if ((total_sz + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE > k_lebs)
		return -1;
	if (kernel_bytes_out)
		*kernel_bytes_out = total_sz;
	return 0;
}

void ubi_get_status(int *ubi_ready, int *fw_ok, uint32_t *bad_cnt,
		    uint32_t *kernel_bytes, uint32_t *avg_ec)
{
	if (!s_ubi_cache.valid) {
		static uint8_t pg[NAND_PAGE_SIZE];
		static uint32_t ec_seq[UBI_PART_MAX_BLKS];
		static uint8_t ec_ok[UBI_PART_MAX_BLKS];
		uint32_t i, bad = 0, good = 0, front_good = 0, rear_good = 0;
		uint32_t ec_valid = 0;
		uint64_t ec_sum = 0;
		uint32_t cands[8];
		uint32_t cand_cnt[8];
		uint32_t ncand = 0, best_seq = 0, best_hits = 0;
		uint32_t front_match = 0, rear_match = 0;
		int ready = 0, f_ok = 0;
		uint32_t kbytes = 0;

		bw_memset(ec_ok, 0, sizeof(ec_ok));
		bw_memset(cands, 0, sizeof(cands));
		bw_memset(cand_cnt, 0, sizeof(cand_cnt));

		for (i = 0; i < UBI_PART_NR_BLKS; i++) {
			uint32_t blk = UBI_PART_START_BLK + i;
			uint64_t ec_val = 0;
			uint32_t seq = 0;

			if (is_part_block_bad(i)) {
				bad++;
				continue;
			}
			good++;
			if (i < UBI_PART_FRONT_BLKS)
				front_good++;
			else
				rear_good++;

			if (nand_read_page(blk, 0, pg) != 0)
				continue;
			if (parse_ec_hdr(pg, &ec_val, &seq) != 0)
				continue;

			ec_ok[i] = 1U;
			ec_seq[i] = seq;
			ec_sum += ec_val;
			ec_valid++;

			{
				uint32_t c;
				int found = 0;
				for (c = 0; c < ncand; c++) {
					if (cands[c] == seq) {
						cand_cnt[c]++;
						found = 1;
						break;
					}
				}
				if (!found && ncand < 8U) {
					cands[ncand] = seq;
					cand_cnt[ncand] = 1U;
					ncand++;
				}
			}
		}

		for (i = 0; i < ncand; i++) {
			if (cand_cnt[i] > best_hits) {
				best_hits = cand_cnt[i];
				best_seq = cands[i];
			}
		}

		if (best_hits > 0 && best_seq != 0) {
			for (i = 0; i < UBI_PART_NR_BLKS; i++) {
				if (!ec_ok[i] || ec_seq[i] != best_seq)
					continue;
				if (i < UBI_PART_FRONT_BLKS)
					front_match++;
				else
					rear_match++;
			}
			if (good >= UBI_PART_MIN_GOOD &&
			    front_good > 0 && rear_good > 0 &&
			    front_match + 1U >= front_good &&
			    rear_match + 1U >= rear_good &&
			    front_match + rear_match + 2U >= good) {
				ready = 1;
			}
		}

		if (ready && verify_kernel_fit_header(&kbytes) == 0)
			f_ok = 1;

		s_ubi_cache.ubi_ready = ready;
		s_ubi_cache.fw_ok = f_ok;
		s_ubi_cache.bad_cnt = bad;
		s_ubi_cache.kernel_bytes = kbytes;
		s_ubi_cache.avg_ec = ec_valid ? (uint32_t)(ec_sum / ec_valid) : 1U;
		s_ubi_cache.active_seq = ready ? best_seq : 0U;
		s_ubi_cache.valid = 1;
	}

	if (ubi_ready)
		*ubi_ready = s_ubi_cache.ubi_ready;
	if (fw_ok)
		*fw_ok = s_ubi_cache.fw_ok;
	if (bad_cnt)
		*bad_cnt = s_ubi_cache.bad_cnt;
	if (kernel_bytes)
		*kernel_bytes = s_ubi_cache.kernel_bytes;
	if (avg_ec)
		*avg_ec = s_ubi_cache.avg_ec;
}

int mtd8_check_ubi(uint32_t *bad_cnt, uint32_t *kernel_bytes, uint32_t *avg_ec)
{
	int ready = 0, f_ok = 0;
	ubi_get_status(&ready, &f_ok, bad_cnt, kernel_bytes, avg_ec);
	return (ready && f_ok) ? 0 : -1;
}

/* ---------- Runtime FIT & inner DTB patcher (for legacy 48M -> 201.5M) ---------- */
/* FDT DTS217->185 transformation lives in fdt_patch.h (pure,
 * host-tested). Patch failure is fatal for this boot: returning an
 * unpatched DTS217 FIT would make Linux see a 217 MiB UBI covering
 * OEM kernel1. Caller (main) stops in Web recovery on error. */

int mtd8_load_fit_to_ram(uintptr_t dst_addr, uint32_t *out_size)
{
	uint8_t *dst = (uint8_t *)dst_addr;
	uint32_t k_vol = 0, k_lebs = 0, need_lebs, lnum;
	uint32_t total_sz = 0, copied = 0;

	if (scan_ubi_kernel_fast(&k_vol, &k_lebs) != 0) {
		bprintf("[BootWeb] No valid UBI kernel found\n");
		return -1;
	}
	if (g_k_peb[0] == 0xffff)
		return -1;

	/* Read first LEB page 2 to inspect FIT header */
	if (nand_read_page(g_k_peb[0], 2, dst) != 0)
		return -1;
	if (be32_r(dst) != FDT_MAGIC) {
		bprintf("[BootWeb] Invalid FIT magic in kernel vol: 0x%08x\n",
			be32_r(dst));
		return -1;
	}
	total_sz = be32_r(dst + 4);
	if (total_sz < 64 || total_sz > FIT_MAX_SIZE) {
		bprintf("[BootWeb] Invalid FIT size: %u\n", total_sz);
		return -1;
	}
	need_lebs = (total_sz + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE;
	if (need_lebs > k_lebs) {
		bprintf("[BootWeb] Truncated kernel vol (%u < %u LEBs)\n",
			k_lebs, need_lebs);
		return -1;
	}

	for (lnum = 0; lnum < need_lebs; lnum++) {
		uint32_t blk = g_k_peb[lnum];
		uint32_t p;
		if (blk == 0xffff) {
			bprintf("[BootWeb] Missing LEB %u in kernel vol\n", lnum);
			return -1;
		}
		for (p = 2; p < NAND_PAGES_PER_BLK && copied < total_sz; p++) {
			if (nand_read_page(blk, p, dst + copied) != 0)
				return -1;
			copied += NAND_PAGE_SIZE;
		}
	}

	{
		int prc = bw_fdt_patch_fit(dst, total_sz);
		if (prc < 0) {
			bprintf("[BootWeb] FIT FDT layout unrecognized; refusing to boot unpatched FIT\n");
			return -1;
		}
		if (prc > 0)
			bprintf("[BootWeb] Patched kernel FIT FDT for unified UBI (board geometry)\n");
	}

	dcache_clean_range(dst, (total_sz + 4095U) & ~4095U);
	if (out_size)
		*out_size = total_sz;
	return 0;
}

/* ---------- Flashing engine (rebuild UBI, factory-ubi.bin & sysupgrade.bin) ---------- */
static void build_clean_ec_page(uint8_t *pg, uint64_t ec, uint32_t img_seq)
{
	uint32_t crc;
	bw_memset(pg, 0xff, NAND_PAGE_SIZE);
	bw_memset(pg, 0, 64);
	be32_w(pg + 0, UBI_EC_MAGIC);
	pg[4] = 1;
	be32_w(pg + 8, (uint32_t)(ec >> 32));
	be32_w(pg + 12, (uint32_t)ec);
	be32_w(pg + 16, NAND_PAGE_SIZE);
	be32_w(pg + 20, 2U * NAND_PAGE_SIZE);
	be32_w(pg + 24, img_seq);
	crc = crc32_ubi_raw(0xffffffffU, pg, 60);
	be32_w(pg + 60, crc);
}

static void build_vid_page(uint8_t *pg, uint32_t vol_id, uint32_t lnum)
{
	uint32_t crc;
	bw_memset(pg, 0xff, NAND_PAGE_SIZE);
	bw_memset(pg, 0, 64);
	be32_w(pg + 0, UBI_VID_MAGIC);
	pg[4] = 1;
	pg[5] = UBI_VID_DYNAMIC;
	pg[7] = (vol_id == UBI_LAYOUT_VOL_ID) ? 5U : 0U;
	be32_w(pg + 8, vol_id);
	be32_w(pg + 12, lnum);
	crc = crc32_ubi_raw(0xffffffffU, pg, 60);
	be32_w(pg + 60, crc);
}

static void build_vtbl_rec(uint8_t *rec, uint32_t res_pebs, const char *name, uint8_t flags)
{
	uint32_t nlen = name ? (uint32_t)bw_strlen(name) : 0;
	uint32_t crc;
	bw_memset(rec, 0, UBI_VTBL_REC_SZ);
	if (nlen > 0) {
		be32_w(rec + 0, res_pebs);
		be32_w(rec + 4, 1);
		rec[12] = UBI_VID_DYNAMIC;
		rec[14] = (uint8_t)(nlen >> 8);
		rec[15] = (uint8_t)nlen;
		bw_memcpy(rec + 16, name, nlen);
		rec[144] = flags;
	}
	crc = crc32_ubi_raw(0xffffffffU, rec, 168);
	be32_w(rec + 168, crc);
}

static int build_ubi_from_sysupgrade(const uint8_t *tar, size_t tar_len,
				     uint8_t *out_ubi, size_t *out_len,
				     char *msg_buf, size_t msg_sz)
{
	const uint8_t *kern_ptr = NULL, *root_ptr = NULL;
	size_t kern_len = 0, root_len = 0;
	uint32_t k_pebs, r_pebs, total_pebs, peb_idx = 0, i;
	uint32_t img_seq = UBI_DEFAULT_SEQ;
	struct bw_sysupgrade_info info;

	/* Strong pre-erase validation: exact member set, CONTROL board
	 * match, FIT/SquashFS structure. See image_check.h. */
	if (bw_check_sysupgrade(tar, tar_len, &info) != 0) {
		bsnprintf(msg_buf, msg_sz,
			  "固件包校验失败：不是 %s 的 sysupgrade 包（成员/CONTROL/内核/根文件系统不匹配）",
			  BOARD_SYSUPGRADE_BOARD);
		return -1;
	}
	kern_ptr = tar + info.kern_off;
	kern_len = info.kern_len;
	root_ptr = tar + info.root_off;
	root_len = info.root_len;

	k_pebs = (uint32_t)((kern_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
	r_pebs = (uint32_t)((root_len + UBI_LEB_SIZE - 1U) / UBI_LEB_SIZE);
	total_pebs = 2U + k_pebs + r_pebs;
	if ((size_t)total_pebs * NAND_BLOCK_SIZE > SYNTH_UBI_MAX_SIZE) {
		bsnprintf(msg_buf, msg_sz, "合成 UBI 体积超出内存缓存限制");
		return -1;
	}

	/* Build vtbl payload once */
	static uint8_t vtbl_data[UBI_VTBL_RECS * UBI_VTBL_REC_SZ];
	for (i = 0; i < UBI_VTBL_RECS; i++)
		build_vtbl_rec(vtbl_data + i * UBI_VTBL_REC_SZ, 0, NULL, 0);
	build_vtbl_rec(vtbl_data + 0 * UBI_VTBL_REC_SZ, k_pebs, "kernel", 0x00);
	build_vtbl_rec(vtbl_data + 1 * UBI_VTBL_REC_SZ, r_pebs, "rootfs", 0x00);
	build_vtbl_rec(vtbl_data + 2 * UBI_VTBL_REC_SZ, 9U, "rootfs_data", UBI_VTBL_AUTORESIZE);

	/* PEB 0..1: layout volume */
	for (i = 0; i < 2; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, UBI_LAYOUT_VOL_ID, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, vtbl_data, sizeof(vtbl_data));
		peb_idx++;
	}

	/* kernel LEBs */
	for (i = 0; i < k_pebs; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		size_t off = (size_t)i * UBI_LEB_SIZE;
		size_t cp = kern_len - off;
		if (cp > UBI_LEB_SIZE)
			cp = UBI_LEB_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, 0U, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, kern_ptr + off, cp);
		peb_idx++;
	}

	/* rootfs LEBs */
	for (i = 0; i < r_pebs; i++) {
		uint8_t *peb = out_ubi + (size_t)peb_idx * NAND_BLOCK_SIZE;
		size_t off = (size_t)i * UBI_LEB_SIZE;
		size_t cp = root_len - off;
		if (cp > UBI_LEB_SIZE)
			cp = UBI_LEB_SIZE;
		bw_memset(peb, 0xff, NAND_BLOCK_SIZE);
		build_clean_ec_page(peb, 0, img_seq);
		build_vid_page(peb + NAND_PAGE_SIZE, 1U, i);
		bw_memcpy(peb + 2U * NAND_PAGE_SIZE, root_ptr + off, cp);
		peb_idx++;
	}

	*out_len = (size_t)total_pebs * NAND_BLOCK_SIZE;
	bprintf("[BootWeb] Synthesized UBI from sysupgrade: kernel=%uB(%u), rootfs=%uB(%u), total=%u PEBs\n",
		(unsigned)kern_len, k_pebs, (unsigned)root_len, r_pebs, total_pebs);
	return 0;
}

static int is_page_all_ff(const uint8_t *pg)
{
	uint32_t i;
	for (i = 0; i < NAND_PAGE_SIZE; i += 4) {
		if (le32_r(pg + i) != 0xffffffffU)
			return 0;
	}
	return 1;
}

/*
 * Revoke any one-boot OEM env selector before a destructive
 * operation. If OEM was authorized earlier in this session and the
 * reboot has not happened yet, flash env still says
 * bootcmd_fallback=run bootcmd_orig; destroying OEM territory under
 * that selector would let a later bootm failure fall into OEM over
 * a unified UBI. Failure to revoke aborts the operation.
 */
static int revoke_oem_selector(char *msg_buf, size_t msg_sz)
{
	if (uboot_env_ensure_order_ex(0) < 0) {
		bsnprintf(msg_buf, msg_sz,
			  "无法撤销 OEM 引导选择器（U-Boot 环境更新失败），已中止操作，未擦除任何数据");
		return -1;
	}
	return 0;
}

/*
 * Neutralize a block that failed write/verify or tail cleanup:
 * erase it and verify every page reads FF, so no stale/duplicate
 * LEB (whose VID sqnum may beat the freshly written copy) survives.
 * Returns 0 only if the block is provably erased.
 */
static int neutralize_block(uint32_t blk)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t p;
	if (nand_erase_block(blk) != 0)
		return -1;
	for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
		if (nand_read_page(blk, p, pg) != 0 || !is_page_all_ff(pg))
			return -1;
	}
	return 0;
}

int ubi_rebuild_partition(char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t i, good = 0, formatted = 0;

	bprintf("[BootWeb] Rebuilding unified UBI (%u blocks)...\n", UBI_PART_NR_BLKS);

	/* Good-block floor BEFORE any erase: refusing after erasing
	 * (upstream behaviour) destroys the old layout for nothing. */
	for (i = 0; i < UBI_PART_NR_BLKS; i++) {
		if (!is_part_block_bad(i))
			good++;
	}
	if (good < UBI_PART_MIN_GOOD) {
		bsnprintf(msg_buf, msg_sz,
			  "可用闪存好块不足 (%u < %u)，未擦除任何数据",
			  good, UBI_PART_MIN_GOOD);
		return -1;
	}
	good = 0;
	if (revoke_oem_selector(msg_buf, msg_sz) != 0)
		return -1;
	/* From the first erase on, OEM territory is being destroyed:
	 * latch the interlock and void any earlier restore progress
	 * until the rebuilt flag is durably saved. */
	g_oem_latch_bits |= OEM_LATCH_HARD;
	g_restore_done_mask = 0;

	for (i = 0; i < UBI_PART_NR_BLKS; i++) {
		uint32_t blk = UBI_PART_START_BLK + i;
		uint64_t old_ec = 0, new_ec = 1ULL;

		if (is_part_block_bad(i))
			continue;
		good++;

		if (nand_read_page(blk, 0, pg) == 0 && parse_ec_hdr(pg, &old_ec, NULL) == 0)
			new_ec = old_ec + 1ULL;

		if (nand_erase_block(blk) != 0) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz, "重建 UBI 失败：擦除物理块 %u 出错", blk);
			return -1;
		}
		build_clean_ec_page(pg, new_ec, UBI_DEFAULT_SEQ);
		if (nand_write_page(blk, 0, pg) != 0) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz, "重建 UBI 失败：写入头部 %u 出错", blk);
			return -1;
		}
		if (nand_read_page(blk, 0, pg) != 0 || be32_r(pg) != UBI_EC_MAGIC) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz, "重建 UBI 失败：回读校验 %u 出错", blk);
			return -1;
		}
		formatted++;
		bw_progress_report("重建 UBI：擦除并格式化", i + 1U,
				   UBI_PART_NR_BLKS);
		if ((formatted % 32U) == 0U)
			led_set(GPIO_LED_WAN, (formatted >> 5) & 1U);
		if ((formatted % 128U) == 0U || i + 1U == UBI_PART_NR_BLKS)
			bprintf("[BootWeb] UBI rebuild progress: %u / %u blocks\n",
				i + 1U, UBI_PART_NR_BLKS);
	}
	led_set(GPIO_LED_WAN, 1);

	(void)good;
	{
		struct zxbw_state st;
		int lrc = zxbw_load_state_ex(&st);
		if (lrc != 0)
			zxbw_fresh_state(&st, lrc < 0);
		st.mode = ZXBW_MODE_OWRT;
		st.reserved0 |= ZXBW_FLAG_UBI_REBUILT;
		if (zxbw_save_state(&st) != 0) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz,
				  "UBI 已擦除重建，但 OEM 互锁标志写入失败：本会话 OEM 已闩锁拦截，重启前请勿进入原厂系统，并重试重建");
			return -1;
		}
		g_oem_latch_bits &= ~OEM_LATCH_HARD;
	}

	ubi_invalidate_cache();
	bsnprintf(msg_buf, msg_sz, "重建 UBI 完成，请继续选择固件上传刷机");
	return 0;
}

static int flash_raw_ubi_to_part(const uint8_t *ubi, size_t ubi_len,
				 char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	static uint8_t pg1[NAND_PAGE_SIZE];
	static uint64_t old_ec[UBI_PART_MAX_BLKS];
	static uint32_t old_seq_arr[UBI_PART_MAX_BLKS];
	static uint8_t ec_valid_arr[UBI_PART_MAX_BLKS];
	uint32_t i, good_blks = 0, need_pebs;
	uint32_t target_seq, wrote_peb = 0;

	/* Full structural validation before any erase: EC/VID CRCs,
	 * one image_seq, layout volume, vtbl, kernel+rootfs volumes
	 * with contiguous LEBs. See image_check.h. */
	{
		struct bw_raw_ubi_info rinfo;
		if (bw_check_raw_ubi(ubi, ubi_len, NAND_BLOCK_SIZE,
				     NAND_PAGE_SIZE, &rinfo) != 0) {
		bsnprintf(msg_buf, msg_sz,
			  "UBI 镜像结构校验失败（EC/VID/卷表/kernel/rootfs 卷不完整），未擦除任何数据");
			return -1;
		}
	}

	target_seq = s_ubi_cache.active_seq ? s_ubi_cache.active_seq : UBI_DEFAULT_SEQ;
	need_pebs = (uint32_t)(ubi_len / NAND_BLOCK_SIZE);

	for (i = 0; i < UBI_PART_NR_BLKS; i++) {
		uint32_t blk = UBI_PART_START_BLK + i;
		uint64_t ec = 0;
		uint32_t seq = 0;

		old_ec[i] = 1;
		old_seq_arr[i] = 0;
		ec_valid_arr[i] = 0;
		if (is_part_block_bad(i))
			continue;
		good_blks++;
		if (nand_read_page(blk, 0, pg) == 0 && parse_ec_hdr(pg, &ec, &seq) == 0) {
			old_ec[i] = ec + 1ULL;
			old_seq_arr[i] = seq;
			ec_valid_arr[i] = 1;
		}
	}

	if (need_pebs + 16U > good_blks) {
		bsnprintf(msg_buf, msg_sz, "可用好块不足 (%u < %u)",
			  good_blks, need_pebs + 16U);
		return -1;
	}

	if (revoke_oem_selector(msg_buf, msg_sz) != 0)
		return -1;
	g_oem_latch_bits |= OEM_LATCH_HARD;
	g_restore_done_mask = 0;

	bprintf("[BootWeb] Flashing %u UBI PEBs (seq=0x%08x, %u good / %u bad blocks)...\n",
		need_pebs, target_seq, good_blks, UBI_PART_NR_BLKS - good_blks);

	/* Write logical PEBs onto successive good physical blocks.
	 * A block that fails erase/write/verify mid-flash is skipped
	 * and the same logical PEB retried on the next good block
	 * (UBI PEB order is logical, physical holes are normal).
	 * Every written PEB is read back page by page and compared:
	 * EC page against the synthesized header, VID/data pages
	 * against the source image (all-FF source pages must read FF).
	 * Cost is one extra sequential read of the image; correctness
	 * of a recovery console outweighs flash time. */
	{
		uint32_t remaps = 0;
		for (i = 0; i < UBI_PART_NR_BLKS; i++) {
			uint32_t blk = UBI_PART_START_BLK + i;
			uint64_t ec = old_ec[i];
			bw_progress_report(wrote_peb < need_pebs ?
				"刷机：写入并逐块回读校验" :
				"刷机：清理尾部块", i + 1U,
				UBI_PART_NR_BLKS);

			if (is_part_block_bad(i))
				continue;

			if (wrote_peb < need_pebs) {
				const uint8_t *peb_src = ubi + (size_t)wrote_peb * NAND_BLOCK_SIZE;
				uint32_t p;
				int failed = 0;

				if (nand_erase_block(blk) != 0)
					failed = 1;
				build_clean_ec_page(pg, ec, target_seq);
				if (!failed && nand_write_page(blk, 0, pg) != 0)
					failed = 1;
				for (p = 1; !failed && p < NAND_PAGES_PER_BLK; p++) {
					const uint8_t *src_pg = peb_src + p * NAND_PAGE_SIZE;
					if (is_page_all_ff(src_pg))
						continue;
					if (nand_write_page(blk, p, src_pg) != 0)
						failed = 1;
				}
				for (p = 0; !failed && p < NAND_PAGES_PER_BLK; p++) {
					const uint8_t *want = (p == 0U) ? pg :
						peb_src + p * NAND_PAGE_SIZE;
					if (nand_read_page(blk, p, pg1) != 0 ||
					    bw_memcmp(pg1, want, NAND_PAGE_SIZE) != 0)
						failed = 1;
				}
				if (failed) {
					remaps++;
					bprintf("[BootWeb] block %u failed write/verify, remapping PEB %u (remap %u)\n",
						blk, wrote_peb, remaps);
					/* The failed block may hold a stale or
					 * half-written copy of this LEB whose
					 * VID sqnum could win over the remapped
					 * copy at attach time. It must be
					 * provably erased, else the whole
					 * flash fails rather than reporting
					 * success over a duplicate LEB. */
					if (neutralize_block(blk) != 0) {
						ubi_invalidate_cache();
						bsnprintf(msg_buf, msg_sz,
							  "块 %u 写入失败且无法擦除中和，残留旧数据可能与新系统冲突，已中止刷机（请留在恢复台重试）",
							  blk);
						return -1;
					}
					if (remaps > 16U ||
					    need_pebs - wrote_peb >
					    good_blks - (wrote_peb + remaps)) {
						ubi_invalidate_cache();
						bsnprintf(msg_buf, msg_sz,
							  "写入校验失败且可用好块不足（块 %u），系统未完整写入，请留在恢复台重试刷机",
							  blk);
						return -1;
					}
					continue;	/* retry same logical PEB */
				}
				wrote_peb++;
				bw_progress_report("刷机：写入并逐块回读校验",
						   wrote_peb, need_pebs);
				if ((wrote_peb % 16U) == 0 || wrote_peb == need_pebs)
					bprintf("[BootWeb] Flash progress: %u / %u PEBs\n",
						wrote_peb, need_pebs);
			} else {
				/* Tail: leave only clean empty PEBs of target seq,
				 * so no stale volume data survives. */
				if (ec_valid_arr[i] && old_seq_arr[i] == target_seq &&
				    nand_read_page(blk, 1, pg1) == 0 && is_page_all_ff(pg1))
					continue;
				if (nand_erase_block(blk) != 0) {
					if (neutralize_block(blk) != 0) {
						ubi_invalidate_cache();
						bsnprintf(msg_buf, msg_sz,
							  "尾部块 %u 擦除失败且无法中和，残留旧卷数据，已中止刷机（请留在恢复台重试）",
							  blk);
						return -1;
					}
					continue;
				}
				build_clean_ec_page(pg, ec, target_seq);
				if (nand_write_page(blk, 0, pg) != 0 ||
				    nand_read_page(blk, 0, pg1) != 0 ||
				    bw_memcmp(pg1, pg, NAND_PAGE_SIZE) != 0 ||
				    nand_read_page(blk, 1, pg1) != 0 ||
				    !is_page_all_ff(pg1)) {
					if (neutralize_block(blk) != 0) {
						ubi_invalidate_cache();
						bsnprintf(msg_buf, msg_sz,
							  "尾部块 %u 清理校验失败且无法中和，残留旧卷数据，已中止刷机（请留在恢复台重试）",
							  blk);
						return -1;
					}
					continue;
				}
			}
			led_set(GPIO_LED_WAN, (i & 1U) ? 1 : 0);
		}
	}
	led_set(GPIO_LED_WAN, 1);
	if (wrote_peb != need_pebs) {
		ubi_invalidate_cache();
		bsnprintf(msg_buf, msg_sz, "可用好块不足，固件未完整写入 (%u/%u PEB)",
			  wrote_peb, need_pebs);
		return -1;
	}

	{
		struct zxbw_state st;
		int lrc = zxbw_load_state_ex(&st);
		if (lrc != 0)
			zxbw_fresh_state(&st, lrc < 0);
		st.mode = ZXBW_MODE_OWRT;
		st.reserved0 |= ZXBW_FLAG_UBI_REBUILT;
		if (zxbw_save_state(&st) != 0) {
			ubi_invalidate_cache();
			bsnprintf(msg_buf, msg_sz,
				  "固件已写入并回读校验，但 OEM 互锁标志写入失败：本会话 OEM 已闩锁拦截，重启前请勿进入原厂系统");
			return -1;
		}
		g_oem_latch_bits &= ~OEM_LATCH_HARD;
	}

	ubi_invalidate_cache();
	bsnprintf(msg_buf, msg_sz, "固件写入并逐块回读校验完成");
	return 0;
}

int mtd8_flash_image(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz)
{
	int ubi_ready = 0;

	ubi_get_status(&ubi_ready, NULL, NULL, NULL, NULL);
	if (!ubi_ready) {
		bsnprintf(msg_buf, msg_sz, "首次刷机请先点击「重建 UBI」，完成后再上传固件刷机");
		return -1;
	}

	if (img_len >= 512 && be32_r(img) == UBI_EC_MAGIC) {
		return flash_raw_ubi_to_part(img, img_len, msg_buf, msg_sz);
	}
	if (img_len >= 1024 && bw_memcmp(img + 257, "ustar", 5) == 0) {
		uint8_t *synth = (uint8_t *)SYNTH_UBI_ADDR;
		size_t synth_len = 0;
		bw_progress_report("刷机：校验并组装固件镜像", 0, 0);
		if (build_ubi_from_sysupgrade(img, img_len, synth, &synth_len,
					      msg_buf, msg_sz) != 0)
			return -1;
		return flash_raw_ubi_to_part(synth, synth_len, msg_buf, msg_sz);
	}
	bsnprintf(msg_buf, msg_sz, "不支持的固件格式（请上传 factory-ubi.bin 或 sysupgrade.bin）");
	return -1;
}

/* ---------- BootWeb self-update (with 8 strict uImage safety checks) ---------- */
int validate_bootweb_uimage(const uint8_t *img, size_t img_len,
			    uint32_t *ih_size_out, char *msg_buf, size_t msg_sz)
{
	uint8_t hdr[64];
	uint32_t hcrc_stored, hcrc_calc, ih_size, dcrc_stored, dcrc_calc;

	if (img_len < 4096U || img_len > BOOTWEB_MAX_UIMAGE_SIZE) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 文件大小异常 (%u 字节)", (unsigned)img_len);
		return -1;
	}
	if (be32_r(img + 0) != 0x27051956U) {
		bsnprintf(msg_buf, msg_sz, "无效镜像：不是 U-Boot uImage 格式");
		return -1;
	}
	bw_memcpy(hdr, img, 64U);
	hcrc_stored = be32_r(hdr + 4U);
	bw_memset(hdr + 4U, 0, 4U);
	hcrc_calc = crc32_ieee(hdr, 64U);
	if (hcrc_calc != hcrc_stored) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像头部 CRC 校验失败");
		return -1;
	}

	ih_size = be32_r(img + 12U);
	if (ih_size > img_len - 64U || 64U + ih_size != img_len) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像长度字段与文件大小不匹配");
		return -1;
	}
	if (be32_r(img + 16U) != BOOTWEB_LOAD_ADDR || be32_r(img + 20U) != BOOTWEB_LOAD_ADDR) {
		bsnprintf(msg_buf, msg_sz, "加载/入口地址校验失败，非 BootWeb 镜像");
		return -1;
	}
	if (img[28] != 17U || img[29] != 22U || img[30] != 1U || img[31] != 0U) {
		bsnprintf(msg_buf, msg_sz, "架构或镜像类型不匹配（非 ARM64 Standalone BootWeb）");
		return -1;
	}
	{
		uint32_t ni;
		int name_ok = bw_memcmp(img + 32U, BOOTWEB_IH_NAME,
					BOOTWEB_IH_NAME_LEN) == 0;
		for (ni = BOOTWEB_IH_NAME_LEN; ni < 32U; ni++) {
			if (img[32U + ni] != 0U)
				name_ok = 0;
		}
		if (!name_ok) {
			bsnprintf(msg_buf, msg_sz, "镜像标识不是 %s", BOOTWEB_IH_NAME);
			return -1;
		}
	}

	dcrc_stored = be32_r(img + 24U);
	dcrc_calc = crc32_ieee(img + 64U, ih_size);
	if (dcrc_calc != dcrc_stored) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像数据 CRC32 校验失败");
		return -1;
	}

	if (ih_size_out)
		*ih_size_out = ih_size;
	return 0;
}

int bootweb_self_update(const uint8_t *img, size_t img_len, char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	static uint8_t vpg[NAND_PAGE_SIZE];
	uint32_t ih_size = 0;
	uint32_t good_blks[4];
	uint32_t good_cnt = 0, need_blks, b, off = 0;

	if (validate_bootweb_uimage(img, img_len, &ih_size, msg_buf, msg_sz) != 0)
		return -1;

	/* BootWeb occupies the start of middle; U-Boot reads a fixed
	 * linear range (mtd read ... 0x1100000 0x40000), so the image
	 * blocks must be contiguous from the partition start. A bad
	 * block inside the needed range cannot be skipped/compressed
	 * away; refuse instead of writing an unbootable layout.
	 * (A/B slots are next phase; see DESIGN.md.) */
	need_blks = ((uint32_t)img_len + NAND_BLOCK_SIZE - 1U) / NAND_BLOCK_SIZE;
	if (need_blks == 0 || need_blks > 4U) {
		bsnprintf(msg_buf, msg_sz, "BootWeb 镜像超出预留空间");
		return -1;
	}
	for (b = 0; b < need_blks; b++) {
		if (nand_block_is_bad(MTD6_MW_START_BLK + b)) {
			bsnprintf(msg_buf, msg_sz,
				  "BootWeb 区第 %u 块为坏块，固定偏移读取无法跳过，拒绝自更新（请用 TTL/原厂工具处理）",
				  b);
			return -1;
		}
		good_blks[good_cnt++] = MTD6_MW_START_BLK + b;
	}
	/* No trial-write spare: the block after a smaller new image may
	 * still hold the current image's tail, and erasing it for a
	 * "pre-check" could truncate the working BootWeb before the new
	 * one is written. Each target block is erase/write/readback
	 * verified in place below. */
	bprintf("[BootWeb] Self-updating BootWeb (%u bytes, %u blocks)...\n",
		(unsigned)img_len, need_blks);

	for (b = 0; b < need_blks; b++) {
		uint32_t blk = good_blks[b];
		uint32_t p;

		if (nand_erase_block(blk) != 0) {
			bsnprintf(msg_buf, msg_sz, "擦除 BootWeb 块 %u 失败", blk);
			return -1;
		}
		for (p = 0; p < NAND_PAGES_PER_BLK && off < (uint32_t)img_len; p++) {
			uint32_t take = (uint32_t)img_len - off;
			if (take > NAND_PAGE_SIZE)
				take = NAND_PAGE_SIZE;
			bw_memset(pg, 0xff, NAND_PAGE_SIZE);
			bw_memcpy(pg, img + off, take);

			if (nand_write_page(blk, p, pg) != 0) {
				bsnprintf(msg_buf, msg_sz, "写入 BootWeb 失败 (%u:%u)", blk, p);
				return -1;
			}
			if (nand_read_page(blk, p, vpg) != 0 ||
			    bw_memcmp(pg, vpg, NAND_PAGE_SIZE) != 0) {
				bsnprintf(msg_buf, msg_sz, "校验 BootWeb 失败 (%u:%u)", blk, p);
				return -1;
			}
			off += take;
		}
		bw_progress_report("BootWeb 自更新：写入并校验", b + 1U,
				   need_blks);
	}

	if (uboot_env_ensure_order() < 0) {
		bsnprintf(msg_buf, msg_sz,
			  "BootWeb 已写入校验，但 U-Boot 环境更新失败：重启可能不进恢复台，请勿断电并重试");
		return -1;
	}
	{
		struct zxbw_state st;
		int lrc = zxbw_load_state_ex(&st);
		if (lrc != 0)
			/* Corrupt state must not silently clear the OEM
			 * interlock; absent (first install) may. */
			zxbw_fresh_state(&st, lrc < 0);
		st.mode = ZXBW_MODE_BOOTWEB;
		if (zxbw_save_state(&st) != 0) {
			bsnprintf(msg_buf, msg_sz,
				  "BootWeb 已写入校验，但启动状态写入失败，请重试自更新");
			return -1;
		}
	}

	bprintf("[BootWeb] Self-update verified (%u bytes).\n", (unsigned)img_len);
	bsnprintf(msg_buf, msg_sz, "BootWeb 固件校验并写入成功，重启后生效");
	return 0;
}

static uint8_t s_env_buf[NAND_BLOCK_SIZE];
static uint8_t s_env_new[NAND_BLOCK_SIZE];

/* Boot contract strings: single source in board.h. */
static const char kBootcmdKv[] = BOOTWEB_BOOTCMD_KV;
static const char kOemBootargsKv[] = BOOTWEB_OEM_BOOTARGS_KV;
static const char kOemFallbackVal[] = BOOTWEB_OEM_FALLBACK;
static const char kFallbackSafeKv[] = BOOTWEB_FALLBACK_SAFE_KV;
static const char kFallbackOemKv[] = BOOTWEB_FALLBACK_OEM_KV;
static const char kFlagsKv[] = ".flags=bootcmd:sr";

static int mem_contains(const char *hay, uint32_t hay_len, const char *needle)
{
	uint32_t nlen = (uint32_t)bw_strlen(needle);
	uint32_t i;

	if (nlen == 0U || hay_len < nlen)
		return 0;
	for (i = 0; i <= hay_len - nlen; i++) {
		if (bw_memcmp(hay + i, needle, nlen) == 0)
			return 1;
	}
	return 0;
}

/* Managed keys: duplicates of these make env semantics ambiguous
 * (U-Boot getenv returns the first), so parsing fails closed. */
static const char *const g_managed_keys[] = {
	"bootcmd=", "bootcmd_orig=", "bootcmd_fallback=", ".flags=", "bootargs=",
};
#define ENV_MAX_ENTRIES 128

struct env_view {
	uint32_t env_blk;
	uint32_t ent_off[ENV_MAX_ENTRIES];
	uint32_t ent_len[ENV_MAX_ENTRIES];
	int n;
	int idx_bootcmd, idx_orig, idx_fallback, idx_flags, idx_bootargs;
};

/* Read + CRC + parse env into s_env_buf. Returns 0 ok, -1 refuse:
 * no good block, read error, CRC mismatch, unterminated entry,
 * more than ENV_MAX_ENTRIES entries, or duplicate managed key.
 * Nothing is written on refusal. */
static int env_load_parse(struct env_view *v)
{
	uint32_t p, off;
	int found = 0;

	bw_memset(v, 0, sizeof(*v));
	v->idx_bootcmd = v->idx_orig = v->idx_fallback = -1;
	v->idx_flags = v->idx_bootargs = -1;
	for (v->env_blk = MTD1_ENV_START_BLK;
	     v->env_blk < MTD1_ENV_START_BLK + MTD1_ENV_NR_BLKS; v->env_blk++) {
		if (!nand_block_is_bad(v->env_blk)) {
			found = 1;
			break;
		}
	}
	if (!found)
		return -1;
	for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
		if (nand_read_page(v->env_blk, p,
				   s_env_buf + p * NAND_PAGE_SIZE) != 0)
			return -1;
	}
	if (le32_r(s_env_buf) != crc32_ieee(s_env_buf + 4, NAND_BLOCK_SIZE - 4U))
		return -1;
	off = 4;
	while (off < NAND_BLOCK_SIZE && s_env_buf[off] != 0U &&
	       s_env_buf[off] != 0xffU) {
		uint32_t end = off;
		const char *kv;
		uint32_t k;
		int *slot = NULL;

		if (v->n >= ENV_MAX_ENTRIES)
			return -1;	/* too many entries: refuse, never truncate */
		while (end < NAND_BLOCK_SIZE && s_env_buf[end] != 0U)
			end++;
		if (end >= NAND_BLOCK_SIZE)
			return -1;	/* unterminated */
		v->ent_off[v->n] = off;
		v->ent_len[v->n] = end - off;
		kv = (const char *)&s_env_buf[off];
		for (k = 0; k < sizeof(g_managed_keys) / sizeof(g_managed_keys[0]); k++) {
			uint32_t klen = (uint32_t)bw_strlen(g_managed_keys[k]);
			if (v->ent_len[v->n] >= klen &&
			    bw_strncmp(kv, g_managed_keys[k], klen) == 0) {
				slot = (k == 0U) ? &v->idx_bootcmd :
				       (k == 1U) ? &v->idx_orig :
				       (k == 2U) ? &v->idx_fallback :
				       (k == 3U) ? &v->idx_flags : &v->idx_bootargs;
				break;
			}
		}
		if (slot != NULL) {
			if (*slot >= 0)
				return -1;	/* duplicate managed key */
			*slot = v->n;
		}
		v->n++;
		off = end + 1U;
	}
	return 0;
}

static int env_entry_equals(const struct env_view *v, int idx,
			    const char *kv_str)
{
	uint32_t len = (uint32_t)bw_strlen(kv_str);
	if (idx < 0)
		return 0;
	return v->ent_len[idx] == len &&
	       bw_memcmp(&s_env_buf[v->ent_off[idx]], kv_str, len) == 0;
}

static int env_append_pair(uint8_t *buf, uint32_t *dst_off,
			   const char *prefix, uint32_t plen,
			   const char *val, uint32_t vlen)
{
	if (*dst_off + plen + vlen + 2U > NAND_BLOCK_SIZE)
		return -1;
	if (plen > 0U) {
		bw_memcpy(buf + *dst_off, prefix, plen);
		*dst_off += plen;
	}
	if (vlen > 0U) {
		bw_memcpy(buf + *dst_off, val, vlen);
		*dst_off += vlen;
	}
	buf[(*dst_off)++] = 0;
	return 0;
}

static int write_verified_env_block(uint32_t env_blk, uint8_t *env_buf, uint32_t used_len,
				  char *msg_buf, size_t msg_sz)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t npages, p;

	env_buf[used_len++] = 0;
	le32_w(env_buf, crc32_ieee(env_buf + 4, NAND_BLOCK_SIZE - 4U));
	npages = (used_len + NAND_PAGE_SIZE - 1U) / NAND_PAGE_SIZE;

	if (nand_erase_block(env_blk) != 0) {
		if (msg_buf != NULL)
			bsnprintf(msg_buf, msg_sz, "擦除 U-Boot 环境变量块 %u 失败", env_blk);
		return -1;
	}
	for (p = 0; p < npages; p++) {
		if (nand_write_page(env_blk, p, env_buf + p * NAND_PAGE_SIZE) != 0) {
			if (msg_buf != NULL)
				bsnprintf(msg_buf, msg_sz, "写入 U-Boot 环境变量失败 (%u:%u)",
					  env_blk, p);
			return -1;
		}
	}
	for (p = 0; p < npages; p++) {
		if (nand_read_page(env_blk, p, pg) != 0 ||
		    bw_memcmp(pg, env_buf + p * NAND_PAGE_SIZE, NAND_PAGE_SIZE) != 0) {
			if (msg_buf != NULL)
				bsnprintf(msg_buf, msg_sz, "校验 U-Boot 环境变量失败 (%u:%u)",
					  env_blk, p);
			return -1;
		}
	}
	if (npages < NAND_PAGES_PER_BLK) {
		if (nand_read_page(env_blk, npages, pg) != 0 || !is_page_all_ff(pg)) {
			if (msg_buf != NULL)
				bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量尾页校验失败 (%u:%u)",
					  env_blk, npages);
			return -1;
		}
	}
	return (int)npages;
}

static int verify_oem_part_on_flash(uint32_t start_blk)
{
	static uint8_t hdr_buf[2U * NAND_PAGE_SIZE];
	uint32_t blk;

	for (blk = start_blk; blk < start_blk + 8U && blk < NAND_TOTAL_BLOCKS; blk++) {
		uint32_t hdr_off, base, calc, stored, i;

		if (nand_block_is_bad(blk))
			continue;
		if (nand_read_page(blk, 0, hdr_buf) != 0 ||
		    nand_read_page(blk, 1, hdr_buf + NAND_PAGE_SIZE) != 0)
			return 0;

		if (le32_r(hdr_buf + 0) != 0x99999999U ||
		    le32_r(hdr_buf + 4) != 0x44444444U ||
		    le32_r(hdr_buf + 8) != 0x55555555U ||
		    le32_r(hdr_buf + 12) != 0xaaaaaaaaU)
			return 0;

		hdr_off = le32_r(hdr_buf + 16);
		if (hdr_off > 0x400U)
			return 0;

		base = hdr_off + 0x14U;
		calc = crc32_ieee(hdr_buf + base, 204U);
		stored = le32_r(hdr_buf + base + 204U);
		if (calc != stored)
			return 0;

		for (i = 0x200U; i < sizeof(hdr_buf); i++) {
			if (hdr_buf[i] != 0xffU)
				return 1;
		}
		return 0;
	}
	return 0;
}

static int verify_oem_k1_on_flash(void)
{
	return verify_oem_part_on_flash(KERNEL1_START_BLK);
}

int oem_k1_is_valid(void)
{
	return verify_oem_k1_on_flash();
}

/*
 * Enforce the boot contract in U-Boot env:
 *   bootcmd          = BOOTWEB_BOOTCMD_KV (board.h, binary-derived)
 *   bootcmd_orig     = OEM fallback (preserved if plausible, else
 *                      self-contained vid=104 fallback from board.h)
 *   bootcmd_fallback = safe (RAM magic + reset) normally; OEM
 *                      selector only when oem_authorized=1, which
 *                      callers may pass solely after the OEM
 *                      interlock + physical confirmation.
 *   .flags           = bootcmd:sr, after bootcmd
 * Returns 0 already satisfied (env NOT rewritten), 1 updated and
 * verified, -1 refused/failed (env left as found where possible).
 * Satisfied contract is never rewritten: env is single-copy, every
 * needless erase is a brick window.
 */
int uboot_env_ensure_order_ex(int oem_authorized)
{
	struct env_view v;
	const char *orig_val = kOemFallbackVal;
	uint32_t orig_val_len = (uint32_t)bw_strlen(orig_val);
	const char *fallback_kv = oem_authorized ? kFallbackOemKv : kFallbackSafeKv;
	int need_bootcmd, need_orig, need_fallback, need_order, i, npages;
	uint32_t dst_off;

	if (env_load_parse(&v) != 0) {
		bprintf("[BootWeb] warn: U-Boot env unreadable/ambiguous, refusing to rewrite\n");
		return -1;
	}

	if (v.idx_orig >= 0 && v.ent_len[v.idx_orig] > 13U) {
		orig_val = (const char *)&s_env_buf[v.ent_off[v.idx_orig] + 13U];
		orig_val_len = v.ent_len[v.idx_orig] - 13U;
	} else if (v.idx_bootcmd >= 0 && v.ent_len[v.idx_bootcmd] > 8U) {
		const char *cur = (const char *)&s_env_buf[v.ent_off[v.idx_bootcmd] + 8U];
		uint32_t cur_len = v.ent_len[v.idx_bootcmd] - 8U;
		/* First install: preserve OEM bootcmd as orig, unless it
		 * already points at BootWeb (0x8e000000). */
		if (!mem_contains(cur, cur_len, "0x8e000000") &&
		    mem_contains(cur, cur_len, "setenv bootargs")) {
			orig_val = cur;
			orig_val_len = cur_len;
		}
	}
	/* Plausibility: OEM fallback must set bootargs for this board vid and
	 * must not reference the unified-UBI tail as OEM root. */
	need_orig = (v.idx_orig < 0) || (v.ent_len[v.idx_orig] <= 13U);
	if (!mem_contains(orig_val, orig_val_len, "setenv bootargs") ||
	    mem_contains(orig_val, orig_val_len, BOARD_OEM_ROOT_FORBIDDEN) ||
	    !mem_contains(orig_val, orig_val_len, BOARD_VID_NEEDLE)) {
		orig_val = kOemFallbackVal;
		orig_val_len = (uint32_t)bw_strlen(orig_val);
		need_orig = 1;
	}

	need_bootcmd = !env_entry_equals(&v, v.idx_bootcmd, kBootcmdKv);
	need_fallback = !env_entry_equals(&v, v.idx_fallback, fallback_kv);
	need_order = (v.idx_flags < 0) ||
		     !env_entry_equals(&v, v.idx_flags, kFlagsKv) ||
		     (v.idx_bootcmd >= 0 && v.idx_flags < v.idx_bootcmd);

	if (!need_bootcmd && !need_orig && !need_fallback && !need_order)
		return 0;

	bw_memset(s_env_new, 0xff, NAND_BLOCK_SIZE);
	dst_off = 4;
	for (i = 0; i < v.n; i++) {
		if (i == v.idx_flags || i == v.idx_bootcmd ||
		    i == v.idx_orig || i == v.idx_fallback)
			continue;
		if (env_append_pair(s_env_new, &dst_off, NULL, 0,
				    (const char *)&s_env_buf[v.ent_off[i]],
				    v.ent_len[i]) != 0)
			return -1;
	}
	if (env_append_pair(s_env_new, &dst_off, NULL, 0,
			    kBootcmdKv,
			    (uint32_t)bw_strlen(kBootcmdKv)) != 0 ||
	    env_append_pair(s_env_new, &dst_off, "bootcmd_orig=", 13U,
			    orig_val, orig_val_len) != 0 ||
	    env_append_pair(s_env_new, &dst_off, NULL, 0,
			    fallback_kv, (uint32_t)bw_strlen(fallback_kv)) != 0 ||
	    env_append_pair(s_env_new, &dst_off, NULL, 0,
			    kFlagsKv, (uint32_t)bw_strlen(kFlagsKv)) != 0) {
		bprintf("[BootWeb] warn: U-Boot env overflow adding boot contract\n");
		return -1;
	}

	npages = write_verified_env_block(v.env_blk, s_env_new, dst_off, NULL, 0);
	if (npages < 0) {
		bprintf("[BootWeb] warn: failed writing updated U-Boot env (blk=%u)\n",
			v.env_blk);
		return -1;
	}
	bprintf("[BootWeb] Updated U-Boot env boot contract (blk=%u, %d pages, oem=%d)\n",
		v.env_blk, npages, oem_authorized);
	return 1;
}

int uboot_env_ensure_order(void)
{
	return uboot_env_ensure_order_ex(0);
}

static int write_verified_good_blocks(uint32_t start_blk, uint32_t nr_blks,
				      const uint8_t *img, uint32_t write_bytes,
				      const char *tag, char *msg_buf, size_t msg_sz)
{
	static uint8_t vpg[NAND_PAGE_SIZE];
	static uint8_t pad_pg[NAND_PAGE_SIZE];
	uint32_t i, off = 0, good_done = 0;

	for (i = 0; i < nr_blks; i++) {
		uint32_t blk = start_blk + i;
		uint32_t p;

		if (nand_block_is_bad(blk))
			continue;

		if (nand_erase_block(blk) != 0) {
			led_set(GPIO_LED_WAN, 1);
			bsnprintf(msg_buf, msg_sz, "擦除 %s 物理块 %u 失败", tag, blk);
			return -1;
		}

		for (p = 0; p < NAND_PAGES_PER_BLK && off < write_bytes; p++) {
			uint32_t rem = write_bytes - off;
			uint32_t take = (rem >= NAND_PAGE_SIZE) ? NAND_PAGE_SIZE : rem;
			const uint8_t *src_pg;

			if (take == NAND_PAGE_SIZE) {
				src_pg = img + off;
			} else {
				bw_memset(pad_pg, 0xff, NAND_PAGE_SIZE);
				bw_memcpy(pad_pg, img + off, take);
				src_pg = pad_pg;
			}

			if (is_page_all_ff(src_pg)) {
				/* Erased page must read back FF; a silent
				 * incomplete erase would leave stale data
				 * in an FF region of the restored image. */
				if (nand_read_page(blk, p, vpg) != 0 ||
				    !is_page_all_ff(vpg)) {
					led_set(GPIO_LED_WAN, 1);
					bsnprintf(msg_buf, msg_sz, "校验 %s 失败（擦除不彻底）(%u:%u)",
						  tag, blk, p);
					return -1;
				}
			} else {
				if (nand_write_page(blk, p, src_pg) != 0) {
					led_set(GPIO_LED_WAN, 1);
					bsnprintf(msg_buf, msg_sz, "写入 %s 失败 (%u:%u)",
						  tag, blk, p);
					return -1;
				}
				if (nand_read_page(blk, p, vpg) != 0 ||
				    bw_memcmp(src_pg, vpg, NAND_PAGE_SIZE) != 0) {
					led_set(GPIO_LED_WAN, 1);
					bsnprintf(msg_buf, msg_sz, "校验 %s 失败 (%u:%u)",
						  tag, blk, p);
					return -1;
				}
			}
			off += take;
		}

		good_done++;
		bw_progress_report("还原分区：写入并回读校验", good_done,
				   nr_blks);
		if ((good_done & 15U) == 0U)
			led_set(GPIO_LED_WAN, (int)((good_done >> 4) & 1U));
		if ((good_done & 63U) == 0U)
			bprintf("[BootWeb] Restore %s progress: %u blocks\n", tag, good_done);
	}
	led_set(GPIO_LED_WAN, 1);
	return 0;
}

static int uboot_env_restore_oem(char *msg_buf, size_t msg_sz)
{
	struct env_view v;
	uint32_t dst_off;
	int i, npages, wrote = 0;

	if (env_load_parse(&v) != 0) {
		bsnprintf(msg_buf, msg_sz,
			  "U-Boot 环境变量不可读或格式异常，已中止修改");
		return -1;
	}

	/* OEM boot: bootcmd=zxboot + self-contained OEM bootargs.
	 * All BootWeb selector keys (orig/fallback/.flags/oemboot)
	 * are removed so no stale selector survives uninstall. */
	bw_memset(s_env_new, 0xff, NAND_BLOCK_SIZE);
	dst_off = 4;
	for (i = 0; i < v.n; i++) {
		const char *kv = (const char *)&s_env_buf[v.ent_off[i]];
		uint32_t len = v.ent_len[i];

		if (i == v.idx_flags || i == v.idx_orig ||
		    i == v.idx_fallback || i == v.idx_bootargs ||
		    (len >= 8U && bw_strncmp(kv, "oemboot=", 8) == 0))
			continue;
		if (i == v.idx_bootcmd) {
			if (!wrote) {
				if (env_append_pair(s_env_new, &dst_off,
						    "bootcmd=zxboot", 14U,
						    NULL, 0) != 0 ||
				    env_append_pair(s_env_new, &dst_off, NULL, 0,
						    kOemBootargsKv,
						    (uint32_t)bw_strlen(kOemBootargsKv)) != 0) {
					bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
					return -1;
				}
				wrote = 1;
			}
			continue;
		}
		if (len >= 7U && bw_strncmp(kv, "ethact=", 7) == 0) {
			static const char eth_str[] = "ethact=eth0";
			if (env_append_pair(s_env_new, &dst_off, NULL, 0, eth_str,
					    (uint32_t)(sizeof(eth_str) - 1U)) != 0) {
				bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
				return -1;
			}
			continue;
		}
		if (len == 16U && bw_strncmp(kv, "serverip=0.0.0.0", 16) == 0) {
			static const char srv_str[] = "serverip=192.168.1.100";
			if (env_append_pair(s_env_new, &dst_off, NULL, 0, srv_str,
					    (uint32_t)(sizeof(srv_str) - 1U)) != 0) {
				bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
				return -1;
			}
			continue;
		}
		if (env_append_pair(s_env_new, &dst_off, NULL, 0, kv, len) != 0) {
			bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
			return -1;
		}
	}
	if (!wrote) {
		if (env_append_pair(s_env_new, &dst_off, "bootcmd=zxboot", 14U,
				    NULL, 0) != 0 ||
		    env_append_pair(s_env_new, &dst_off, NULL, 0, kOemBootargsKv,
				    (uint32_t)bw_strlen(kOemBootargsKv)) != 0) {
			bsnprintf(msg_buf, msg_sz, "U-Boot 环境变量空间不足");
			return -1;
		}
	}

	npages = write_verified_env_block(v.env_blk, s_env_new, dst_off, msg_buf, msg_sz);
	if (npages < 0)
		return -1;
	bprintf("[BootWeb] Restored OEM U-Boot env (blk=%u, %d pages)\n",
		v.env_blk, npages);
	return 0;
}

int mtd_restore_partition(uint32_t mtd_idx, const uint8_t *img, size_t img_len,
			  char *msg_buf, size_t msg_sz)
{
	uint32_t cnt = 0, start_blk, nr_blks, i, good_cnt = 0;
	uint32_t good_sz, part_sz;
	const struct mtd_info_entry *tbl = get_mtd_table(&cnt);
	int rc;

	if (mtd_idx < FIRST_RESTORABLE_MTD_IDX || mtd_idx >= cnt) {
		bsnprintf(msg_buf, msg_sz,
			  "仅允许还原 mtd%u 及之后的可恢复分区（mtd0 ~ mtd%u 受保护，恢复原厂请点击下方按钮）",
			  FIRST_RESTORABLE_MTD_IDX, FIRST_RESTORABLE_MTD_IDX - 1U);
		return -1;
	}

	/* Content sanity before erase: rejects all-FF/all-00 images
	 * and, for kernel2, anything without OEM/FIT magic. This is
	 * not a manifest; see DESIGN.md for the next-phase format. */
	if (bw_check_restore_content(mtd_idx, img, img_len) != 0) {
		bsnprintf(msg_buf, msg_sz,
			  "还原镜像内容校验失败（空白镜像或 kernel2 头部不识别），未擦除任何数据");
		return -1;
	}

	start_blk = tbl[mtd_idx].offset / NAND_BLOCK_SIZE;
	nr_blks = tbl[mtd_idx].size / NAND_BLOCK_SIZE;
	part_sz = tbl[mtd_idx].size;
	for (i = 0; i < nr_blks; i++) {
		if (!nand_block_is_bad(start_blk + i))
			good_cnt++;
	}
	good_sz = good_cnt * NAND_BLOCK_SIZE;

	if (good_cnt == 0U || (img_len != (size_t)good_sz && img_len != (size_t)part_sz)) {
		bsnprintf(msg_buf, msg_sz,
			  "文件大小与 mtd%u (%s) 不匹配（上传 %u 字节，期望 %u 字节）",
			  mtd_idx, tbl[mtd_idx].name, (unsigned)img_len, good_sz);
		return -1;
	}

	if (img_len > (size_t)good_sz) {
		size_t j;
		for (j = good_sz; j < img_len; j++) {
			if (img[j] != 0xffU) {
				bsnprintf(msg_buf, msg_sz,
					  "mtd%u 存在坏块，有效容量不足以容纳镜像尾部数据", mtd_idx);
				return -1;
			}
		}
	}

	if (revoke_oem_selector(msg_buf, msg_sz) != 0)
		return -1;
	/* This partition is about to be erased: void its earlier
	 * restore credit and latch OEM until it is verified again. */
	g_restore_done_mask &= ~(1U << (mtd_idx - FIRST_RESTORABLE_MTD_IDX));
	g_oem_latch_bits |= OEM_LATCH_RESTORE;

	bprintf("[BootWeb] Restoring mtd%u (%s), %u bytes (%u good blocks)...\n",
		mtd_idx, tbl[mtd_idx].name, good_sz, good_cnt);

	rc = write_verified_good_blocks(start_blk, nr_blks, img, good_sz,
					tbl[mtd_idx].name, msg_buf, msg_sz);
	ubi_invalidate_cache();
	if (rc != 0)
		return -1;

	/* OEM interlock clears only after ALL FOUR OEM partitions
	 * (mtd7..10) are restored in this session. A single restore
	 * must never re-enable OEM boot over a unified UBI tail. */
	g_restore_done_mask |= 1U << (mtd_idx - FIRST_RESTORABLE_MTD_IDX);
	if (g_restore_done_mask == 0xfU) {
		struct zxbw_state st;
		int lrc = zxbw_load_state_ex(&st);
		if (lrc != 0) {
			/* Cannot prove the flag state: keep the latch and
			 * report failure instead of claiming release. */
			g_oem_latch_bits |= OEM_LATCH_HARD;
			bsnprintf(msg_buf, msg_sz,
				  "mtd%u 还原成功，但 BootWeb 状态%s，无法确认 OEM 互锁标志：原厂引导仍被拦截",
				  mtd_idx, lrc > 0 ? "缺失" : "损坏/不可读");
			return -1;
		}
		if (st.reserved0 & ZXBW_FLAG_UBI_REBUILT) {
			st.reserved0 &= (uint8_t)~ZXBW_FLAG_UBI_REBUILT;
			if (zxbw_save_state(&st) != 0) {
				g_oem_latch_bits |= OEM_LATCH_HARD;
				bsnprintf(msg_buf, msg_sz,
					  "mtd%u 还原成功，但 OEM 互锁标志清除写入失败：原厂引导仍被拦截，请重试还原任一分区",
					  mtd_idx);
				return -1;
			}
		}
		g_oem_latch_bits = 0;
		bsnprintf(msg_buf, msg_sz,
			  "mtd%u (%s) 还原并校验成功；四个原厂分区已全部还原，OEM 互锁已解除",
			  mtd_idx, tbl[mtd_idx].name);
		return 0;
	}
	/* Single partition verified again: release only the restore
	 * latch bit. A pre-existing HARD latch (failed rebuild/flash)
	 * and the on-flash UBI_REBUILT flag still govern OEM. */
	g_oem_latch_bits &= ~OEM_LATCH_RESTORE;

	bsnprintf(msg_buf, msg_sz,
		  "mtd%u (%s) 还原并校验成功 (%u KiB)；还需在同一会话还原其余原厂分区后才解除 OEM 互锁（已完成掩码 0x%x/0xf）",
		  mtd_idx, tbl[mtd_idx].name, good_sz / 1024U, g_restore_done_mask);
	return 0;
}

int bootweb_boot_oem_once(char *msg_buf, size_t msg_sz)
{
	struct zxbw_state st;

	if (!bootweb_oem_allowed(msg_buf, msg_sz))
		return -1;

	/* Authorize exactly one OEM fallback via env selector, then
	 * record OEM_ONCE. BootWeb restores the safe selector in
	 * flash on the next boot before returning to U-Boot, so the
	 * authorization cannot persist. On ZXBW failure, roll the
	 * selector back to safe. */
	if (uboot_env_ensure_order_ex(1) < 0) {
		bsnprintf(msg_buf, msg_sz, "写入 OEM 引导选择器失败，已中止");
		return -1;
	}
	if (zxbw_load_state(&st) != 0) {
		/* oem_allowed just passed, so state was readable; if it
		 * no longer is, do not fabricate a fresh one here. */
		if (uboot_env_ensure_order_ex(0) < 0)
			g_oem_latch_bits |= OEM_LATCH_HARD;
		bsnprintf(msg_buf, msg_sz, "BootWeb 状态不可读，已中止 OEM 引导并回滚选择器");
		return -1;
	}
	st.mode = ZXBW_MODE_OEM_ONCE;
	if (zxbw_save_state(&st) != 0) {
		if (uboot_env_ensure_order_ex(0) < 0) {
			g_oem_latch_bits |= OEM_LATCH_HARD;
			bsnprintf(msg_buf, msg_sz,
				  "写入 BootWeb 启动状态失败，且引导选择器回滚也失败：本会话 OEM 已闩锁拦截，请勿重启，先重试或联系维护者");
		} else {
			bsnprintf(msg_buf, msg_sz, "写入 BootWeb 启动状态失败，已回滚引导选择器");
		}
		return -1;
	}

	bsnprintf(msg_buf, msg_sz,
		  "已设置引导进入原厂系统（保留 BootWeb），设备正在重启...");
	return 0;
}

int bootweb_restore_oem_boot(char *msg_buf, size_t msg_sz)
{
	uint32_t i;

	if (!bootweb_oem_allowed(msg_buf, msg_sz))
		return -1;

	/* Restore U-Boot env FIRST so partial middle erase cannot
	 * leave BootWeb bootcmd orphaned. */
	if (uboot_env_restore_oem(msg_buf, msg_sz) != 0)
		return -1;

	for (i = 0; i < MTD6_MW_NR_BLKS; i++) {
		uint32_t blk = MTD6_MW_START_BLK + i;
		if (nand_block_is_bad(blk))
			continue;
		if (nand_erase_block(blk) != 0) {
			bsnprintf(msg_buf, msg_sz,
				  "清空 BootWeb 分区物理块 %u 失败；原厂 env 已恢复，重启仍进原厂，可再次执行卸载清理残留",
				  blk);
			return -1;
		}
	}

	bsnprintf(msg_buf, msg_sz,
		  "已卸载 BootWeb 并恢复原厂 U-Boot 引导（已清空 BootWeb 分区），设备正在重启进入原厂系统...");
	return 0;
}
