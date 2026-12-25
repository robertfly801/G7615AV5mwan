/* SPDX-License-Identifier: GPL-2.0 */
/*
 * image_check.h — pre-erase image validation (pure logic).
 *
 * Every check here runs BEFORE any NAND erase. Host-tested in
 * tests/test_image_check.c against the real generic candidate and
 * constructed counterexamples. Depends only on crc32_ubi_raw()
 * (hw.c on target, test implementation on host) and board.h.
 */
#ifndef BOOTWEB_IMAGE_CHECK_H
#define BOOTWEB_IMAGE_CHECK_H

#include <stdint.h>
#include <stddef.h>
#include "board.h"

uint32_t crc32_ubi_raw(uint32_t init, const void *data, size_t len);

static inline uint32_t bw_ic_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline uint32_t bw_ic_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static inline uint64_t bw_ic_le64(const uint8_t *p)
{
	return (uint64_t)bw_ic_le32(p) | ((uint64_t)bw_ic_le32(p + 4) << 32);
}
static inline int bw_ic_memeq(const uint8_t *a, const char *b, uint32_t n)
{
	uint32_t i;
	for (i = 0; i < n; i++) {
		if (a[i] != (uint8_t)b[i])
			return 0;
	}
	return 1;
}

/* ---------------- FIT / SquashFS headers ---------------- */

static inline int bw_check_fit_header(const uint8_t *img, size_t len)
{
	uint32_t totalsize;
	if (len < 64U || bw_ic_be32(img) != 0xd00dfeedU)
		return -1;
	totalsize = bw_ic_be32(img + 4);
	if (totalsize < 64U || (size_t)totalsize > len)
		return -1;
	/* Member may carry small padding, never a second image. */
	if (len - totalsize >= 4096U)
		return -1;
	return 0;
}

static inline int bw_check_squashfs(const uint8_t *img, size_t len)
{
	uint32_t block_size, block_log, i;
	uint16_t s_major;
	uint64_t bytes_used;
	if (len < 96U || !bw_ic_memeq(img, "hsqs", 4))
		return -1;
	block_size = bw_ic_le32(img + 12);
	block_log = bw_ic_le32(img + 22) & 0xffffU;
	s_major = (uint16_t)(img[28] | (img[29] << 8));
	bytes_used = bw_ic_le64(img + 40);
	if (s_major != 4U)
		return -1;
	if (block_size < 4096U || block_size > (1U << 20) ||
	    (block_size & (block_size - 1U)) != 0U)
		return -1;
	for (i = 0; (1U << i) < block_size; i++)
		;
	if (i != block_log)
		return -1;
	if (bytes_used < 96U || bytes_used > (uint64_t)len)
		return -1;
	return 0;
}

/* ---------------- sysupgrade tar ---------------- */

struct bw_sysupgrade_info {
	uint32_t kern_off, kern_len;
	uint32_t root_off, root_len;
};

static inline int bw_ic_tar_octal(const uint8_t *p, uint32_t n, uint64_t *out)
{
	uint32_t i = 0;
	uint64_t v = 0;
	int any = 0;
	while (i < n && (p[i] == ' ' || p[i] == '\0'))
		i++;
	while (i < n && p[i] >= '0' && p[i] <= '7') {
		if (v > (UINT64_MAX >> 3))
			return -1;
		v = (v << 3) | (uint64_t)(p[i] - '0');
		any = 1;
		i++;
	}
	while (i < n && (p[i] == ' ' || p[i] == '\0'))
		i++;
	if (!any || i != n)
		return -1;
	*out = v;
	return 0;
}

static inline int bw_ic_tar_checksum_ok(const uint8_t *hdr)
{
	uint32_t i, sum = 0;
	uint64_t stored;
	for (i = 0; i < 512U; i++)
		sum += (i >= 148U && i < 156U) ? (uint32_t)' ' : hdr[i];
	if (bw_ic_tar_octal(hdr + 148, 8, &stored) != 0)
		return 0;
	return stored == sum;
}

/* Member name must be "<dir>/kernel" etc with a single directory
 * component equal to sysupgrade-<board> (OpenWrt convention), which
 * binds the package to this board a second time besides CONTROL. */
static inline int bw_ic_member_kind(const uint8_t *name, uint32_t nlen)
{
	static const char pfx[] = "sysupgrade-" BOARD_SYSUPGRADE_BOARD "/";
	uint32_t plen = (uint32_t)(sizeof(pfx) - 1U);
	uint32_t i;
	if (nlen <= plen)
		return 0;
	for (i = 0; i < plen; i++) {
		if (name[i] != (uint8_t)pfx[i])
			return 0;
	}
	if (nlen == plen + 6U && bw_ic_memeq(name + plen, "kernel", 6))
		return 1;
	if (nlen == plen + 4U && bw_ic_memeq(name + plen, "root", 4))
		return 2;
	if (nlen == plen + 7U && bw_ic_memeq(name + plen, "CONTROL", 7))
		return 3;
	return 0;
}

static inline int bw_ic_control_ok(const uint8_t *p, size_t len)
{
	/* Exactly one BOARD=<board> line; other lines must be KEY=VALUE
	 * shaped. No BOARD line, wrong board, or duplicate BOARD rejects. */
	static const char want[] = "BOARD=" BOARD_SYSUPGRADE_BOARD;
	uint32_t wlen = (uint32_t)(sizeof(want) - 1U);
	size_t pos = 0;
	int seen_board = 0;
	if (len == 0U || len > 4096U)
		return 0;
	while (pos < len) {
		size_t eol = pos, llen;
		while (eol < len && p[eol] != '\n')
			eol++;
		llen = eol - pos;
		if (llen > 0U && p[pos + llen - 1U] == '\r')
			llen--;
		if (llen == 0U) {
			pos = eol + 1U;
			continue;
		}
		if (llen >= 6U && bw_ic_memeq(p + pos, "BOARD=", 6)) {
			if (seen_board || llen != wlen ||
			    !bw_ic_memeq(p + pos, want, wlen))
				return 0;
			seen_board = 1;
		} else {
			size_t k;
			int has_eq = 0;
			for (k = 0; k < llen; k++) {
				if (p[pos + k] == '=') {
					has_eq = 1;
					break;
				}
				if (p[pos + k] < 0x21U || p[pos + k] > 0x7eU)
					return 0;
			}
			if (!has_eq || k == 0U)
				return 0;
		}
		pos = eol + 1U;
	}
	return seen_board;
}

/*
 * Validate a sysupgrade tar in full. Returns 0 and fills info, or -1.
 * Rejects: bad ustar/checksum, unknown or duplicate members, missing
 * or wrong-board CONTROL, kernel not FIT, root not SquashFS, trailing
 * non-zero garbage after the end-of-archive blocks.
 */
static inline int bw_check_sysupgrade(const uint8_t *tar, size_t tar_len,
				      struct bw_sysupgrade_info *info)
{
	size_t pos = 0;
	int seen_k = 0, seen_r = 0, seen_c = 0, seen_end = 0;

	info->kern_off = info->kern_len = info->root_off = info->root_len = 0;
	while (pos + 512U <= tar_len) {
		const uint8_t *hdr = tar + pos;
		uint64_t fsz = 0;
		uint32_t nlen = 0, kind;
		size_t adv;
		int all_zero = 1;
		uint32_t i;

		for (i = 0; i < 512U; i++) {
			if (hdr[i] != 0) {
				all_zero = 0;
				break;
			}
		}
		if (all_zero) {
			seen_end = 1;
			pos += 512U;
			break;
		}
		if (!bw_ic_memeq(hdr + 257, "ustar", 5) ||
		    !bw_ic_tar_checksum_ok(hdr))
			return -1;
		if (bw_ic_tar_octal(hdr + 124, 12, &fsz) != 0)
			return -1;
		if (hdr[156] != '0' && hdr[156] != '\0' && hdr[156] != '5')
			return -1;	/* regular file or directory only */
		while (nlen < 100U && hdr[nlen] != '\0')
			nlen++;
		if (nlen == 100U)
			return -1;	/* no longname/prefix tricks */
		if (hdr[345] != '\0')
			return -1;	/* ustar prefix field must be empty */
		pos += 512U;
		if (fsz > tar_len - pos)
			return -1;
		if (hdr[156] == '5') {
			if (fsz != 0U)
				return -1;
		} else {
			kind = bw_ic_member_kind(hdr, nlen);
			if (kind == 0U)
				return -1;	/* unknown member: reject */
			if (kind == 1U) {
				if (seen_k || fsz < 64U || fsz > 0x01f00000U)
					return -1;
				if (bw_check_fit_header(tar + pos, (size_t)fsz) != 0)
					return -1;
				seen_k = 1;
				info->kern_off = (uint32_t)pos;
				info->kern_len = (uint32_t)fsz;
			} else if (kind == 2U) {
				if (seen_r || fsz < 4096U)
					return -1;
				if (bw_check_squashfs(tar + pos, (size_t)fsz) != 0)
					return -1;
				seen_r = 1;
				info->root_off = (uint32_t)pos;
				info->root_len = (uint32_t)fsz;
			} else {
				if (seen_c || !bw_ic_control_ok(tar + pos, (size_t)fsz))
					return -1;
				seen_c = 1;
			}
		}
		adv = (size_t)(((fsz + 511U) & ~(uint64_t)511U));
		if (adv > tar_len - pos)
			return -1;
		pos += adv;
	}
	if (!seen_end || !seen_k || !seen_r || !seen_c)
		return -1;
	/*
	 * After end-of-archive: zero padding, optionally followed by
	 * an OpenWrt fwtool metadata trailer (real sysupgrade images
	 * carry one; rejecting it would reject genuine firmware):
	 *   <zero padding> <JSON metadata> "FWx0" <crc32> <type=1>
	 *   <size BE32, at EOF-4>
	 * The JSON must name this board; the trailer must be exactly
	 * at EOF with a plausible size. Anything else is trailing
	 * garbage and rejects. (fwtool CRC coverage is not verified;
	 * CONTROL + member structure remain the binding checks.)
	 */
	while (pos < tar_len && tar[pos] == 0U)
		pos++;
	if (pos == tar_len)
		return 0;
	{
		static const char board_kv[] =
			"\"board\": \"" BOARD_SYSUPGRADE_BOARD "\"";
		static const char board_kv_ns[] =
			"\"board\":\"" BOARD_SYSUPGRADE_BOARD "\"";
		size_t json_start = pos, json_end, i;
		uint32_t tsize;
		int board_found = 0;

		if (tar_len < 16U || tar[pos] != '{')
			return -1;
		json_end = tar_len - 16U;
		if (json_end <= json_start ||
		    !bw_ic_memeq(tar + json_end, "FWx0", 4) ||
		    tar[json_end + 8U] != 1U || tar[json_end + 9U] != 0U ||
		    tar[json_end + 10U] != 0U || tar[json_end + 11U] != 0U)
			return -1;
		tsize = bw_ic_be32(tar + json_end + 12U);
		if (tsize < (json_end - json_start) + 16U ||
		    tsize > (json_end - json_start) + 64U)
			return -1;
		for (i = json_start; i < json_end; i++) {
			if ((tar[i] < 0x20U && tar[i] != '\n') || tar[i] > 0x7eU)
				return -1;
		}
		for (i = json_start; i + sizeof(board_kv) - 1U <= json_end; i++) {
			if (bw_ic_memeq(tar + i, board_kv,
					(uint32_t)sizeof(board_kv) - 1U) ||
			    bw_ic_memeq(tar + i, board_kv_ns,
					(uint32_t)sizeof(board_kv_ns) - 1U))
				board_found = 1;
		}
		if (!board_found)
			return -1;
	}
	return 0;
}

/* ---------------- raw UBI ---------------- */

#define BW_UBI_EC_MAGIC		0x55424923U
#define BW_UBI_VID_MAGIC	0x55424921U
#define BW_UBI_LAYOUT_VOL_ID	0x7fffefffU
#define BW_UBI_VTBL_RECS	128U
#define BW_UBI_VTBL_REC_SZ	172U

struct bw_raw_ubi_info {
	uint32_t pebs;
	uint32_t img_seq;
	uint32_t kernel_lebs;
	uint32_t rootfs_lebs;
};

static inline int bw_ic_page_all_ff(const uint8_t *pg, uint32_t n)
{
	uint32_t i;
	for (i = 0; i < n; i++) {
		if (pg[i] != 0xffU)
			return 0;
	}
	return 1;
}

static inline int bw_ic_ec_ok(const uint8_t *pg, uint32_t page_size,
			      uint32_t *seq_out)
{
	if (bw_ic_be32(pg) != BW_UBI_EC_MAGIC || pg[4] != 1U)
		return 0;
	if (bw_ic_be32(pg + 16) != page_size ||
	    bw_ic_be32(pg + 20) != 2U * page_size)
		return 0;
	if (crc32_ubi_raw(0xffffffffU, pg, 60) != bw_ic_be32(pg + 60))
		return 0;
	*seq_out = bw_ic_be32(pg + 24);
	return 1;
}

static inline int bw_ic_vid_ok(const uint8_t *pg, uint32_t *vol_out,
			       uint32_t *lnum_out)
{
	if (bw_ic_be32(pg) != BW_UBI_VID_MAGIC || pg[4] != 1U)
		return 0;
	if (crc32_ubi_raw(0xffffffffU, pg, 60) != bw_ic_be32(pg + 60))
		return 0;
	*vol_out = bw_ic_be32(pg + 8);
	*lnum_out = bw_ic_be32(pg + 12);
	return 1;
}

/*
 * Validate a raw UBI image before erase: every non-erased PEB has a
 * valid EC+VID header with one consistent image_seq; a CRC-valid
 * volume table exists (either layout LEB) naming kernel and rootfs
 * volumes; those volumes' LEBs are present, contiguous from 0, and
 * not duplicated. peb_size/page_size are the target geometry.
 */
static inline int bw_check_raw_ubi(const uint8_t *img, size_t img_len,
				   uint32_t peb_size, uint32_t page_size,
				   struct bw_raw_ubi_info *info)
{
	uint32_t pebs, i, seq = 0;
	int have_seq = 0;
	const uint8_t *vtbl = NULL;
	uint32_t kernel_vol = 0xffffffffU, rootfs_vol = 0xffffffffU;
	uint32_t kernel_res = 0, rootfs_res = 0;
	uint8_t k_seen[64], r_seen[64];	/* LEB bitmaps, 512 LEBs each */
	uint32_t k_cnt = 0, r_cnt = 0, k_max = 0, r_max = 0;
	int have_layout0 = 0, have_layout1 = 0;

	if (peb_size == 0U || page_size == 0U || img_len < 2U * peb_size ||
	    (img_len % peb_size) != 0U)
		return -1;
	pebs = (uint32_t)(img_len / peb_size);
	for (i = 0; i < sizeof(k_seen); i++)
		k_seen[i] = r_seen[i] = 0;

	/* Pass 1: EC/VID/seq + locate a valid vtbl. */
	for (i = 0; i < pebs; i++) {
		const uint8_t *peb = img + (size_t)i * peb_size;
		uint32_t pseq = 0, vol = 0, lnum = 0;
		if (bw_ic_page_all_ff(peb, peb_size))
			continue;	/* erased PEB */
		if (!bw_ic_ec_ok(peb, page_size, &pseq))
			return -1;
		if (!have_seq) {
			seq = pseq;
			have_seq = 1;
		} else if (pseq != seq) {
			return -1;
		}
		if (!bw_ic_vid_ok(peb + page_size, &vol, &lnum))
			return -1;
		if (vol == BW_UBI_LAYOUT_VOL_ID) {
			const uint8_t *vt = peb + 2U * page_size;
			uint32_t r;
			int vt_ok = 1;
			if (lnum == 0U)
				have_layout0 = 1;
			else if (lnum == 1U)
				have_layout1 = 1;
			else
				return -1;
			if (peb_size - 2U * page_size <
			    BW_UBI_VTBL_RECS * BW_UBI_VTBL_REC_SZ)
				return -1;
			for (r = 0; r < BW_UBI_VTBL_RECS; r++) {
				const uint8_t *rec = vt + r * BW_UBI_VTBL_REC_SZ;
				if (crc32_ubi_raw(0xffffffffU, rec, 168) !=
				    bw_ic_be32(rec + 168)) {
					vt_ok = 0;
					break;
				}
			}
			if (vt_ok && vtbl == NULL)
				vtbl = vt;
		}
	}
	if (!have_seq || !have_layout0 || !have_layout1 || vtbl == NULL)
		return -1;

	/* Volume table: find kernel/rootfs by name. */
	for (i = 0; i < BW_UBI_VTBL_RECS; i++) {
		const uint8_t *rec = vtbl + i * BW_UBI_VTBL_REC_SZ;
		uint32_t res = bw_ic_be32(rec);
		uint32_t nlen = ((uint32_t)rec[14] << 8) | rec[15];
		if (res == 0U || nlen == 0U)
			continue;
		if (nlen > 127U)
			return -1;
		if (nlen == 6U && bw_ic_memeq(rec + 16, "kernel", 6)) {
			if (kernel_vol != 0xffffffffU)
				return -1;
			kernel_vol = i;
			kernel_res = res;
		} else if (nlen == 6U && bw_ic_memeq(rec + 16, "rootfs", 6)) {
			if (rootfs_vol != 0xffffffffU)
				return -1;
			rootfs_vol = i;
			rootfs_res = res;
		}
	}
	if (kernel_vol == 0xffffffffU || rootfs_vol == 0xffffffffU ||
	    kernel_res == 0U || rootfs_res == 0U ||
	    kernel_res > 512U || rootfs_res > 512U)
		return -1;

	/* Pass 2: LEB presence/contiguity for kernel and rootfs. */
	for (i = 0; i < pebs; i++) {
		const uint8_t *peb = img + (size_t)i * peb_size;
		uint32_t vol = 0, lnum = 0;
		uint8_t *seen;
		if (bw_ic_page_all_ff(peb, peb_size))
			continue;
		if (!bw_ic_vid_ok(peb + page_size, &vol, &lnum))
			return -1;
		if (vol == kernel_vol)
			seen = k_seen;
		else if (vol == rootfs_vol)
			seen = r_seen;
		else
			continue;
		if (lnum >= 512U || (seen[lnum >> 3] & (1U << (lnum & 7U))))
			return -1;	/* out of range or duplicate LEB */
		seen[lnum >> 3] |= (uint8_t)(1U << (lnum & 7U));
		if (vol == kernel_vol) {
			k_cnt++;
			if (lnum + 1U > k_max)
				k_max = lnum + 1U;
		} else {
			r_cnt++;
			if (lnum + 1U > r_max)
				r_max = lnum + 1U;
		}
	}
	if (k_cnt == 0U || r_cnt == 0U || k_cnt != k_max || r_cnt != r_max ||
	    k_cnt > kernel_res || r_cnt > rootfs_res)
		return -1;

	info->pebs = pebs;
	info->img_seq = seq;
	info->kernel_lebs = k_cnt;
	info->rootfs_lebs = r_cnt;
	return 0;
}

/* ---------------- restore content sanity ---------------- */

/*
 * Minimum content sanity for partition restore (full manifest checks
 * are next phase). mtd_idx uses the AV5 table: 7=kernel2 must look
 * like an OEM image header or a FIT; every restorable partition
 * rejects all-FF / all-00 obvious wrong-file uploads.
 */
static inline int bw_check_restore_content(uint32_t mtd_idx,
					   const uint8_t *img, size_t len)
{
	size_t i;
	int all_ff = 1, all_00 = 1;
	if (len < 4096U)
		return -1;
	for (i = 0; i < len; i++) {
		if (img[i] != 0xffU)
			all_ff = 0;
		if (img[i] != 0x00U)
			all_00 = 0;
		if (!all_ff && !all_00)
			break;
	}
	if (all_ff || all_00)
		return -1;
	if (mtd_idx == 7U) {
		int oem = bw_ic_le32(img) == 0x99999999U &&
			  bw_ic_le32(img + 4) == 0x44444444U &&
			  bw_ic_le32(img + 8) == 0x55555555U &&
			  bw_ic_le32(img + 12) == 0xaaaaaaaaU;
		int fit = bw_ic_be32(img) == 0xd00dfeedU;
		if (!oem && !fit)
			return -1;
	}
	return 0;
}

#endif /* BOOTWEB_IMAGE_CHECK_H */
