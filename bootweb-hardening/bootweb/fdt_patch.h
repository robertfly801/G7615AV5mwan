/* SPDX-License-Identifier: GPL-2.0 */
/*
 * fdt_patch.h — DTS217 -> unified-185MiB FIT FDT transformation.
 *
 * Pure logic (depends only on crc32_ieee/sha1_sum from hw.c; host
 * tests provide equivalents). Rules ported from the distributed
 * G7615AV5 binary, which is a superset of upstream czghzh/BootWeb:
 *   target node:  partition@2700000 or partition@4700000
 *   delete nodes: partition@1700000, @7700000, @a300000, @cf00000
 *   reg rewrite:  addr 0x02700000 (any size) or addr 0x04700000 with
 *                 size != 0x0b900000  ->  <0x04700000 0x0b900000>
 *   already-185 target reg is a valid no-op.
 *
 * Return contract (fail-closed, unlike upstream/binary):
 *    1  transformed; FIT hash nodes updated
 *    0  already satisfies the 185 contract; nothing changed
 *   -1  unrecognized/malformed; caller must NOT boot this FIT
 * Partial transformation on parse error is reported as -1, never as
 * success. The caller stops in Web recovery on -1.
 */
#ifndef BOOTWEB_FDT_PATCH_H
#define BOOTWEB_FDT_PATCH_H

#include <stdint.h>
#include <stddef.h>
#include "board.h"

uint32_t crc32_ieee(const void *data, size_t len);
void sha1_sum(const void *data, size_t len, uint8_t out[20]);

#define BW_FDT_MAGIC		0xd00dfeedU
#define BW_FDT_BEGIN_NODE	1U
#define BW_FDT_END_NODE		2U
#define BW_FDT_PROP		3U
#define BW_FDT_NOP		4U
#define BW_FDT_END		9U

#define BW_UBI185_ADDR		0x04700000U
#define BW_UBI185_SIZE		BOARD_FDT_DST_UBI_SIZE
#define BW_DTS217_UBI_ADDR	0x02700000U
#define BW_DTS_SRC_UBI_SIZE	BOARD_FDT_SRC_UBI_SIZE

static inline uint32_t bw_fp_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
static inline void bw_fp_be32_w(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)(v >> 16);
	p[2] = (uint8_t)(v >> 8);
	p[3] = (uint8_t)v;
}
static inline int bw_fp_streq(const char *a, const char *b)
{
	uint32_t i = 0;
	while (a[i] != '\0' && a[i] == b[i])
		i++;
	return a[i] == b[i];
}
static inline int bw_fp_strpfx(const char *a, const char *pfx)
{
	uint32_t i = 0;
	while (pfx[i] != '\0') {
		if (a[i] != pfx[i])
			return 0;
		i++;
	}
	return 1;
}
static inline uint32_t bw_fp_align4(uint32_t v)
{
	return (v + 3U) & ~3U;
}

struct bw_fdt_hdr {
	uint32_t totalsize, struct_off, strings_off, strings_sz, struct_sz;
};

static inline int bw_fp_parse_hdr(const uint8_t *dtb, uint32_t dtb_len,
				  struct bw_fdt_hdr *h)
{
	if (dtb_len < 40U || bw_fp_be32(dtb) != BW_FDT_MAGIC)
		return -1;
	h->totalsize = bw_fp_be32(dtb + 4);
	h->struct_off = bw_fp_be32(dtb + 8);
	h->strings_off = bw_fp_be32(dtb + 12);
	h->strings_sz = bw_fp_be32(dtb + 32);
	h->struct_sz = bw_fp_be32(dtb + 36);
	if (h->totalsize < 40U || h->totalsize > dtb_len ||
	    h->struct_off < 40U || h->struct_off > h->totalsize ||
	    h->struct_sz > h->totalsize - h->struct_off ||
	    h->strings_off > h->totalsize ||
	    h->strings_sz > h->totalsize - h->strings_off)
		return -1;
	return 0;
}

/* Token iterator with full bounds checking. String results point into
 * the DTB and are guaranteed NUL-terminated within their block. */
static inline int bw_fp_next_token(const uint8_t *dtb,
				   const struct bw_fdt_hdr *h,
				   uint32_t *pos_io, uint32_t *tok_out,
				   const char **str_out,
				   uint32_t *prop_len_out,
				   uint32_t *prop_val_off)
{
	uint32_t struct_end = h->struct_off + h->struct_sz;
	uint32_t pos = *pos_io;
	uint32_t tok;

	if (pos > struct_end || struct_end - pos < 4U)
		return -1;
	tok = bw_fp_be32(dtb + pos);
	pos += 4U;
	*tok_out = tok;
	*str_out = NULL;
	*prop_len_out = 0;
	*prop_val_off = 0;

	if (tok == BW_FDT_BEGIN_NODE) {
		uint32_t max_len, n = 0;
		if (pos > struct_end)
			return -1;
		max_len = struct_end - pos;
		while (n < max_len && dtb[pos + n] != '\0')
			n++;
		if (n >= max_len)
			return -1;
		*str_out = (const char *)(dtb + pos);
		pos += bw_fp_align4(n + 1U);
		if (pos > struct_end)
			return -1;
	} else if (tok == BW_FDT_PROP) {
		uint32_t plen, nameoff, slen = 0;
		if (struct_end - pos < 8U)
			return -1;
		plen = bw_fp_be32(dtb + pos);
		nameoff = bw_fp_be32(dtb + pos + 4U);
		pos += 8U;
		if (plen > struct_end - pos ||
		    bw_fp_align4(plen) > struct_end - pos)
			return -1;
		if (nameoff >= h->strings_sz)
			return -1;
		while (nameoff + slen < h->strings_sz &&
		       dtb[h->strings_off + nameoff + slen] != '\0')
			slen++;
		if (nameoff + slen >= h->strings_sz)
			return -1;	/* unterminated property name */
		*str_out = (const char *)(dtb + h->strings_off + nameoff);
		*prop_len_out = plen;
		*prop_val_off = pos;
		pos += bw_fp_align4(plen);
	} else if (tok != BW_FDT_END_NODE && tok != BW_FDT_NOP &&
		   tok != BW_FDT_END) {
		return -1;
	}
	*pos_io = pos;
	return 0;
}

static inline int bw_fp_is_delete_node(const char *name)
{
	return bw_fp_streq(name, "partition@1700000") ||
	       bw_fp_streq(name, "partition@7700000") ||
	       bw_fp_streq(name, "partition@a300000") ||
	       bw_fp_streq(name, "partition@cf00000");
}
static inline int bw_fp_is_target_node(const char *name)
{
	return bw_fp_streq(name, "partition@2700000") ||
	       bw_fp_streq(name, "partition@4700000");
}

/*
 * Transform one inner DTB in place.
 * Returns 1 modified, 0 already-185, -1 unrecognized/malformed.
 * On -1 the buffer may be partially modified; caller must discard it.
 */
static inline int bw_fdt_patch_inner(uint8_t *dtb, uint32_t dtb_len)
{
	struct bw_fdt_hdr h;
	uint32_t pos, struct_end;
	int depth = 0, in_target = 0, target_depth = -1;
	int in_del = 0, del_depth = -1;
	int modified = 0, saw_target = 0, target_reg_ok = 0, saw_end = 0;

	if (bw_fp_parse_hdr(dtb, dtb_len, &h) != 0)
		return -1;
	struct_end = h.struct_off + h.struct_sz;
	pos = h.struct_off;

	while (pos < struct_end) {
		uint32_t tok_start = pos, tok = 0, plen = 0, pval = 0;
		const char *sname = NULL;

		if (bw_fp_next_token(dtb, &h, &pos, &tok, &sname,
				     &plen, &pval) != 0)
			return -1;
		if (tok == BW_FDT_END) {
			saw_end = 1;
			break;
		}
		if (tok == BW_FDT_BEGIN_NODE) {
			depth++;
			if (depth > 32)
				return -1;
			if (!in_del && depth >= 2) {
				if (bw_fp_is_target_node(sname)) {
					if (saw_target)
						return -1; /* two UBI nodes */
					saw_target = 1;
					in_target = 1;
					target_depth = depth;
				} else if (bw_fp_is_delete_node(sname)) {
					in_del = 1;
					del_depth = depth;
				}
			}
		} else if (tok == BW_FDT_PROP) {
			if (!in_del && in_target && depth == target_depth &&
			    bw_fp_streq(sname, "reg")) {
				uint32_t addr, size;
				if (plen != 8U)
					return -1;
				addr = bw_fp_be32(dtb + pval);
				size = bw_fp_be32(dtb + pval + 4U);
				if (addr == BW_UBI185_ADDR &&
				    size == BW_UBI185_SIZE) {
					target_reg_ok = 1;	/* already 185 */
				} else if (addr == BW_DTS217_UBI_ADDR && size == BW_DTS_SRC_UBI_SIZE) {
					bw_fp_be32_w(dtb + pval, BW_UBI185_ADDR);
					bw_fp_be32_w(dtb + pval + 4U, BW_UBI185_SIZE);
					modified = 1;
					target_reg_ok = 1;
				} else {
					return -1;	/* unknown UBI layout */
				}
			}
		} else if (tok == BW_FDT_END_NODE) {
			if (in_del && depth == del_depth) {
				uint32_t w;
				for (w = tok_start; w < pos; w += 4U)
					bw_fp_be32_w(dtb + w, BW_FDT_NOP);
				in_del = 0;
				del_depth = -1;
				modified = 1;
				depth--;
				continue;
			}
			if (in_target && depth == target_depth) {
				in_target = 0;
				target_depth = -1;
			}
			if (depth > 0)
				depth--;
			else
				return -1;
		}
		if (in_del) {
			uint32_t w;
			for (w = tok_start; w < pos; w += 4U)
				bw_fp_be32_w(dtb + w, BW_FDT_NOP);
			modified = 1;
		}
	}
	if (!saw_end || depth != 0 || in_del || in_target)
		return -1;
	if (!saw_target || !target_reg_ok)
		return -1;	/* no recognizable UBI partition: refuse */
	return modified ? 1 : 0;
}

/*
 * Transform the flat_dt image(s) inside a FIT in place and refresh
 * crc32/sha1 hash nodes. Returns 1 if any DTB was modified, 0 if all
 * already satisfy the contract, -1 if no flat_dt image was found or
 * any DTB is unrecognized/malformed. A modified DTB without at least
 * one updatable hash node is -1 (U-Boot would reject stale hashes;
 * silently booting an unverifiable FIT is worse than stopping).
 */
static inline int bw_fdt_patch_fit(uint8_t *fit, uint32_t fit_len)
{
	struct bw_fdt_hdr h;
	uint32_t pos, struct_end;
	int depth = 0, in_images = 0, in_img = 0, is_fdt = 0, in_hash = 0;
	uint32_t fdt_data_off = 0, fdt_data_len = 0;
	uint32_t crc_val_off = 0, sha1_val_off = 0;
	uint32_t cur_hash_val_off = 0, cur_hash_val_len = 0;
	int cur_hash_algo = 0;	/* 1=crc32, 2=sha1 */
	int any_patched = 0, saw_fdt = 0, saw_end = 0;

	if (bw_fp_parse_hdr(fit, fit_len, &h) != 0)
		return -1;
	struct_end = h.struct_off + h.struct_sz;
	pos = h.struct_off;

	while (pos < struct_end) {
		uint32_t tok = 0, plen = 0, pval = 0;
		const char *sname = NULL;

		if (bw_fp_next_token(fit, &h, &pos, &tok, &sname,
				     &plen, &pval) != 0)
			return -1;
		if (tok == BW_FDT_END) {
			saw_end = 1;
			break;
		}
		if (tok == BW_FDT_BEGIN_NODE) {
			depth++;
			if (depth > 32)
				return -1;
			if (depth == 2 && bw_fp_streq(sname, "images")) {
				in_images = 1;
			} else if (in_images && depth == 3) {
				in_img = 1;
				is_fdt = bw_fp_strpfx(sname, "fdt") ? 1 : 0;
				fdt_data_off = fdt_data_len = 0;
				crc_val_off = sha1_val_off = 0;
			} else if (in_img && depth == 4 &&
				   bw_fp_strpfx(sname, "hash")) {
				in_hash = 1;
				cur_hash_algo = 0;
				cur_hash_val_off = cur_hash_val_len = 0;
			}
		} else if (tok == BW_FDT_PROP) {
			if (in_img && depth == 3) {
				if (bw_fp_streq(sname, "type") && plen == 8U &&
				    fit[pval + 7U] == '\0' &&
				    bw_fp_strpfx((const char *)(fit + pval),
						"flat_dt")) {
					is_fdt = 1;
				} else if (bw_fp_streq(sname, "data") &&
					   plen >= 40U) {
					fdt_data_off = pval;
					fdt_data_len = plen;
				} else if (bw_fp_streq(sname, "data-offset") ||
					   bw_fp_streq(sname, "data-position")) {
					if (is_fdt)
						return -1; /* external data unsupported */
				}
			} else if (in_hash && depth == 4) {
				if (bw_fp_streq(sname, "algo")) {
					const char *a = (const char *)(fit + pval);
					if (plen == 6U && a[5] == '\0' &&
					    bw_fp_strpfx(a, "crc32"))
						cur_hash_algo = 1;
					else if (plen == 5U && a[4] == '\0' &&
						 bw_fp_strpfx(a, "sha1"))
						cur_hash_algo = 2;
					else if (is_fdt)
						return -1; /* sha256/sig: unsupported */
				} else if (bw_fp_streq(sname, "value")) {
					cur_hash_val_off = pval;
					cur_hash_val_len = plen;
				}
			}
		} else if (tok == BW_FDT_END_NODE) {
			if (in_hash && depth == 4) {
				if (cur_hash_algo == 1 && cur_hash_val_len == 4U)
					crc_val_off = cur_hash_val_off;
				else if (cur_hash_algo == 2 &&
					 cur_hash_val_len == 20U)
					sha1_val_off = cur_hash_val_off;
				else if (is_fdt && cur_hash_algo != 0)
					return -1;
				in_hash = 0;
			} else if (in_img && depth == 3) {
				if (is_fdt) {
					int rc;
					uint8_t *inner;
					if (fdt_data_off == 0U || fdt_data_len < 40U)
						return -1;
					saw_fdt = 1;
					inner = fit + fdt_data_off;
					rc = bw_fdt_patch_inner(inner, fdt_data_len);
					if (rc < 0)
						return -1;
					if (rc == 1) {
						if (crc_val_off == 0U &&
						    sha1_val_off == 0U)
							return -1;
						if (crc_val_off != 0U)
							bw_fp_be32_w(fit + crc_val_off,
								crc32_ieee(inner, fdt_data_len));
						if (sha1_val_off != 0U) {
							uint8_t digest[20];
							sha1_sum(inner, fdt_data_len, digest);
							{
								uint32_t i;
								for (i = 0; i < 20U; i++)
									fit[sha1_val_off + i] = digest[i];
							}
						}
						any_patched = 1;
					}
				}
				in_img = 0;
				is_fdt = 0;
			} else if (in_images && depth == 2) {
				in_images = 0;
			}
			if (depth > 0)
				depth--;
			else
				return -1;
		}
	}
	if (!saw_end || depth != 0 || !saw_fdt)
		return -1;
	return any_patched ? 1 : 0;
}

#endif /* BOOTWEB_FDT_PATCH_H */
