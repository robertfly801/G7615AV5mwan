/* SPDX-License-Identifier: GPL-2.0 */
/* Usage: test_fdt_patch <sysupgrade.bin>
 * Real candidate kernel FIT (DTS217) must transform to 185 contract
 * with refreshed crc32/sha1 hash nodes; second pass is a no-op.
 * Synthetic DTB/FIT counterexamples cover legacy/already/malformed. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fdt_patch.h"
#include "image_check.h"

uint32_t crc32_ieee(const void *data, size_t len);
void sha1_sum(const void *data, size_t len, uint8_t out[20]);

/* Independent hash verification: locate embedded inner DTB(s) by
 * magic, recompute crc32/sha1 over its totalsize, and require the
 * stored hash values (BE crc32, sha1 digest) to appear in the FIT
 * outside the inner DTB region. Returns 1 if some inner DTB's both
 * hashes verify. */
static int fit_hashes_verify(const uint8_t *fit, size_t flen)
{
	size_t i;
	for (i = 4; i + 8 <= flen; i++) {
		uint32_t total;
		uint8_t crc_be[4], digest[20];
		if (fit[i] != 0xd0U || fit[i + 1] != 0x0dU ||
		    fit[i + 2] != 0xfeU || fit[i + 3] != 0xedU)
			continue;
		total = ((uint32_t)fit[i + 4] << 24) |
			((uint32_t)fit[i + 5] << 16) |
			((uint32_t)fit[i + 6] << 8) | fit[i + 7];
		if (total < 64U || i + total > flen)
			continue;
		{
			uint32_t crc = crc32_ieee(fit + i, total);
			crc_be[0] = crc >> 24; crc_be[1] = crc >> 16;
			crc_be[2] = crc >> 8; crc_be[3] = crc;
		}
		sha1_sum(fit + i, total, digest);
		/* stored values must exist outside [i, i+total) */
		{
			const uint8_t *c1 = memmem(fit, i, crc_be, 4);
			const uint8_t *c2 = (i + total < flen)
				? memmem(fit + i + total, flen - i - total, crc_be, 4)
				: NULL;
			const uint8_t *s1 = memmem(fit, i, digest, 20);
			const uint8_t *s2 = (i + total < flen)
				? memmem(fit + i + total, flen - i - total, digest, 20)
				: NULL;
			if ((c1 || c2) && (s1 || s2))
				return 1;
		}
	}
	return 0;
}

static int failures, checks;
#define CHECK(cond, name) do { \
	checks++; \
	if (!(cond)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, name); } \
} while (0)

static void be32_w(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}
static uint32_t be32_r(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static int contains(const uint8_t *hay, size_t hlen, const char *needle)
{
	size_t nlen = strlen(needle), i;
	if (hlen < nlen)
		return 0;
	for (i = 0; i + nlen <= hlen; i++)
		if (memcmp(hay + i, needle, nlen) == 0)
			return 1;
	return 0;
}

/* ---- minimal DTB builder ---- */
struct builder {
	uint8_t buf[8192];
	uint32_t struct_pos;	/* offset into struct block area */
};
static void b_word(struct builder *b, uint32_t v)
{
	be32_w(b->buf + 40 + b->struct_pos, v);
	b->struct_pos += 4;
}
static void b_name(struct builder *b, const char *name)
{
	size_t len = strlen(name) + 1;
	size_t adv = (len + 3U) & ~3U;
	memset(b->buf + 40 + b->struct_pos, 0, adv);
	memcpy(b->buf + 40 + b->struct_pos, name, len);
	b->struct_pos += (uint32_t)adv;
}
static void b_begin(struct builder *b, const char *name)
{
	b_word(b, 1);
	b_name(b, name);
}
static void b_end(struct builder *b) { b_word(b, 2); }
static void b_prop_str(struct builder *b, uint32_t nameoff, const char *val)
{
	size_t len = strlen(val) + 1;
	size_t adv = (len + 3U) & ~3U;
	b_word(b, 3);
	b_word(b, (uint32_t)len);
	b_word(b, nameoff);
	memset(b->buf + 40 + b->struct_pos, 0, adv);
	memcpy(b->buf + 40 + b->struct_pos, val, len);
	b->struct_pos += (uint32_t)adv;
}
static void b_prop_data(struct builder *b, uint32_t nameoff,
			const uint8_t *val, uint32_t len)
{
	uint32_t adv = (len + 3U) & ~3U;
	b_word(b, 3);
	b_word(b, len);
	b_word(b, nameoff);
	memset(b->buf + 40 + b->struct_pos, 0, adv);
	memcpy(b->buf + 40 + b->struct_pos, val, len);
	b->struct_pos += adv;
}
static void b_prop_reg(struct builder *b, uint32_t nameoff,
		       uint32_t addr, uint32_t size)
{
	uint8_t v[8];
	be32_w(v, addr);
	be32_w(v + 4, size);
	b_prop_data(b, nameoff, v, 8);
}
/* Finish: strings block appended after struct; header filled.
 * strings: "reg\0type\0data\0algo\0value\0" offsets 0,4,9,14,19 */
static uint32_t b_finish(struct builder *b)
{
	static const char strings[] = "reg\0type\0data\0algo\0value\0";
	uint32_t struct_off = 40;
	uint32_t strings_off = struct_off + b->struct_pos;
	uint32_t total = strings_off + (uint32_t)sizeof(strings) - 1U;
	memcpy(b->buf + strings_off, strings, sizeof(strings) - 1);
	memset(b->buf, 0, 40);
	be32_w(b->buf + 0, 0xd00dfeedU);
	be32_w(b->buf + 4, total);
	be32_w(b->buf + 8, struct_off);
	be32_w(b->buf + 12, strings_off);
	be32_w(b->buf + 16, 40);	/* rsvmap (unused by parser) */
	be32_w(b->buf + 32, (uint32_t)sizeof(strings) - 1U);
	be32_w(b->buf + 36, b->struct_pos);
	return total;
}
#define S_REG 0U
#define S_TYPE 4U
#define S_DATA 9U
#define S_ALGO 14U
#define S_VALUE 19U

/* Inner DTB with given target node/reg + optional delete node. */
static uint32_t make_inner(uint8_t *out, const char *target,
			   uint32_t addr, uint32_t size, int with_delete)
{
	struct builder b;
	uint32_t total;
	memset(&b, 0, sizeof(b));
	b_begin(&b, "");
	b_begin(&b, "partitions");
	if (with_delete) {
		b_begin(&b, "partition@1700000");
		b_prop_reg(&b, S_REG, 0x01700000U, 0x01000000U);
		b_end(&b);
	}
	if (target) {
		b_begin(&b, target);
		b_prop_reg(&b, S_REG, addr, size);
		b_end(&b);
	}
	b_end(&b);
	b_end(&b);
	b_word(&b, 9);
	total = b_finish(&b);
	memcpy(out, b.buf, total);
	return total;
}

/* Wrap inner DTB in a FIT with crc32+sha1 (or sha256) hash nodes. */
static uint32_t make_fit(uint8_t *out, const uint8_t *inner, uint32_t inner_len,
			 const char *algo2)
{
	struct builder b;
	uint8_t zero20[20] = { 0 };
	uint32_t total;
	memset(&b, 0, sizeof(b));
	b_begin(&b, "");
	b_begin(&b, "images");
	b_begin(&b, "fdt-1");
	b_prop_str(&b, S_TYPE, "flat_dt");
	b_prop_data(&b, S_DATA, inner, inner_len);
	b_begin(&b, "hash-1");
	b_prop_str(&b, S_ALGO, "crc32");
	b_prop_data(&b, S_VALUE, zero20, 4);
	b_end(&b);
	b_begin(&b, "hash-2");
	b_prop_str(&b, S_ALGO, algo2);
	b_prop_data(&b, S_VALUE, zero20, 20);
	b_end(&b);
	b_end(&b);
	b_end(&b);
	b_end(&b);
	b_word(&b, 9);
	total = b_finish(&b);
	memcpy(out, b.buf, total);
	return total;
}

int main(int argc, char **argv)
{
	static uint8_t inner[8192], fit[16384];
	uint32_t ilen, flen;
	int rc;

	/* Synthetic: DTS217 transform. */
	ilen = make_inner(inner, "partition@2700000", 0x02700000U, BOARD_FDT_SRC_UBI_SIZE, 1);
	flen = make_fit(fit, inner, ilen, "sha1");
	rc = bw_fdt_patch_fit(fit, flen);
	CHECK(rc == 1, "synthetic DTS217 patched");
	CHECK(!contains(fit, flen, "partition@1700000"), "delete node NOPed");
	{
		uint8_t reg[8];
		be32_w(reg, 0x04700000U);
		be32_w(reg + 4, BOARD_FDT_DST_UBI_SIZE);
		CHECK(contains(fit, flen, (const char *)reg) || memmem(fit, flen, reg, 8) != NULL,
		      "reg rewritten 185");
	}
	CHECK(fit_hashes_verify(fit, flen),
	      "synthetic crc32+sha1 hash nodes verify after patch");
	CHECK(bw_fdt_patch_fit(fit, flen) == 0, "second pass no-op");

	/* Wrong-board source size refused (cross-board FIT). */
	ilen = make_inner(inner, "partition@2700000", 0x02700000U,
			  BOARD_FDT_SRC_UBI_SIZE ^ 0x00100000U, 1);
	flen = make_fit(fit, inner, ilen, "sha1");
	CHECK(bw_fdt_patch_fit(fit, flen) == -1, "wrong-board src size refused");

	/* Unified @47 with non-dst size refused: the other model's
	 * unified geometry must not be expanded into this board's. */
	ilen = make_inner(inner, "partition@4700000", 0x04700000U,
			  BOARD_FDT_DST_UBI_SIZE ^ 0x00100000U, 1);
	flen = make_fit(fit, inner, ilen, "sha1");
	CHECK(bw_fdt_patch_fit(fit, flen) == -1, "wrong-board unified size refused");

	/* Already 185, no delete node -> no-op success. */
	ilen = make_inner(inner, "partition@4700000", 0x04700000U, BOARD_FDT_DST_UBI_SIZE, 0);
	flen = make_fit(fit, inner, ilen, "sha1");
	CHECK(bw_fdt_patch_fit(fit, flen) == 0, "already 185 no-op");

	/* Counterexamples fail closed. */
	ilen = make_inner(inner, NULL, 0, 0, 1);
	flen = make_fit(fit, inner, ilen, "sha1");
	CHECK(bw_fdt_patch_fit(fit, flen) == -1, "missing target refused");
	ilen = make_inner(inner, "partition@2700000", 0x09900000U, 0x0d900000U, 1);
	flen = make_fit(fit, inner, ilen, "sha1");
	CHECK(bw_fdt_patch_fit(fit, flen) == -1, "unknown reg addr refused");
	ilen = make_inner(inner, "partition@2700000", 0x02700000U, BOARD_FDT_SRC_UBI_SIZE, 1);
	flen = make_fit(fit, inner, ilen, "sha256");
	CHECK(bw_fdt_patch_fit(fit, flen) == -1, "sha256 hash unsupported refused");
	memset(fit, 0x41, 256);
	CHECK(bw_fdt_patch_fit(fit, 256) == -1, "garbage refused");
	ilen = make_inner(inner, "partition@2700000", 0x02700000U, BOARD_FDT_SRC_UBI_SIZE, 1);
	flen = make_fit(fit, inner, ilen, "sha1");
	CHECK(bw_fdt_patch_fit(fit, flen / 2) == -1, "truncated FIT refused");

	/* Real candidate kernel FIT. */
	if (argc > 1) {
		FILE *f = fopen(argv[1], "rb");
		uint8_t *data = NULL, *kernel = NULL;
		long fl = 0;
		struct bw_sysupgrade_info sinfo;
		CHECK(f != NULL, "candidate open");
		if (f) {
			fseek(f, 0, SEEK_END);
			fl = ftell(f);
			fseek(f, 0, SEEK_SET);
			data = malloc((size_t)fl);
			if (data && fread(data, 1, (size_t)fl, f) != (size_t)fl) {
				free(data);
				data = NULL;
			}
			fclose(f);
		}
		CHECK(data != NULL, "candidate read");
		if (data && bw_check_sysupgrade(data, (size_t)fl, &sinfo) == 0) {
			kernel = malloc(sinfo.kern_len);
			memcpy(kernel, data + sinfo.kern_off, sinfo.kern_len);
			printf("candidate kernel FIT: %u bytes, totalsize=%u\n",
			       sinfo.kern_len, be32_r(kernel + 4));
			CHECK(contains(kernel, sinfo.kern_len, "partition@1700000"),
			      "candidate is DTS217 (has @1700000)");
			rc = bw_fdt_patch_fit(kernel, sinfo.kern_len);
			CHECK(rc == 1, "candidate DTS217 -> 185 patched");
			CHECK(!contains(kernel, sinfo.kern_len, "partition@1700000"),
			      "candidate @1700000 deleted");
			{
				uint8_t reg[8];
				be32_w(reg, 0x04700000U);
				be32_w(reg + 4, 0x0b900000U);
				CHECK(memmem(kernel, sinfo.kern_len, reg, 8) != NULL,
				      "candidate reg = <0x04700000 0x0b900000>");
			}
			CHECK(fit_hashes_verify(kernel, sinfo.kern_len),
			      "candidate crc32+sha1 hash nodes verify after patch");
			CHECK(bw_fdt_patch_fit(kernel, sinfo.kern_len) == 0,
			      "candidate second pass no-op");
			CHECK(be32_r(kernel) == 0xd00dfeedU, "candidate FIT magic intact");
			free(kernel);
		} else {
			CHECK(0, "candidate sysupgrade parse for FDT test");
		}
		free(data);
	}

	printf("test_fdt_patch: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
