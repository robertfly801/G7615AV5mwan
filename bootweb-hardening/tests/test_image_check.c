/* SPDX-License-Identifier: GPL-2.0 */
/* Usage: test_image_check [sysupgrade.bin]  (real candidate optional
 * but the runner always passes it; synthetic cases always run). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "image_check.h"

uint32_t crc32_ieee(const void *data, size_t len);
void sha1_sum(const void *data, size_t len, uint8_t out[20]);

static int failures, checks;
#define CHECK(cond, name) do { \
	checks++; \
	if (!(cond)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, name); } \
} while (0)

static void be32_w(uint8_t *p, uint32_t v)
{
	p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v;
}
static void le32_w(uint8_t *p, uint32_t v)
{
	p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

/* Minimal FIT header member (totalsize == len). */
static size_t make_kernel(uint8_t *buf, size_t len)
{
	memset(buf, 0, len);
	be32_w(buf, 0xd00dfeedU);
	be32_w(buf + 4, (uint32_t)len);
	return len;
}
static size_t make_root(uint8_t *buf, size_t len)
{
	memset(buf, 0, len);
	memcpy(buf, "hsqs", 4);
	le32_w(buf + 12, 131072);	/* block_size */
	buf[22] = 17; buf[23] = 0;	/* block_log */
	buf[28] = 4; buf[29] = 0;	/* s_major */
	le32_w(buf + 40, (uint32_t)len); /* bytes_used lo */
	le32_w(buf + 44, 0);
	return len;
}

static size_t tar_member(uint8_t *out, const char *name,
			 const uint8_t *data, size_t len)
{
	uint32_t sum = 0;
	size_t i, adv = (len + 511U) & ~511U;
	memset(out, 0, 512 + adv);
	snprintf((char *)out, 100, "%s", name);
	snprintf((char *)out + 124, 12, "%011o", (unsigned)len);
	memset(out + 148, ' ', 8);
	out[156] = '0';
	memcpy(out + 257, "ustar", 5);
	for (i = 0; i < 512; i++)
		sum += out[i];
	snprintf((char *)out + 148, 8, "%06o", sum);
	out[154] = 0;
	out[155] = ' ';
	memcpy(out + 512, data, len);
	return 512 + adv;
}

static size_t build_sysupgrade(uint8_t *out, const char *board,
			       int dup_kernel, int unknown, int trailing)
{
	static uint8_t kern[1024], root[8192];
	char control[128];
	size_t pos = 0;
	make_kernel(kern, sizeof(kern));
	make_root(root, sizeof(root));
	snprintf(control, sizeof(control), "BOARD=%s\n", board);
	pos += tar_member(out + pos, "sysupgrade-" BOARD_SYSUPGRADE_BOARD "/kernel", kern, sizeof(kern));
	if (dup_kernel)
		pos += tar_member(out + pos, "sysupgrade-" BOARD_SYSUPGRADE_BOARD "/kernel", kern, sizeof(kern));
	pos += tar_member(out + pos, "sysupgrade-" BOARD_SYSUPGRADE_BOARD "/root", root, sizeof(root));
	pos += tar_member(out + pos, "sysupgrade-" BOARD_SYSUPGRADE_BOARD "/CONTROL",
			  (const uint8_t *)control, strlen(control));
	if (unknown)
		pos += tar_member(out + pos, "sysupgrade-" BOARD_SYSUPGRADE_BOARD "/evil",
				  kern, 512);
	memset(out + pos, 0, 1024);
	pos += 1024;
	if (trailing) {
		out[pos] = 0x41;
		pos += 512;
	}
	return pos;
}

/* Raw UBI: layout0, layout1, kernel LEB0, rootfs LEB0 (+erased PEB). */
#define PEB 131072U
#define PAGE 2048U
static void ec_page(uint8_t *pg, uint32_t seq)
{
	memset(pg, 0xff, PAGE);
	be32_w(pg, 0x55424923U);
	pg[4] = 1;
	be32_w(pg + 8, 1);		/* ec */
	be32_w(pg + 16, PAGE);
	be32_w(pg + 20, 2 * PAGE);
	be32_w(pg + 24, seq);
	be32_w(pg + 60, crc32_ubi_raw(0xffffffffU, pg, 60));
}
static void vid_page(uint8_t *pg, uint32_t vol, uint32_t lnum)
{
	memset(pg, 0xff, PAGE);
	be32_w(pg, 0x55424921U);
	pg[4] = 1;
	pg[5] = 1;			/* dynamic */
	be32_w(pg + 8, vol);
	be32_w(pg + 12, lnum);
	be32_w(pg + 60, crc32_ubi_raw(0xffffffffU, pg, 60));
}
static void vtbl_rec(uint8_t *rec, uint32_t res, const char *name)
{
	memset(rec, 0, 172);
	if (res) {
		size_t nlen = strlen(name);
		be32_w(rec, res);
		be32_w(rec + 4, 1);
		rec[12] = 1;
		rec[14] = (uint8_t)(nlen >> 8);
		rec[15] = (uint8_t)nlen;
		memcpy(rec + 16, name, nlen);
	}
	be32_w(rec + 168, crc32_ubi_raw(0xffffffffU, rec, 168));
}
static size_t build_raw_ubi(uint8_t *out, uint32_t seq2, int dup_leb)
{
	int i;
	memset(out, 0xff, 5U * PEB);
	for (i = 0; i < 4; i++)
		ec_page(out + (size_t)i * PEB, i == 3 ? seq2 : 0x11111111U);
	vid_page(out + 0 * PEB + PAGE, 0x7fffefffU, 0);
	vid_page(out + 1 * PEB + PAGE, 0x7fffefffU, 1);
	vid_page(out + 2 * PEB + PAGE, 0, 0);		/* kernel */
	vid_page(out + 3 * PEB + PAGE, 1, dup_leb ? 5 : 0); /* rootfs */
	for (i = 0; i < 2; i++) {
		uint8_t *vt = out + (size_t)i * PEB + 2 * PAGE;
		int r;
		for (r = 0; r < 128; r++)
			vtbl_rec(vt + r * 172, 0, NULL);
		vtbl_rec(vt + 0 * 172, 64, "kernel");
		vtbl_rec(vt + 1 * 172, 256, "rootfs");
	}
	/* PEB4 stays erased. */
	return 5U * PEB;
}

int main(int argc, char **argv)
{
	static uint8_t buf[1048576];
	struct bw_sysupgrade_info sinfo;
	struct bw_raw_ubi_info rinfo;
	size_t len;
	uint8_t digest[20];
	static const uint8_t sha1_abc[20] = {
		0xa9,0x99,0x3e,0x36,0x47,0x06,0x81,0x6a,0xba,0x3e,
		0x25,0x71,0x78,0x50,0xc2,0x6c,0x9c,0xd0,0xd8,0x9d
	};

	/* Shim known-answer vectors first. */
	CHECK(crc32_ieee("123456789", 9) == 0xcbf43926U, "crc32 vector");
	sha1_sum("abc", 3, digest);
	CHECK(memcmp(digest, sha1_abc, 20) == 0, "sha1 vector");

	len = build_sysupgrade(buf, BOARD_SYSUPGRADE_BOARD, 0, 0, 0);
	CHECK(bw_check_sysupgrade(buf, len, &sinfo) == 0, "synthetic sysupgrade ok");
	CHECK(sinfo.kern_len == 1024 && sinfo.root_len == 8192, "synthetic offsets");
	len = build_sysupgrade(buf, "zte_g7611v2", 0, 0, 0);
	CHECK(bw_check_sysupgrade(buf, len, &sinfo) != 0, "wrong board CONTROL");
	len = build_sysupgrade(buf, BOARD_SYSUPGRADE_BOARD, 1, 0, 0);
	CHECK(bw_check_sysupgrade(buf, len, &sinfo) != 0, "duplicate kernel");
	len = build_sysupgrade(buf, BOARD_SYSUPGRADE_BOARD, 0, 1, 0);
	CHECK(bw_check_sysupgrade(buf, len, &sinfo) != 0, "unknown member");
	len = build_sysupgrade(buf, BOARD_SYSUPGRADE_BOARD, 0, 0, 1);
	CHECK(bw_check_sysupgrade(buf, len, &sinfo) != 0, "trailing garbage");
	len = build_sysupgrade(buf, BOARD_SYSUPGRADE_BOARD, 0, 0, 0);
	buf[10] ^= 0xff;	/* break tar checksum */
	CHECK(bw_check_sysupgrade(buf, len, &sinfo) != 0, "tar checksum");
	CHECK(bw_check_sysupgrade(buf, 100, &sinfo) != 0, "truncated tar");

	len = build_raw_ubi(buf, 0x11111111U, 0);
	CHECK(bw_check_raw_ubi(buf, len, PEB, PAGE, &rinfo) == 0 &&
	      rinfo.kernel_lebs == 1 && rinfo.rootfs_lebs == 1, "synthetic raw ubi ok");
	len = build_raw_ubi(buf, 0x22222222U, 0);
	CHECK(bw_check_raw_ubi(buf, len, PEB, PAGE, &rinfo) != 0, "mixed image_seq");
	len = build_raw_ubi(buf, 0x11111111U, 1);
	CHECK(bw_check_raw_ubi(buf, len, PEB, PAGE, &rinfo) != 0, "non-contiguous LEB");
	len = build_raw_ubi(buf, 0x11111111U, 0);
	buf[2 * PEB + PAGE + 30] ^= 0xff;	/* VID CRC */
	CHECK(bw_check_raw_ubi(buf, len, PEB, PAGE, &rinfo) != 0, "vid crc");
	CHECK(bw_check_raw_ubi(buf, len - 1, PEB, PAGE, &rinfo) != 0, "ubi size align");

	/* Restore sanity. */
	memset(buf, 0xff, 8192);
	CHECK(bw_check_restore_content(8, buf, 8192) != 0, "restore all-ff");
	memset(buf, 0, 8192);
	CHECK(bw_check_restore_content(8, buf, 8192) != 0, "restore all-00");
	memset(buf, 0x5a, 8192);
	CHECK(bw_check_restore_content(8, buf, 8192) == 0, "restore data ok");
	CHECK(bw_check_restore_content(7, buf, 8192) != 0, "kernel2 bad magic");
	le32_w(buf, 0x99999999U); le32_w(buf + 4, 0x44444444U);
	le32_w(buf + 8, 0x55555555U); le32_w(buf + 12, 0xaaaaaaaaU);
	CHECK(bw_check_restore_content(7, buf, 8192) == 0, "kernel2 oem magic");

	/* Real candidate. */
	if (argc > 1) {
		FILE *f = fopen(argv[1], "rb");
		uint8_t *data = NULL;
		long flen = 0;
		CHECK(f != NULL, "candidate open");
		if (f) {
			fseek(f, 0, SEEK_END);
			flen = ftell(f);
			fseek(f, 0, SEEK_SET);
			data = malloc((size_t)flen);
			CHECK(data != NULL && fread(data, 1, (size_t)flen, f) == (size_t)flen,
			      "candidate read");
			fclose(f);
		}
		if (data) {
			CHECK(bw_check_sysupgrade(data, (size_t)flen, &sinfo) == 0,
			      "candidate sysupgrade accepted");
			printf("candidate: kern_off=%u kern_len=%u root_off=%u root_len=%u\n",
			       sinfo.kern_off, sinfo.kern_len,
			       sinfo.root_off, sinfo.root_len);
			/* Counterexample: flip CONTROL board byte. */
			{
				uint8_t *mut = malloc((size_t)flen);
				memcpy(mut, data, (size_t)flen);
				/* CONTROL member content search */
				{
					size_t i;
					int flipped = 0;
					for (i = 0; i + 19 < (size_t)flen; i++) {
						if (memcmp(mut + i, "BOARD=zte_g7615av5", 18) == 0) {
							mut[i + 17] = '6';
							flipped = 1;
							break;
						}
					}
					CHECK(flipped, "candidate CONTROL found");
				}
				CHECK(bw_check_sysupgrade(mut, (size_t)flen, &sinfo) != 0,
				      "candidate wrong-board mutation rejected");
				free(mut);
			}
			free(data);
		}
	}

	printf("test_image_check: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
