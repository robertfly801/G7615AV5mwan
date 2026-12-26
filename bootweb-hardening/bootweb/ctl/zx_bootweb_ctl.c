/* SPDX-License-Identifier: GPL-2.0 */
/*
 * zx_bootweb_ctl — BootWeb control tool (compile-time board:
 * G7615AV5 or G7615V2, see board.h; cross-board refused).
 *
 * Runs under OEM Linux or OpenWrt/ZWRT. Board is compile-time locked:
 * positive identification (model string / vid per board.h) AND the MTD
 * layout signature are both required; anything else refuses.
 * Partitions are found by name+size, never by index, because OEM
 * and ZWRT number them differently.
 *
 * Commands:
 *   status                 show mode / interlock / install state
 *   owrt|bootweb|oem       set next-boot mode (oem: interlock-checked,
 *                          one-boot env selector, see board.h)
 *   install <uImage>       write BootWeb to residence start, set env
 *                          contract, mode=bootweb
 *   update-bootweb <uImage> same write, mode=bootweb
 *   tcp-send <port> <file> [peer_ip]
 *                          send file to one TCP client (only from
 *                          peer_ip if given), print "<len> <crc32hex>"
 *                          (installer backup pull)
 *
 * Boot contract strings come from ../board.h (single source).
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stddef.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <mtd/mtd-user.h>

#include "../board.h"

#define BLOCK_SIZE	0x20000U
#define ENV_OFFSET	0x280000U	/* inside u-boot partition */
#define ENV_SIZE	BLOCK_SIZE
#define ZXBW_MAGIC	0x5742585aU
#define ZXBW_VERSION	1U
#define MODE_OWRT	0U
#define MODE_OEM_ONCE	1U
#define MODE_BOOTWEB	2U
#define FLAG_UBI_REBUILT 0x01U
#define BOARD_MASK	0xf0U
#define BOARD_FLAG_THIS	BOARD_ZXBW_NIBBLE
#define MAX_ENTRIES	128

struct zxbw_state {
	uint32_t magic;
	uint32_t version;
	uint32_t mode;
	uint8_t mac[6];
	uint8_t mac_valid;
	uint8_t reserved0;
	char sn[32];
	uint32_t crc32;
};

struct mtd_part {
	int idx;
	uint32_t size;
	uint32_t erasesize;
	char name[64];
};

static uint32_t crc32_ieee(const void *data, size_t len)
{
	const uint8_t *p = data;
	uint32_t crc = 0xffffffffU;
	size_t i;
	int b;
	for (i = 0; i < len; i++) {
		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) : (crc >> 1);
	}
	return crc ^ 0xffffffffU;
}

static uint32_t be32_r(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | p[3];
}
static uint32_t le32_r(const uint8_t *p)
{
	return p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
	       ((uint32_t)p[3] << 24);
}
static void le32_w(uint8_t *p, uint32_t v)
{
	p[0] = v; p[1] = v >> 8; p[2] = v >> 16; p[3] = v >> 24;
}

static int file_contains(const char *path, const char *needle)
{
	char buf[4096];
	FILE *f = fopen(path, "rb");
	size_t n;
	if (!f)
		return 0;
	n = fread(buf, 1, sizeof(buf) - 1, f);
	fclose(f);
	buf[n] = '\0';
	return strstr(buf, needle) != NULL;
}

static int parse_mtd(struct mtd_part *parts, int max)
{
	FILE *f = fopen("/proc/mtd", "r");
	char line[256];
	int n = 0;
	if (!f)
		return -1;
	while (fgets(line, sizeof(line), f) && n < max) {
		int idx;
		unsigned size, erase;
		char name[64];
		if (sscanf(line, "mtd%d: %x %x \"%63[^\"]\"",
			   &idx, &size, &erase, name) == 4) {
			parts[n].idx = idx;
			parts[n].size = size;
			parts[n].erasesize = erase;
			snprintf(parts[n].name, sizeof(parts[n].name), "%s", name);
			n++;
		}
	}
	fclose(f);
	return n;
}

static const struct mtd_part *find_part(const struct mtd_part *parts, int n,
					const char *name, uint32_t size)
{
	int i;
	for (i = 0; i < n; i++) {
		if (strcmp(parts[i].name, name) == 0 && parts[i].size == size &&
		    parts[i].erasesize == BLOCK_SIZE)
			return &parts[i];
	}
	return NULL;
}

struct board_ctx {
	const struct mtd_part *uboot;
	const struct mtd_part *middle;
	const struct mtd_part *kernel1;
};

/* Positive board identification, fail-closed. */
static int board_identify(struct board_ctx *ctx, struct mtd_part *parts, int max)
{
	int n = parse_mtd(parts, max);
	int identity = file_contains("/proc/device-tree/model", BOARD_MODEL_TOKEN) ||
		       file_contains("/proc/cmdline", BOARD_VID_NEEDLE);
	int foreign = file_contains("/proc/device-tree/model", BOARD_FOREIGN_TOKEN) ||
		      file_contains("/proc/device-tree/model", "G7611V2") ||
		      file_contains("/proc/device-tree/model", "G7715") ||
		      file_contains("/proc/device-tree/model", "F7610") ||
		      file_contains("/proc/cmdline", "vid=81") ||
		      file_contains("/proc/cmdline", "vid=155");

	if (n <= 0 || !identity || foreign) {
		fprintf(stderr,
			"Error: not positively identified as %s (%s); refusing.\n", BOARD_MODEL_TOKEN, BOARD_VID_NEEDLE);
		return -1;
	}
	ctx->uboot = find_part(parts, n, "u-boot", 0x300000U);
	ctx->middle = find_part(parts, n, BOARD_MIDDLE_NAME, 0x600000U);
	if (!ctx->middle)
		ctx->middle = find_part(parts, n, BOARD_MIDDLE_NAME_ALT, 0x600000U);
	ctx->kernel1 = find_part(parts, n, "kernel1", 0x3000000U);
	if (!ctx->uboot || !ctx->middle || !ctx->kernel1 ||
	    !find_part(parts, n, "kernel2", 0x3000000U)) {
		fprintf(stderr,
			"Error: MTD layout does not match %s signature; refusing.\n", BOARD_MODEL_TOKEN);
		return -1;
	}
	return 0;
}

static int mtd_open(const struct mtd_part *p, int flags)
{
	char path[32];
	snprintf(path, sizeof(path), "/dev/mtd%d", p->idx);
	return open(path, flags);
}

static int read_full(int fd, void *buf, size_t len, off_t off)
{
	uint8_t *p = buf;
	if (lseek(fd, off, SEEK_SET) < 0)
		return -1;
	while (len) {
		ssize_t r = read(fd, p, len);
		if (r <= 0)
			return -1;
		p += r;
		len -= (size_t)r;
	}
	return 0;
}

static int write_full(int fd, const void *buf, size_t len, off_t off)
{
	const uint8_t *p = buf;
	if (lseek(fd, off, SEEK_SET) < 0)
		return -1;
	while (len) {
		ssize_t w = write(fd, p, len);
		if (w <= 0)
			return -1;
		p += w;
		len -= (size_t)w;
	}
	return 0;
}

static int block_is_bad(int fd, uint32_t blk)
{
	loff_t off = (loff_t)blk * BLOCK_SIZE;
	int rc = ioctl(fd, MEMGETBADBLOCK, &off);
	return rc != 0;	/* error also treated as bad: fail-closed */
}

static int erase_block(int fd, uint32_t blk)
{
	struct erase_info_user ei;
	ei.start = blk * BLOCK_SIZE;
	ei.length = BLOCK_SIZE;
	return ioctl(fd, MEMERASE, &ei) == 0 ? 0 : -1;
}

/* ZXBW state lives in the last good block of the rear half of middle. */
static int state_block(int fd, const struct mtd_part *middle, uint32_t *blk_out)
{
	uint32_t total = middle->size / BLOCK_SIZE;
	int b;
	for (b = (int)total - 1; b >= (int)(total / 2); b--) {
		if (!block_is_bad(fd, (uint32_t)b)) {
			*blk_out = (uint32_t)b;
			return 0;
		}
	}
	return -1;
}

/* Returns 0 ok, 1 absent (state page fully erased: first install),
 * -1 corrupt/unreadable. Recreating state after corruption must
 * default conservative (UBI_REBUILT set); memset-ing over it would
 * silently clear the OEM interlock and identity. Mirrors the
 * bare-metal zxbw_load_state_ex. */
static int zxbw_load(const struct board_ctx *ctx, struct zxbw_state *st)
{
	int fd = mtd_open(ctx->middle, O_RDONLY);
	uint32_t blk, i;
	uint8_t pg[2048];
	int rc = -1;

	memset(st, 0, sizeof(*st));
	st->magic = ZXBW_MAGIC;
	st->version = ZXBW_VERSION;
	st->mode = MODE_OWRT;
	if (fd < 0)
		return -1;
	if (state_block(fd, ctx->middle, &blk) == 0 &&
	    read_full(fd, pg, sizeof(pg), (off_t)blk * BLOCK_SIZE) == 0) {
		const struct zxbw_state *disk = (const struct zxbw_state *)pg;
		int all_ff = 1;
		for (i = 0; i < sizeof(pg); i++) {
			if (pg[i] != 0xffU) {
				all_ff = 0;
				break;
			}
		}
		if (all_ff) {
			rc = 1;
		} else if (disk->magic == ZXBW_MAGIC && disk->version == ZXBW_VERSION &&
		    crc32_ieee(disk, offsetof(struct zxbw_state, crc32)) == disk->crc32 &&
		    ((disk->reserved0 & BOARD_MASK) == 0 ||
		     (disk->reserved0 & BOARD_MASK) == BOARD_FLAG_THIS)) {
			memcpy(st, disk, sizeof(*st));
			if (st->mode > MODE_BOOTWEB)
				st->mode = MODE_OWRT;
			rc = 0;
		}
	}
	close(fd);
	return rc;
}

static void zxbw_fresh(struct zxbw_state *st, int conservative)
{
	memset(st, 0, sizeof(*st));
	st->magic = ZXBW_MAGIC;
	st->version = ZXBW_VERSION;
	st->mode = MODE_OWRT;
	if (conservative)
		st->reserved0 |= FLAG_UBI_REBUILT;
	snprintf(st->sn, sizeof(st->sn), "%s", BOARD_IDENTITY_FALLBACK);
	/* mac_valid stays 0: bare metal backfills identity from
	 * parameter_tags on next boot. */
}

static int zxbw_save(const struct board_ctx *ctx, const struct zxbw_state *st_in)
{
	int fd = mtd_open(ctx->middle, O_RDWR);
	uint32_t blk;
	struct zxbw_state st = *st_in;
	uint8_t pg[2048];
	int rc = -1;

	if (fd < 0)
		return -1;
	st.magic = ZXBW_MAGIC;
	st.version = ZXBW_VERSION;
	st.reserved0 = (uint8_t)((st.reserved0 & ~BOARD_MASK) | BOARD_FLAG_THIS);
	st.crc32 = crc32_ieee(&st, offsetof(struct zxbw_state, crc32));
	memset(pg, 0xff, sizeof(pg));
	memcpy(pg, &st, sizeof(st));
	if (state_block(fd, ctx->middle, &blk) == 0 &&
	    erase_block(fd, blk) == 0 &&
	    write_full(fd, pg, sizeof(pg), (off_t)blk * BLOCK_SIZE) == 0) {
		uint8_t vpg[2048];
		if (read_full(fd, vpg, sizeof(vpg), (off_t)blk * BLOCK_SIZE) == 0 &&
		    memcmp(vpg, pg, sizeof(pg)) == 0)
			rc = 0;
	}
	close(fd);
	return rc;
}

/* ---- U-Boot env contract (mirrors ubi_flash.c) ---- */

struct kv {
	char key[64];
	char val[1024];
};

static const char *const managed_keys[] = {
	"bootcmd", "bootcmd_orig", "bootcmd_fallback", ".flags", "bootargs",
};

static int is_managed(const char *key)
{
	size_t i;
	for (i = 0; i < sizeof(managed_keys) / sizeof(managed_keys[0]); i++)
		if (strcmp(key, managed_keys[i]) == 0)
			return 1;
	return 0;
}

/*
 * Enforce boot contract. oem_authorized=1 only for interlock-approved
 * OEM one-shot. Returns 0 ok (written or already satisfied), -1 refuse.
 */
static int env_ensure(const struct board_ctx *ctx, int oem_authorized)
{
	int fd = mtd_open(ctx->uboot, O_RDWR);
	static uint8_t env[ENV_SIZE];
	static struct kv kvs[MAX_ENTRIES];
	int n = 0, i, rc = -1;
	uint32_t off;
	const char *orig_val = BOOTWEB_OEM_FALLBACK;
	int orig_from_env = 0;
	char orig_buf[1024];
	const char *fallback_kv = oem_authorized ? BOOTWEB_FALLBACK_OEM_KV
						 : BOOTWEB_FALLBACK_SAFE_KV;
	static uint8_t newenv[ENV_SIZE];
	uint32_t dst;

	if (fd < 0)
		return -1;
	/* Env block: first good block at/after ENV_OFFSET within u-boot. */
	{
		uint32_t blk = ENV_OFFSET / BLOCK_SIZE;
		uint32_t total = ctx->uboot->size / BLOCK_SIZE;
		while (blk < total && block_is_bad(fd, blk))
			blk++;
		if (blk >= total)
			goto out;
		if (read_full(fd, env, ENV_SIZE, (off_t)blk * BLOCK_SIZE) != 0)
			goto out;
		if (le32_r(env) != crc32_ieee(env + 4, ENV_SIZE - 4)) {
			fprintf(stderr, "Error: U-Boot env CRC mismatch; refusing to rewrite.\n");
			goto out;
		}
		off = 4;
		while (off < ENV_SIZE && env[off] != 0 && env[off] != 0xff) {
			uint32_t end = off;
			char *eq;
			if (n >= MAX_ENTRIES) {
				fprintf(stderr, "Error: too many env entries; refusing.\n");
				goto out;
			}
			while (end < ENV_SIZE && env[end] != 0)
				end++;
			if (end >= ENV_SIZE || end - off >= sizeof(kvs[n].key) + sizeof(kvs[n].val)) {
				fprintf(stderr, "Error: malformed env entry; refusing.\n");
				goto out;
			}
			eq = memchr(env + off, '=', end - off);
			if (!eq || eq == (char *)(env + off))
				goto out;
			if ((size_t)(eq - (char *)(env + off)) >= sizeof(kvs[n].key) ||
			    (size_t)((char *)(env + end) - eq - 1) >= sizeof(kvs[n].val))
				goto out;
			memcpy(kvs[n].key, env + off, (size_t)(eq - (char *)(env + off)));
			kvs[n].key[eq - (char *)(env + off)] = '\0';
			memcpy(kvs[n].val, eq + 1, (size_t)((char *)(env + end) - eq - 1));
			kvs[n].val[(char *)(env + end) - eq - 1] = '\0';
			if (is_managed(kvs[n].key)) {
				for (i = 0; i < n; i++) {
					if (strcmp(kvs[i].key, kvs[n].key) == 0) {
						fprintf(stderr,
							"Error: duplicate env key %s; refusing.\n",
							kvs[n].key);
						goto out;
					}
				}
			}
			n++;
			off = end + 1;
		}

		/* Preserve plausible OEM orig; else self-contained fallback. */
		for (i = 0; i < n; i++) {
			if (strcmp(kvs[i].key, "bootcmd_orig") == 0 && kvs[i].val[0]) {
				snprintf(orig_buf, sizeof(orig_buf), "%s", kvs[i].val);
				orig_val = orig_buf;
				orig_from_env = 1;
			}
		}
		if (!orig_from_env) {
			for (i = 0; i < n; i++) {
				if (strcmp(kvs[i].key, "bootcmd") == 0 &&
				    !strstr(kvs[i].val, "0x8e000000") &&
				    strstr(kvs[i].val, "setenv bootargs")) {
					snprintf(orig_buf, sizeof(orig_buf), "%s", kvs[i].val);
					orig_val = orig_buf;
				}
			}
		}
		if (!strstr(orig_val, "setenv bootargs") ||
		    strstr(orig_val, BOARD_OEM_ROOT_FORBIDDEN) ||
		    !strstr(orig_val, BOARD_VID_NEEDLE))
			orig_val = BOOTWEB_OEM_FALLBACK;

		memset(newenv, 0xff, ENV_SIZE);
		dst = 4;
		for (i = 0; i < n; i++) {
			int len;
			/* Managed keys are rewritten in the tail below,
			 * except bootargs: preserve it verbatim like the
			 * bare-metal ensure (bootcmd clears/sets it at
			 * boot; dropping it here would cause a needless
			 * env rewrite when alternating ctl/BootWeb). */
			if (is_managed(kvs[i].key) &&
			    strcmp(kvs[i].key, "bootargs") != 0)
				continue;
			len = snprintf((char *)newenv + dst, ENV_SIZE - dst,
				       "%s=%s", kvs[i].key, kvs[i].val);
			if (len < 0 || dst + (uint32_t)len + 2 > ENV_SIZE)
				goto out;
			dst += (uint32_t)len + 1;
		}
		{
			const char *tail[4];
			char orig_kv[1088];
			snprintf(orig_kv, sizeof(orig_kv), "bootcmd_orig=%s", orig_val);
			tail[0] = BOOTWEB_BOOTCMD_KV;
			tail[1] = orig_kv;
			tail[2] = fallback_kv;
			tail[3] = ".flags=bootcmd:sr";
			for (i = 0; i < 4; i++) {
				size_t len = strlen(tail[i]);
				if (dst + len + 2 > ENV_SIZE)
					goto out;
				memcpy(newenv + dst, tail[i], len + 1);
				dst += (uint32_t)len + 1;
			}
		}
		newenv[dst++] = 0;
		le32_w(newenv, crc32_ieee(newenv + 4, ENV_SIZE - 4));
		if (memcmp(env, newenv, ENV_SIZE) == 0) {
			rc = 0;	/* already satisfied: never rewrite */
			goto out;
		}
		if (erase_block(fd, blk) != 0 ||
		    write_full(fd, newenv, ENV_SIZE, (off_t)blk * BLOCK_SIZE) != 0)
			goto out;
		{
			static uint8_t verify[ENV_SIZE];
			if (read_full(fd, verify, ENV_SIZE,
				      (off_t)blk * BLOCK_SIZE) != 0 ||
			    memcmp(verify, newenv, ENV_SIZE) != 0)
				goto out;
		}
		rc = 0;
	}
out:
	close(fd);
	return rc;
}

static int oem_kernel1_valid(const struct board_ctx *ctx)
{
	int fd = mtd_open(ctx->kernel1, O_RDONLY);
	uint8_t hdr[16];
	int ok = 0;
	if (fd < 0)
		return 0;
	if (read_full(fd, hdr, sizeof(hdr), 0) == 0 &&
	    le32_r(hdr) == 0x99999999U && le32_r(hdr + 4) == 0x44444444U &&
	    le32_r(hdr + 8) == 0x55555555U && le32_r(hdr + 12) == 0xaaaaaaaaU)
		ok = 1;
	close(fd);
	return ok;
}

static int oem_allowed(const struct board_ctx *ctx, const struct zxbw_state *st,
		       int state_ok)
{
	if (!state_ok) {
		fprintf(stderr, "Error: ZXBW state unreadable; OEM interlock unknown, refusing OEM.\n");
		return 0;
	}
	if (st->reserved0 & FLAG_UBI_REBUILT) {
		fprintf(stderr,
			"Error: unified UBI rebuilt; OEM would format the tail. "
			"Restore mtd7..mtd10 in BootWeb first. Refusing OEM.\n");
		return 0;
	}
	if (!oem_kernel1_valid(ctx)) {
		fprintf(stderr, "Error: OEM kernel1 header invalid; refusing OEM.\n");
		return 0;
	}
	return 1;
}

static uint8_t *read_file(const char *path, size_t *len_out)
{
	FILE *f = fopen(path, "rb");
	uint8_t *buf;
	long len;
	if (!f)
		return NULL;
	fseek(f, 0, SEEK_END);
	len = ftell(f);
	fseek(f, 0, SEEK_SET);
	if (len <= 0 || len > 0x40000) {
		fclose(f);
		return NULL;
	}
	buf = malloc((size_t)len);
	if (!buf || fread(buf, 1, (size_t)len, f) != (size_t)len) {
		free(buf);
		fclose(f);
		return NULL;
	}
	fclose(f);
	*len_out = (size_t)len;
	return buf;
}

static int validate_uimage(const uint8_t *img, size_t len)
{
	uint8_t hdr[64];
	uint32_t ih_size;
	int i, name_ok;

	if (len < 4096 || len > 0x40000) {
		fprintf(stderr, "Error: uImage size %zu out of range.\n", len);
		return -1;
	}
	if (be32_r(img) != 0x27051956U) {
		fprintf(stderr, "Error: not a uImage.\n");
		return -1;
	}
	memcpy(hdr, img, 64);
	memset(hdr + 4, 0, 4);
	if (crc32_ieee(hdr, 64) != be32_r(img + 4)) {
		fprintf(stderr, "Error: uImage header CRC mismatch.\n");
		return -1;
	}
	ih_size = be32_r(img + 12);
	if (64U + ih_size != len) {
		fprintf(stderr, "Error: uImage length field mismatch.\n");
		return -1;
	}
	if (be32_r(img + 16) != BOOTWEB_LOAD_ADDR || be32_r(img + 20) != BOOTWEB_LOAD_ADDR) {
		fprintf(stderr, "Error: load/entry not board.h BOOTWEB_LOAD_ADDR.\n");
		return -1;
	}
	if (img[28] != 17 || img[29] != 22 || img[30] != 1 || img[31] != 0) {
		fprintf(stderr, "Error: arch/type not ARM64 standalone.\n");
		return -1;
	}
	name_ok = memcmp(img + 32, BOOTWEB_IH_NAME, BOOTWEB_IH_NAME_LEN) == 0;
	for (i = (int)BOOTWEB_IH_NAME_LEN; i < 32; i++)
		if (img[32 + i] != 0)
			name_ok = 0;
	if (!name_ok) {
		fprintf(stderr, "Error: ih_name is not exactly \"%s\".\n",
			BOOTWEB_IH_NAME);
		return -1;
	}
	if (crc32_ieee(img + 64, ih_size) != be32_r(img + 24)) {
		fprintf(stderr, "Error: uImage data CRC mismatch.\n");
		return -1;
	}
	return 0;
}

static int install_bootweb(const struct board_ctx *ctx, const char *path)
{
	size_t len = 0;
	uint8_t *img = read_file(path, &len);
	int fd, rc = -1;
	uint32_t need_blks, b;

	if (!img) {
		fprintf(stderr, "Error: cannot read %s (or size out of range).\n", path);
		return -1;
	}
	if (validate_uimage(img, len) != 0)
		goto out_free;
	fd = mtd_open(ctx->middle, O_RDWR);
	if (fd < 0)
		goto out_free;
	need_blks = (uint32_t)((len + BLOCK_SIZE - 1) / BLOCK_SIZE);
	/* Fixed-offset linear read by U-Boot: blocks must be contiguous
	 * from middle start; a bad block in range cannot be skipped. */
	for (b = 0; b < need_blks; b++) {
		if (block_is_bad(fd, b)) {
			fprintf(stderr,
				"Error: middle block %u is bad; fixed-offset BootWeb layout impossible, refusing.\n",
				b);
			close(fd);
			goto out_free;
		}
	}
	for (b = 0; b < need_blks; b++) {
		static uint8_t blkbuf[BLOCK_SIZE];
		size_t off = (size_t)b * BLOCK_SIZE;
		size_t take = len - off > BLOCK_SIZE ? BLOCK_SIZE : len - off;
		memset(blkbuf, 0xff, BLOCK_SIZE);
		memcpy(blkbuf, img + off, take);
		if (erase_block(fd, b) != 0 ||
		    write_full(fd, blkbuf, BLOCK_SIZE, (off_t)b * BLOCK_SIZE) != 0) {
			fprintf(stderr, "Error: writing middle block %u failed.\n", b);
			close(fd);
			goto out_free;
		}
		{
			static uint8_t vbuf[BLOCK_SIZE];
			if (read_full(fd, vbuf, BLOCK_SIZE,
				      (off_t)b * BLOCK_SIZE) != 0 ||
			    memcmp(vbuf, blkbuf, BLOCK_SIZE) != 0) {
				fprintf(stderr, "Error: verify middle block %u failed.\n", b);
				close(fd);
				goto out_free;
			}
		}
	}
	close(fd);
	if (env_ensure(ctx, 0) != 0) {
		fprintf(stderr,
			"Error: BootWeb written but env contract failed; do not reboot until fixed.\n");
		goto out_free;
	}
	{
		struct zxbw_state st;
		int lrc = zxbw_load(ctx, &st);
		if (lrc != 0)
			zxbw_fresh(&st, lrc < 0);
		st.mode = MODE_BOOTWEB;
		if (zxbw_save(ctx, &st) != 0) {
			fprintf(stderr, "Error: BootWeb written but mode save failed.\n");
			goto out_free;
		}
	}
	printf("BootWeb installed (%zu bytes) to mtd%d (middle), mode=bootweb\n",
	       len, ctx->middle->idx);
	rc = 0;
out_free:
	free(img);
	return rc;
}

static const char *mode_name(uint32_t mode)
{
	return mode == MODE_OEM_ONCE ? "oem" :
	       mode == MODE_BOOTWEB ? "bootweb" : "owrt";
}

static int tcp_send_file(const char *port_s, const char *path,
			 const char *peer_ip_s)
{
	int port = atoi(port_s);
	int srv, cli, fd;
	struct sockaddr_in addr;
	uint8_t buf[65536];
	uint32_t crc = 0xffffffffU;
	uint64_t total = 0;
	ssize_t r;

	if (port <= 0 || port > 65535)
		return -1;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return -1;
	srv = socket(AF_INET, SOCK_STREAM, 0);
	if (srv < 0)
		return -1;
	{
		int one = 1;
		setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
	}
	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr.s_addr = htonl(INADDR_ANY);
	addr.sin_port = htons((uint16_t)port);
	if (bind(srv, (struct sockaddr *)&addr, sizeof(addr)) != 0 ||
	    listen(srv, 1) != 0)
		return -1;
	{
		/* Backup partitions include identity data: only serve
		 * the expected peer (installer passes its own IP);
		 * other connectors are dropped, not served. */
		struct in_addr want;
		int have_want = peer_ip_s != NULL &&
				inet_pton(AF_INET, peer_ip_s, &want) == 1;
		int attempts;
		cli = -1;
		if (peer_ip_s != NULL && !have_want)
			return -1;
		for (attempts = 0; attempts < 16 && cli < 0; attempts++) {
			struct sockaddr_in peer;
			socklen_t plen = sizeof(peer);
			int cand = accept(srv, (struct sockaddr *)&peer, &plen);
			if (cand < 0)
				return -1;
			if (have_want && peer.sin_addr.s_addr != want.s_addr) {
				close(cand);
				continue;
			}
			cli = cand;
		}
		if (cli < 0)
			return -1;
	}
	while ((r = read(fd, buf, sizeof(buf))) > 0) {
		ssize_t sent = 0;
		size_t i;
		int b;
		for (i = 0; i < (size_t)r; i++) {
			crc ^= buf[i];
			for (b = 0; b < 8; b++)
				crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) : (crc >> 1);
		}
		while (sent < r) {
			ssize_t w = send(cli, buf + sent, (size_t)(r - sent), 0);
			if (w <= 0)
				return -1;
			sent += w;
		}
		total += (uint64_t)r;
	}
	close(cli);
	close(srv);
	close(fd);
	if (r < 0)
		return -1;
	printf("%llu %08x\n", (unsigned long long)total, crc ^ 0xffffffffU);
	fflush(stdout);
	return 0;
}

int main(int argc, char **argv)
{
	struct mtd_part parts[32];
	struct board_ctx ctx;
	struct zxbw_state st;
	int state_rc, state_ok;
	const char *cmd = argc > 1 ? argv[1] : "status";

	if (strcmp(cmd, "tcp-send") == 0) {
		if (argc != 4 && argc != 5) {
			fprintf(stderr, "Usage: %s tcp-send <port> <file> [peer_ip]\n", argv[0]);
			return 2;
		}
		return tcp_send_file(argv[2], argv[3],
				     argc == 5 ? argv[4] : NULL) == 0 ? 0 : 1;
	}

	if (board_identify(&ctx, parts, 32) != 0)
		return 1;
	state_rc = zxbw_load(&ctx, &st);
	state_ok = (state_rc == 0);

	if (strcmp(cmd, "status") == 0) {
		/* Verify an actual BootWeb uImage sits at middle start
		 * instead of asserting installation unconditionally. */
		int installed = 0;
		int fd = mtd_open(ctx.middle, O_RDONLY);
		if (fd >= 0) {
			uint8_t hdr[64];
			if (read_full(fd, hdr, sizeof(hdr), 0) == 0 &&
			    be32_r(hdr) == 0x27051956U &&
			    memcmp(hdr + 32, BOOTWEB_IH_NAME,
				   BOOTWEB_IH_NAME_LEN) == 0)
				installed = 1;
			close(fd);
		}
		printf("board: %s (%s)\n", BOARD_MODEL_TOKEN, BOARD_VID_NEEDLE);
		if (installed)
			printf("bootweb: installed (mtd%d)\n", ctx.middle->idx);
		else
			printf("bootweb: not installed or invalid image (mtd%d)\n",
			       ctx.middle->idx);
		printf("boot_mode: %s%s\n", mode_name(st.mode),
		       state_ok ? "" :
		       state_rc > 0 ? " (state absent, first install)" :
				      " (state corrupt/unreadable, defaults shown)");
		printf("ubi_rebuilt: %s\n",
		       !state_ok ? "unknown" :
		       (st.reserved0 & FLAG_UBI_REBUILT) ? "yes" : "no");
		printf("oem_allowed: %s\n",
		       oem_allowed(&ctx, &st, state_ok) ? "yes" : "no");
		return 0;
	}

	if (strcmp(cmd, "install") == 0 || strcmp(cmd, "update-bootweb") == 0) {
		if (argc != 3) {
			fprintf(stderr, "Usage: %s %s <bootweb.uImage>\n", argv[0], cmd);
			return 2;
		}
		return install_bootweb(&ctx, argv[2]) == 0 ? 0 : 1;
	}

	if (strcmp(cmd, "owrt") == 0 || strcmp(cmd, "bootweb") == 0 ||
	    strcmp(cmd, "oem") == 0) {
		uint32_t new_mode = strcmp(cmd, "oem") == 0 ? MODE_OEM_ONCE :
				    strcmp(cmd, "bootweb") == 0 ? MODE_BOOTWEB :
				    MODE_OWRT;
		if (new_mode == MODE_OEM_ONCE && !oem_allowed(&ctx, &st, state_ok))
			return 1;
		if (env_ensure(&ctx, new_mode == MODE_OEM_ONCE) != 0) {
			fprintf(stderr, "Error: env contract update failed; mode unchanged.\n");
			return 1;
		}
		if (!state_ok)
			/* Corrupt state: conservative fresh state keeps
			 * the OEM interlock; absent may start clear.
			 * (oem mode already refused above when !state_ok.) */
			zxbw_fresh(&st, state_rc < 0);
		st.mode = new_mode;
		if (zxbw_save(&ctx, &st) != 0) {
			if (new_mode == MODE_OEM_ONCE &&
			    env_ensure(&ctx, 0) != 0)
				fprintf(stderr,
					"Error: mode save failed AND selector rollback failed; do not reboot until env is repaired.\n");
			else
				fprintf(stderr, "Error: mode save failed.\n");
			return 1;
		}
		printf("boot_mode: %s\n", mode_name(new_mode));
		return 0;
	}

	fprintf(stderr,
		"Usage: %s [status|owrt|bootweb|oem|install <uImage>|update-bootweb <uImage>|tcp-send <port> <file> [peer_ip]]\n",
		argv[0]);
	return 2;
}
