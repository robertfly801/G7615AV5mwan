// SPDX-License-Identifier: MIT
/*
 * zte-boot — ZWRT userland control utility for ZTE-BootWeb
 * (G7615AV5 / G7615V2; board positively identified at runtime,
 * cross-board BootWeb images refused by exact ih_name)
 *
 * Compatible with ZTE-BootWeb's ZXBW v1 state block and ARM64 Standalone
 * BootWeb uImage stored in the "middle" (or "middleware") MTD partition:
 *   - First half  [0, size/2)     : bootweb-g7615av5.uImage (first good block)
 *   - Second half [size/2, size)  : 56-byte ZXBW state page (last good block)
 *
 * Bad-block policy (audit M4): this tool SKIPS bad blocks when placing
 * BootWeb (first good block) and the ZXBW state (last good block),
 * because both placements are defined relative to good blocks.
 * mtd_flash deliberately does the opposite (abort before erase; the
 * caller retries at a shifted offset) because it writes contiguous
 * images. Do not "unify" the two without changing both callers.
 *
 * Audit M1 (not closed here): the whole 6 MiB middle partition is
 * userland-writable in the BootWeb layout. Splitting it in the DTS
 * (RW bootweb/state sub-ranges, RO rest) is deferred: BootWeb's
 * runtime FDT patcher matches partition nodes by name/offset and
 * its exact transform is unverified, so renaming/splitting middle
 * risks breaking the unified-layout boot. See NOTES / owner decision.
 *
 * Usage:
 *   zte-boot [status]
 *   zte-boot [mode] <owrt|bootweb|oem>
 *   zte-boot update-bootweb <bootweb-g7615av5.uImage> --i-understand-unsigned
 *     (CRC32 only, no signature yet -- audit S-10; the flag is a deliberate
 *      acknowledgement, not a substitute for signing. See
 *      docs/SECURITY-DEFAULTS.md.)
 */

#include <errno.h>
#include <fcntl.h>
#include <mtd/mtd-user.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>

#define ZXBW_MAGIC      0x5742585aU /* "ZXBW" LE */
#define ZXBW_VERSION    1U
#define ZXBW_DATA_LEN   52U
#define ZXBW_TOTAL_LEN  56U
#define NAND_PAGE_SIZE  2048U

#define UIMG_MAGIC      0x27051956U
#define UIMG_HDR_SIZE   64U
#define UIMG_LOAD_ADDR  0x8f000000U
#define UIMG_ARCH_ARM64 22U
#define UIMG_TYPE_STND  1U
#define UIMG_MIN_SIZE   4096U
#define UIMG_MAX_SIZE   262144U
/* Board profile selected by positive identification below. The
 * residence partition is "middle" on G7615AV5 and "dbus" (telecom
 * OEM name) / "preplugin" (unicom OEM + shipped DTS name) on
 * G7615V2, all at the same offset/size. Unknown board fails closed:
 * never default to AV5. */
struct board_profile {
	const char *id;          /* sysinfo board_name */
	const char *ih_name;     /* exact BootWeb uImage ih_name */
	const char *residence[3];
};
static const struct board_profile BOARDS[] = {
	{ "zte,g7615av5", "G7615AV5 BootWeb", { "middle", "middleware", NULL } },
	{ "zte,g7615v2",  "G7615V2 BootWeb",  { "dbus", "preplugin", NULL } },
};
static const struct board_profile *g_board;

static int identify_board(void)
{
	/* /tmp/sysinfo/board_name is written by board.d from the DT
	 * compatible; fall back to the DT compatible strings. */
	char buf[256] = {0};
	FILE *f = fopen("/tmp/sysinfo/board_name", "r");
	if (f) {
		if (!fgets(buf, sizeof(buf), f))
			buf[0] = 0;
		fclose(f);
	}
	for (size_t i = 0; i < sizeof(BOARDS) / sizeof(BOARDS[0]); i++) {
		if (strstr(buf, BOARDS[i].id)) {
			g_board = &BOARDS[i];
			return 0;
		}
	}
	f = fopen("/proc/device-tree/compatible", "rb");
	if (f) {
		size_t n = fread(buf, 1, sizeof(buf) - 1, f);
		fclose(f);
		buf[n] = 0;
		/* compatible strings are NUL-separated; scan each. */
		for (size_t off = 0; off < n; ) {
			const char *str = buf + off;
			size_t len = strlen(str);
			if (strcmp(str, "zte,g7615av5") == 0 ||
			    strcmp(str, "zte,zxhn-g7615av5") == 0)
				g_board = &BOARDS[0];
			else if (strcmp(str, "zte,g7615v2") == 0 ||
			         strcmp(str, "zte,zxhn-g7615v2") == 0)
				g_board = &BOARDS[1];
			if (g_board)
				return 0;
			off += len + 1;
		}
	}
	fprintf(stderr, "Error: board not positively identified as "
		"G7615AV5/G7615V2; refusing (fail-closed).\n");
	return -1;
}

/* Audit M5: bind to the exact expected geometry, not just the name.
 * Keep in sync with firmware lib/functions/zte_layout.sh. */
#define MIDDLE_OFFSET   0x01100000U
#define MIDDLE_SIZE     0x00600000U
#define MIDDLE_ERASE    0x00020000U

/* Path overrides exist only so the logic can be exercised against
 * fixtures in local tests; production builds use the defaults. */
#ifndef ZTE_BOOT_PROC_MTD
#define ZTE_BOOT_PROC_MTD "/proc/mtd"
#endif
#ifndef ZTE_BOOT_SYSFS_MTD
#define ZTE_BOOT_SYSFS_MTD "/sys/class/mtd"
#endif
#ifndef ZTE_BOOT_DEV_DIR
#define ZTE_BOOT_DEV_DIR "/dev"
#endif

enum zxbw_read {
	ZXBW_OK      = 0,   /* magic+version+CRC valid */
	ZXBW_ABSENT  = 1,   /* state block erased (all 0xff): never written */
	ZXBW_CORRUPT = 2,   /* something is there but it is not valid ZXBW */
	ZXBW_IOERR   = -1,  /* read/bad-block query failed */
};
enum bootweb_check {
	BW_INSTALLED = 1,
	BW_ABSENT    = 0,   /* no BootWeb uImage in the first good block */
	BW_CORRUPT   = -1,  /* BootWeb-looking header, CRC/field mismatch, or IO error */
};

enum {
	MODE_OWRT    = 0,
	MODE_OEM     = 1,
	MODE_BOOTWEB = 2,
};

static uint32_t crc32_ieee(const void *buf, size_t len)
{
	const uint8_t *p = (const uint8_t *)buf;
	uint32_t crc = 0xffffffffU;
	for (size_t i = 0; i < len; i++) {
		crc ^= p[i];
		for (int b = 0; b < 8; b++)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) : (crc >> 1);
	}
	return ~crc;
}

static uint32_t rd_le32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	       ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void wr_le32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v & 0xffU);
	p[1] = (uint8_t)((v >> 8) & 0xffU);
	p[2] = (uint8_t)((v >> 16) & 0xffU);
	p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static uint32_t rd_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static int pread_full(int fd, void *buf, size_t len, off_t off)
{
	uint8_t *p = (uint8_t *)buf;
	if (lseek(fd, off, SEEK_SET) < 0)
		return -1;
	size_t got = 0;
	while (got < len) {
		ssize_t n = read(fd, p + got, len - got);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		got += (size_t)n;
	}
	return 0;
}

static int pwrite_full(int fd, const void *buf, size_t len, off_t off)
{
	const uint8_t *p = (const uint8_t *)buf;
	if (lseek(fd, off, SEEK_SET) < 0)
		return -1;
	size_t done = 0;
	while (done < len) {
		ssize_t n = write(fd, p + done, len - done);
		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (n == 0)
			return -1;
		done += (size_t)n;
	}
	return 0;
}


static void dev_path(char *buf, size_t len, int mtd_idx)
{
	snprintf(buf, len, "%s/mtd%d", ZTE_BOOT_DEV_DIR, mtd_idx);
}

/* The opened device must really be the MTD partition /proc/mtd said
 * it is (guards against a same-named regular file / wrong node). */
static int check_mtd_geometry(int fd, uint32_t size, uint32_t erasesize)
{
#ifdef ZTE_BOOT_TEST_FAKE_MTD
	(void)fd; (void)size; (void)erasesize;
	return 0;
#else
	struct mtd_info_user mi;
	if (ioctl(fd, MEMGETINFO, &mi) != 0)
		return -1;
	if (mi.size != size || mi.erasesize != erasesize)
		return -1;
	return 0;
#endif
}


static int erase_block(int fd, uint32_t off, uint32_t len)
{
#ifdef ZTE_BOOT_TEST_FAKE_MTD
	(void)fd; (void)off; (void)len;
	return 0;
#else
	struct erase_info_user ei;
	ei.start = off;
	ei.length = len;
	return ioctl(fd, MEMERASE, &ei);
#endif
}

static int find_middle_mtd(int *idx_out, uint32_t *size_out, uint32_t *erase_out)
{
	FILE *fp = fopen(ZTE_BOOT_PROC_MTD, "r");
	if (!fp) {
		perror("fopen " ZTE_BOOT_PROC_MTD);
		return -1;
	}
	char line[256];
	int matches = 0;
	while (fgets(line, sizeof(line), fp)) {
		int idx = -1;
		unsigned long sz = 0, er = 0;
		char name[64] = {0};
		if (sscanf(line, "mtd%d: %lx %lx \"%63[^\"]\"", &idx, &sz, &er, name) == 4) {
			int residence = 0;
			for (int r = 0; g_board->residence[r]; r++)
				if (strcmp(name, g_board->residence[r]) == 0)
					residence = 1;
			if (residence) {
				matches++;
				*idx_out = idx;
				*size_out = (uint32_t)sz;
				*erase_out = (uint32_t)er;
			}
		}
	}
	fclose(fp);
	if (matches == 0) {
		fprintf(stderr, "Error: no BootWeb residence MTD partition for %s in " ZTE_BOOT_PROC_MTD "\n", g_board->id);
		return -1;
	}
	if (matches > 1) {
		fprintf(stderr, "Error: %d residence MTD partitions; refusing to guess\n", matches);
		return -1;
	}
	if (*size_out != MIDDLE_SIZE || *erase_out != MIDDLE_ERASE) {
		fprintf(stderr,
			"Error: residence geometry size=0x%x erasesize=0x%x, expected "
			"size=0x%x erasesize=0x%x; refusing\n",
			*size_out, *erase_out, MIDDLE_SIZE, MIDDLE_ERASE);
		return -1;
	}
	/* /proc/mtd carries no offset; sysfs does. Fail closed if the
	 * offset cannot be confirmed to be the expected middle slot. */
	char off_path[128];
	snprintf(off_path, sizeof(off_path), "%s/mtd%d/offset",
		 ZTE_BOOT_SYSFS_MTD, *idx_out);
	FILE *of = fopen(off_path, "r");
	unsigned long long off = 0;
	int off_ok = of && fscanf(of, "%llu", &off) == 1;
	if (of)
		fclose(of);
	if (!off_ok || off != MIDDLE_OFFSET) {
		fprintf(stderr,
			"Error: residence offset %s (expected 0x%x); refusing\n",
			off_ok ? "mismatch" : "unreadable", MIDDLE_OFFSET);
		return -1;
	}
	return 0;
}

/* Returns 1 bad, 0 good, -1 query failed. A failed query must never
 * be silently treated as "good" (audit M5). */
static int is_bad_block(int fd, uint32_t off)
{
#ifdef ZTE_BOOT_TEST_FAKE_MTD
	(void)fd; (void)off;
	return 0;
#else
	__kernel_loff_t pos = (__kernel_loff_t)off;
	int rc = ioctl(fd, MEMGETBADBLOCK, &pos);
	if (rc > 0)
		return 1;
	if (rc == 0)
		return 0;
	return -1;
#endif
}

/* Full validation (audit M5): header CRC, data CRC, size/address/
 * arch/type/name -- the same set cmd_update_bootweb enforces on
 * write. A header that merely looks like BootWeb but fails CRC is
 * BW_CORRUPT, never "installed". The image may span erase blocks
 * with bad blocks skipped, mirroring the write placement. */
static int check_bootweb_installed(int fd, uint32_t size, uint32_t erasesize)
{
	uint32_t half = size / 2;
	uint8_t hdr[UIMG_HDR_SIZE];
	uint32_t first_off = 0;
	int found = 0;
	for (uint32_t off = 0; off + erasesize <= half; off += erasesize) {
		int bad = is_bad_block(fd, off);
		if (bad < 0)
			return BW_CORRUPT;
		if (bad)
			continue;
		if (pread_full(fd, hdr, sizeof(hdr), (off_t)off) != 0)
			return BW_CORRUPT;
		first_off = off;
		found = 1;
		break;
	}
	if (!found)
		return BW_CORRUPT;
	if (rd_be32(hdr) != UIMG_MAGIC)
		return BW_ABSENT;
	/* Magic present: from here on any mismatch is corruption, not
	 * absence -- something BootWeb-shaped was written and damaged. */
	uint8_t hdr_copy[UIMG_HDR_SIZE];
	memcpy(hdr_copy, hdr, sizeof(hdr_copy));
	uint32_t hcrc = rd_be32(hdr_copy + 4);
	memset(hdr_copy + 4, 0, 4);
	uint32_t data_sz = rd_be32(hdr + 12);
	if (crc32_ieee(hdr_copy, UIMG_HDR_SIZE) != hcrc ||
	    data_sz < UIMG_MIN_SIZE - UIMG_HDR_SIZE ||
	    data_sz > UIMG_MAX_SIZE - UIMG_HDR_SIZE ||
	    rd_be32(hdr + 16) != UIMG_LOAD_ADDR ||
	    rd_be32(hdr + 20) != UIMG_LOAD_ADDR ||
	    hdr[29] != UIMG_ARCH_ARM64 || hdr[30] != UIMG_TYPE_STND ||
	    memcmp(hdr + 32, g_board->ih_name, strlen(g_board->ih_name)) != 0 ||
	    hdr[32 + strlen(g_board->ih_name)] != 0)
		return BW_CORRUPT;

	size_t total = (size_t)data_sz + UIMG_HDR_SIZE;
	uint8_t *buf = (uint8_t *)malloc(total);
	if (!buf)
		return BW_CORRUPT;
	size_t got = 0;
	int rc = BW_CORRUPT;
	for (uint32_t off = first_off; off + erasesize <= half && got < total;
	     off += erasesize) {
		int bad = is_bad_block(fd, off);
		if (bad < 0)
			goto out;
		if (bad)
			continue;
		size_t chunk = total - got;
		if (chunk > erasesize)
			chunk = erasesize;
		if (pread_full(fd, buf + got, chunk, (off_t)off) != 0)
			goto out;
		got += chunk;
	}
	if (got == total &&
	    crc32_ieee(buf + UIMG_HDR_SIZE, data_sz) == rd_be32(hdr + 24))
		rc = BW_INSTALLED;
out:
	free(buf);
	return rc;
}

/* Only the last good block of the second half is authoritative
 * (mirrors write_zxbw_state). Distinguishes absent / corrupt / IO
 * error so callers never mask damage as "owrt (default)" (M5). */
static int read_zxbw_state(int fd, uint32_t size, uint32_t erasesize, uint8_t state_out[ZXBW_TOTAL_LEN])
{
	uint32_t half = size / 2;
	uint8_t page[NAND_PAGE_SIZE];
	for (uint32_t off = size; off >= half + erasesize; ) {
		off -= erasesize;
		int bad = is_bad_block(fd, off);
		if (bad < 0)
			return ZXBW_IOERR;
		if (bad)
			continue;
		if (pread_full(fd, page, sizeof(page), (off_t)off) != 0)
			return ZXBW_IOERR;
		int erased = 1;
		for (size_t i = 0; i < sizeof(page); i++) {
			if (page[i] != 0xff) {
				erased = 0;
				break;
			}
		}
		if (erased)
			return ZXBW_ABSENT;
		if (rd_le32(page) != ZXBW_MAGIC ||
		    rd_le32(page + 4) != ZXBW_VERSION)
			return ZXBW_CORRUPT;
		if (crc32_ieee(page, ZXBW_DATA_LEN) !=
		    rd_le32(page + ZXBW_DATA_LEN))
			return ZXBW_CORRUPT;
		memcpy(state_out, page, ZXBW_TOTAL_LEN);
		return ZXBW_OK;
	}
	return ZXBW_IOERR; /* no good block in the state half */
}


/*
 * Audit C2 interlock: booting the stock (OEM) system while a UBI
 * overlay layout is installed lets stock firmware format the UBI
 * tail (plugin_data overlap), destroying the overlay with one
 * command. OEM mode is therefore refused while any "ubi" MTD
 * partition exists; the stock partition table must be restored
 * first. Unknown/absent information fails closed. There is no
 * --force escape hatch. Keep geometry constants in sync with
 * firmware lib/functions/zte_layout.sh (check_layout_sync.py).
 */
static int oem_boot_safe(void)
{
	FILE *f = fopen(ZTE_BOOT_PROC_MTD, "r");
	if (!f)
		return 0;
	char line[256];
	int has_ubi = 0, has_kernel1 = 0;
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, "\"ubi\""))
			has_ubi = 1;
		if (strstr(line, "\"kernel1\""))
			has_kernel1 = 1;
	}
	fclose(f);
	if (has_ubi) {
		fprintf(stderr,
			"Error: refusing OEM boot: a UBI layout is installed and stock\n"
			"firmware would format the overlapping UBI tail, destroying the\n"
			"overlay. Restore the stock partition table first.\n");
		return 0;
	}
	if (!has_kernel1) {
		fprintf(stderr, "Error: refusing OEM boot: no kernel1 partition found.\n");
		return 0;
	}
	return 1;
}

static int write_zxbw_state(int mtd_idx, uint32_t size, uint32_t erasesize, const uint8_t state[ZXBW_TOTAL_LEN])
{
	/* Single ZXBW write path: interlock here covers every caller,
	 * including the zx_bootweb_ctl symlink name. */
	if (rd_le32(state + 8) == MODE_OEM && !oem_boot_safe())
		return -1;
	char dev[64];
	dev_path(dev, sizeof(dev), mtd_idx);
	int fd = open(dev, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "Error: cannot open %s read-write: %s\n", dev, strerror(errno));
		return -1;
	}
	if (check_mtd_geometry(fd, size, erasesize) != 0) {
		fprintf(stderr, "Error: %s geometry mismatch; refusing to write ZXBW\n", dev);
		close(fd);
		return -1;
	}

	uint8_t page[NAND_PAGE_SIZE];
	uint8_t verify[NAND_PAGE_SIZE];
	memset(page, 0xff, sizeof(page));
	memcpy(page, state, ZXBW_DATA_LEN);
	wr_le32(page, ZXBW_MAGIC);
	wr_le32(page + 4, ZXBW_VERSION);
	wr_le32(page + ZXBW_DATA_LEN, crc32_ieee(page, ZXBW_DATA_LEN));

	uint32_t half = size / 2;
	int ok = -1;
	for (uint32_t off = size; off >= half + erasesize; ) {
		off -= erasesize;
		int bad = is_bad_block(fd, off);
		if (bad < 0) {
			fprintf(stderr, "Error: bad-block query failed on %s @ 0x%x\n", dev, off);
			break;
		}
		if (bad)
			continue;
		if (erase_block(fd, off, erasesize) != 0) {
			fprintf(stderr, "Error: MEMERASE failed on %s @ 0x%x: %s\n", dev, off, strerror(errno));
			break;
		}
		if (pwrite_full(fd, page, sizeof(page), (off_t)off) != 0 ||
		    pread_full(fd, verify, sizeof(verify), (off_t)off) != 0 ||
		    memcmp(page, verify, sizeof(page)) != 0) {
			fprintf(stderr, "Error: failed writing/verifying ZXBW state on %s @ 0x%x\n", dev, off);
			break;
		}
		ok = 0;
		break;
	}
	close(fd);
	return ok;
}

static int cmd_status(int mtd_idx, uint32_t size, uint32_t erasesize)
{
	char dev[64];
	dev_path(dev, sizeof(dev), mtd_idx);
	int fd = open(dev, O_RDONLY);
	if (fd < 0) {
		perror(dev);
		return 1;
	}
	if (check_mtd_geometry(fd, size, erasesize) != 0) {
		fprintf(stderr, "Error: %s geometry mismatch\n", dev);
		close(fd);
		return 1;
	}
	int installed = check_bootweb_installed(fd, size, erasesize);
	uint8_t st[ZXBW_TOTAL_LEN];
	int zrc = read_zxbw_state(fd, size, erasesize, st);
	close(fd);

	int rc = 0;
	const char *mode_str;
	char mode_buf[64];
	if (zrc == ZXBW_OK) {
		uint32_t m = rd_le32(st + 8);
		if (m == MODE_OWRT)
			mode_str = "owrt";
		else if (m == MODE_OEM)
			mode_str = "oem";
		else if (m == MODE_BOOTWEB)
			mode_str = "bootweb";
		else {
			snprintf(mode_buf, sizeof(mode_buf),
				 "unknown (raw=0x%08x)", m);
			mode_str = mode_buf;
			rc = 1;
		}
	} else if (zrc == ZXBW_ABSENT) {
		mode_str = "owrt (default, no ZXBW state)";
	} else if (zrc == ZXBW_CORRUPT) {
		mode_str = "unknown (ZXBW state corrupt)";
		rc = 1;
	} else {
		mode_str = "unknown (ZXBW read error)";
		rc = 1;
	}
	printf("boot_mode: %s\n", mode_str);
	printf("zxbw_state: %s\n",
	       zrc == ZXBW_OK ? "ok" :
	       zrc == ZXBW_ABSENT ? "absent" :
	       zrc == ZXBW_CORRUPT ? "corrupt" : "io_error");
	printf("bootweb: %s (mtd%d)\n",
	       installed == BW_INSTALLED ? "installed" :
	       installed == BW_ABSENT ? "not_installed" : "corrupt",
	       mtd_idx);
	if (installed == BW_CORRUPT)
		rc = 1;
	return rc;
}

static int cmd_mode(int mtd_idx, uint32_t size, uint32_t erasesize, const char *target)
{
	uint32_t mode_val;
	if (strcmp(target, "owrt") == 0)
		mode_val = MODE_OWRT;
	else if (strcmp(target, "oem") == 0)
		mode_val = MODE_OEM;
	else if (strcmp(target, "bootweb") == 0)
		mode_val = MODE_BOOTWEB;
	else {
		fprintf(stderr, "Invalid mode '%s' (expect owrt|bootweb|oem)\n", target);
		return 1;
	}

	char dev[64];
	dev_path(dev, sizeof(dev), mtd_idx);
	int fd = open(dev, O_RDONLY);
	if (fd < 0) {
		perror(dev);
		return 1;
	}
	if (check_mtd_geometry(fd, size, erasesize) != 0) {
		close(fd);
		fprintf(stderr, "Error: %s geometry mismatch\n", dev);
		return 1;
	}
	int installed = check_bootweb_installed(fd, size, erasesize);
	if (installed != BW_INSTALLED) {
		close(fd);
		fprintf(stderr, "Error: BootWeb is %s in %s; refusing mode change.\n",
			installed == BW_CORRUPT ? "corrupt" : "not installed", dev);
		return 1;
	}
	uint8_t st[ZXBW_TOTAL_LEN];
	memset(st, 0, sizeof(st));
	int zrc = read_zxbw_state(fd, size, erasesize, st);
	close(fd);
	if (zrc == ZXBW_ABSENT) {
		/* Never-written state: initializing from zero is the
		 * defined first-write path, but say so out loud. */
		fprintf(stderr,
			"Warning: no ZXBW state present; initializing a fresh state block.\n");
		memset(st, 0, sizeof(st));
	} else if (zrc != ZXBW_OK) {
		/* Never zero-and-overwrite a corrupt/unreadable state:
		 * unknown fields (trial counters etc.) would be lost
		 * and the damage masked (audit M5). */
		fprintf(stderr,
			"Error: ZXBW state is %s; refusing to overwrite it. "
			"Inspect with 'zte-boot status' first.\n",
			zrc == ZXBW_CORRUPT ? "corrupt" : "unreadable");
		return 1;
	}

	wr_le32(st + 8, mode_val);
	if (write_zxbw_state(mtd_idx, size, erasesize, st) != 0)
		return 1;
	printf("Next boot target set to '%s'.\n", target);
	return 0;
}

static int cmd_update_bootweb(int mtd_idx, uint32_t size, uint32_t erasesize, const char *img_path)
{
	struct stat sb;
	if (stat(img_path, &sb) != 0 || sb.st_size < (off_t)UIMG_MIN_SIZE || sb.st_size > (off_t)UIMG_MAX_SIZE) {
		fprintf(stderr, "Error: invalid BootWeb image size '%s'\n", img_path);
		return 1;
	}
	size_t fsz = (size_t)sb.st_size;
	size_t pad_sz = ((fsz + NAND_PAGE_SIZE - 1) / NAND_PAGE_SIZE) * NAND_PAGE_SIZE;
	uint8_t *buf = (uint8_t *)malloc(pad_sz);
	if (!buf)
		return 1;
	memset(buf, 0xff, pad_sz);

	int ifd = open(img_path, O_RDONLY);
	if (ifd < 0 || pread_full(ifd, buf, fsz, 0) != 0) {
		if (ifd >= 0)
			close(ifd);
		free(buf);
		fprintf(stderr, "Error: failed reading '%s'\n", img_path);
		return 1;
	}
	close(ifd);

	uint8_t hdr_copy[UIMG_HDR_SIZE];
	memcpy(hdr_copy, buf, UIMG_HDR_SIZE);
	uint32_t hcrc = rd_be32(hdr_copy + 4);
	memset(hdr_copy + 4, 0, 4);
	uint32_t data_sz = rd_be32(buf + 12);
	uint32_t load_addr = rd_be32(buf + 16);
	uint32_t ep_addr = rd_be32(buf + 20);
	uint32_t dcrc = rd_be32(buf + 24);
	uint8_t arch = buf[29];
	uint8_t itype = buf[30];

	if (rd_be32(buf) != UIMG_MAGIC ||
	    crc32_ieee(hdr_copy, UIMG_HDR_SIZE) != hcrc ||
	    (size_t)data_sz + UIMG_HDR_SIZE != fsz ||
	    crc32_ieee(buf + UIMG_HDR_SIZE, data_sz) != dcrc ||
	    load_addr != UIMG_LOAD_ADDR || ep_addr != UIMG_LOAD_ADDR ||
	    arch != UIMG_ARCH_ARM64 || itype != UIMG_TYPE_STND ||
	    memcmp(buf + 32, g_board->ih_name, strlen(g_board->ih_name)) != 0 ||
	    buf[32 + strlen(g_board->ih_name)] != 0) {
		free(buf);
		fprintf(stderr, "Error: '%s' is not a valid '%s' uImage\n", img_path, g_board->ih_name);
		return 1;
	}

	char dev[64];
	dev_path(dev, sizeof(dev), mtd_idx);
	int fd = open(dev, O_RDWR);
	if (fd < 0) {
		free(buf);
		fprintf(stderr, "Error: cannot open %s read-write: %s\n", dev, strerror(errno));
		return 1;
	}
	if (check_mtd_geometry(fd, size, erasesize) != 0) {
		fprintf(stderr, "Error: %s geometry mismatch; refusing update\n", dev);
		close(fd);
		free(buf);
		return 1;
	}

	uint32_t half = size / 2;
	size_t written = 0;
	uint8_t *vbuf = (uint8_t *)malloc(erasesize);
	if (!vbuf) {
		close(fd);
		free(buf);
		return 1;
	}

	for (uint32_t off = 0; off + erasesize <= half && written < pad_sz; off += erasesize) {
		int bad = is_bad_block(fd, off);
		if (bad < 0) {
			fprintf(stderr, "Error: bad-block query failed on %s @ 0x%x\n", dev, off);
			free(vbuf);
			close(fd);
			free(buf);
			return 1;
		}
		if (bad)
			continue;
		if (erase_block(fd, off, erasesize) != 0) {
			fprintf(stderr, "Error: MEMERASE failed on %s @ 0x%x\n", dev, off);
			free(vbuf);
			close(fd);
			free(buf);
			return 1;
		}
		size_t chunk = pad_sz - written;
		if (chunk > erasesize)
			chunk = erasesize;
		if (pwrite_full(fd, buf + written, chunk, (off_t)off) != 0 ||
		    pread_full(fd, vbuf, chunk, (off_t)off) != 0 ||
		    memcmp(buf + written, vbuf, chunk) != 0) {
			fprintf(stderr, "Error: write/verify failed on %s @ 0x%x\n", dev, off);
			free(vbuf);
			close(fd);
			free(buf);
			return 1;
		}
		written += chunk;
	}

	free(vbuf);
	close(fd);
	free(buf);

	if (written < pad_sz) {
		fprintf(stderr, "Error: insufficient good blocks in %s\n", dev);
		return 1;
	}
	printf("[OK] Wrote %s (%zu bytes) to %s and verified.\n", img_path, fsz, dev);
	return 0;
}

static void usage(const char *prog)
{
	fprintf(stderr, "Usage: %s {status|[mode] <owrt|bootweb|oem>|update-bootweb <bootweb.uImage> --i-understand-unsigned}\n", prog);
}

int main(int argc, char **argv)
{
	int mtd_idx = -1;
	uint32_t size = 0, erasesize = 0;
	if (identify_board() != 0)
		return 1;
	if (find_middle_mtd(&mtd_idx, &size, &erasesize) != 0)
		return 1;

	if (argc == 1 || (argc == 2 && strcmp(argv[1], "status") == 0))
		return cmd_status(mtd_idx, size, erasesize);

	if (argc == 2 && (strcmp(argv[1], "owrt") == 0 || strcmp(argv[1], "bootweb") == 0 || strcmp(argv[1], "oem") == 0))
		return cmd_mode(mtd_idx, size, erasesize, argv[1]);

	if (argc == 3 && strcmp(argv[1], "mode") == 0)
		return cmd_mode(mtd_idx, size, erasesize, argv[2]);

	if (argc == 4 && strcmp(argv[1], "update-bootweb") == 0 &&
	    strcmp(argv[3], "--i-understand-unsigned") == 0)
		return cmd_update_bootweb(mtd_idx, size, erasesize, argv[2]);
	if (argc >= 3 && strcmp(argv[1], "update-bootweb") == 0) {
		fprintf(stderr,
			"Refusing: BootWeb images are CRC-checked only, not signed (S-10).\n"
			"Only update from an image you built/verified yourself, then re-run with\n"
			"  %s update-bootweb %s --i-understand-unsigned\n",
			argv[0], argv[2]);
		return 1;
	}

	usage(argv[0]);
	return 1;
}
