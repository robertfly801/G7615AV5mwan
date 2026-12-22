// SPDX-License-Identifier: MIT
/*
 * zte-boot — ZWRT userland control utility for ZTE-BootWeb (G7615AV5)
 *
 * Compatible with ZTE-BootWeb's ZXBW v1 state block and ARM64 Standalone
 * BootWeb uImage stored in the "middle" (or "middleware") MTD partition:
 *   - First half  [0, size/2)     : bootweb-g7615av5.uImage (first good block)
 *   - Second half [size/2, size)  : 56-byte ZXBW state page (last good block)
 *
 * Usage:
 *   zte-boot [status]
 *   zte-boot [mode] <owrt|bootweb|oem>
 *   zte-boot update-bootweb <bootweb-g7615av5.uImage>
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
#define EXPECTED_NAME   "G7615AV5 BootWeb"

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

static int find_middle_mtd(int *idx_out, uint32_t *size_out, uint32_t *erase_out)
{
	FILE *fp = fopen("/proc/mtd", "r");
	if (!fp) {
		perror("fopen /proc/mtd");
		return -1;
	}
	char line[256];
	int found = -1;
	while (fgets(line, sizeof(line), fp)) {
		int idx = -1;
		unsigned long sz = 0, er = 0;
		char name[64] = {0};
		if (sscanf(line, "mtd%d: %lx %lx \"%63[^\"]\"", &idx, &sz, &er, name) == 4) {
			if (strcmp(name, "middle") == 0 || strcmp(name, "middleware") == 0) {
				*idx_out = idx;
				*size_out = (uint32_t)sz;
				*erase_out = (uint32_t)er;
				found = 0;
				break;
			}
		}
	}
	fclose(fp);
	return found;
}

static int is_bad_block(int fd, uint32_t off)
{
	__kernel_loff_t pos = (__kernel_loff_t)off;
	int rc = ioctl(fd, MEMGETBADBLOCK, &pos);
	return (rc > 0) ? 1 : 0;
}

static int check_bootweb_installed(int fd, uint32_t size, uint32_t erasesize)
{
	uint32_t half = size / 2;
	uint8_t hdr[UIMG_HDR_SIZE];
	for (uint32_t off = 0; off + erasesize <= half; off += erasesize) {
		if (is_bad_block(fd, off))
			continue;
		if (pread_full(fd, hdr, sizeof(hdr), (off_t)off) != 0)
			return 0;
		if (rd_be32(hdr) == UIMG_MAGIC &&
		    rd_be32(hdr + 16) == UIMG_LOAD_ADDR &&
		    strncmp((const char *)(hdr + 32), EXPECTED_NAME, strlen(EXPECTED_NAME)) == 0)
			return 1;
		return 0;
	}
	return 0;
}

static int read_zxbw_state(int fd, uint32_t size, uint32_t erasesize, uint8_t state_out[ZXBW_TOTAL_LEN])
{
	uint32_t half = size / 2;
	uint8_t page[NAND_PAGE_SIZE];
	for (uint32_t off = size; off >= half + erasesize; ) {
		off -= erasesize;
		if (is_bad_block(fd, off))
			continue;
		if (pread_full(fd, page, sizeof(page), (off_t)off) != 0)
			return -1;
		if (rd_le32(page) != ZXBW_MAGIC || rd_le32(page + 4) != ZXBW_VERSION)
			return -1;
		uint32_t calc = crc32_ieee(page, ZXBW_DATA_LEN);
		if (calc != rd_le32(page + ZXBW_DATA_LEN))
			return -1;
		memcpy(state_out, page, ZXBW_TOTAL_LEN);
		return 0;
	}
	return -1;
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
	FILE *f = fopen("/proc/mtd", "r");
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
	char dev[32];
	snprintf(dev, sizeof(dev), "/dev/mtd%d", mtd_idx);
	int fd = open(dev, O_RDWR);
	if (fd < 0) {
		fprintf(stderr, "Error: cannot open %s read-write: %s\n", dev, strerror(errno));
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
		if (is_bad_block(fd, off))
			continue;
		struct erase_info_user ei;
		ei.start = off;
		ei.length = erasesize;
		if (ioctl(fd, MEMERASE, &ei) != 0) {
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
	char dev[32];
	snprintf(dev, sizeof(dev), "/dev/mtd%d", mtd_idx);
	int fd = open(dev, O_RDONLY);
	if (fd < 0) {
		perror(dev);
		return 1;
	}
	int installed = check_bootweb_installed(fd, size, erasesize);
	uint8_t st[ZXBW_TOTAL_LEN];
	int has_st = (read_zxbw_state(fd, size, erasesize, st) == 0);
	close(fd);

	const char *mode_str = "owrt (default)";
	if (has_st) {
		uint32_t m = rd_le32(st + 8);
		if (m == MODE_OEM)
			mode_str = "oem";
		else if (m == MODE_BOOTWEB)
			mode_str = "bootweb";
		else
			mode_str = "owrt";
	}
	printf("boot_mode: %s\n", mode_str);
	printf("bootweb: %s (mtd%d)\n", installed ? "installed" : "not_installed", mtd_idx);
	return 0;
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

	char dev[32];
	snprintf(dev, sizeof(dev), "/dev/mtd%d", mtd_idx);
	int fd = open(dev, O_RDONLY);
	if (fd < 0) {
		perror(dev);
		return 1;
	}
	if (!check_bootweb_installed(fd, size, erasesize)) {
		close(fd);
		fprintf(stderr, "Error: BootWeb is not installed in %s.\n", dev);
		return 1;
	}
	uint8_t st[ZXBW_TOTAL_LEN];
	memset(st, 0, sizeof(st));
	(void)read_zxbw_state(fd, size, erasesize, st);
	close(fd);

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
	    strncmp((const char *)(buf + 32), EXPECTED_NAME, strlen(EXPECTED_NAME)) != 0) {
		free(buf);
		fprintf(stderr, "Error: '%s' is not a valid '%s' uImage\n", img_path, EXPECTED_NAME);
		return 1;
	}

	char dev[32];
	snprintf(dev, sizeof(dev), "/dev/mtd%d", mtd_idx);
	int fd = open(dev, O_RDWR);
	if (fd < 0) {
		free(buf);
		fprintf(stderr, "Error: cannot open %s read-write: %s\n", dev, strerror(errno));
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
		if (is_bad_block(fd, off))
			continue;
		struct erase_info_user ei = { .start = off, .length = erasesize };
		if (ioctl(fd, MEMERASE, &ei) != 0) {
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
	fprintf(stderr, "Usage: %s {status|[mode] <owrt|bootweb|oem>|update-bootweb <bootweb.uImage>}\n", prog);
}

int main(int argc, char **argv)
{
	int mtd_idx = -1;
	uint32_t size = 0, erasesize = 0;
	if (find_middle_mtd(&mtd_idx, &size, &erasesize) != 0 || size < 0x100000 || erasesize != 0x20000) {
		fprintf(stderr, "Error: MTD partition 'middle' (erasesize=0x20000) not found in /proc/mtd\n");
		return 1;
	}

	if (argc == 1 || (argc == 2 && strcmp(argv[1], "status") == 0))
		return cmd_status(mtd_idx, size, erasesize);

	if (argc == 2 && (strcmp(argv[1], "owrt") == 0 || strcmp(argv[1], "bootweb") == 0 || strcmp(argv[1], "oem") == 0))
		return cmd_mode(mtd_idx, size, erasesize, argv[1]);

	if (argc == 3 && strcmp(argv[1], "mode") == 0)
		return cmd_mode(mtd_idx, size, erasesize, argv[2]);

	if (argc == 3 && strcmp(argv[1], "update-bootweb") == 0)
		return cmd_update_bootweb(mtd_idx, size, erasesize, argv[2]);

	usage(argv[0]);
	return 1;
}
