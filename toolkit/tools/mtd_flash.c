// SPDX-License-Identifier: MIT
/*
 * mtd_flash — narrow NAND writer for the G7615AV5 legacy flow.
 *
 * Audit M4: this used to be an arbitrary-MTD write tool (any device,
 * any offset). It is now allowlist-only: the target partition is
 * resolved by name/geometry from /proc/mtd + sysfs and must match one
 * of the two jobs the flashing flow actually performs:
 *
 *   u-boot   (3 MiB @ 0x0)        env block only: offset 0x280000,
 *                                 length <= 0x20000
 *   kernel1  (48 MiB @ 0x1700000) initramfs slot: length <= 20 MiB
 *   kernel2  (48 MiB @ 0x4700000) initramfs slot: length <= 20 MiB
 *
 * Anything else (middle, ubi, wlan, usercfg, whole flash, ...) is
 * refused before the device is even opened for writing. The CLI is
 * unchanged, so existing callers keep working once this source is
 * rebuilt into tools/mtd_flash_aarch64 (the shipped prebuilt binary
 * predates the allowlist; see docs/BINARIES.md).
 *
 * Bad-block policy (deliberately different from zte-boot): abort
 * BEFORE erasing anything if any target block is bad; the caller
 * (flash_g7615av5.py) retries the contiguous image at the next
 * block offset. zte-boot instead skips bad blocks because BootWeb /
 * ZXBW placement is defined relative to good blocks. A failure
 * after some blocks are written cannot be rolled back by this tool;
 * it reports how many blocks were completed and the caller must
 * re-run the whole write (never reboot into a half-written slot).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <mtd/mtd-user.h>

#ifndef MTD_FLASH_PROC_MTD
#define MTD_FLASH_PROC_MTD "/proc/mtd"
#endif
#ifndef MTD_FLASH_SYSFS_MTD
#define MTD_FLASH_SYSFS_MTD "/sys/class/mtd"
#endif

#define ENV_OFFSET   0x280000U
#define ENV_MAX_LEN  0x20000U
#define INITRAMFS_MAX_LEN (20U * 1024U * 1024U)

struct allow_entry {
    const char *name;
    uint32_t part_offset;
    uint32_t part_size;
    uint32_t write_offset;
    int exact_offset;
    uint32_t max_len;
};

static const struct allow_entry ALLOWLIST[] = {
    { "u-boot",  0x0000000U, 0x0300000U, ENV_OFFSET, 1, ENV_MAX_LEN },
    { "kernel1", 0x1700000U, 0x3000000U, 0,          0, INITRAMFS_MAX_LEN },
    { "kernel2", 0x4700000U, 0x3000000U, 0,          0, INITRAMFS_MAX_LEN },
};

static int resolve_partition(const char *dev, char *name_out, size_t name_len,
                             uint32_t *size_out, uint32_t *offset_out)
{
    int idx = -1;
    char tail = 0;
    if (sscanf(dev, "/dev/mtd%d%c", &idx, &tail) != 1 || idx < 0)
        return -1;
    FILE *fp = fopen(MTD_FLASH_PROC_MTD, "r");
    if (!fp)
        return -1;
    char line[256];
    int found = -1;
    while (fgets(line, sizeof(line), fp)) {
        int i = -1;
        unsigned long sz = 0, er = 0;
        char name[64] = {0};
        if (sscanf(line, "mtd%d: %lx %lx \"%63[^\"]\"", &i, &sz, &er, name) == 4
            && i == idx) {
            snprintf(name_out, name_len, "%s", name);
            *size_out = (uint32_t)sz;
            found = 0;
            break;
        }
    }
    fclose(fp);
    if (found != 0)
        return -1;
    char off_path[128];
    snprintf(off_path, sizeof(off_path), "%s/mtd%d/offset",
             MTD_FLASH_SYSFS_MTD, idx);
    FILE *of = fopen(off_path, "r");
    unsigned long long off = 0;
    int off_ok = of && fscanf(of, "%llu", &off) == 1;
    if (of)
        fclose(of);
    if (!off_ok)
        return -1;
    *offset_out = (uint32_t)off;
    return 0;
}

static const struct allow_entry *check_allowlist(const char *name,
                                                 uint32_t part_offset,
                                                 uint32_t part_size,
                                                 uint64_t write_offset,
                                                 size_t flen)
{
    for (size_t i = 0; i < sizeof(ALLOWLIST) / sizeof(ALLOWLIST[0]); i++) {
        const struct allow_entry *e = &ALLOWLIST[i];
        if (strcmp(name, e->name) != 0)
            continue;
        if (part_offset != e->part_offset || part_size != e->part_size)
            return NULL;
        if (e->exact_offset && write_offset != e->write_offset)
            return NULL;
        if (flen > e->max_len)
            return NULL;
        return e;
    }
    return NULL;
}

static int read_exact(int fd, uint8_t *buf, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pread(fd, buf + done, len - done, off + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

static int write_exact(int fd, const uint8_t *buf, size_t len, off_t off) {
    size_t done = 0;
    while (done < len) {
        ssize_t n = pwrite(fd, buf + done, len - done, off + (off_t)done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        done += (size_t)n;
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 5 || strcmp(argv[1], "write") != 0) {
        fprintf(stderr, "Usage: %s write <mtd_dev> <hex_offset> <input_file>\n", argv[0]);
        return 2;
    }
    const char *dev = argv[2];
    char *endp = NULL;
    errno = 0;
    uint64_t offset = strtoull(argv[3], &endp, 0);
    if (errno != 0 || endp == argv[3] || *endp != '\0') {
        fprintf(stderr, "ERROR: invalid offset '%s'\n", argv[3]);
        return 2;
    }
    const char *inpath = argv[4];

    int infd = open(inpath, O_RDONLY);
    if (infd < 0) { perror("open input"); return 1; }
    struct stat st;
    if (fstat(infd, &st) < 0) { perror("fstat"); return 1; }
    if (st.st_size <= 0) {
        fprintf(stderr, "ERROR: input file is empty\n");
        return 1;
    }
    size_t flen = (size_t)st.st_size;

    char part_name[64] = {0};
    uint32_t part_size = 0, part_offset = 0;
    if (resolve_partition(dev, part_name, sizeof(part_name),
                          &part_size, &part_offset) != 0) {
        fprintf(stderr,
                "ERROR: cannot resolve %s to a named MTD partition; refusing\n",
                dev);
        return 1;
    }
    const struct allow_entry *allow =
        check_allowlist(part_name, part_offset, part_size, offset, flen);
    if (!allow) {
        fprintf(stderr,
                "ERROR: refusing write to partition '%s' "
                "(offset 0x%x, size 0x%x) at +0x%llx len %zu: "
                "not in the mtd_flash allowlist\n",
                part_name, part_offset, part_size,
                (unsigned long long)offset, flen);
        return 1;
    }
    printf("mtd_flash: target '%s' (flash offset 0x%x, size 0x%x), "
           "write +0x%llx len %zu\n",
           part_name, part_offset, part_size,
           (unsigned long long)offset, flen);

    int fd = open(dev, O_RDWR);
    if (fd < 0) { perror("open mtd"); return 1; }

    struct mtd_info_user mi;
    if (ioctl(fd, MEMGETINFO, &mi) < 0) { perror("MEMGETINFO"); return 1; }
    if (mi.size != part_size) {
        fprintf(stderr,
                "ERROR: MEMGETINFO size 0x%x != /proc/mtd size 0x%x; refusing\n",
                mi.size, part_size);
        return 1;
    }

    if (offset % mi.erasesize != 0) {
        fprintf(stderr, "ERROR: offset 0x%llx not aligned to erasesize 0x%x\n",
                (unsigned long long)offset, mi.erasesize);
        return 1;
    }
    if ((flen % mi.writesize) != 0) {
        fprintf(stderr, "ERROR: file size %zu not aligned to writesize %u\n", flen, mi.writesize);
        return 1;
    }
    size_t erase_len = ((flen + mi.erasesize - 1) / mi.erasesize) * mi.erasesize;
    if (offset + erase_len > mi.size) {
        fprintf(stderr, "ERROR: write range exceeds mtd size (0x%x)\n", mi.size);
        return 1;
    }

    for (size_t pos = 0; pos < erase_len; pos += mi.erasesize) {
        loff_t bb = (loff_t)(offset + pos);
        int bad = ioctl(fd, MEMGETBADBLOCK, &bb);
        if (bad < 0) { perror("MEMGETBADBLOCK"); return 1; }
        if (bad > 0) {
            fprintf(stderr, "ERROR: bad block detected at 0x%llx! Aborting before erase.\n",
                    (unsigned long long)bb);
            return 1;
        }
    }

    uint8_t *wbuf = malloc(mi.erasesize);
    uint8_t *rbuf = malloc(mi.erasesize);
    if (!wbuf || !rbuf) { perror("malloc"); return 1; }

    size_t blocks_done = 0;
    size_t blocks_total = erase_len / mi.erasesize;
    for (size_t pos = 0; pos < erase_len; pos += mi.erasesize) {
        struct erase_info_user ei;
        ei.start = (uint32_t)(offset + pos);
        ei.length = mi.erasesize;
        if (ioctl(fd, MEMERASE, &ei) < 0) {
            fprintf(stderr,
                    "ERROR: MEMERASE failed at 0x%x: %s "
                    "(%zu/%zu blocks completed; slot is PARTIAL, "
                    "do not reboot, re-run the whole write)\n",
                    ei.start, strerror(errno), blocks_done, blocks_total);
            return 1;
        }
        size_t chunk = (pos + mi.erasesize <= flen) ? mi.erasesize : (flen - pos);
        if (read_exact(infd, wbuf, chunk, (off_t)pos) < 0) {
            perror("read input"); return 1;
        }
        if (write_exact(fd, wbuf, chunk, (off_t)(offset + pos)) < 0) {
            fprintf(stderr,
                    "ERROR: write failed at 0x%llx: %s "
                    "(%zu/%zu blocks completed; slot is PARTIAL, "
                    "do not reboot, re-run the whole write)\n",
                    (unsigned long long)(offset + pos), strerror(errno),
                    blocks_done, blocks_total);
            return 1;
        }
        if (read_exact(fd, rbuf, chunk, (off_t)(offset + pos)) < 0) {
            fprintf(stderr, "ERROR: readback failed at 0x%llx: %s\n",
                    (unsigned long long)(offset + pos), strerror(errno));
            return 1;
        }
        if (memcmp(wbuf, rbuf, chunk) != 0) {
            fprintf(stderr, "ERROR: verify mismatch at 0x%llx!\n",
                    (unsigned long long)(offset + pos));
            return 1;
        }
        blocks_done++;
    }

    fsync(fd);
    close(fd);
    close(infd);
    free(wbuf);
    free(rbuf);
    printf("MTD_FLASH_OK: %zu bytes written & verified on %s @ 0x%llx\n",
           flen, dev, (unsigned long long)offset);
    return 0;
}
