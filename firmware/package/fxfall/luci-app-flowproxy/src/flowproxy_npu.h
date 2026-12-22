/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FLOWPROXY_NPU_H
#define FLOWPROXY_NPU_H

#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/*
 * Self-contained ZTE ZX279133 / ZX279132 NPU flow telemetry UAPI subset and
 * FlowProxy v4 WB-cached tmpfs shared-memory contract (FPSM v4 + FPAB v1).
 * Keeps luci-app-flowproxy 100% decoupled from package/zte/ internal sources
 * (ZWRT 7-package boundary) while locking binary ABI sizes via _Static_assert.
 */

#define FP_NPU_CTL_DEV_PATH		"/dev/zx279133-ctl"
#define FP_DEFAULT_SHM_DIR		"/tmp/flowproxy"

#define FP_SHM_CTRL_MAGIC		0x4650534dU	/* "FPSM" */
#define FP_SHM_CTRL_VERSION		4U
#define FP_SHM_PAGE_SIZE		4096U

#define FP_AB_MAGIC			0x46504142U	/* "FPAB" */
#define FP_AB_VERSION			1U
#define FP_AB_MAX_IMAGE_BYTES		(16U * 1024U * 1024U)	/* 16 MiB cap */

#define FP_AB_FLAG_BLOCK_EXACT		(1U << 0)
#define FP_AB_FLAG_BLOCK_SUFFIX		(1U << 1)
#define FP_AB_FLAG_ALLOW_EXACT		(1U << 2)
#define FP_AB_FLAG_ALLOW_SUFFIX		(1U << 3)

#define FP_RECENT_RING_SLOTS		16U
#define FP_RECENT_HOST_MAX		56U

/* /dev/zx279133-ctl UAPI subset for hardware flow counts (matches linux/zte_npu_ctl.h) */
#define ZTE_NPU_CTL_VERSION		2U
#define ZTE_NPU_CTL_IOC_MAGIC		'N'

#define ZTE_NPU_FLOW_F_UPSTREAM		(1U << 0)
#define ZTE_NPU_FLOW_F_LAN_ROUTED	(1U << 1)
#define ZTE_NPU_FLOW_F_IN_DDR		(1U << 2)

struct zte_npu_flow_record {
	uint8_t  key[16];
	uint32_t flags;
	uint16_t queue;
	uint16_t meter_bucket;
	uint64_t packets;
	uint64_t bytes;
};
_Static_assert(sizeof(struct zte_npu_flow_record) == 40,
	       "zte_npu_flow_record ABI size mismatch");

struct zte_npu_flows_req {
	uint32_t version;
	uint32_t max_records;
	uint32_t count;
	uint32_t total_zcam;
	uint32_t total_ddr;
	uint32_t reserved;
	uint64_t records_ptr;
};
_Static_assert(sizeof(struct zte_npu_flows_req) == 32,
	       "zte_npu_flows_req ABI size mismatch");

#define ZTE_NPU_CTL_IOC_DUMP_FLOWS	_IOWR(ZTE_NPU_CTL_IOC_MAGIC, 0x03, struct zte_npu_flows_req)
#define ZTE_NPU_CTL_IOC_GET_FLOWS	ZTE_NPU_CTL_IOC_DUMP_FLOWS

/*
 * 64-byte cacheline-sized wait-free per-slot seqlock entry:
 * Immune to fork()ed TCP workers killed mid-write by alarm(6) SIGALRM.
 * seq == 0: empty; (seq & 1): writer in-progress or killed; even > 0: committed.
 */
struct fp_recent_blocked {
	uint32_t seq;
	uint32_t ts;
	char     host[FP_RECENT_HOST_MAX];
};
_Static_assert(sizeof(struct fp_recent_blocked) == 64,
	       "fp_recent_blocked must be 64-byte cacheline aligned");

struct fp_shm_ctrl {
	uint32_t magic;			/* FP_SHM_CTRL_MAGIC ("FPSM") */
	uint32_t version;		/* FP_SHM_CTRL_VERSION (4) */
	uint32_t gen_seq;		/* Non-zero generation counter bumped on publish/scrub */
	uint32_t adblock_active;	/* 1 = adblock.bin active, 0 = scrubbed/disabled */
	uint32_t adblock_bytes;		/* Active FPAB byte length */
	uint32_t adblock_rules;		/* Active pruned block rule count */
	uint32_t adblock_allows;	/* Active whitelist rule count */
	uint32_t adblock_crc32;		/* Active FPAB payload CRC-32 */
	uint32_t updated_at;		/* Last FPAB compile epoch */
	uint32_t recent_head;		/* Atomic ticket counter across UDP + fork() TCP workers */
	uint64_t queries_total;		/* Total DNS queries processed */
	uint64_t adblock_hits;		/* Total blocked ad queries */
	uint64_t direct_hits;		/* Total direct-domain queries */
	uint64_t aaaa_filtered;		/* Total AAAA/HTTPS NODATA synthesized */
	struct fp_recent_blocked recent[FP_RECENT_RING_SLOTS];
};
_Static_assert(sizeof(struct fp_shm_ctrl) == 1096,
	       "fp_shm_ctrl size must remain <= 4096 and 8-byte aligned");

struct fp_ab_header {
	uint32_t magic;			/* FP_AB_MAGIC ("FPAB") */
	uint32_t version;		/* FP_AB_VERSION (1) */
	uint32_t bucket_mask;		/* (2^k - 1), bucket_count = bucket_mask + 1 */
	uint32_t rule_count;		/* Active block rules */
	uint32_t allow_count;		/* Active allow rules */
	uint32_t pool_bytes;		/* Packed string pool size */
	uint32_t compiled_at;		/* Compile timestamp */
	uint32_t crc32;			/* Checksum over buckets + string pool */
};
_Static_assert(sizeof(struct fp_ab_header) == 32,
	       "fp_ab_header must be 32 bytes");

struct fp_ab_bucket {
	uint64_t hash64;		/* 64-bit FNV-1a (non-zero; 0 = empty) */
	uint32_t str_off;		/* Byte offset into string pool */
	uint16_t str_len;		/* Domain length (1..253) */
	uint16_t flags;			/* FP_AB_FLAG_* bitmask */
};
_Static_assert(sizeof(struct fp_ab_bucket) == 16,
	       "fp_ab_bucket must be 16 bytes");

/* Compact 16-entry nibble CRC-32 (IEEE 802.3, 64B lookup table, zero zlib). */
static inline uint32_t fp_crc32_update(uint32_t crc, const void *data, size_t len)
{
	static const uint32_t tbl[16] = {
		0x00000000U, 0x1db71064U, 0x3b6e20c8U, 0x26d930acU,
		0x76dc4190U, 0x6b6b51f4U, 0x4db26158U, 0x5005713cU,
		0xedb88320U, 0xf00f9344U, 0xd6d6a3e8U, 0xcb61b38cU,
		0x9b64c2b0U, 0x86d3d2d4U, 0xa00ae278U, 0xbdbdf21cU
	};
	const uint8_t *p = (const uint8_t *)data;
	crc = ~crc;
	for (size_t i = 0; i < len; i++) {
		crc = tbl[(crc ^ p[i]) & 0x0fU] ^ (crc >> 4);
		crc = tbl[(crc ^ (p[i] >> 4)) & 0x0fU] ^ (crc >> 4);
	}
	return ~crc;
}

/* Non-zero 64-bit FNV-1a lowercase hash. */
static inline uint64_t fp_fnv1a64_lower(const char *s, size_t len)
{
	uint64_t h = 14695981039346656037ULL;
	for (size_t i = 0; i < len; i++) {
		uint8_t c = (uint8_t)s[i];
		if (c >= 'A' && c <= 'Z')
			c = (uint8_t)(c + ('a' - 'A'));
		h ^= (uint64_t)c;
		h *= 1099511628211ULL;
	}
	return h ? h : 1ULL;
}

static inline int fp_ci_memeq(const uint8_t *pool_str, const char *host, size_t len)
{
	for (size_t i = 0; i < len; i++) {
		uint8_t r = (uint8_t)host[i];
		if (r >= 'A' && r <= 'Z')
			r = (uint8_t)(r + ('a' - 'A'));
		if (pool_str[i] != r)
			return 0;
	}
	return 1;
}

static inline const char *fp_shm_dir(void)
{
	const char *e = getenv("FP_SHM_DIR");
	return (e && e[0]) ? e : FP_DEFAULT_SHM_DIR;
}

static inline void fp_adblock_bin_path(char *buf, size_t cap)
{
	snprintf(buf, cap, "%s/adblock.bin", fp_shm_dir());
}

static inline void fp_telemetry_shm_path(char *buf, size_t cap)
{
	snprintf(buf, cap, "%s/telemetry.shm", fp_shm_dir());
}

static inline void fp_compile_lock_path(char *buf, size_t cap)
{
	snprintf(buf, cap, "%s/compile.lock", fp_shm_dir());
}

static inline int fp_ab_validate_image(const void *base, size_t size,
				       int verify_crc, struct fp_ab_header *hdr_out)
{
	if (!base || size < sizeof(struct fp_ab_header) || size > FP_AB_MAX_IMAGE_BYTES)
		return -1;

	struct fp_ab_header hdr;
	memcpy(&hdr, base, sizeof(hdr));
	if (hdr.magic != FP_AB_MAGIC || hdr.version != FP_AB_VERSION)
		return -1;

	uint64_t bcnt = (uint64_t)hdr.bucket_mask + 1ULL;
	if ((bcnt & (bcnt - 1ULL)) != 0ULL || bcnt < 16ULL || bcnt > (1ULL << 20))
		return -1;

	uint64_t payload = bcnt * sizeof(struct fp_ab_bucket) + (uint64_t)hdr.pool_bytes;
	if (sizeof(hdr) + payload > (uint64_t)size)
		return -1;

	if (verify_crc) {
		uint32_t crc = fp_crc32_update(0U, (const uint8_t *)base + sizeof(hdr),
					       (size_t)payload);
		if (crc != hdr.crc32)
			return -1;
	}

	if (hdr_out)
		*hdr_out = hdr;
	return 0;
}

struct fp_shm_handle {
	int                 fd;
	struct fp_shm_ctrl *ctrl;
};

static inline void fp_shm_close(struct fp_shm_handle *h)
{
	if (!h)
		return;
	if (h->ctrl && h->ctrl != MAP_FAILED)
		munmap(h->ctrl, FP_SHM_PAGE_SIZE);
	if (h->fd >= 0)
		close(h->fd);
	h->ctrl = NULL;
	h->fd = -1;
}

static inline void fp_shm_bump_gen(struct fp_shm_ctrl *ctrl)
{
	uint32_t g = __atomic_add_fetch(&ctrl->gen_seq, 1U, __ATOMIC_RELEASE);
	if (g == 0U)
		(void)__atomic_add_fetch(&ctrl->gen_seq, 1U, __ATOMIC_RELEASE);
}

static inline void fp_shm_hydrate_existing_ab(struct fp_shm_ctrl *ctrl)
{
	char ab_path[512];
	fp_adblock_bin_path(ab_path, sizeof(ab_path));

	int oflags = O_RDONLY;
#ifdef O_CLOEXEC
	oflags |= O_CLOEXEC;
#endif
	int fd = open(ab_path, oflags);
	if (fd < 0)
		return;

	struct stat st;
	if (fstat(fd, &st) == 0 &&
	    st.st_size >= (off_t)sizeof(struct fp_ab_header) &&
	    (uint64_t)st.st_size <= FP_AB_MAX_IMAGE_BYTES) {
		size_t sz = (size_t)st.st_size;
		void *m = mmap(NULL, sz, PROT_READ, MAP_SHARED, fd, 0);
		if (m != MAP_FAILED) {
			struct fp_ab_header hdr;
			if (fp_ab_validate_image(m, sz, 1, &hdr) == 0) {
				ctrl->adblock_bytes = (uint32_t)sz;
				ctrl->adblock_rules = hdr.rule_count;
				ctrl->adblock_allows = hdr.allow_count;
				ctrl->adblock_crc32 = hdr.crc32;
				ctrl->updated_at = hdr.compiled_at;
				__atomic_store_n(&ctrl->adblock_active, 1U, __ATOMIC_RELEASE);
				if (__atomic_load_n(&ctrl->gen_seq, __ATOMIC_RELAXED) == 0U)
					__atomic_store_n(&ctrl->gen_seq, 1U, __ATOMIC_RELEASE);
			}
			munmap(m, sz);
		}
	}
	close(fd);
}

/*
 * Open or initialize the 4 KiB WB-cached /tmp/flowproxy/telemetry.shm page.
 * Allocates physical tmpfs backing with pwrite() (never ftruncate() sparse
 * holes that could SIGBUS on a full tmpfs) and enforces 0755/0644 even when
 * called after flowproxy-dns sets umask(077).
 */
static inline int fp_shm_open(struct fp_shm_handle *h, int writable)
{
	h->fd = -1;
	h->ctrl = NULL;

	const char *dir = fp_shm_dir();
	char shm_path[512];
	fp_telemetry_shm_path(shm_path, sizeof(shm_path));

	if (!writable) {
		int oflags = O_RDONLY;
#ifdef O_CLOEXEC
		oflags |= O_CLOEXEC;
#endif
		int fd = open(shm_path, oflags);
		if (fd < 0)
			return -1;
#ifndef O_CLOEXEC
		(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
		struct stat st;
		if (fstat(fd, &st) != 0 || st.st_size < (off_t)FP_SHM_PAGE_SIZE) {
			close(fd);
			return -1;
		}
		void *m = mmap(NULL, FP_SHM_PAGE_SIZE, PROT_READ, MAP_SHARED, fd, 0);
		if (m == MAP_FAILED) {
			close(fd);
			return -1;
		}
		const struct fp_shm_ctrl *c = (const struct fp_shm_ctrl *)m;
		if (__atomic_load_n(&c->magic, __ATOMIC_ACQUIRE) != FP_SHM_CTRL_MAGIC ||
		    c->version != FP_SHM_CTRL_VERSION) {
			munmap(m, FP_SHM_PAGE_SIZE);
			close(fd);
			return -1;
		}
		h->fd = fd;
		h->ctrl = (struct fp_shm_ctrl *)m;
		return 0;
	}

	if (mkdir(dir, 0755) == 0)
		(void)chmod(dir, 0755);

	int oflags = O_RDWR | O_CREAT;
#ifdef O_CLOEXEC
	oflags |= O_CLOEXEC;
#endif
	int fd = open(shm_path, oflags, 0644);
	if (fd < 0)
		return -1;
#ifndef O_CLOEXEC
	(void)fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif

	if (flock(fd, LOCK_EX) != 0) {
		close(fd);
		return -1;
	}

	struct stat st;
	if (fstat(fd, &st) != 0) {
		(void)flock(fd, LOCK_UN);
		close(fd);
		return -1;
	}

	int freshly_created = 0;
	if (st.st_size < (off_t)FP_SHM_PAGE_SIZE) {
		(void)fchmod(fd, 0644);
		uint8_t zero_page[FP_SHM_PAGE_SIZE];
		memset(zero_page, 0, sizeof(zero_page));
		struct fp_shm_ctrl *init_c = (struct fp_shm_ctrl *)zero_page;
		init_c->version = FP_SHM_CTRL_VERSION;
		init_c->gen_seq = 1U;
		init_c->magic = FP_SHM_CTRL_MAGIC;

		size_t off = 0;
		while (off < sizeof(zero_page)) {
			ssize_t w = pwrite(fd, zero_page + off, sizeof(zero_page) - off, (off_t)off);
			if (w < 0 && errno == EINTR)
				continue;
			if (w <= 0) {
				(void)flock(fd, LOCK_UN);
				close(fd);
				return -1;
			}
			off += (size_t)w;
		}
		freshly_created = 1;
	}

	void *m = mmap(NULL, FP_SHM_PAGE_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	if (m == MAP_FAILED) {
		(void)flock(fd, LOCK_UN);
		close(fd);
		return -1;
	}

	struct fp_shm_ctrl *ctrl = (struct fp_shm_ctrl *)m;
	if (ctrl->magic != FP_SHM_CTRL_MAGIC || ctrl->version != FP_SHM_CTRL_VERSION) {
		memset(ctrl, 0, sizeof(*ctrl));
		ctrl->version = FP_SHM_CTRL_VERSION;
		ctrl->gen_seq = 1U;
		__atomic_store_n(&ctrl->magic, FP_SHM_CTRL_MAGIC, __ATOMIC_RELEASE);
		freshly_created = 1;
	} else if (__atomic_load_n(&ctrl->gen_seq, __ATOMIC_RELAXED) == 0U) {
		__atomic_store_n(&ctrl->gen_seq, 1U, __ATOMIC_RELEASE);
	}

	if (freshly_created)
		fp_shm_hydrate_existing_ab(ctrl);

	(void)flock(fd, LOCK_UN);
	h->fd = fd;
	h->ctrl = ctrl;
	return 0;
}

static inline void fp_shm_record_blocked(struct fp_shm_ctrl *ctrl, const char *host)
{
	if (!ctrl || !host || !host[0])
		return;
	if (__atomic_load_n(&ctrl->magic, __ATOMIC_RELAXED) != FP_SHM_CTRL_MAGIC)
		return;

	uint32_t ticket = __atomic_fetch_add(&ctrl->recent_head, 1U, __ATOMIC_RELAXED);
	struct fp_recent_blocked *slot = &ctrl->recent[ticket % FP_RECENT_RING_SLOTS];

	uint32_t odd_seq = (ticket << 1) | 1U;
	uint32_t even_seq = (ticket + 1U) << 1;
	if (even_seq == 0U)
		even_seq = 2U;

	__atomic_store_n(&slot->seq, odd_seq, __ATOMIC_RELEASE);
	__atomic_thread_fence(__ATOMIC_RELEASE);

	uint32_t now_ts = (uint32_t)time(NULL);
	slot->ts = now_ts ? now_ts : 1U;
	size_t n = strlen(host);
	if (n >= FP_RECENT_HOST_MAX)
		n = FP_RECENT_HOST_MAX - 1U;
	memcpy(slot->host, host, n);
	slot->host[n] = '\0';

	__atomic_store_n(&slot->seq, even_seq, __ATOMIC_RELEASE);
}

/*
 * Return codes for fp_ab_lookup_view():
 *   1 = BLOCKED (matched_out optionally receives matched rule)
 *   0 = PASS (not matched)
 *  -1 = ALLOWED by explicit exception rule (@@||...)
 */
static inline int fp_ab_lookup_view(const uint8_t *view_base, size_t view_cap,
				    const char *host, char *matched_out, size_t matched_cap)
{
	if (!view_base || view_cap < sizeof(struct fp_ab_header) || !host || !host[0])
		return 0;

	const struct fp_ab_header *hdr = (const struct fp_ab_header *)view_base;
	if (hdr->magic != FP_AB_MAGIC || hdr->version != FP_AB_VERSION)
		return 0;

	uint64_t bcnt = (uint64_t)hdr->bucket_mask + 1ULL;
	if ((bcnt & (bcnt - 1ULL)) != 0ULL || bcnt < 16ULL || bcnt > (1ULL << 20))
		return 0;

	uint64_t buckets_bytes = bcnt * sizeof(struct fp_ab_bucket);
	uint64_t total_needed = sizeof(struct fp_ab_header) + buckets_bytes + (uint64_t)hdr->pool_bytes;
	if (total_needed > (uint64_t)view_cap)
		return 0;

	const struct fp_ab_bucket *buckets =
		(const struct fp_ab_bucket *)(view_base + sizeof(struct fp_ab_header));
	const uint8_t *pool =
		view_base + sizeof(struct fp_ab_header) + (size_t)buckets_bytes;

	size_t hlen = strlen(host);
	while (hlen > 0 && host[hlen - 1] == '.')
		hlen--;
	if (hlen == 0 || hlen > 253)
		return 0;

	/*
	 * Longest-suffix walk from full host (`a.b.example.com`) up to TLD.
	 * The first matching level decides: child `@@||allow.example.com^`
	 * overrides parent `||example.com^` in O(labels) <= 6 WB-cached probes!
	 */
	const char *cur = host;
	size_t cur_len = hlen;
	int is_exact = 1;

	for (;;) {
		uint64_t h = fp_fnv1a64_lower(cur, cur_len);
		uint32_t idx = (uint32_t)h & hdr->bucket_mask;

		for (uint32_t step = 0; step <= hdr->bucket_mask; step++) {
			const struct fp_ab_bucket *b = &buckets[idx];
			if (b->hash64 == 0ULL)
				break;
			if (b->hash64 == h && b->str_len == cur_len &&
			    (uint64_t)b->str_off + cur_len <= hdr->pool_bytes &&
			    fp_ci_memeq(pool + b->str_off, cur, cur_len)) {
				uint16_t allow_mask = FP_AB_FLAG_ALLOW_SUFFIX |
						      (is_exact ? FP_AB_FLAG_ALLOW_EXACT : 0U);
				uint16_t block_mask = FP_AB_FLAG_BLOCK_SUFFIX |
						      (is_exact ? FP_AB_FLAG_BLOCK_EXACT : 0U);
				if (b->flags & allow_mask) {
					if (matched_out && matched_cap > 0) {
						size_t n = cur_len < matched_cap - 1 ? cur_len : matched_cap - 1;
						memcpy(matched_out, cur, n);
						matched_out[n] = '\0';
					}
					return -1;
				}
				if (b->flags & block_mask) {
					if (matched_out && matched_cap > 0) {
						size_t n = cur_len < matched_cap - 1 ? cur_len : matched_cap - 1;
						memcpy(matched_out, cur, n);
						matched_out[n] = '\0';
					}
					return 1;
				}
				break;
			}
			idx = (idx + 1U) & hdr->bucket_mask;
		}

		const char *dot = memchr(cur, '.', cur_len);
		if (!dot)
			break;
		size_t advance = (size_t)(dot - cur) + 1U;
		if (advance >= cur_len)
			break;
		cur += advance;
		cur_len -= advance;
		is_exact = 0;
	}

	return 0;
}

#endif /* FLOWPROXY_NPU_H */
