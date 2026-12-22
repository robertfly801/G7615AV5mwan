// SPDX-License-Identifier: MIT
/*
 * prism-mem: Hardware SEC & NPU TUN Bridge
 *
 * Probes /dev/zx*-sec (SEC_IOC_GET_INFO) and bridges /dev/zx279133-ctl
 * (ZTE_NPU_CTL_IOC_TUN_OP) for NPU direct-TUN control.
 * Legacy 32 MiB SE-DDR slices are decommissioned; save/load/wipe return exit 3
 * (unavailable) while keeping "seddr":{"available":false} in status JSON.
 */

#define _GNU_SOURCE
#include <fcntl.h>
#include <glob.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct sec_hw_info {
	uint32_t abi_version;
	uint32_t queue_id;
	uint32_t queue_depth;
	uint32_t max_batch;
	uint32_t arena_size;
	uint32_t slot_size;
	uint32_t max_op_len;
	uint32_t max_sessions;
	uint64_t alg_mask;
};

#define SEC_IOC_GET_INFO	_IOR('Z', 0x01, struct sec_hw_info)

/* NPU binary control UAPI (/dev/zx279133-ctl, ioctl 0x0a) */
#define ZTE_NPU_CTL_DEV		"/dev/zx279133-ctl"
#define ZTE_NPU_CTL_VERSION	2U
#define ZTE_NPU_CTL_IOC_MAGIC	'N'
#define ZTE_NPU_TUN_OP_GET	0U
#define ZTE_NPU_TUN_OP_SET_CMD	1U
#define ZTE_NPU_TUN_CMD_MAX	512U

struct zte_npu_tun_op_req {
	uint32_t version;
	uint32_t op;
	uint32_t flags;
	uint32_t reserved0;
	uint8_t  enabled;
	uint8_t  active;
	uint8_t  auto_discover;
	uint8_t  route_fib;
	uint8_t  ppu_armed;
	uint8_t  rss_isolated;
	uint8_t  esp_rss_active;
	uint8_t  dev_count;
	uint64_t rx_xmit_packets;
	uint64_t rx_xmit_bytes;
	uint64_t rx_csum_valid;
	uint64_t rx_route_hits;
	uint64_t rx_bypass_hits;
	uint64_t rx_ring_drops;
	uint64_t rx_fallbacks;
	uint64_t rx_esp_hash_packets;
	uint32_t cmd_len;
	uint32_t reserved;
	char     cmd[ZTE_NPU_TUN_CMD_MAX];
};

_Static_assert(sizeof(struct zte_npu_tun_op_req) == 608U,
	       "zte_npu_tun_op_req UAPI size mismatch");

#define ZTE_NPU_CTL_IOC_TUN_OP	_IOWR(ZTE_NPU_CTL_IOC_MAGIC, 0x0a, struct zte_npu_tun_op_req)

static void secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = (volatile uint8_t *)ptr;

	while (len--)
		*p++ = 0;
}

static int find_first_dev(const char *pattern, char *out, size_t out_sz)
{
	glob_t g;
	int rc;

	memset(&g, 0, sizeof(g));
	rc = glob(pattern, 0, NULL, &g);
	if (rc != 0 || g.gl_pathc == 0) {
		globfree(&g);
		return -1;
	}
	snprintf(out, out_sz, "%s", g.gl_pathv[0]);
	globfree(&g);
	return 0;
}

static int validate_slice_name(const char *name)
{
	if (!name)
		return -1;
	if (!strcmp(name, "fake") || !strcmp(name, "vault"))
		return 0;
	return -1;
}

static int cmd_status(void)
{
	char sec_dev[128] = "";
	struct sec_hw_info sinfo;
	int sfd = -1;
	int sec_ok = 0;

	memset(&sinfo, 0, sizeof(sinfo));

	if (find_first_dev("/dev/*-sec", sec_dev, sizeof(sec_dev)) == 0) {
		sfd = open(sec_dev, O_RDONLY | O_CLOEXEC);
		if (sfd < 0)
			sfd = open(sec_dev, O_RDWR | O_CLOEXEC);
		if (sfd >= 0) {
			if (ioctl(sfd, SEC_IOC_GET_INFO, &sinfo) == 0 &&
			    sinfo.abi_version >= 1)
				sec_ok = 1;
			close(sfd);
		}
	}

	printf("{\"seddr\":{\"available\":false},"
	       "\"sec\":{\"available\":%s,\"dev\":\"%s\",\"queue_id\":%u,\"queue_depth\":%u,"
	       "\"arena_size\":%u,\"slot_size\":%u,\"max_batch\":%u,\"max_sessions\":%u,\"alg_mask\":\"0x%llx\"}}\n",
	       sec_ok ? "true" : "false", sec_dev, sinfo.queue_id, sinfo.queue_depth,
	       sinfo.arena_size, sinfo.slot_size, sinfo.max_batch, sinfo.max_sessions,
	       (unsigned long long)sinfo.alg_mask);
	return 0;
}

static int cmd_save(const char *slice_name, const char *in_path)
{
	(void)in_path;
	if (validate_slice_name(slice_name) != 0)
		return 2;
	return 3;
}

static int cmd_load(const char *slice_name, const char *out_path)
{
	(void)out_path;
	if (validate_slice_name(slice_name) != 0)
		return 2;
	return 3;
}

static int cmd_wipe(const char *slice_name)
{
	if (validate_slice_name(slice_name) != 0)
		return 2;
	return 3;
}

static int cmd_tun_get(void)
{
	struct zte_npu_tun_op_req req;
	int fd, rc;

	memset(&req, 0, sizeof(req));
	req.version = ZTE_NPU_CTL_VERSION;
	req.op = ZTE_NPU_TUN_OP_GET;

	fd = open(ZTE_NPU_CTL_DEV, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 1;

	rc = ioctl(fd, ZTE_NPU_CTL_IOC_TUN_OP, &req);
	close(fd);
	if (rc < 0)
		return 1;

	printf("enabled=%u active=%u auto=%u route=%u ppu_d04=%u rss_isolated=%u "
	       "esp_rss=%u devs=%u xmit_packets=%llu xmit_bytes=%llu "
	       "csum_valid=%llu route_hits=%llu bypass_hits=%llu ring_drops=%llu "
	       "fallbacks=%llu esp_hash_packets=%llu "
	       "ppu_armed=%u rx_xmit_packets=%llu rx_xmit_bytes=%llu "
	       "rx_csum_valid=%llu rx_route_hits=%llu rx_bypass_hits=%llu "
	       "rx_ring_drops=%llu rx_fallbacks=%llu rx_esp_hash_packets=%llu\n",
	       (unsigned int)req.enabled,
	       (unsigned int)req.active,
	       (unsigned int)req.auto_discover,
	       (unsigned int)req.route_fib,
	       (unsigned int)req.ppu_armed,
	       (unsigned int)req.rss_isolated,
	       (unsigned int)req.esp_rss_active,
	       (unsigned int)req.dev_count,
	       (unsigned long long)req.rx_xmit_packets,
	       (unsigned long long)req.rx_xmit_bytes,
	       (unsigned long long)req.rx_csum_valid,
	       (unsigned long long)req.rx_route_hits,
	       (unsigned long long)req.rx_bypass_hits,
	       (unsigned long long)req.rx_ring_drops,
	       (unsigned long long)req.rx_fallbacks,
	       (unsigned long long)req.rx_esp_hash_packets,
	       (unsigned int)req.ppu_armed,
	       (unsigned long long)req.rx_xmit_packets,
	       (unsigned long long)req.rx_xmit_bytes,
	       (unsigned long long)req.rx_csum_valid,
	       (unsigned long long)req.rx_route_hits,
	       (unsigned long long)req.rx_bypass_hits,
	       (unsigned long long)req.rx_ring_drops,
	       (unsigned long long)req.rx_fallbacks,
	       (unsigned long long)req.rx_esp_hash_packets);
	return 0;
}

static int cmd_tun_set(const char *cmd_str)
{
	struct zte_npu_tun_op_req req;
	size_t len, i;
	int has_nonspace = 0;
	int fd, rc;

	if (!cmd_str)
		return 2;
	len = strlen(cmd_str);
	if (len == 0 || len > ZTE_NPU_TUN_CMD_MAX) {
		fprintf(stderr, "prism-mem: invalid tun-set command length (%zu)\n", len);
		return 2;
	}
	for (i = 0; i < len; i++) {
		if (cmd_str[i] != ' ' && cmd_str[i] != '\t' &&
		    cmd_str[i] != '\r' && cmd_str[i] != '\n') {
			has_nonspace = 1;
			break;
		}
	}
	if (!has_nonspace) {
		fprintf(stderr, "prism-mem: empty tun-set command\n");
		return 2;
	}

	memset(&req, 0, sizeof(req));
	req.version = ZTE_NPU_CTL_VERSION;
	req.op = ZTE_NPU_TUN_OP_SET_CMD;
	req.flags = 0U;
	req.reserved0 = 0U;
	req.cmd_len = (uint32_t)len;
	memcpy(req.cmd, cmd_str, len);

	fd = open(ZTE_NPU_CTL_DEV, O_RDWR | O_CLOEXEC);
	if (fd < 0) {
		secure_zero(&req, sizeof(req));
		return 1;
	}

	rc = ioctl(fd, ZTE_NPU_CTL_IOC_TUN_OP, &req);
	close(fd);
	secure_zero(&req, sizeof(req));
	return rc < 0 ? 1 : 0;
}

int main(int argc, char **argv)
{
	if (argc < 2 || (!strcmp(argv[1], "status") && argc == 2))
		return cmd_status();
	if (!strcmp(argv[1], "save") && argc == 4)
		return cmd_save(argv[2], argv[3]);
	if (!strcmp(argv[1], "load") && argc == 4)
		return cmd_load(argv[2], argv[3]);
	if (!strcmp(argv[1], "wipe") && argc == 3)
		return cmd_wipe(argv[2]);
	if (!strcmp(argv[1], "tun-get") && argc == 2)
		return cmd_tun_get();
	if (!strcmp(argv[1], "tun-set") && argc == 3)
		return cmd_tun_set(argv[2]);

	fprintf(stderr,
		"Usage: %s {status | save <fake|vault> <file> | load <fake|vault> <file> | wipe <fake|vault> | tun-get | tun-set <cmd_string>}\n",
		argv[0]);
	return 2;
}
