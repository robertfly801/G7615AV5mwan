/* SPDX-License-Identifier: GPL-2.0 */
#include "hw.h"
#include "webui.h"
#include "http_parse.h"
#include "gate.h"
#include "image_check.h"
#include "eth_backend.h"

static uint8_t g_mac[6];

#define IP_ADDR_1_1	0xc0a80101U /* 192.168.1.1 */
#define IP_DHCP_CLIENT	0xc0a80164U /* 192.168.1.100 */

static void process_eth_frame(int port, const uint8_t *pkt, uint32_t len);

/* Ethernet backend, compile-time selected (eth_backend.h):
 * native ZX279133 driver or U-Boot eth hook.  Both define the
 * bw_eth_* interface; the shared stack below is variant-agnostic. */
#ifdef BOOTWEB_ETH_UBOOT_HOOK
#include "eth_uboot_hook.h"
#else
#include "eth_zx279133_hw.h"

static int bw_eth_init(uint8_t mac[6])
{
	zx_eth_hw_init(mac);
	return 0;	/* native init has no failure signal */
}

static void bw_eth_poll(void)
{
	eth_poll_rx();
}

static int bw_eth_send(int port, const uint8_t *frame, uint32_t len)
{
	eth_tx_send(port, frame, len);
	return 0;
}

static void bw_eth_phy_poll(void)
{
	phy_poll_once();
}

static void bw_eth_tx_reclaim(void)
{
	tx_reclaim();
}

static int bw_eth_link_up(void)
{
	return -1;	/* per-port PHY state not surfaced yet */
}
#endif

/* ---------- Checksums & Network Helpers ---------- */
static uint16_t ip_csum(const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	uint32_t sum = 0;
	while (len >= 2) {
		sum += ((uint32_t)p[0] << 8) | p[1];
		p += 2;
		len -= 2;
	}
	if (len)
		sum += (uint32_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (uint16_t)(~sum & 0xffffU);
}

static uint16_t l4_csum(uint32_t src_ip, uint32_t dst_ip, uint8_t proto,
			const void *l4, size_t len)
{
	uint32_t sum = 0;
	const uint8_t *p = (const uint8_t *)l4;
	sum += (src_ip >> 16) & 0xffffU;
	sum += src_ip & 0xffffU;
	sum += (dst_ip >> 16) & 0xffffU;
	sum += dst_ip & 0xffffU;
	sum += proto;
	sum += (uint32_t)len;
	while (len >= 2) {
		sum += ((uint32_t)p[0] << 8) | p[1];
		p += 2;
		len -= 2;
	}
	if (len)
		sum += (uint32_t)p[0] << 8;
	while (sum >> 16)
		sum = (sum & 0xffffU) + (sum >> 16);
	return (uint16_t)(~sum & 0xffffU);
}

static int is_our_ip(uint32_t ip)
{
	return ip == IP_ADDR_1_1;
}

static uint16_t g_ip_id = 1;

static void send_ipv4_pkt(int port, const uint8_t dst_mac[6], uint32_t src_ip,
			  uint32_t dst_ip, uint8_t proto,
			  const uint8_t *l4, uint32_t l4_len)
{
	static uint8_t tx_frm[1600];
	uint32_t tot = 20U + l4_len;
	uint8_t *ip = tx_frm + 14;
	uint16_t csum;

	if (14U + tot > sizeof(tx_frm))
		return;

	bw_memcpy(tx_frm, dst_mac, 6);
	bw_memcpy(tx_frm + 6, g_mac, 6);
	tx_frm[12] = 0x08;
	tx_frm[13] = 0x00;

	bw_memset(ip, 0, 20);
	ip[0] = 0x45;
	ip[2] = (uint8_t)(tot >> 8);
	ip[3] = (uint8_t)tot;
	ip[4] = (uint8_t)(g_ip_id >> 8);
	ip[5] = (uint8_t)g_ip_id;
	g_ip_id++;
	ip[6] = 0x40;
	ip[8] = 64;
	ip[9] = proto;
	be32_w(ip + 12, src_ip);
	be32_w(ip + 16, dst_ip);
	csum = ip_csum(ip, 20);
	ip[10] = (uint8_t)(csum >> 8);
	ip[11] = (uint8_t)csum;

	bw_memcpy(ip + 20, l4, l4_len);
	(void)bw_eth_send(port, tx_frm, 14U + tot);
}

/* ---------- ARP / ICMP / DHCP ---------- */
static void handle_arp(int port, const uint8_t *pkt, uint32_t len)
{
	const uint8_t *arp = pkt + 14;
	uint32_t tpa, spa;
	uint8_t reply[42];

	if (len < 42U)
		return;
	if (be16_r(arp + 0) != 1 || be16_r(arp + 2) != 0x0800 ||
	    arp[4] != 6 || arp[5] != 4 || be16_r(arp + 6) != 1)
		return;
	tpa = be32_r(arp + 24);
	if (!is_our_ip(tpa))
		return;
	spa = be32_r(arp + 14);

	bw_memcpy(reply, arp + 8, 6);
	bw_memcpy(reply + 6, g_mac, 6);
	reply[12] = 0x08; reply[13] = 0x06;
	bw_memcpy(reply + 14, arp, 8);
	reply[20] = 0x00; reply[21] = 0x02; /* reply */
	bw_memcpy(reply + 22, g_mac, 6);
	be32_w(reply + 28, tpa);
	bw_memcpy(reply + 32, arp + 8, 6);
	be32_w(reply + 38, spa);

	(void)bw_eth_send(port, reply, sizeof(reply));
}

static void handle_icmp(int port, const uint8_t *eth_src, uint32_t src_ip,
			uint32_t dst_ip, const uint8_t *icmp, uint32_t icmp_len)
{
	static uint8_t buf[1520];
	uint16_t csum;
	if (icmp_len < 8 || icmp_len > sizeof(buf) || icmp[0] != 8 || icmp[1] != 0)
		return;
	bw_memcpy(buf, icmp, icmp_len);
	buf[0] = 0; /* Echo Reply */
	buf[2] = 0;
	buf[3] = 0;
	csum = ip_csum(buf, icmp_len);
	buf[2] = (uint8_t)(csum >> 8);
	buf[3] = (uint8_t)csum;
	send_ipv4_pkt(port, eth_src, dst_ip, src_ip, 1, buf, icmp_len);
}

static void handle_dhcp(int port, const uint8_t *udp, uint32_t udp_len)
{
	static uint8_t resp[360];
	const uint8_t *bootp;
	uint32_t bootp_len, off = 240, opt_off;
	uint8_t msg_type = 0, out_type;
	uint8_t *d;
	uint16_t csum;
	static const uint8_t bcast[6] = { 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };

	if (udp_len < 8U + 244U)
		return;
	bootp = udp + 8;
	bootp_len = udp_len - 8U;
	if (bootp[0] != 1 || bootp[1] != 1 || bootp[2] != 6 ||
	    be32_r(bootp + 236) != 0x63825363U)
		return;
	while (off < bootp_len) {
		uint8_t code = bootp[off++];
		uint8_t olen;
		if (code == 0xff)
			break;
		if (code == 0x00)
			continue;
		if (off >= bootp_len)
			break;
		olen = bootp[off++];
		if (off + olen > bootp_len)
			break;
		if (code == 53 && olen >= 1)
			msg_type = bootp[off];
		off += olen;
	}

	if (msg_type == 1)
		out_type = 2; /* DHCPOFFER */
	else if (msg_type == 3)
		out_type = 5; /* DHCPACK */
	else
		return;

	/* Direct-cable recovery: serve only the first client MAC that
	 * actually asks for an address (DISCOVER/REQUEST). Locking on
	 * any BOOTP packet (RELEASE/INFORM/foreign DISCOVER noise)
	 * would let a stray packet lock the owner PC out; answering
	 * every LAN host with the same 192.168.1.100 (and ourselves as
	 * gateway/DNS) would hijack a production LAN if the console is
	 * ever plugged into one. Changing the direct-connected PC
	 * therefore requires rebooting BootWeb. */
	{
		static uint8_t dhcp_client_mac[6];
		static int dhcp_client_set;
		if (!dhcp_client_set) {
			bw_memcpy(dhcp_client_mac, bootp + 28, 6);
			dhcp_client_set = 1;
		} else if (bw_memcmp(dhcp_client_mac, bootp + 28, 6) != 0) {
			return;
		}
	}

	bw_memset(resp, 0, sizeof(resp));
	d = resp + 8;
	d[0] = 2; /* BOOTREPLY */
	d[1] = 1;
	d[2] = 6;
	bw_memcpy(d + 4, bootp + 4, 4); /* xid */
	be32_w(d + 16, IP_DHCP_CLIENT); /* yiaddr = 192.168.1.100 */
	be32_w(d + 20, IP_ADDR_1_1);    /* siaddr */
	bw_memcpy(d + 28, bootp + 28, 16); /* chaddr */
	be32_w(d + 236, 0x63825363U);

	opt_off = 240;
	d[opt_off++] = 53; d[opt_off++] = 1; d[opt_off++] = out_type;
	d[opt_off++] = 54; d[opt_off++] = 4; be32_w(d + opt_off, IP_ADDR_1_1); opt_off += 4;
	d[opt_off++] = 1;  d[opt_off++] = 4; be32_w(d + opt_off, 0xffffff00U); opt_off += 4;
	d[opt_off++] = 3;  d[opt_off++] = 4; be32_w(d + opt_off, IP_ADDR_1_1); opt_off += 4;
	d[opt_off++] = 51; d[opt_off++] = 4; be32_w(d + opt_off, 3600U); opt_off += 4;
	d[opt_off++] = 255;

	{
		uint32_t tot_udp = 8U + opt_off;
		if (tot_udp < 308U)
			tot_udp = 308U;
		resp[0] = 0; resp[1] = 67;
		resp[2] = 0; resp[3] = 68;
		resp[4] = (uint8_t)(tot_udp >> 8);
		resp[5] = (uint8_t)tot_udp;
		csum = l4_csum(IP_ADDR_1_1, 0xffffffffU, 17, resp, tot_udp);
		resp[6] = (uint8_t)(csum >> 8);
		resp[7] = (uint8_t)csum;
		send_ipv4_pkt(port, bcast, IP_ADDR_1_1, 0xffffffffU, 17, resp, tot_udp);
	}
}

/* ---------- Streaming TCP / HTTP Server ---------- */
#define TCP_SLOTS		4
#define TCP_MSS			1440U
#define TCP_RX_WND		32768U
#define TCP_FIN_F		0x01U
#define TCP_SYN_F		0x02U
#define TCP_RST_F		0x04U
#define TCP_PSH_F		0x08U
#define TCP_ACK_F		0x10U

enum tcp_st {
	TS_FREE = 0,
	TS_SYN_RCVD,
	TS_ESTAB,
	TS_FIN_WAIT,
};

struct tcp_conn {
	enum tcp_st state;
	uint32_t local_ip;
	uint32_t remote_ip;
	uint16_t local_port;
	uint16_t remote_port;
	int out_port;
	uint8_t remote_mac[6];

	uint32_t iss;
	uint32_t snd_una;
	uint32_t snd_nxt;
	uint32_t rcv_nxt;
	uint32_t peer_wnd;
	uint64_t last_tx_ms;
	uint64_t last_act_ms;

	/* HTTP Request state: single strict parse (http_parse.h)
	 * drives both upload recognition and dispatch. */
	uint8_t rx_hdr[4096];
	uint32_t rx_hdr_len;
	int rx_hdr_done;
	int rx_is_upload;
	uint32_t rx_content_len;
	uint32_t rx_body_got;
	uint64_t upload_deadline_ms; /* absolute, not activity-refreshed */
	struct bw_http_req req;
	/* Per-connection response buffers: no shared static JSON/msg
	 * that a second connection could overwrite mid-response. */
	char json[1664];
	char msg[384];
	char hdr_extra[160];

	/* HTTP Response state */
	char resp_hdr[384];
	uint32_t resp_hdr_len;
	const uint8_t *resp_body;
	uint32_t resp_body_len;
	int resp_bkp_mtd;     /* >= 0 if streaming mtd backup */
	uint32_t resp_total_len;
	int resp_active;
	int pending_reboot;
};

static struct tcp_conn g_conns[TCP_SLOTS];
static uint32_t g_iss_seed = 0x13572468U;
static volatile int g_reboot_requested;
static uint64_t g_reboot_at_ms;
static uint64_t g_reboot_deadline_ms; /* force reboot by then, FIN or not */

/* Physical-confirmation gate + single-owner resources.
 * g_upload_owner: conn index currently receiving into the shared
 * upload buffer, -1 = free. A pending gate operation additionally
 * protects the buffer from other owners (see parse_http_headers). */
static struct bw_gate g_gate;
static int g_upload_owner = -1;

static void tcp_pump_tx(struct tcp_conn *c);
static int conn_idx(struct tcp_conn *c);

/* Last-operation status, kept server-side so the page can poll
 * /api/op_status during a long synchronous execute (progress
 * callbacks pump the network) and recover the final result after
 * the execute connection drops or the page is refreshed. State:
 * 0 idle (never ran), 1 running, 2 done, 3 failed. */
static struct {
	int state;
	int op;
	uint32_t percent;
	uint32_t seq;
	char phase[64];
	char msg[256];
} g_op_status;
static uint64_t g_progress_last_pump_ms;
static int g_exec_conn = -1;	/* conn executing an operation */
static int g_exec_dead;		/* execute conn RST/closed mid-op */

static const char *op_name(int op)
{
	switch (op) {
	case BW_OP_REBUILD: return "重建 UBI";
	case BW_OP_FLASH: return "刷机";
	case BW_OP_UPDATE_BOOTWEB: return "BootWeb 自更新";
	case BW_OP_RESTORE: return "还原分区";
	case BW_OP_BOOT_OEM: return "进入原厂";
	case BW_OP_RESTORE_OEM: return "卸载 BootWeb";
	case BW_OP_BACKUP: return "备份下载";
	default: return "操作";
	}
}

static void op_status_begin(int op)
{
	g_op_status.state = 1;
	g_op_status.op = op;
	g_op_status.percent = 0;
	g_op_status.seq++;
	bw_strlcpy(g_op_status.phase, "正在执行", sizeof(g_op_status.phase));
	g_op_status.msg[0] = '\0';
	g_progress_last_pump_ms = 0;
}

static void op_status_finish(int ok, const char *msg)
{
	g_op_status.state = ok ? 2 : 3;
	g_op_status.percent = ok ? 100U : g_op_status.percent;
	bw_strlcpy(g_op_status.phase, ok ? "完成" : "失败",
		   sizeof(g_op_status.phase));
	bw_strlcpy(g_op_status.msg, msg ? msg : "",
		   sizeof(g_op_status.msg));
}

/* Progress sink called from flash/rebuild loops. Updates the
 * status and, throttled, pumps RX/TX so /api/op_status polls are
 * answered while the synchronous operation runs. Dispatch during
 * a running operation is restricted to read-only status routes
 * (see dispatch_http_request), so this cannot nest an execute. */
void bw_progress_report(const char *phase, uint32_t done, uint32_t total)
{
	uint64_t now;
	int i;
	if (g_op_status.state != 1)
		return;
	bw_strlcpy(g_op_status.phase, phase, sizeof(g_op_status.phase));
	if (total != 0U) {
		uint32_t pct = (uint32_t)(((uint64_t)done * 100ULL) / total);
		g_op_status.percent = pct > 100U ? 100U : pct;
	}
	now = get_time_ms();
	if (now - g_progress_last_pump_ms < 150ULL)
		return;
	g_progress_last_pump_ms = now;
	bw_eth_poll();
	bw_eth_tx_reclaim();
	for (i = 0; i < TCP_SLOTS; i++) {
		if (g_conns[i].state != TS_FREE && g_conns[i].resp_active)
			tcp_pump_tx(&g_conns[i]);
	}
}

/* 128 KiB cache for streaming MTD backups (mtd0..mtd10).
 * Only one backup stream may be active; enforced at execute. */
#define MAX_MTD_PARTS		11U	/* both board tables: 11 entries */
static uint8_t g_bkp_blk_buf[NAND_BLOCK_SIZE];
static int g_bkp_cached_mtd = -1;
static uint32_t g_bkp_cached_lidx = 0xffffffffU;
static uint16_t g_bkp_good_pool[NAND_TOTAL_BLOCKS];
static uint16_t g_bkp_good_cnt[MAX_MTD_PARTS];
static uint8_t g_bkp_map_ready[MAX_MTD_PARTS];

static uint32_t prepare_mtd_backup_map(int mtd_idx)
{
	uint32_t cnt = 0, start_blk, nr_blks, i, good;
	const struct mtd_info_entry *tbl = get_mtd_table(&cnt);

	if (mtd_idx < 0 || (uint32_t)mtd_idx >= cnt || (uint32_t)mtd_idx >= MAX_MTD_PARTS)
		return 0;

	start_blk = tbl[mtd_idx].offset / NAND_BLOCK_SIZE;
	nr_blks = tbl[mtd_idx].size / NAND_BLOCK_SIZE;
	if (nr_blks == 0U || start_blk + nr_blks > NAND_TOTAL_BLOCKS)
		return 0;

	if (!g_bkp_map_ready[mtd_idx]) {
		good = 0U;
		for (i = 0U; i < nr_blks; i++) {
			if (!nand_block_is_bad(start_blk + i))
				g_bkp_good_pool[start_blk + good++] = (uint16_t)(start_blk + i);
		}
		g_bkp_good_cnt[mtd_idx] = (uint16_t)good;
		g_bkp_map_ready[mtd_idx] = 1U;
	}
	return (uint32_t)g_bkp_good_cnt[mtd_idx] * NAND_BLOCK_SIZE;
}

static int read_mtd_backup_slice(int mtd_idx, uint32_t off, uint8_t *dst, uint32_t len)
{
	uint32_t cnt = 0, start_blk = 0, done = 0;
	const struct mtd_info_entry *tbl = get_mtd_table(&cnt);

	if (mtd_idx < 0 || (uint32_t)mtd_idx >= cnt || (uint32_t)mtd_idx >= MAX_MTD_PARTS ||
	    !g_bkp_map_ready[mtd_idx])
		return -1;
	start_blk = tbl[mtd_idx].offset / NAND_BLOCK_SIZE;

	while (done < len) {
		uint32_t lidx = (off + done) / NAND_BLOCK_SIZE;
		uint32_t in_blk = (off + done) % NAND_BLOCK_SIZE;
		uint32_t take = NAND_BLOCK_SIZE - in_blk;
		if (take > len - done)
			take = len - done;

		if (lidx >= g_bkp_good_cnt[mtd_idx]) {
			bw_memset(dst + done, 0xff, take);
			done += take;
			continue;
		}

		if (g_bkp_cached_mtd != mtd_idx || g_bkp_cached_lidx != lidx) {
			uint32_t phys_blk = g_bkp_good_pool[start_blk + lidx];
			uint32_t p;
			for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
				/* ECC/IO error: abort the download instead of
				 * silently FF-filling a "successful" backup. */
				if (nand_read_page(phys_blk, p,
						   g_bkp_blk_buf + p * NAND_PAGE_SIZE) != 0) {
					g_bkp_cached_mtd = -1;
					return -1;
				}
			}
			g_bkp_cached_mtd = mtd_idx;
			g_bkp_cached_lidx = lidx;
		}
		bw_memcpy(dst + done, g_bkp_blk_buf + in_blk, take);
		done += take;
	}
	return 0;
}

/* Preflight: every good block of the partition must be readable
 * (ECC included) before we promise a Content-Length. Returns 0 ok. */
static int backup_preflight(int mtd_idx)
{
	static uint8_t pg[NAND_PAGE_SIZE];
	uint32_t cnt = 0, start_blk, lidx, p;
	const struct mtd_info_entry *tbl = get_mtd_table(&cnt);

	if (mtd_idx < 0 || (uint32_t)mtd_idx >= cnt ||
	    prepare_mtd_backup_map(mtd_idx) == 0U)
		return -1;
	start_blk = tbl[mtd_idx].offset / NAND_BLOCK_SIZE;
	for (lidx = 0; lidx < g_bkp_good_cnt[mtd_idx]; lidx++) {
		uint32_t phys_blk = g_bkp_good_pool[start_blk + lidx];
		for (p = 0; p < NAND_PAGES_PER_BLK; p++) {
			if (nand_read_page(phys_blk, p, pg) != 0)
				return -1;
		}
	}
	g_bkp_cached_mtd = -1;
	g_bkp_cached_lidx = 0xffffffffU;
	return 0;
}

static void tcp_send_seg(struct tcp_conn *c, uint8_t flags, uint32_t seq,
			 const uint8_t *data, uint32_t dlen)
{
	static uint8_t seg[20 + TCP_MSS];
	uint32_t tot = 20U + dlen;
	uint16_t csum;
	uint32_t wnd = TCP_RX_WND;

	if (dlen > TCP_MSS)
		return;

	bw_memset(seg, 0, 20);
	seg[0] = (uint8_t)(c->local_port >> 8);
	seg[1] = (uint8_t)c->local_port;
	seg[2] = (uint8_t)(c->remote_port >> 8);
	seg[3] = (uint8_t)c->remote_port;
	be32_w(seg + 4, seq);
	be32_w(seg + 8, (flags & TCP_ACK_F) ? c->rcv_nxt : 0U);
	seg[12] = 0x50; /* 20 byte header */
	seg[13] = flags;
	if (c->rx_is_upload && c->rx_body_got < c->rx_content_len) {
		uint32_t left = c->rx_content_len - c->rx_body_got;
		if (left < wnd)
			wnd = (left < 16384U) ? 16384U : left;
	}
	seg[14] = (uint8_t)(wnd >> 8);
	seg[15] = (uint8_t)wnd;

	if (dlen)
		bw_memcpy(seg + 20, data, dlen);

	csum = l4_csum(c->local_ip, c->remote_ip, 6, seg, tot);
	seg[16] = (uint8_t)(csum >> 8);
	seg[17] = (uint8_t)csum;

	send_ipv4_pkt(c->out_port, c->remote_mac, c->local_ip, c->remote_ip, 6, seg, tot);
}

static void tcp_send_rst(int port, const uint8_t dst_mac[6], uint32_t src_ip,
			 uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
			 uint32_t seq, uint32_t ack, uint8_t in_flags)
{
	struct tcp_conn tmp;
	bw_memset(&tmp, 0, sizeof(tmp));
	tmp.out_port = port;
	bw_memcpy(tmp.remote_mac, dst_mac, 6);
	tmp.local_ip = src_ip;
	tmp.remote_ip = dst_ip;
	tmp.local_port = src_port;
	tmp.remote_port = dst_port;
	if (in_flags & TCP_ACK_F) {
		tcp_send_seg(&tmp, TCP_RST_F, ack, NULL, 0);
	} else {
		tmp.rcv_nxt = seq + 1U;
		tcp_send_seg(&tmp, TCP_RST_F | TCP_ACK_F, 0, NULL, 0);
	}
}

static void tcp_pump_tx(struct tcp_conn *c)
{
	uint64_t now = get_time_ms();
	uint32_t base_seq = c->iss + 1U;
	uint32_t max_in_flight = 6U * TCP_MSS;
	uint32_t wnd = c->peer_wnd ? c->peer_wnd : TCP_MSS;

	if (!c->resp_active)
		return;
	if (wnd < max_in_flight)
		max_in_flight = wnd;

	if ((int32_t)(c->snd_nxt - c->snd_una) > 0 &&
	    now > c->last_tx_ms && (now - c->last_tx_ms) > 250ULL) {
		/* Retransmit from snd_una */
		c->snd_nxt = c->snd_una;
	}

	while ((c->snd_nxt - c->snd_una) < max_in_flight) {
		uint32_t off = c->snd_nxt - base_seq;
		if (off < c->resp_total_len) {
			static uint8_t pkt_buf[TCP_MSS];
			uint32_t chunk = c->resp_total_len - off;
			uint32_t copied = 0;
			if (chunk > TCP_MSS)
				chunk = TCP_MSS;

			while (copied < chunk) {
				uint32_t cur = off + copied;
				uint32_t take = chunk - copied;
				if (cur < c->resp_hdr_len) {
					if (take > c->resp_hdr_len - cur)
						take = c->resp_hdr_len - cur;
					bw_memcpy(pkt_buf + copied, c->resp_hdr + cur, take);
				} else {
					uint32_t boff = cur - c->resp_hdr_len;
					if (c->resp_bkp_mtd >= 0) {
						if (read_mtd_backup_slice(c->resp_bkp_mtd, boff,
									  pkt_buf + copied, take) != 0) {
							/* Truncate visibly: RST, no FIN,
							 * client sees incomplete body. */
							bprintf("[BootWeb] backup read error, aborting download\n");
							c->resp_active = 0;
							if (g_op_status.state == 1 &&
							    g_op_status.op == BW_OP_BACKUP)
								op_status_finish(0, "备份下载中断：分区读取错误");
							if (g_exec_conn == conn_idx(c))
								g_exec_conn = -1;
							tcp_send_seg(c, TCP_RST_F | TCP_ACK_F,
								     c->snd_nxt, NULL, 0);
							c->state = TS_FREE;
							return;
						}
					} else {
						bw_memcpy(pkt_buf + copied,
							  c->resp_body + boff, take);
					}
				}
				copied += take;
			}
			{
				uint8_t fl = TCP_ACK_F;
				if (off + chunk >= c->resp_total_len)
					fl |= TCP_PSH_F | TCP_FIN_F;
				tcp_send_seg(c, fl, c->snd_nxt, pkt_buf, chunk);
				c->snd_nxt += chunk;
				if (fl & TCP_FIN_F) {
					c->snd_nxt += 1U;
					c->state = TS_FIN_WAIT;
				}
				c->last_tx_ms = now;
			}
			if (c->state == TS_FIN_WAIT)
				break;
		} else {
			break;
		}
	}
}

static const char *http_reason(int code)
{
	switch (code) {
	case 200: return "OK";
	case 202: return "Accepted";
	case 400: return "Bad Request";
	case 403: return "Forbidden";
	case 404: return "Not Found";
	case 409: return "Conflict";
	case 413: return "Payload Too Large";
	case 431: return "Request Header Fields Too Large";
	default: return "Error";
	}
}

static void start_http_resp(struct tcp_conn *c, int code, const char *ctype,
			    const char *extra_hdr, const uint8_t *body,
			    uint32_t body_len, int bkp_mtd)
{
	c->resp_hdr_len = (uint32_t)bsnprintf(
		c->resp_hdr, sizeof(c->resp_hdr),
		"HTTP/1.1 %d %s\r\n"
		"Content-Type: %s\r\n"
		"Content-Length: %u\r\n"
		"Connection: close\r\n"
		"Cache-Control: no-store\r\n"
		"%s\r\n",
		code, http_reason(code), ctype, body_len,
		extra_hdr ? extra_hdr : "");
	c->resp_body = body;
	c->resp_body_len = body_len;
	c->resp_bkp_mtd = bkp_mtd;
	c->resp_total_len = c->resp_hdr_len + body_len;
	c->resp_active = 1;
	tcp_pump_tx(c);
}

static int conn_idx(struct tcp_conn *c)
{
	return (int)(c - g_conns);
}

/* JSON {"ok":bool,"msg":"..."} with minimal escaping, per-conn buffer. */
static void resp_json_msg(struct tcp_conn *c, int code, int ok, const char *msg)
{
	uint32_t pos = 0;
	const char *p;
	pos += (uint32_t)bsnprintf(c->json + pos, sizeof(c->json) - pos,
				   "{\"ok\":%s,\"msg\":\"", ok ? "true" : "false");
	for (p = msg; *p != '\0' && pos + 8U < sizeof(c->json); p++) {
		if (*p == '"' || *p == '\\') {
			c->json[pos++] = '\\';
			c->json[pos++] = *p;
		} else if ((uint8_t)*p < 0x20U) {
			pos += (uint32_t)bsnprintf(c->json + pos,
						   sizeof(c->json) - pos,
						   "\\u%04x", (uint8_t)*p);
		} else {
			c->json[pos++] = *p;
		}
	}
	bsnprintf(c->json + pos, sizeof(c->json) - pos, "\"}");
	start_http_resp(c, code, "application/json", NULL,
			(const uint8_t *)c->json, (uint32_t)bw_strlen(c->json), -1);
}

static void resp_pending(struct tcp_conn *c)
{
	uint64_t remain = bw_gate_session_remaining_ms(
		&g_gate, get_time_ms(), c->remote_ip, c->remote_mac);
	int auto_confirmed = remain != 0;
	bsnprintf(c->json, sizeof(c->json),
		  "{\"ok\":true,\"pending\":true,\"auto_confirmed\":%s,"
		  "\"session_remaining_s\":%u,\"op_seq\":%u,\"msg\":\"%s\"}",
		  auto_confirmed ? "true" : "false",
		  (unsigned)(remain / 1000ULL), g_op_status.seq,
		  auto_confirmed ?
		  "会话已授权，本次操作自动确认，无需再按 Reset" :
		  "已登记待确认操作：请在 30 秒内按住设备恢复按键（Reset）1 秒完成物理确认（确认后 10 分钟内本机操作免重复按键），然后页面将自动执行");
	start_http_resp(c, 202, "application/json", NULL,
			(const uint8_t *)c->json, (uint32_t)bw_strlen(c->json), -1);
}

/* Arm a destructive/sensitive operation. Nothing executes here. */
static void arm_op(struct tcp_conn *c, enum bw_gate_op op, uint32_t mtd_idx,
		   uint32_t content_len, uint32_t content_crc)
{
	if (g_reboot_deadline_ms != 0U) {
		resp_json_msg(c, 409, 0, "设备即将重启，不再接受新的待确认操作");
		return;
	}
	if (bw_gate_arm(&g_gate, get_time_ms(), op, mtd_idx,
			content_len, content_crc, c->remote_ip, c->remote_mac) != 0) {
		resp_json_msg(c, 409, 0,
			      "已有其他客户端登记的待确认操作，请等待其完成或超时（30 秒）");
		return;
	}
	bprintf("[BootWeb] gate armed op=%d mtd=%u len=%u owner=%u.%u.%u.%u mac=%02x:%02x:%02x:%02x:%02x:%02x\n",
		(int)op, mtd_idx, content_len,
		(c->remote_ip >> 24) & 0xffU, (c->remote_ip >> 16) & 0xffU,
		(c->remote_ip >> 8) & 0xffU, c->remote_ip & 0xffU,
		c->remote_mac[0], c->remote_mac[1], c->remote_mac[2],
		c->remote_mac[3], c->remote_mac[4], c->remote_mac[5]);
	resp_pending(c);
}

static int backup_stream_active(void)
{
	int i;
	for (i = 0; i < TCP_SLOTS; i++) {
		if (g_conns[i].state != TS_FREE && g_conns[i].resp_active &&
		    g_conns[i].resp_bkp_mtd >= 0)
			return 1;
	}
	return 0;
}

/* Execute an authorized operation. All underlying functions
 * re-validate (image structure, OEM interlock) at execute time. */
static void execute_op(struct tcp_conn *c, enum bw_gate_op op,
		       uint32_t mtd_idx, uint32_t content_len)
{
	int rc = -1;
	c->msg[0] = '\0';
	op_status_begin((int)op);
	g_exec_conn = conn_idx(c);
	g_exec_dead = 0;
	bw_progress_report("正在执行，请勿断电", 0, 0);

	switch (op) {
	case BW_OP_REBUILD:
		rc = ubi_rebuild_partition(c->msg, sizeof(c->msg));
		break;
	case BW_OP_FLASH:
		rc = mtd8_flash_image((const uint8_t *)UPLOAD_BUF_ADDR,
				      content_len, c->msg, sizeof(c->msg));
		break;
	case BW_OP_UPDATE_BOOTWEB:
		rc = bootweb_self_update((const uint8_t *)UPLOAD_BUF_ADDR,
					 content_len, c->msg, sizeof(c->msg));
		break;
	case BW_OP_RESTORE:
		rc = mtd_restore_partition(mtd_idx,
					   (const uint8_t *)UPLOAD_BUF_ADDR,
					   content_len, c->msg, sizeof(c->msg));
		break;
	case BW_OP_BOOT_OEM:
		rc = bootweb_boot_oem_once(c->msg, sizeof(c->msg));
		if (rc == 0) {
			c->pending_reboot = 1;
			/* Hard deadline: a hung connection must not keep
			 * the session (and OEM selector) alive for
			 * further destructive operations. */
			g_reboot_deadline_ms = get_time_ms() + 15000ULL;
		}
		break;
	case BW_OP_RESTORE_OEM:
		rc = bootweb_restore_oem_boot(c->msg, sizeof(c->msg));
		if (rc == 0) {
			c->pending_reboot = 1;
			g_reboot_deadline_ms = get_time_ms() + 15000ULL;
		}
		break;
	case BW_OP_BACKUP: {
		uint32_t cnt = 0, bsz;
		const struct mtd_info_entry *tbl = get_mtd_table(&cnt);
		bsz = prepare_mtd_backup_map((int)mtd_idx);
		if (bsz == 0U || mtd_idx >= cnt) {
			op_status_finish(0, "无效的备份分区");
			g_exec_conn = -1;
			resp_json_msg(c, 400, 0, "无效的备份分区");
			return;
		}
		bw_progress_report("备份下载进行中", 0, 0);
		bsnprintf(c->hdr_extra, sizeof(c->hdr_extra),
			  "Content-Disposition: attachment; filename=\"mtd%u_%s.bin\"\r\n"
			  "X-BootWeb-Board: %s\r\n",
			  mtd_idx, tbl[mtd_idx].name, BOARD_SYSUPGRADE_BOARD);
		start_http_resp(c, 200, "application/octet-stream",
				c->hdr_extra, NULL, bsz, (int)mtd_idx);
		return;
	}
	default:
		op_status_finish(0, "未知操作");
		g_exec_conn = -1;
		resp_json_msg(c, 400, 0, "未知操作");
		return;
	}

	g_bkp_cached_mtd = -1;
	g_bkp_cached_lidx = 0xffffffffU;
	if (c->msg[0] == '\0')
		bsnprintf(c->msg, sizeof(c->msg), "%s",
			  rc == 0 ? "操作完成" : "操作失败");
	op_status_finish(rc == 0, c->msg);
	if (g_exec_dead) {
		/* Client vanished mid-operation: result stays in
		 * op_status for the next page load; do not write a
		 * response into the reserved slot. */
		if (c->pending_reboot && !g_reboot_requested) {
			g_reboot_requested = 1;
			g_reboot_at_ms = get_time_ms() + 150ULL;
		}
		g_exec_conn = -1;
		g_exec_dead = 0;
		c->state = TS_FREE;
		c->resp_active = 0;
		c->resp_bkp_mtd = -1;
		return;
	}
	g_exec_conn = -1;
	resp_json_msg(c, 200, rc == 0, c->msg);
}

static void dispatch_http_request(struct tcp_conn *c)
{
	const char *method = c->req.method;
	const char *path = c->req.path;
	int is_get = (bw_strcmp(method, "GET") == 0);
	int is_post = (bw_strcmp(method, "POST") == 0);

	/* Upload dispatch invariant: the shared buffer is only ever
	 * acted on when this connection received the full body. */
	if (c->rx_is_upload &&
	    (c->rx_body_got != c->rx_content_len ||
	     g_upload_owner != conn_idx(c))) {
		resp_json_msg(c, 409, 0, "上传状态异常，已拒绝执行");
		return;
	}

	/* While an operation runs (progress callbacks pump the
	 * network from inside execute), only read-only status routes
	 * are served; everything else is refused so a second click,
	 * upload or reboot cannot nest inside the running operation. */
	if (g_op_status.state == 1 &&
	    !(is_get && (bw_http_path_is(path, "/api/op_status") ||
			 bw_http_path_is(path, "/api/gate_status") ||
			 (bw_http_path_is(path, "/") && path[1] == '\0')))) {
		resp_json_msg(c, 409, 0,
			      "操作正在进行中，请等待完成，不要重复点击或断电");
		return;
	}

	if (is_get && bw_http_path_is(path, "/api/op_status")) {
		char esc_msg[512];
		uint32_t pos = 0;
		const char *s;
		for (s = g_op_status.msg; *s && pos + 8U < sizeof(esc_msg); s++) {
			if (*s == '"' || *s == '\\') {
				esc_msg[pos++] = '\\';
				esc_msg[pos++] = *s;
			} else if ((uint8_t)*s < 0x20U) {
				pos += (uint32_t)bsnprintf(esc_msg + pos,
					sizeof(esc_msg) - pos, "\\u%04x", (uint8_t)*s);
			} else {
				esc_msg[pos++] = *s;
			}
		}
		esc_msg[pos] = '\0';
		bsnprintf(c->json, sizeof(c->json),
			  "{\"ok\":true,\"state\":\"%s\",\"op\":%d,"
			  "\"op_name\":\"%s\",\"phase\":\"%s\","
			  "\"percent\":%u,\"seq\":%u,\"msg\":\"%s\"}",
			  g_op_status.state == 1 ? "running" :
			  g_op_status.state == 2 ? "done" :
			  g_op_status.state == 3 ? "failed" : "idle",
			  g_op_status.op, op_name(g_op_status.op),
			  g_op_status.phase, g_op_status.percent,
			  g_op_status.seq, esc_msg);
		start_http_resp(c, 200, "application/json", NULL,
				(const uint8_t *)c->json,
				(uint32_t)bw_strlen(c->json), -1);
		return;
	}

	if (is_get && bw_http_path_is(path, "/") && path[1] == '\0') {
		start_http_resp(c, 200, "text/html; charset=utf-8", NULL,
				(const uint8_t *)BOOTWEB_HTML,
				(uint32_t)(sizeof(BOOTWEB_HTML) - 1U), -1);
		return;
	}

	if (is_get && bw_http_path_is(path, "/api/info")) {
		int ubi_ready = 0, fw_ok = 0;
		uint32_t bad = 0, kbytes = 0, avg_ec = 0, cnt = 0, p;
		const struct mtd_info_entry *tbl = get_mtd_table(&cnt);
		int pos;

		ubi_get_status(&ubi_ready, &fw_ok, &bad, &kbytes, &avg_ec);
		pos = bsnprintf(c->json, sizeof(c->json),
				"{\"model\":\"%s\","
				"\"version\":\"%s\","
				"\"eth\":\"%s\","
				"\"board\":\"%s\","
				"\"link\":%d,"
				"\"ubi_ready\":%s,"
				"\"fw_ok\":%s,"
				"\"oem_k1_ok\":%s,"
				"\"oem_allowed\":%s,"
				"\"kernel_bytes\":%u,"
				"\"bad_blocks\":%u,"
				"\"avg_ec\":%u,"
				"\"parts\":[",
				hw_get_model_name(),
				BOOTWEB_VERSION,
				BOOTWEB_ETH_VARIANT, BOARD_ID,
				bw_eth_link_up(),
				ubi_ready ? "true" : "false",
				fw_ok ? "true" : "false",
				oem_k1_is_valid() ? "true" : "false",
				bootweb_oem_allowed(NULL, 0) ? "true" : "false",
				kbytes, bad, avg_ec);
		if (pos < 0 || (size_t)pos >= sizeof(c->json))
			pos = (int)sizeof(c->json) - 1;
		for (p = 0U; p < cnt && (size_t)pos + 64U < sizeof(c->json); p++) {
			int n = bsnprintf(c->json + pos, sizeof(c->json) - (size_t)pos,
					  "%s{\"idx\":%u,\"name\":\"%s\",\"size\":%u}",
					  p ? "," : "", p, tbl[p].name, tbl[p].size);
			if (n <= 0 || (size_t)(pos + n) >= sizeof(c->json))
				break;
			pos += n;
		}
		bsnprintf(c->json + pos, sizeof(c->json) - (size_t)pos, "]}");
		start_http_resp(c, 200, "application/json", NULL,
				(const uint8_t *)c->json,
				(uint32_t)bw_strlen(c->json), -1);
		return;
	}

	if (is_get && bw_http_path_is(path, "/api/gate_status")) {
		enum bw_gate_op op = BW_OP_NONE;
		uint32_t token = 0;
		enum bw_gate_state st = bw_gate_status(&g_gate, get_time_ms(),
						       c->remote_ip, c->remote_mac, &op, &token);
		{
			uint64_t remain = bw_gate_session_remaining_ms(
				&g_gate, get_time_ms(), c->remote_ip,
				c->remote_mac);
			if (st == BW_GATE_CONFIRMED && token != 0U) {
				/* Token only ever to the arming owner (MAC+IP). */
				bsnprintf(c->json, sizeof(c->json),
					  "{\"ok\":true,\"state\":\"confirmed\",\"op\":%d,"
					  "\"token\":\"%08x\",\"session_authorized\":%s,"
					  "\"session_remaining_s\":%u}",
					  (int)op, token,
					  remain != 0 ? "true" : "false",
					  (unsigned)(remain / 1000ULL));
			} else {
				bsnprintf(c->json, sizeof(c->json),
					  "{\"ok\":true,\"state\":\"%s\",\"op\":%d,"
					  "\"token\":null,\"session_authorized\":%s,"
					  "\"session_remaining_s\":%u}",
					  st == BW_GATE_ARMED ? "armed" :
					  st == BW_GATE_CONFIRMED ? "confirmed" : "idle",
					  (int)op, remain != 0 ? "true" : "false",
					  (unsigned)(remain / 1000ULL));
			}
		}
		start_http_resp(c, 200, "application/json", NULL,
				(const uint8_t *)c->json,
				(uint32_t)bw_strlen(c->json), -1);
		return;
	}

	if (is_get && bw_http_path_is(path, "/api/backup")) {
		resp_json_msg(c, 403, 0,
			      "备份下载需要物理确认：请从页面发起，确认后自动下载");
		return;
	}

	if (!is_post) {
		resp_json_msg(c, 404, 0, "404 Not Found");
		return;
	}

	/* POST routes below. Non-upload POSTs must have no body. */
	if (!c->rx_is_upload && c->req.content_len != 0U) {
		resp_json_msg(c, 400, 0, "该请求不应携带请求体");
		return;
	}

	if (bw_http_path_is(path, "/api/reboot")) {
		c->pending_reboot = 1;
		g_reboot_deadline_ms = get_time_ms() + 15000ULL;
		resp_json_msg(c, 200, 1,
			      "设备正在重启，请等待约 55~65 秒后访问 http://192.168.1.1/ ...");
		return;
	}

	if (bw_http_path_is(path, "/api/cancel")) {
		{
			int did = bw_gate_cancel(&g_gate, c->remote_ip,
						 c->remote_mac);
			resp_json_msg(c, 200, 1,
				did == 3 ? "已取消待确认操作，并撤销会话授权：下次操作需重新按住 Reset 确认" :
				did == 2 ? "已撤销会话授权：下次操作需重新按住 Reset 确认" :
				did == 1 ? "已取消待确认操作" :
				"没有可取消的操作，本次未做任何更改（如已换 IP，原会话仍按原地址计时过期）");
		}
		return;
	}

	if (bw_http_path_is(path, "/api/execute")) {
		uint32_t token = 0, crc_now = 0, mtd_idx = 0, len = 0;
		enum bw_gate_op op = BW_OP_NONE;
		enum bw_gate_state st;

		if (!bw_http_query_token(path, &token)) {
			resp_json_msg(c, 403, 0, "缺少或无效的确认令牌");
			return;
		}
		/* Pre-checks that must not consume the token. */
		st = bw_gate_status(&g_gate, get_time_ms(), c->remote_ip,
				    c->remote_mac, &op, NULL);
		if (st != BW_GATE_CONFIRMED) {
			resp_json_msg(c, 403, 0, "操作未确认或已超时，请重新发起并按住按键确认");
			return;
		}
		if (backup_stream_active()) {
			resp_json_msg(c, 409, 0, "备份下载进行中，请等待完成后再执行（确认令牌仍有效）");
			return;
		}
		if (g_upload_owner != -1) {
			resp_json_msg(c, 409, 0, "有上传正在进行中，请等待完成后再执行（确认令牌仍有效）");
			return;
		}
		if (op == BW_OP_BACKUP &&
		    backup_preflight((int)g_gate.mtd_idx) != 0) {
			resp_json_msg(c, 200, 0,
				      "备份预检失败：分区存在不可读/ECC 错误块，已中止下载（确认令牌仍有效，可重试）");
			return;
		}
		if (g_gate.content_len != 0U)
			crc_now = crc32_ieee((const void *)UPLOAD_BUF_ADDR,
					     g_gate.content_len);
		if (bw_gate_authorize(&g_gate, get_time_ms(), token,
				      c->remote_ip, c->remote_mac, crc_now,
				      &op, &mtd_idx, &len) != 0) {
			resp_json_msg(c, 403, 0,
				      "确认令牌/客户端/上传内容不匹配，已拒绝执行");
			return;
		}
		execute_op(c, op, mtd_idx, len);
		return;
	}

	if (bw_http_path_is(path, "/api/rebuild_ubi")) {
		arm_op(c, BW_OP_REBUILD, 0, 0, 0);
		return;
	}

	if (bw_http_path_is(path, "/api/boot_oem") ||
	    bw_http_path_is(path, "/api/restore_oem_boot")) {
		if (!bootweb_oem_allowed(c->msg, sizeof(c->msg))) {
			resp_json_msg(c, 403, 0, c->msg);
			return;
		}
		arm_op(c, bw_http_path_is(path, "/api/boot_oem") ?
		       BW_OP_BOOT_OEM : BW_OP_RESTORE_OEM, 0, 0, 0);
		return;
	}

	if (bw_http_path_is(path, "/api/arm_backup")) {
		uint32_t mtd_idx = 0, cnt = 0;
		get_mtd_table(&cnt);
		if (!bw_http_query_u32(path, "mtd", 99U, &mtd_idx) ||
		    mtd_idx >= cnt || prepare_mtd_backup_map((int)mtd_idx) == 0U) {
			resp_json_msg(c, 400, 0, "无效的备份分区");
			return;
		}
		arm_op(c, BW_OP_BACKUP, mtd_idx, 0, 0);
		return;
	}

	/* Upload arms: full body received (invariant above), strong
	 * pre-validation before asking for physical confirmation. */
	if (bw_http_path_is(path, "/api/flash")) {
		const uint8_t *img = (const uint8_t *)UPLOAD_BUF_ADDR;
		uint32_t len = c->rx_content_len;
		int ubi_ready = 0;
		struct bw_sysupgrade_info sinfo;
		struct bw_raw_ubi_info rinfo;

		ubi_get_status(&ubi_ready, NULL, NULL, NULL, NULL);
		if (!ubi_ready) {
			resp_json_msg(c, 200, 0,
				      "首次刷机请先执行「重建 UBI」，完成后再上传固件");
			return;
		}
		if (len >= 512U && bw_memcmp(img + 257, "ustar", 5) == 0) {
			if (bw_check_sysupgrade(img, len, &sinfo) != 0) {
				resp_json_msg(c, 200, 0,
					      "固件包校验失败：不是本机型 sysupgrade 包");
				return;
			}
		} else if (bw_check_raw_ubi(img, len, NAND_BLOCK_SIZE,
					    NAND_PAGE_SIZE, &rinfo) != 0) {
			resp_json_msg(c, 200, 0,
				      "固件校验失败：不是有效的 sysupgrade 或 UBI 镜像");
			return;
		}
		arm_op(c, BW_OP_FLASH, 0, len, crc32_ieee(img, len));
		return;
	}

	if (bw_http_path_is(path, "/api/update_bootweb")) {
		const uint8_t *img = (const uint8_t *)UPLOAD_BUF_ADDR;
		uint32_t len = c->rx_content_len;
		if (validate_bootweb_uimage(img, len, NULL,
					    c->msg, sizeof(c->msg)) != 0) {
			resp_json_msg(c, 200, 0, c->msg);
			return;
		}
		arm_op(c, BW_OP_UPDATE_BOOTWEB, 0, len, crc32_ieee(img, len));
		return;
	}

	if (bw_http_path_is(path, "/api/restore_mtd")) {
		const uint8_t *img = (const uint8_t *)UPLOAD_BUF_ADDR;
		uint32_t len = c->rx_content_len, mtd_idx = 0, cnt = 0;
		get_mtd_table(&cnt);
		if (!bw_http_query_u32(path, "mtd", 99U, &mtd_idx) ||
		    mtd_idx < FIRST_RESTORABLE_MTD_IDX || mtd_idx >= cnt) {
			resp_json_msg(c, 400, 0, "仅允许还原 mtd7~mtd10 原厂分区");
			return;
		}
		if (bw_check_restore_content(mtd_idx, img, len) != 0) {
			resp_json_msg(c, 200, 0,
				      "还原镜像内容校验失败（空白镜像或 kernel2 头部不识别）");
			return;
		}
		arm_op(c, BW_OP_RESTORE, mtd_idx, len, crc32_ieee(img, len));
		return;
	}

	resp_json_msg(c, 404, 0, "404 Not Found");
}

/*
 * Header completion handler. One strict parse (http_parse.h) decides
 * everything: upload recognition, limits, single-owner admission and
 * dispatch all consume the same result. Any parse error responds
 * with an explicit status and never dispatches.
 */
static void parse_http_headers(struct tcp_conn *c)
{
	int rc = bw_http_parse(c->rx_hdr, c->rx_hdr_len, &c->req);
	uint32_t max_upload = 0;
	int is_upload_route = 0;

	if (rc == BW_HTTP_E_INCOMPLETE) {
		if (c->rx_hdr_len >= sizeof(c->rx_hdr) - 1U) {
			c->rx_hdr_done = 1;
			resp_json_msg(c, 431, 0, "请求头过长");
		}
		return;
	}
	c->rx_hdr_done = 1;
	if (rc != BW_HTTP_OK) {
		int code = (rc == BW_HTTP_E_TOO_LARGE) ? 431 :
			   (rc == BW_HTTP_E_HOST || rc == BW_HTTP_E_ORIGIN) ? 403 : 400;
		resp_json_msg(c, code, 0,
			      code == 403 ? "Host/Origin 校验失败" :
			      code == 431 ? "请求头过长" : "请求格式无效");
		return;
	}
	c->rx_content_len = c->req.content_len;

	if (bw_strcmp(c->req.method, "POST") == 0) {
		if (bw_http_path_is(c->req.path, "/api/flash")) {
			is_upload_route = 1;
			max_upload = UPLOAD_MAX_SIZE;
		} else if (bw_http_path_is(c->req.path, "/api/update_bootweb")) {
			is_upload_route = 1;
			max_upload = BOOTWEB_MAX_UIMAGE_SIZE;
		} else if (bw_http_path_is(c->req.path, "/api/restore_mtd")) {
			is_upload_route = 1;
			max_upload = RESTORE_MAX_SIZE;
		}
	}

	if (!is_upload_route) {
		if (c->req.content_len != 0U &&
		    bw_strcmp(c->req.method, "GET") == 0) {
			resp_json_msg(c, 400, 0, "GET 请求不应携带请求体");
			return;
		}
		dispatch_http_request(c);
		return;
	}

	if (g_op_status.state == 1) {
		resp_json_msg(c, 409, 0,
			      "操作正在进行中，请等待完成，不要重复点击或断电");
		return;
	}

	/* Upload route admission. */
	if (!c->req.has_content_len || c->req.content_len == 0U) {
		resp_json_msg(c, 400, 0, "上传缺少 Content-Length 或大小为 0");
		return;
	}
	if (c->req.content_len > max_upload) {
		resp_json_msg(c, 413, 0, "上传文件超出大小限制");
		return;
	}
	if (g_upload_owner != -1 && g_upload_owner != conn_idx(c)) {
		resp_json_msg(c, 409, 0, "已有其他客户端正在上传，请等待完成");
		return;
	}
	/* A pending gate operation protects the upload buffer from
	 * other owners; the same owner may re-upload to replace it. */
	bw_gate_expire(&g_gate, get_time_ms());
	if (g_gate.state != BW_GATE_IDLE &&
	    !bw_gate_owner_match(&g_gate, c->remote_ip, c->remote_mac)) {
		resp_json_msg(c, 409, 0, "已有其他客户端的待确认操作，上传缓冲受保护");
		return;
	}

	c->rx_is_upload = 1;
	c->rx_body_got = 0;
	/* Absolute upload budget (not refreshed by activity): a
	 * slow-drip client cannot occupy the single upload buffer
	 * indefinitely. ~256 KiB/s floor plus 120 s slack, cap 15 min. */
	{
		uint64_t budget = 120000ULL + c->rx_content_len / 256ULL;
		if (budget > 900000ULL)
			budget = 900000ULL;
		c->upload_deadline_ms = get_time_ms() + budget;
	}
	g_upload_owner = conn_idx(c);
	{
		uint32_t extra = c->rx_hdr_len - c->req.hdr_len;
		if (extra != 0U) {
			uint32_t cp = extra > c->rx_content_len ?
				c->rx_content_len : extra;
			bw_memcpy((void *)UPLOAD_BUF_ADDR,
				  c->rx_hdr + c->req.hdr_len, cp);
			c->rx_body_got = cp;
		}
	}
	bprintf("[BootWeb] Receiving upload: %u bytes (%s)...\n",
		c->rx_content_len, c->req.path);
	if (c->rx_body_got >= c->rx_content_len) {
		tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
		dispatch_http_request(c);
		g_upload_owner = -1;
	}
}

/* backup_ok: 1 when a backup stream closed after full delivery
 * (FIN ack), 0 for RST/timeout/abort. The executing connection's
 * slot is reserved for the whole operation: RST/FIN only marks it
 * dead, eviction skips it, so execute_op never writes into a
 * recycled slot. */
static void conn_close_ex(struct tcp_conn *c, int backup_ok)
{
	if (g_upload_owner == conn_idx(c))
		g_upload_owner = -1;
	if (g_exec_conn == conn_idx(c)) {
		if (g_op_status.state == 1 &&
		    g_op_status.op == BW_OP_BACKUP) {
			op_status_finish(backup_ok,
				backup_ok ? "备份下载完成" :
					    "备份下载中断");
			g_exec_conn = -1;
		} else if (g_op_status.state == 1) {
			g_exec_dead = 1;
			c->resp_active = 0;
			return;
		} else {
			g_exec_conn = -1;
		}
	}
	c->state = TS_FREE;
	c->resp_active = 0;
	c->resp_bkp_mtd = -1;
}

static void conn_close(struct tcp_conn *c)
{
	conn_close_ex(c, 0);
}

static void handle_tcp(int port, const uint8_t *eth_src, uint32_t src_ip,
		       uint32_t dst_ip, const uint8_t *tcp, uint32_t tcp_len)
{
	uint16_t src_port, dst_port, hlen, dlen;
	uint32_t seq, ack, wnd;
	uint8_t flags;
	struct tcp_conn *c = NULL;
	int i;
	uint64_t now = get_time_ms();

	if (tcp_len < 20U)
		return;
	src_port = be16_r(tcp + 0);
	dst_port = be16_r(tcp + 2);
	seq = be32_r(tcp + 4);
	ack = be32_r(tcp + 8);
	hlen = (uint16_t)((tcp[12] >> 4) * 4U);
	flags = tcp[13];
	wnd = be16_r(tcp + 14);
	if (hlen < 20U || hlen > tcp_len)
		return;
	dlen = (uint16_t)(tcp_len - hlen);

	if (dst_port != 80U) {
		if (!(flags & TCP_RST_F))
			tcp_send_rst(port, eth_src, dst_ip, src_ip, dst_port, src_port,
				     seq, ack, flags);
		return;
	}

	for (i = 0; i < TCP_SLOTS; i++) {
		if (g_conns[i].state != TS_FREE &&
		    g_conns[i].remote_ip == src_ip &&
		    g_conns[i].remote_port == src_port &&
		    g_conns[i].local_ip == dst_ip &&
		    bw_memcmp(g_conns[i].remote_mac, eth_src, 6) == 0) {
			c = &g_conns[i];
			break;
		}
	}

	if (flags & TCP_RST_F) {
		/* Only an in-window RST closes the connection; a blind
		 * off-path RST must not kill an upload/backup session. */
		if (c && (int32_t)(seq - c->rcv_nxt) >= 0 &&
		    (int32_t)(seq - c->rcv_nxt) <= (int32_t)TCP_RX_WND)
			conn_close(c);
		return;
	}

	if (flags & TCP_SYN_F) {
		if (c) {
			/* SYN for an existing tuple+MAC: retransmit gets
			 * SYN-ACK again; anything else is ignored. Never
			 * reset a live connection here: that would bypass
			 * the eviction protection for upload/backup and
			 * hang g_upload_owner. */
			if (c->state == TS_SYN_RCVD && seq + 1U == c->rcv_nxt)
				tcp_send_seg(c, TCP_SYN_F | TCP_ACK_F, c->iss, NULL, 0);
			else if (c->state == TS_ESTAB)
				tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
			return;
		}
		if (!c) {
			int oldest = -1;
			for (i = 0; i < TCP_SLOTS; i++) {
				if (g_conns[i].state == TS_FREE) {
					c = &g_conns[i];
					break;
				}
				/* Protected: receiving upload, streaming
				 * backup, or sending a response. */
				if (g_upload_owner == i || g_exec_conn == i ||
				    (g_conns[i].resp_active &&
				     g_conns[i].resp_bkp_mtd >= 0))
					continue;
				if (oldest < 0 ||
				    g_conns[i].last_act_ms < g_conns[oldest].last_act_ms)
					oldest = i;
			}
			if (!c && oldest >= 0) {
				conn_close(&g_conns[oldest]);
				c = &g_conns[oldest];
			}
			if (!c) {
				tcp_send_rst(port, eth_src, dst_ip, src_ip,
					     dst_port, src_port, seq, ack, flags);
				return;
			}
		}
		bw_memset(c, 0, sizeof(*c));
		c->state = TS_SYN_RCVD;
		c->local_ip = dst_ip;
		c->remote_ip = src_ip;
		c->local_port = 80U;
		c->remote_port = src_port;
		c->out_port = port;
		bw_memcpy(c->remote_mac, eth_src, 6);
		/* ISS from timer + peer + MAC through xorshift; bare-metal
		 * entropy is weak, this only defeats trivial prediction. */
		g_iss_seed ^= (uint32_t)now ^ (uint32_t)(now >> 32) ^
			      src_ip ^ ((uint32_t)src_port << 16) ^
			      ((uint32_t)g_mac[4] << 8) ^ g_mac[5];
		g_iss_seed ^= g_iss_seed << 13;
		g_iss_seed ^= g_iss_seed >> 17;
		g_iss_seed ^= g_iss_seed << 5;
		c->iss = g_iss_seed;
		c->snd_una = c->iss;
		c->snd_nxt = c->iss + 1U;
		c->rcv_nxt = seq + 1U;
		c->peer_wnd = wnd ? wnd : TCP_MSS;
		c->last_act_ms = now;
		c->last_tx_ms = now;
		tcp_send_seg(c, TCP_SYN_F | TCP_ACK_F, c->iss, NULL, 0);
		return;
	}

	if (!c) {
		tcp_send_rst(port, eth_src, dst_ip, src_ip, dst_port, src_port,
			     seq, ack, flags);
		return;
	}

	c->out_port = port;
	c->last_act_ms = now;
	c->peer_wnd = wnd ? wnd : c->peer_wnd;

	if (flags & TCP_ACK_F) {
		if (c->state == TS_SYN_RCVD && ack == c->iss + 1U) {
			c->state = TS_ESTAB;
			c->snd_una = ack;
		} else if ((int32_t)(ack - c->snd_una) > 0 &&
			   (int32_t)(ack - c->snd_nxt) <= 0) {
			c->snd_una = ack;
			if (c->state == TS_FIN_WAIT &&
			    c->snd_una == c->iss + 1U + c->resp_total_len + 1U) {
				if (c->pending_reboot && !g_reboot_requested) {
					g_reboot_requested = 1;
					g_reboot_at_ms = now + 150ULL;
				}
				conn_close_ex(c, 1);
				return;
			}
		}
	}

	if (dlen > 0 && c->state != TS_ESTAB && c->state != TS_FIN_WAIT) {
		/* No dispatch before the handshake completes (ACK+data
		 * in one segment already transitioned above). */
		tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
		return;
	}
	if (dlen > 0) {
		const uint8_t *payload = tcp + hlen;
		if (seq == c->rcv_nxt) {
			c->rcv_nxt += dlen;
			if (!c->rx_hdr_done) {
				uint32_t before = c->rx_hdr_len;
				uint32_t cp = dlen;
				if (c->rx_hdr_len + cp > sizeof(c->rx_hdr) - 1U)
					cp = sizeof(c->rx_hdr) - 1U - c->rx_hdr_len;
				if (cp) {
					bw_memcpy(c->rx_hdr + c->rx_hdr_len, payload, cp);
					c->rx_hdr_len += cp;
				}
				parse_http_headers(c);
				/* Segment bytes past the copied header buffer
				 * are body continuation; skip exactly the body
				 * bytes already taken from rx_hdr extra. */
				if (c->rx_hdr_done && c->rx_is_upload &&
				    c->rx_body_got < c->rx_content_len) {
					uint32_t stream_pos = c->req.hdr_len + c->rx_body_got;
					if (stream_pos >= before &&
					    stream_pos - before < dlen) {
						uint32_t skip = stream_pos - before;
						uint32_t rem = c->rx_content_len - c->rx_body_got;
						uint32_t bcp = dlen - skip;
						if (bcp > rem)
							bcp = rem;
						if (g_op_status.state != 1)
							bw_memcpy((void *)(UPLOAD_BUF_ADDR + c->rx_body_got),
								  payload + skip, bcp);
						c->rx_body_got += bcp;
					}
					if (c->rx_body_got >= c->rx_content_len) {
						tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
						dispatch_http_request(c);
						g_upload_owner = -1;
					}
				}
				if (c->rx_hdr_done && !c->resp_active)
					tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
			} else if (c->rx_is_upload && c->rx_body_got < c->rx_content_len) {
				uint32_t rem = c->rx_content_len - c->rx_body_got;
				uint32_t cp = (dlen > rem) ? rem : dlen;
				if (g_op_status.state != 1)
					bw_memcpy((void *)(UPLOAD_BUF_ADDR + c->rx_body_got), payload, cp);
				c->rx_body_got += cp;
				tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
				if (c->rx_body_got >= c->rx_content_len) {
					dispatch_http_request(c);
					g_upload_owner = -1;
				}
			} else {
				tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
			}
		} else {
			/* Out-of-order or duplicate: ACK current rcv_nxt. */
			tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
		}
	}

	if (flags & TCP_FIN_F) {
		int fin_in_seq = (seq == c->rcv_nxt);
		if (fin_in_seq)
			c->rcv_nxt += 1U;
		if (fin_in_seq && c->rx_is_upload &&
		    c->rx_body_got < c->rx_content_len) {
			/* Peer gave up mid-upload: release the single
			 * upload owner now, not after idle timeout. */
			tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
			conn_close(c);
			return;
		}
		if (c->pending_reboot && !g_reboot_requested) {
			g_reboot_requested = 1;
			g_reboot_at_ms = now + 150ULL;
		}
		tcp_send_seg(c, TCP_ACK_F, c->snd_nxt, NULL, 0);
		if (c->state == TS_FIN_WAIT) {
			/* Backup counts complete only when every byte
			 * (and our FIN) was ACKed; a peer FIN before
			 * full ACK is an aborted download. */
			conn_close_ex(c, c->snd_una ==
				c->iss + 1U + c->resp_total_len + 1U);
			return;
		}
	}

	if (c->resp_active)
		tcp_pump_tx(c);
}

static void process_eth_frame(int port, const uint8_t *pkt, uint32_t len)
{
	uint16_t ethertype;
	const uint8_t *ip;
	uint32_t ihl, tot_len, src_ip, dst_ip;
	uint8_t proto;

	if (len < 14U)
		return;
	ethertype = be16_r(pkt + 12);
	if (ethertype == 0x0806U) {
		handle_arp(port, pkt, len);
		return;
	}
	if (ethertype != 0x0800U || len < 34U)
		return;

	ip = pkt + 14;
	if ((ip[0] >> 4) != 4U)
		return;
	ihl = (uint32_t)(ip[0] & 0x0fU) * 4U;
	tot_len = be16_r(ip + 2);
	if (ihl < 20U || tot_len < ihl || 14U + tot_len > len)
		return;

	proto = ip[9];
	src_ip = be32_r(ip + 12);
	dst_ip = be32_r(ip + 16);

	if (proto == 17U && tot_len >= ihl + 8U) {
		const uint8_t *udp = ip + ihl;
		if (be16_r(udp + 2) == 67U)
			handle_dhcp(port, udp, tot_len - ihl);
		return;
	}

	if (!is_our_ip(dst_ip))
		return;

	if (proto == 1U)
		handle_icmp(port, pkt + 6, src_ip, dst_ip, ip + ihl, tot_len - ihl);
	else if (proto == 6U)
		handle_tcp(port, pkt + 6, src_ip, dst_ip, ip + ihl, tot_len - ihl);
}

void bootweb_server_run(const uint8_t mac[6], const char *sn)
{
	uint64_t last_phy_ms = 0, last_led_ms = 0, last_tcp_ms = 0;
	int led_on = 1;

	(void)sn;
	bw_memcpy(g_mac, mac, 6);
	bw_memset(g_conns, 0, sizeof(g_conns));
	bw_gate_init(&g_gate);
	g_upload_owner = -1;
	g_iss_seed ^= (uint32_t)get_time_ms() ^
		      ((uint32_t)mac[2] << 16) ^ ((uint32_t)mac[4] << 8) ^ mac[5];
	g_reboot_requested = 0;
	g_reboot_deadline_ms = 0;
	g_bkp_cached_mtd = -1;
	g_bkp_cached_lidx = 0xffffffffU;
	bw_memset(g_bkp_map_ready, 0, sizeof(g_bkp_map_ready));

	bprintf("[BootWeb] Starting HTTP Recovery Server (http://192.168.1.1/) %s %s\n",
		BOOTWEB_ETH_VARIANT_MARKER, BOARD_MARKER);

	ubi_get_status(NULL, NULL, NULL, NULL, NULL);
	if (bw_eth_init(g_mac) != 0) {
		/* Fail-closed diagnostic state: no network, but the
		 * loop below keeps LED blink, gate button polling and
		 * reboot-deadline handling alive.  Never fall through
		 * to OEM boot from here. */
		bprintf("[BootWeb] ERROR: eth backend %s init failed, recovery console offline (serial/LED only)\n",
			BOOTWEB_ETH_VARIANT);
	}
	led_set(GPIO_LED_FAULT, 1);
	led_set(GPIO_LED_POWER, 1);

	for (;;) {
		uint64_t now = get_time_ms();
		int i;

		bw_eth_poll();
		bw_eth_tx_reclaim();
		now = get_time_ms();

		/* Physical confirmation: poll every loop iteration so a
		 * 1 s hold is sampled densely. LED: fast blink while
		 * armed, solid while confirmed, slow blink otherwise. */
		if (bw_gate_poll_button(&g_gate, now,
					recovery_button_pressed() >= 0))
			bprintf("[BootWeb] gate confirmed op=%d by physical button\n",
				(int)g_gate.op);
		bw_gate_expire(&g_gate, now);

		if (now - last_tcp_ms >= 50ULL) {
			last_tcp_ms = now;
			for (i = 0; i < TCP_SLOTS; i++) {
				if (g_conns[i].state != TS_FREE) {
					if (g_conns[i].resp_active)
						tcp_pump_tx(&g_conns[i]);
					if (now > g_conns[i].last_act_ms &&
					    (now - g_conns[i].last_act_ms) > 30000ULL)
						conn_close(&g_conns[i]);
				}
			}
		}

		if (now - last_phy_ms >= 500ULL) {
			last_phy_ms = now;
			bw_eth_phy_poll();
		}

		{
			uint64_t period = (g_gate.state == BW_GATE_ARMED) ? 100ULL : 350ULL;
			if (now - last_led_ms >= period) {
				last_led_ms = now;
				led_on = !led_on;
				led_set(GPIO_LED_FAULT,
					g_gate.state == BW_GATE_CONFIRMED ? 1 : led_on);
			}
		}

		if (g_reboot_deadline_ms != 0U && now >= g_reboot_deadline_ms &&
		    !g_reboot_requested) {
			g_reboot_requested = 1;
			g_reboot_at_ms = now;
		}
		if (g_reboot_requested && now >= g_reboot_at_ms)
			soc_reset();
	}
}
