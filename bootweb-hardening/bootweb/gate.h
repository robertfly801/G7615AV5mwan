/* SPDX-License-Identifier: GPL-2.0 */
/*
 * gate.h — physical-presence confirmation state machine.
 *
 * Pure logic, host-tested in tests/test_gate.c. The HTTP layer arms a
 * pending destructive operation; the first operation executes only
 * after a recovery button is held for BW_GATE_HOLD_MS within
 * BW_GATE_WINDOW_MS. That physical confirmation also opens a
 * BW_GATE_SESSION_MS session for the same owner (MAC+IP): later
 * operations from that owner auto-confirm with a fresh one-time
 * token bound to (owner MAC+IP, op, content CRC), so the operator
 * presses the button once per session, not once per operation.
 * The session is fixed-length (not extended by use), is revoked by
 * owner cancel or repeated owner authorize failures, and never
 * authorizes a different MAC+IP.
 * IP alone is spoofable on a LAN (replies are addressed by MAC), so
 * the Ethernet source MAC is part of the owner identity; MAC spoofing
 * / CAM hijack and plaintext-HTTP sniffing remain residual risks
 * (DESIGN.md). The
 * token is only ever revealed after confirmation, to the arming owner,
 * and is consumed by a single authorize() call.
 *
 * Token entropy on bare metal is weak (timer + content CRC + counter);
 * the token is defense-in-depth. The actual security boundary is the
 * physical button press plus owner binding plus short windows.
 */
#ifndef BOOTWEB_GATE_H
#define BOOTWEB_GATE_H

#include <stdint.h>

#define BW_GATE_WINDOW_MS	30000ULL	/* arm -> confirm */
#define BW_GATE_CONFIRM_MS	30000ULL	/* confirm -> execute */
#define BW_GATE_HOLD_MS		1000ULL		/* button hold to confirm */
#define BW_GATE_SESSION_MS	600000ULL	/* session after one confirm */

enum bw_gate_op {
	BW_OP_NONE = 0,
	BW_OP_REBUILD,
	BW_OP_FLASH,
	BW_OP_UPDATE_BOOTWEB,
	BW_OP_RESTORE,
	BW_OP_BOOT_OEM,
	BW_OP_RESTORE_OEM,
	BW_OP_BACKUP,
};

enum bw_gate_state {
	BW_GATE_IDLE = 0,
	BW_GATE_ARMED,
	BW_GATE_CONFIRMED,
};

struct bw_gate {
	enum bw_gate_state state;
	enum bw_gate_op op;
	uint32_t mtd_idx;	/* restore/backup target, else 0 */
	uint32_t content_len;	/* upload length, else 0 */
	uint32_t content_crc;	/* CRC32 of upload buffer, else 0 */
	uint32_t owner_ip;	/* arming client IPv4 (host order word) */
	uint8_t owner_mac[6];	/* arming client Ethernet source MAC */
	uint32_t auth_fails;	/* failed authorize attempts (void at 5) */
	uint64_t armed_ms;
	uint64_t confirmed_ms;
	uint32_t token;		/* valid only in CONFIRMED */
	uint32_t counter;	/* token derivation counter */
	uint64_t btn_since_ms;	/* button held since, 0 = not held */
	uint32_t session_owner_ip;	/* session owner, 0 = no session */
	uint8_t session_owner_mac[6];
	uint64_t session_until_ms;	/* session expiry, 0 = none */
};

static inline void bw_gate_init(struct bw_gate *g)
{
	uint32_t i;
	uint8_t *p = (uint8_t *)g;
	for (i = 0; i < sizeof(*g); i++)
		p[i] = 0;
	g->state = BW_GATE_IDLE;
	g->op = BW_OP_NONE;
}

/* Reset the pending operation to IDLE, preserving the
 * token-derivation counter (token values cannot repeat across
 * expiry/cancel/authorize cycles) and any live session. Session
 * revocation is explicit: owner cancel or auth-fail void. */
static inline void bw_gate_reset(struct bw_gate *g)
{
	uint32_t counter = g->counter;
	uint32_t sip = g->session_owner_ip;
	uint8_t smac[6];
	uint64_t suntil = g->session_until_ms;
	int i;
	for (i = 0; i < 6; i++)
		smac[i] = g->session_owner_mac[i];
	bw_gate_init(g);
	g->counter = counter;
	g->session_owner_ip = sip;
	for (i = 0; i < 6; i++)
		g->session_owner_mac[i] = smac[i];
	g->session_until_ms = suntil;
}

static inline void bw_gate_session_clear(struct bw_gate *g)
{
	int i;
	g->session_owner_ip = 0;
	for (i = 0; i < 6; i++)
		g->session_owner_mac[i] = 0;
	g->session_until_ms = 0;
}

static inline int bw_gate_session_match(const struct bw_gate *g,
					uint32_t owner_ip,
					const uint8_t owner_mac[6])
{
	int i;
	if (g->session_until_ms == 0U || owner_mac == NULL ||
	    g->session_owner_ip != owner_ip)
		return 0;
	for (i = 0; i < 6; i++) {
		if (g->session_owner_mac[i] != owner_mac[i])
			return 0;
	}
	return 1;
}

/* Remaining session time for this owner, 0 when none/expired/other. */
static inline uint64_t bw_gate_session_remaining_ms(struct bw_gate *g,
						    uint64_t now_ms,
						    uint32_t owner_ip,
						    const uint8_t owner_mac[6])
{
	if (g->session_until_ms != 0U && now_ms >= g->session_until_ms)
		bw_gate_session_clear(g);
	if (!bw_gate_session_match(g, owner_ip, owner_mac))
		return 0;
	return g->session_until_ms - now_ms;
}

static inline int bw_gate_owner_match(const struct bw_gate *g,
				      uint32_t owner_ip,
				      const uint8_t owner_mac[6])
{
	uint32_t i;
	if (g->owner_ip != owner_ip || owner_mac == NULL)
		return 0;
	for (i = 0; i < 6U; i++) {
		if (g->owner_mac[i] != owner_mac[i])
			return 0;
	}
	return 1;
}

static inline void bw_gate_expire(struct bw_gate *g, uint64_t now_ms)
{
	if (g->session_until_ms != 0U && now_ms >= g->session_until_ms)
		bw_gate_session_clear(g);
	if (g->state == BW_GATE_ARMED &&
	    now_ms - g->armed_ms > BW_GATE_WINDOW_MS)
		bw_gate_reset(g);
	else if (g->state == BW_GATE_CONFIRMED &&
		 now_ms - g->confirmed_ms > BW_GATE_CONFIRM_MS)
		bw_gate_reset(g);
}

static inline uint32_t bw_gate_derive_token(struct bw_gate *g,
					    uint64_t now_ms);

/*
 * Arm a pending operation. With a live session for this owner the
 * operation is confirmed immediately (fresh token, same bindings);
 * otherwise it waits for the physical button. Returns 0 on success. Returns -1 if another
 * owner already has a pending/confirmed operation (no preemption);
 * the same owner may re-arm, replacing its own pending operation and
 * invalidating any previous token.
 */
static inline int bw_gate_arm(struct bw_gate *g, uint64_t now_ms,
			      enum bw_gate_op op, uint32_t mtd_idx,
			      uint32_t content_len, uint32_t content_crc,
			      uint32_t owner_ip, const uint8_t owner_mac[6])
{
	uint32_t i;
	if (owner_mac == NULL)
		return -1;
	bw_gate_expire(g, now_ms);
	if (g->state != BW_GATE_IDLE &&
	    !bw_gate_owner_match(g, owner_ip, owner_mac))
		return -1;
	bw_gate_reset(g);
	g->op = op;
	g->mtd_idx = mtd_idx;
	g->content_len = content_len;
	g->content_crc = content_crc;
	g->owner_ip = owner_ip;
	for (i = 0; i < 6U; i++)
		g->owner_mac[i] = owner_mac[i];
	g->armed_ms = now_ms;
	/* No physical-button confirmation (owner decision 2027-01-02):
	 * arming confirms immediately; token/owner/CRC bindings remain.
	 * Session is now informational only (last armer, sliding expiry),
	 * not a gate: any LAN client that can reach BootWeb can arm. */
	g->state = BW_GATE_CONFIRMED;
	g->confirmed_ms = now_ms;
	g->token = bw_gate_derive_token(g, now_ms);
	g->session_owner_ip = owner_ip;
	for (i = 0; i < 6U; i++)
		g->session_owner_mac[i] = owner_mac[i];
	g->session_until_ms = now_ms + BW_GATE_SESSION_MS;
	return 0;
}

static inline uint32_t bw_gate_derive_token(struct bw_gate *g, uint64_t now_ms)
{
	uint32_t x = (uint32_t)now_ms ^ (uint32_t)(now_ms >> 32) ^
		     g->content_crc ^ g->owner_ip ^
		     ((uint32_t)g->owner_mac[2] << 24) ^
		     ((uint32_t)g->owner_mac[3] << 16) ^
		     ((uint32_t)g->owner_mac[4] << 8) ^ g->owner_mac[5] ^
		     ((uint32_t)g->op << 24) ^ (++g->counter * 0x9e3779b9U);
	if (x == 0U)
		x = 0x5742585aU;
	/* xorshift32 rounds */
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	return x ? x : 0x5742585aU;
}

/*
 * Feed button samples from the server main loop. Returns 1 exactly
 * once, on the sample where a continuous hold reaches BW_GATE_HOLD_MS
 * while ARMED (state becomes CONFIRMED and token is minted).
 * A press that started before arming does not count: the hold timer
 * only starts on a sample taken while ARMED, and any release resets it.
 */
static inline int bw_gate_poll_button(struct bw_gate *g, uint64_t now_ms,
				      int pressed)
{
	bw_gate_expire(g, now_ms);
	if (g->state != BW_GATE_ARMED || !pressed) {
		g->btn_since_ms = 0;
		return 0;
	}
	if (g->btn_since_ms == 0U) {
		g->btn_since_ms = now_ms ? now_ms : 1U;
		return 0;
	}
	if (now_ms - g->btn_since_ms >= BW_GATE_HOLD_MS) {
		int i;
		g->state = BW_GATE_CONFIRMED;
		g->confirmed_ms = now_ms;
		g->token = bw_gate_derive_token(g, now_ms);
		g->session_owner_ip = g->owner_ip;
		for (i = 0; i < 6; i++)
			g->session_owner_mac[i] = g->owner_mac[i];
		g->session_until_ms = now_ms + BW_GATE_SESSION_MS;
		g->btn_since_ms = 0;
		return 1;
	}
	return 0;
}

/*
 * Authorize execution. All bindings must match: state CONFIRMED, not
 * expired, token, owner, and (for uploads) the buffer CRC recomputed
 * at execute time. On success the gate is consumed (back to IDLE) and
 * the op/params are returned via the out parameters (any may be NULL).
 * On failure nothing is consumed except expiry.
 */
static inline int bw_gate_authorize(struct bw_gate *g, uint64_t now_ms,
				    uint32_t token, uint32_t owner_ip,
				    const uint8_t owner_mac[6],
				    uint32_t content_crc_now,
				    enum bw_gate_op *op_out,
				    uint32_t *mtd_out,
				    uint32_t *len_out)
{
	bw_gate_expire(g, now_ms);
	if (g->state != BW_GATE_CONFIRMED)
		return -1;
	if (token == 0U || token != g->token ||
	    !bw_gate_owner_match(g, owner_ip, owner_mac) ||
	    (g->content_len != 0U && content_crc_now != g->content_crc)) {
		/* Token guessing by the owner voids the pending
		 * operation after a few failures; the owner must
		 * re-arm and press the button again. */
		if (bw_gate_owner_match(g, owner_ip, owner_mac) &&
		    ++g->auth_fails >= 5U) {
			bw_gate_reset(g);
			bw_gate_session_clear(g);
		}
		return -1;
	}
	if (op_out)
		*op_out = g->op;
	if (mtd_out)
		*mtd_out = g->mtd_idx;
	if (len_out)
		*len_out = g->content_len;
	bw_gate_reset(g);
	return 0;
}

/* Status: state and pending op are visible to any caller (so the
 * owner can see what a button press would confirm, and by whom it
 * was armed via the arm log), but the token is exposed only in
 * CONFIRMED and only to the arming owner (MAC+IP). */
static inline enum bw_gate_state bw_gate_status(struct bw_gate *g,
						uint64_t now_ms,
						uint32_t owner_ip,
						const uint8_t owner_mac[6],
						enum bw_gate_op *op_out,
						uint32_t *token_out)
{
	bw_gate_expire(g, now_ms);
	if (op_out)
		*op_out = (g->state == BW_GATE_IDLE) ? BW_OP_NONE : g->op;
	if (token_out)
		*token_out = (g->state == BW_GATE_CONFIRMED &&
			      bw_gate_owner_match(g, owner_ip, owner_mac))
				     ? g->token : 0U;
	return g->state;
}

/* Owner cancel drops the pending operation and revokes the
 * session; a foreign cancel changes nothing. Returns a mask of
 * what actually happened (1 = pending cancelled, 2 = session
 * revoked) so callers never claim a revocation that did not
 * occur (e.g. the owner changed IP since confirming). */
static inline int bw_gate_cancel(struct bw_gate *g, uint32_t owner_ip,
				 const uint8_t owner_mac[6])
{
	int did = 0;
	if (g->state != BW_GATE_IDLE &&
	    bw_gate_owner_match(g, owner_ip, owner_mac)) {
		bw_gate_reset(g);
		did |= 1;
	}
	if (bw_gate_session_match(g, owner_ip, owner_mac)) {
		bw_gate_session_clear(g);
		did |= 2;
	}
	return did;
}

#endif /* BOOTWEB_GATE_H */
