/* SPDX-License-Identifier: GPL-2.0 */
#include <stdio.h>
#include "gate.h"

static int failures, checks;
#define CHECK(cond, name) do { \
	checks++; \
	if (!(cond)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, name); } \
} while (0)

int main(void)
{
	struct bw_gate g;
	enum bw_gate_op op;
	uint32_t token, mtd, len;
	const uint32_t owner = 0xc0a80164U, other = 0xc0a80165U;
	static const uint8_t omac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x64 };
	static const uint8_t xmac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x65 };

	bw_gate_init(&g);
	CHECK(bw_gate_status(&g, 0, owner, omac, &op, &token) == BW_GATE_IDLE && token == 0, "idle no token");
	CHECK(bw_gate_authorize(&g, 0, 0x1234, owner, omac, 0, &op, &mtd, &len) != 0, "authorize idle fails");

	/* Arm + hold timing. */
	CHECK(bw_gate_arm(&g, 1000, BW_OP_FLASH, 0, 100, 0xdeadbeefU, owner, omac) == 0, "arm");
	CHECK(bw_gate_status(&g, 1000, owner, omac, &op, &token) == BW_GATE_ARMED && token == 0, "armed token hidden");
	CHECK(bw_gate_status(&g, 1000, other, xmac, &op, &token) == BW_GATE_ARMED && token == 0 && op == BW_OP_FLASH, "other sees pending op, no token");
	CHECK(bw_gate_arm(&g, 1100, BW_OP_REBUILD, 0, 0, 0, other, xmac) != 0, "other cannot preempt");
	CHECK(bw_gate_poll_button(&g, 1100, 1) == 0, "hold start");
	CHECK(bw_gate_poll_button(&g, 1600, 1) == 0, "hold 500ms not enough");
	CHECK(bw_gate_poll_button(&g, 1700, 0) == 0, "release resets");
	CHECK(bw_gate_poll_button(&g, 1800, 1) == 0, "hold restart");
	CHECK(bw_gate_poll_button(&g, 2799, 1) == 0, "hold 999ms");
	CHECK(bw_gate_poll_button(&g, 2800, 1) == 1, "hold 1000ms confirms");
	CHECK(bw_gate_poll_button(&g, 2900, 1) == 0, "confirm only once");
	CHECK(bw_gate_status(&g, 2900, owner, omac, &op, &token) == BW_GATE_CONFIRMED && token != 0 && op == BW_OP_FLASH, "confirmed token to owner");
	CHECK(bw_gate_status(&g, 2900, other, xmac, &op, &token) == BW_GATE_CONFIRMED && token == 0, "token not to other");
	/* IP spoof with foreign MAC must not get token or execute. */
	CHECK(bw_gate_status(&g, 2900, owner, xmac, &op, &token) == BW_GATE_CONFIRMED && token == 0, "ip-spoof mac mismatch no token");
	bw_gate_status(&g, 2900, owner, omac, &op, &token);
	CHECK(bw_gate_authorize(&g, 2950, token, owner, xmac, 0xdeadbeefU, &op, &mtd, &len) != 0, "ip-spoof mac mismatch cannot execute");
	bw_gate_status(&g, 2900, owner, omac, &op, &token);
	CHECK(bw_gate_authorize(&g, 3000, token ^ 1U, owner, omac, 0xdeadbeefU, &op, &mtd, &len) != 0, "wrong token");
	CHECK(bw_gate_authorize(&g, 3000, token, other, xmac, 0xdeadbeefU, &op, &mtd, &len) != 0, "wrong owner");
	CHECK(bw_gate_authorize(&g, 3000, token, owner, omac, 0x12345678U, &op, &mtd, &len) != 0, "buffer crc changed");
	CHECK(bw_gate_authorize(&g, 3000, token, owner, omac, 0xdeadbeefU, &op, &mtd, &len) == 0 &&
	      op == BW_OP_FLASH && len == 100, "authorize ok");
	CHECK(bw_gate_authorize(&g, 3100, token, owner, omac, 0xdeadbeefU, &op, &mtd, &len) != 0, "token single use");

	/* Session: one physical confirm authorizes the same owner
	 * (MAC+IP) for BW_GATE_SESSION_MS; later ops auto-confirm
	 * with a fresh single-use token, no second button press. */
	CHECK(bw_gate_session_remaining_ms(&g, 3100, owner, omac) > 0, "session active for owner");
	CHECK(bw_gate_session_remaining_ms(&g, 3100, other, xmac) == 0, "session not for other");
	CHECK(bw_gate_session_remaining_ms(&g, 3100, owner, xmac) == 0, "session ip-spoof mac mismatch");
	CHECK(bw_gate_arm(&g, 4000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0, "session rearm");
	CHECK(bw_gate_status(&g, 4000, owner, omac, &op, &token) == BW_GATE_CONFIRMED && token != 0,
	      "session op auto-confirmed");
	CHECK(bw_gate_authorize(&g, 4100, token, owner, omac, 0, &op, &mtd, &len) == 0 &&
	      op == BW_OP_REBUILD, "session op executes");
	CHECK(bw_gate_session_remaining_ms(&g, 4100, owner, omac) > 0, "session survives execute");
	CHECK(bw_gate_arm(&g, 5000, BW_OP_BACKUP, 3, 0, 0, other, xmac) == 0, "other arm during session");
	CHECK(bw_gate_status(&g, 5000, other, xmac, &op, &token) == BW_GATE_ARMED && token == 0,
	      "other op not auto-confirmed");
	CHECK(bw_gate_cancel(&g, other, xmac) == 1, "other cancel own pending only");
	CHECK(bw_gate_session_remaining_ms(&g, 5100, owner, omac) > 0, "other cancel keeps session");
	CHECK(bw_gate_arm(&g, 2800 + BW_GATE_SESSION_MS + 1, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0,
	      "arm after session expiry");
	CHECK(bw_gate_status(&g, 2800 + BW_GATE_SESSION_MS + 1, owner, omac, &op, &token) == BW_GATE_ARMED,
	      "expired session no auto-confirm");
	CHECK(bw_gate_session_remaining_ms(&g, 2800 + BW_GATE_SESSION_MS + 1, owner, omac) == 0,
	      "session remaining zero after expiry");
	bw_gate_init(&g);

	/* Arm expiry. */
	CHECK(bw_gate_arm(&g, 10000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0, "rearm");
	CHECK(bw_gate_poll_button(&g, 10000 + BW_GATE_WINDOW_MS + 2000, 1) == 0, "expired arm no confirm");
	CHECK(bw_gate_status(&g, 10000 + BW_GATE_WINDOW_MS + 2000, owner, omac, &op, &token) == BW_GATE_IDLE, "expired idle");

	/* Confirm expiry. */
	CHECK(bw_gate_arm(&g, 100000, BW_OP_BACKUP, 3, 0, 0, owner, omac) == 0, "arm backup");
	bw_gate_poll_button(&g, 100100, 1);
	CHECK(bw_gate_poll_button(&g, 101100, 1) == 1, "confirm backup");
	bw_gate_status(&g, 101200, owner, omac, &op, &token);
	CHECK(bw_gate_authorize(&g, 101100 + BW_GATE_CONFIRM_MS + 1, token, owner, omac, 0, &op, &mtd, &len) != 0, "confirm expired");

	bw_gate_init(&g);
	/* Same-owner re-arm invalidates old token. */
	CHECK(bw_gate_arm(&g, 200000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0, "arm A");
	bw_gate_poll_button(&g, 200100, 1);
	bw_gate_poll_button(&g, 201100, 1);
	bw_gate_status(&g, 201200, owner, omac, &op, &token);
	{
		uint32_t old = token;
		CHECK(bw_gate_arm(&g, 202000, BW_OP_BOOT_OEM, 0, 0, 0, owner, omac) == 0, "same owner rearm");
		CHECK(bw_gate_authorize(&g, 202100, old, owner, omac, 0, &op, &mtd, &len) != 0, "old token invalid");
	}
	/* Cancel only by owner. */
	bw_gate_cancel(&g, other, xmac);
	CHECK(bw_gate_status(&g, 202200, owner, omac, &op, &token) == BW_GATE_CONFIRMED, "other cancel ignored");
	bw_gate_cancel(&g, owner, omac);
	CHECK(bw_gate_status(&g, 202300, owner, omac, &op, &token) == BW_GATE_IDLE, "owner cancel");

	bw_gate_init(&g);
	/* Repeated owner authorize failures void pending and session. */
	CHECK(bw_gate_arm(&g, 300000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0, "arm for auth-fail void");
	bw_gate_poll_button(&g, 300100, 1);
	CHECK(bw_gate_poll_button(&g, 301100, 1) == 1, "confirm for auth-fail void");
	bw_gate_status(&g, 301200, owner, omac, &op, &token);
	{
		int i, all_fail = 1;
		for (i = 0; i < 5; i++) {
			if (bw_gate_authorize(&g, 301300, token ^ 0xffU, owner, omac, 0, &op, &mtd, &len) == 0)
				all_fail = 0;
		}
		CHECK(all_fail, "wrong token always fails");
	}
	CHECK(bw_gate_status(&g, 301400, owner, omac, &op, &token) == BW_GATE_IDLE, "5 auth fails void pending");
	CHECK(bw_gate_session_remaining_ms(&g, 301400, owner, omac) == 0, "5 auth fails revoke session");
	CHECK(bw_gate_arm(&g, 302000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0, "arm after auth-fail void");
	CHECK(bw_gate_status(&g, 302000, owner, omac, &op, &token) == BW_GATE_ARMED,
	      "no auto-confirm after auth-fail void");
	bw_gate_poll_button(&g, 302100, 1);
	CHECK(bw_gate_poll_button(&g, 303100, 1) == 1, "reconfirm after void");
	CHECK(bw_gate_session_remaining_ms(&g, 303200, owner, omac) > 0, "session re-established");
	CHECK(bw_gate_cancel(&g, owner, omac) == 3, "owner cancel pending+session");
	CHECK(bw_gate_session_remaining_ms(&g, 303300, owner, omac) == 0, "owner cancel revokes session");

	/* IDLE owner cancel revokes session and reports it. */
	bw_gate_init(&g);
	CHECK(bw_gate_arm(&g, 400000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0, "arm idle-cancel");
	bw_gate_poll_button(&g, 400100, 1);
	CHECK(bw_gate_poll_button(&g, 401100, 1) == 1, "confirm idle-cancel");
	bw_gate_status(&g, 401200, owner, omac, &op, &token);
	CHECK(bw_gate_authorize(&g, 401300, token, owner, omac, 0, &op, &mtd, &len) == 0, "execute idle-cancel");
	CHECK(bw_gate_cancel(&g, other, xmac) == 0, "foreign cancel reports none");
	CHECK(bw_gate_session_remaining_ms(&g, 401400, owner, omac) > 0, "foreign cancel keeps session");
	CHECK(bw_gate_cancel(&g, owner, omac) == 2, "idle owner cancel reports session revoked");
	CHECK(bw_gate_session_remaining_ms(&g, 401500, owner, omac) == 0, "idle cancel revokes session");

	/* Foreign authorize failures must not kill the session. */
	bw_gate_init(&g);
	CHECK(bw_gate_arm(&g, 500000, BW_OP_FLASH, 0, 10, 0x11111111U, owner, omac) == 0, "arm foreign-fail");
	bw_gate_poll_button(&g, 500100, 1);
	CHECK(bw_gate_poll_button(&g, 501100, 1) == 1, "confirm foreign-fail");
	bw_gate_status(&g, 501200, owner, omac, &op, &token);
	{
		int i, all_fail = 1;
		for (i = 0; i < 5; i++) {
			if (bw_gate_authorize(&g, 501300, token ^ 0xffU, other, xmac, 0x11111111U, &op, &mtd, &len) == 0)
				all_fail = 0;
		}
		CHECK(all_fail, "foreign wrong token always fails");
	}
	CHECK(bw_gate_session_remaining_ms(&g, 501400, owner, omac) > 0, "foreign fails keep session");
	CHECK(bw_gate_authorize(&g, 501500, token, owner, omac, 0x11111111U, &op, &mtd, &len) == 0,
	      "owner still executes after foreign fails");

	/* Auto-confirmed upload op still binds content CRC. */
	CHECK(bw_gate_arm(&g, 502000, BW_OP_FLASH, 0, 10, 0x22222222U, owner, omac) == 0, "session arm upload");
	CHECK(bw_gate_status(&g, 502000, owner, omac, &op, &token) == BW_GATE_CONFIRMED, "session upload auto-confirmed");
	CHECK(bw_gate_authorize(&g, 502100, token, owner, omac, 0x33333333U, &op, &mtd, &len) != 0,
	      "session upload crc mismatch rejected");
	CHECK(bw_gate_authorize(&g, 502200, token, owner, omac, 0x22222222U, &op, &mtd, &len) == 0,
	      "session upload crc ok");

	/* Expiry grace: op confirmed before session expiry may execute
	 * inside its confirm window after the session ends. */
	CHECK(bw_gate_arm(&g, 501100 + BW_GATE_SESSION_MS - 5000, BW_OP_REBUILD, 0, 0, 0, owner, omac) == 0,
	      "arm before session expiry");
	CHECK(bw_gate_status(&g, 501100 + BW_GATE_SESSION_MS - 5000, owner, omac, &op, &token) == BW_GATE_CONFIRMED,
	      "auto-confirmed before expiry");
	CHECK(bw_gate_authorize(&g, 501100 + BW_GATE_SESSION_MS + 5000, token, owner, omac, 0, &op, &mtd, &len) == 0,
	      "execute in confirm window after session expiry");
	CHECK(bw_gate_session_remaining_ms(&g, 501100 + BW_GATE_SESSION_MS + 5000, owner, omac) == 0,
	      "session gone after expiry grace");


	printf("test_gate: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
