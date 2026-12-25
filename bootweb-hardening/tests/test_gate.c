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
	CHECK(bw_gate_status(&g, 202200, owner, omac, &op, &token) == BW_GATE_ARMED, "other cancel ignored");
	bw_gate_cancel(&g, owner, omac);
	CHECK(bw_gate_status(&g, 202300, owner, omac, &op, &token) == BW_GATE_IDLE, "owner cancel");

	/* Repeated authorize failures void the pending operation. */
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

	printf("test_gate: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
