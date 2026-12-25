/* SPDX-License-Identifier: GPL-2.0 */
/* Host tests for eth_hook_logic.h (U-Boot eth hook pure logic). */
#include <stdio.h>
#include <string.h>
#include "eth_hook_logic.h"

static int failures, checks;
#define CHECK(cond, name) do { \
	checks++; \
	if (!(cond)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, name); } \
} while (0)

static uint32_t enc_adrp(uint32_t rd, int64_t byte_off)
{
	int64_t imm21 = byte_off >> 12;
	uint32_t u = (uint32_t)imm21 & 0x1fffffU;

	return 0x90000000U | ((u & 0x3U) << 29) | (((u >> 2) & 0x7ffffU) << 5) | rd;
}

static uint32_t enc_ldr64(uint32_t rt, uint32_t rn, uint32_t byte_off)
{
	return 0xf9400000U | ((byte_off / 8U) << 10) | (rn << 5) | rt;
}

static uint32_t enc_cbnz(uint32_t rt, int32_t insn_off)
{
	return 0xb5000000U | (((uint32_t)insn_off & 0x7ffffU) << 5) | rt;
}

static uint32_t enc_blr(uint32_t rn)
{
	return 0xd63f0000U | (rn << 5);
}

#define NOP_INSN 0xd503201fU
#define RELOC 0x9ee40000UL

static void put64le(uint8_t *p, uint64_t v)
{
	int i;
	for (i = 0; i < 8; i++) {
		p[i] = (uint8_t)v;
		v >>= 8;
	}
}

int main(void)
{
	uintptr_t slot = 0;
	uint32_t rd, rt, rn, off;
	int64_t page_off;

	/* Pointer range + alignment. */
	CHECK(bw_hook_ptr_in(0x9e000000UL, BW_HOOK_RAM_LO, BW_HOOK_RAM_HI, 8), "ram lo in");
	CHECK(!bw_hook_ptr_in(0x9dfffff8UL, BW_HOOK_RAM_LO, BW_HOOK_RAM_HI, 8), "below ram out");
	CHECK(!bw_hook_ptr_in(0xa0000000UL, BW_HOOK_RAM_LO, BW_HOOK_RAM_HI, 8), "ram hi exclusive");
	CHECK(!bw_hook_ptr_in(0x9e000004UL, BW_HOOK_RAM_LO, BW_HOOK_RAM_HI, 8), "misaligned out");

	/* gd validation. */
	CHECK(bw_hook_gd_valid(0x9f000000UL, RELOC, 1), "gd ok");
	CHECK(!bw_hook_gd_valid(0x8f000000UL, RELOC, 1), "gd in bootweb range rejected");
	CHECK(!bw_hook_gd_valid(0x9f000000UL, 0x80000000UL, 1), "reloc low rejected");
	CHECK(!bw_hook_gd_valid(0x9f000000UL, RELOC, 0), "field152 zero rejected");
	CHECK(!bw_hook_gd_valid(0x9f000004UL, RELOC, 1), "gd misaligned rejected");
	/* gd struct extent: gd+152 read must stay inside the window. */
	CHECK(bw_hook_gd_addr_valid(BW_HOOK_RAM_HI - 160UL), "gd at RAM_HI-160 ok");
	CHECK(!bw_hook_gd_addr_valid(BW_HOOK_RAM_HI - 152UL), "gd at RAM_HI-152 rejected");
	CHECK(!bw_hook_gd_addr_valid(BW_HOOK_RAM_HI - 8UL), "gd at window top rejected");
	CHECK(!bw_hook_gd_valid(BW_HOOK_RAM_HI - 8UL, RELOC, 1),
	      "gd_valid rejects extent overflow");

	/* Function pointer window [reloc, reloc+4MiB). */
	CHECK(bw_hook_fn_valid(RELOC, RELOC), "fn at reloc ok");
	CHECK(bw_hook_fn_valid(RELOC + 0x3ffffcUL, RELOC), "fn near span end ok");
	CHECK(!bw_hook_fn_valid(RELOC + 0x400000UL, RELOC), "fn past span rejected");
	CHECK(!bw_hook_fn_valid(RELOC - 4UL, RELOC), "fn before reloc rejected");
	CHECK(!bw_hook_fn_valid(RELOC + 2UL, RELOC), "fn misaligned rejected");

	/* eth0 candidate scan over synthetic memory. */
	{
		static uint8_t mem[4096];
		size_t out = 0xdead;
		uint8_t *bad = mem + 256;
		uint8_t *good = mem + 1024;

		memset(mem, 0, sizeof(mem));
		/* Name match but recv pointer outside reloc span: skip. */
		memcpy(bad, "eth0", 5);
		put64le(bad + BW_ETH_INIT_OFF, RELOC + 0x1000);
		put64le(bad + BW_ETH_SEND_OFF, RELOC + 0x2000);
		put64le(bad + BW_ETH_RECV_OFF, 0x80000000UL);
		put64le(bad + BW_ETH_HALT_OFF, RELOC + 0x3000);
		/* Fully valid candidate. */
		memcpy(good, "eth0", 5);
		put64le(good + BW_ETH_INIT_OFF, RELOC + 0x11000);
		put64le(good + BW_ETH_SEND_OFF, RELOC + 0x12000);
		put64le(good + BW_ETH_RECV_OFF, RELOC + 0x13000);
		put64le(good + BW_ETH_HALT_OFF, RELOC + 0x14000);
		CHECK(bw_hook_find_eth0(mem, sizeof(mem), RELOC, &out) == 0 &&
		      out == 1024, "scan skips invalid, finds valid eth0");
		/* Corrupt the good name: nothing qualifies. */
		good[4] = 'x';
		CHECK(bw_hook_find_eth0(mem, sizeof(mem), RELOC, &out) != 0,
		      "scan rejects eth0x and invalid ptrs");
		CHECK(bw_hook_find_eth0(mem, 64, RELOC, &out) != 0,
		      "scan rejects short window");
		CHECK(bw_hook_find_eth0(NULL, sizeof(mem), RELOC, &out) != 0,
		      "scan rejects NULL");
		/* Candidate ending exactly at window end is found;
		 * halt pointer invalid -> skipped. */
		memset(mem, 0, sizeof(mem));
		{
			uint8_t *tail = mem + sizeof(mem) - 80;
			memcpy(tail, "eth0", 5);
			put64le(tail + BW_ETH_INIT_OFF, RELOC + 0x11000);
			put64le(tail + BW_ETH_SEND_OFF, RELOC + 0x12000);
			put64le(tail + BW_ETH_RECV_OFF, RELOC + 0x13000);
			put64le(tail + BW_ETH_HALT_OFF, 0x80000000UL);
			CHECK(bw_hook_find_eth0(mem, sizeof(mem), RELOC, &out) != 0,
			      "scan skips halt-invalid tail candidate");
			put64le(tail + BW_ETH_HALT_OFF, RELOC + 0x14000);
			CHECK(bw_hook_find_eth0(mem, sizeof(mem), RELOC, &out) == 0 &&
			      out == sizeof(mem) - 80,
			      "scan finds candidate at exact window end");
		}
	}

	/* Instruction decoders. */
	CHECK(bw_hook_decode_adrp(enc_adrp(16, 0x20000), &rd, &page_off) &&
	      rd == 16 && page_off == 0x20000, "adrp +offset decode");
	CHECK(bw_hook_decode_adrp(enc_adrp(9, -0x30000), &rd, &page_off) &&
	      rd == 9 && page_off == -0x30000, "adrp -offset decode");
	CHECK(!bw_hook_decode_adrp(NOP_INSN, &rd, &page_off), "adrp rejects nop");
	CHECK(bw_hook_decode_ldr64(enc_ldr64(16, 16, 0x40), &rt, &rn, &off) &&
	      rt == 16 && rn == 16 && off == 0x40, "ldr64 decode");
	CHECK(!bw_hook_decode_ldr64(0xb9400000U, &rt, &rn, &off),
	      "ldr64 rejects 32-bit ldr");
	CHECK(bw_hook_decode_cbnz(enc_cbnz(16, 4), &rt) && rt == 16, "cbnz decode");
	CHECK(!bw_hook_decode_cbnz(0xb4000000U | 16U, &rt), "cbnz rejects cbz");
	CHECK(bw_hook_decode_blr(enc_blr(16), &rn) && rn == 16, "blr decode");
	CHECK(!bw_hook_decode_blr(0xd61f0000U | (16U << 5), &rn), "blr rejects br");

	/* Hook-slot pattern: canonical shape.  recv at RELOC+0x13000,
	 * adrp page +0x20000, ldr off 0x40 => slot page+0x40. */
	{
		uint32_t code[32];
		uintptr_t recv = RELOC + 0x13000UL;
		uintptr_t want = (recv & ~(uintptr_t)0xfffU) + 0x20000UL + 0x40UL;
		size_t i;

		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[4] = enc_adrp(17, 0x20000);
		code[5] = enc_ldr64(16, 17, 0x40);
		code[6] = enc_cbnz(16, 4);
		code[7] = NOP_INSN;
		code[8] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) == 0 &&
		      slot == want, "slot canonical pattern");

		/* Negative adrp offset (slot still >= reloc). */
		code[4] = enc_adrp(17, -0x10000);
		want = (recv & ~(uintptr_t)0xfffU) - 0x10000UL + 0x40UL;
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) == 0 &&
		      slot == want, "slot negative page offset");

		/* adrp Rd != ldr base Rn: computed slot unprovable, refuse. */
		code[4] = enc_adrp(18, 0x20000);
		code[5] = enc_ldr64(16, 17, 0x40);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects adrp Rd != ldr Rn");
		/* Pattern register x18 (gd) refused even if consistent. */
		code[4] = enc_adrp(17, 0x20000);
		code[5] = enc_ldr64(18, 17, 0x40);
		code[6] = enc_cbnz(18, 4);
		code[8] = enc_blr(18);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects x18 pattern register");
		code[6] = enc_cbnz(16, 4);
		code[8] = enc_blr(16);

		/* cbnz on another register. */
		code[5] = enc_ldr64(16, 17, 0x40);
		code[6] = enc_cbnz(17, 4);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects cbnz other reg");

		/* blr on another register / missing blr. */
		code[6] = enc_cbnz(16, 4);
		code[8] = enc_blr(17);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects blr other reg");
		code[8] = NOP_INSN;
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects missing blr");

		/* blr too far (>15 after cbnz). */
		code[8] = NOP_INSN;
		code[6 + 16] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects blr beyond window");
		code[6 + 15] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) == 0,
		      "slot accepts blr at window edge");
		code[6 + 15] = NOP_INSN;
		code[6 + 16] = NOP_INSN;

		/* adrp too far back (>7 before ldr): move ldr block. */
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[0] = enc_adrp(17, 0x20000);
		code[9] = enc_ldr64(16, 17, 0x40);
		code[10] = enc_cbnz(16, 4);
		code[11] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects adrp 9 back (beyond window)");
		code[1] = enc_adrp(17, 0x20000);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) == 0,
		      "slot accepts adrp 8 back (window edge)");

		/* Slot landing outside RAM window is refused, scan goes on. */
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[4] = enc_adrp(17, -0x2000000); /* far below window */
		code[5] = enc_ldr64(16, 17, 0x40);
		code[6] = enc_cbnz(16, 4);
		code[7] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot outside RAM window rejected");

		/* R1: nearest adrp redefines base; older adrp slot must
		 * not be used as fallback when nearest slot is bad. */
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[2] = enc_adrp(17, 0x20000);	/* old, good slot */
		code[3] = enc_adrp(17, -0x2000000);	/* nearest, bad */
		code[4] = enc_ldr64(16, 17, 0x40);
		code[5] = enc_cbnz(16, 4);
		code[6] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects fallback to redefined old adrp");
		/* First candidate dead, second candidate good: still hit. */
		code[10] = enc_adrp(17, 0x20000);
		code[11] = enc_ldr64(16, 17, 0x40);
		code[12] = enc_cbnz(16, 4);
		code[13] = enc_blr(16);
		want = (recv & ~(uintptr_t)0xfffU) + 0x20000UL + 0x40UL;
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) == 0 &&
		      slot == want, "slot second candidate after dead first");

		/* Slot boundary: RAM_HI-8 accepted, RAM_HI and
		 * below-reloc rejected. */
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		{
			uintptr_t hi_recv = BW_HOOK_RAM_HI - 0x10000UL;
			code[4] = enc_adrp(17, 0xf000);
			code[5] = enc_ldr64(16, 17, 0xff8);
			code[6] = enc_cbnz(16, 4);
			code[7] = enc_blr(16);
			CHECK(bw_hook_find_slot(code, 32, hi_recv, RELOC, &slot) == 0 &&
			      slot == BW_HOOK_RAM_HI - 8UL,
			      "slot at RAM_HI-8 accepted");
			code[5] = enc_ldr64(16, 17, 0x1000 - 0x1000 + 0xff8 + 8);
			CHECK(bw_hook_find_slot(code, 32, hi_recv, RELOC, &slot) != 0,
			      "slot at RAM_HI rejected");
		}
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[4] = enc_adrp(17, -0x20000); /* slot in RAM, below reloc */
		code[5] = enc_ldr64(16, 17, 0x40);
		code[6] = enc_cbnz(16, 4);
		code[7] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot below reloc rejected");

		/* Pattern registers x29/x30 refused; blr right after cbnz. */
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[4] = enc_adrp(17, 0x20000);
		code[5] = enc_ldr64(29, 17, 0x40);
		code[6] = enc_cbnz(29, 4);
		code[7] = enc_blr(29);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) != 0,
		      "slot rejects x29 pattern register");
		code[5] = enc_ldr64(16, 17, 0x40);
		code[6] = enc_cbnz(16, 4);
		code[7] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, recv, RELOC, &slot) == 0,
		      "slot blr immediately after cbnz");

		/* recv near window top: scan clamps, no read past RAM_HI
		 * (pattern beyond clamp must not be found). */
		for (i = 0; i < 32; i++)
			code[i] = NOP_INSN;
		code[4] = enc_adrp(17, -0x20000);
		code[5] = enc_ldr64(16, 17, 0x40);
		code[6] = enc_cbnz(16, 4);
		code[7] = enc_blr(16);
		CHECK(bw_hook_find_slot(code, 32, BW_HOOK_RAM_HI - 16UL,
					RELOC, &slot) != 0,
		      "slot scan clamps at RAM window top");

		/* Truncated / empty inputs never read out of bounds. */
		CHECK(bw_hook_find_slot(code, 3, recv, RELOC, &slot) != 0,
		      "slot rejects tiny count");
		CHECK(bw_hook_find_slot(NULL, 32, recv, RELOC, &slot) != 0,
		      "slot rejects NULL");
	}

	printf("test_eth_hook: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
