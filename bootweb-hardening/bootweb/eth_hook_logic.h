/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Pure logic for the U-Boot eth hook backend: pointer-range checks,
 * eth_device candidate validation and the recv() hook-slot pattern
 * matcher.  No MMIO, no globals: host-testable (tests/test_eth_hook.c).
 *
 * Protocol recovered by disassembly of the distributed G7615AV5
 * binary (see ETH-HOOK.md for VA-level evidence).  This header is
 * deliberately stricter than the binary where the binary was lax:
 * the computed slot must land at/after relocaddr inside the U-Boot
 * RAM window and be 8-byte aligned (the binary checked neither),
 * x18/x29/x30/sp are rejected as pattern registers, and every
 * pointer is range-checked before the caller dereferences it.
 */
#ifndef BOOTWEB_ETH_HOOK_LOGIC_H
#define BOOTWEB_ETH_HOOK_LOGIC_H

#include <stdint.h>
#include <stddef.h>

/* U-Boot relocated image / gd / eth_device live in this DDR window
 * on G7615AV5 (binary range checks at VA 0x8f006764/0x8f006798:
 * (addr - 0x9e000000) unsigned < 0x2000000). */
#define BW_HOOK_RAM_LO		0x9e000000UL
#define BW_HOOK_RAM_HI		0xa0000000UL	/* exclusive */
/* init/send/recv/halt must lie in [relocaddr, relocaddr + 4 MiB)
 * (binary VA 0x8f0067a8-0x8f00684c). */
#define BW_HOOK_RELOC_SPAN	0x400000UL
/* recv() hook-slot scan bound: binary scans 0x1fec instructions
 * (VA 0x8f00686c/0x8f0068f0); keep the same hard bound. */
#define BW_HOOK_SCAN_INSNS	0x1fecU
/* adrp may precede the ldr by at most 8 instructions and the blr
 * may follow the cbnz by at most 15 (binary VA 0x8f0068c0-0x8f00693c). */
#define BW_HOOK_ADRP_BACK	8U
#define BW_HOOK_BLR_FWD		15U

/* gd_t field offsets used by the binary (evidence ETH-HOOK.md). */
#define BW_GD_BD_OFF		0U	/* [gd+0] passed to eth init */
#define BW_GD_RELOCADDR_OFF	112U	/* [gd+112] */
#define BW_GD_FIELD152_OFF	152U	/* [gd+152] must be non-zero */

/* Legacy eth_device field offsets used by the binary. */
#define BW_ETH_NAME_OFF		0U	/* char name[], "eth0\0" */
#define BW_ETH_ENETADDR_OFF	20U	/* uint8_t enetaddr[6] */
#define BW_ETH_STATE_OFF	40U	/* int state; 2 == active */
#define BW_ETH_INIT_OFF		48U
#define BW_ETH_SEND_OFF		56U
#define BW_ETH_RECV_OFF		64U
#define BW_ETH_HALT_OFF		72U
#define BW_ETH_STATE_ACTIVE	2

static inline int bw_hook_ptr_in(uintptr_t addr, uintptr_t lo,
				 uintptr_t hi, uintptr_t align)
{
	if (align != 0U && (addr & (align - 1U)) != 0U)
		return 0;
	return addr >= lo && addr < hi;
}

/* Highest gd offset read is +152 (8 bytes): gd must leave room
 * for the whole span inside the RAM window, checked before any
 * dereference of gd by the caller. */
#define BW_GD_MIN_SPAN		(BW_GD_FIELD152_OFF + 8U)

static inline int bw_hook_gd_addr_valid(uintptr_t gd)
{
	return bw_hook_ptr_in(gd, BW_HOOK_RAM_LO,
			      BW_HOOK_RAM_HI - BW_GD_MIN_SPAN + 1U, 8U);
}

/* gd + relocaddr window validation.  field152 is the raw qword at
 * gd+152; the binary refuses to proceed when it is zero (its exact
 * gd_t meaning is unproven, see ETH-HOOK.md).  Callers must check
 * bw_hook_gd_addr_valid() before reading relocaddr/field152. */
static inline int bw_hook_gd_valid(uintptr_t gd, uintptr_t relocaddr,
				   uint64_t field152)
{
	if (!bw_hook_gd_addr_valid(gd))
		return 0;
	if (!bw_hook_ptr_in(relocaddr, BW_HOOK_RAM_LO, BW_HOOK_RAM_HI, 8U))
		return 0;
	if (field152 == 0U)
		return 0;
	return 1;
}

static inline int bw_hook_fn_valid(uintptr_t fn, uintptr_t relocaddr)
{
	uintptr_t hi = relocaddr + BW_HOOK_RELOC_SPAN;

	if (hi > BW_HOOK_RAM_HI || hi < relocaddr)
		hi = BW_HOOK_RAM_HI;
	return bw_hook_ptr_in(fn, relocaddr, hi, 4U);
}

/* name must be exactly "eth0\0" (binary compares 5 bytes at
 * 8-byte-aligned candidate addresses, VA 0x8f0067b8-0x8f0067f8). */
static inline int bw_hook_name_is_eth0(const uint8_t name[5])
{
	return name[0] == 'e' && name[1] == 't' && name[2] == 'h' &&
	       name[3] == '0' && name[4] == 0U;
}

static inline int bw_hook_eth_candidate_valid(const uint8_t name[5],
					      uintptr_t init_fn,
					      uintptr_t send_fn,
					      uintptr_t recv_fn,
					      uintptr_t halt_fn,
					      uintptr_t relocaddr)
{
	return bw_hook_name_is_eth0(name) &&
	       bw_hook_fn_valid(init_fn, relocaddr) &&
	       bw_hook_fn_valid(send_fn, relocaddr) &&
	       bw_hook_fn_valid(recv_fn, relocaddr) &&
	       bw_hook_fn_valid(halt_fn, relocaddr);
}

static inline uint64_t bw_hook_rd64le(const uint8_t *p)
{
	uint64_t v = 0;
	int i;

	for (i = 7; i >= 0; i--)
		v = (v << 8) | p[i];
	return v;
}

/*
 * Scan a memory window for the first valid eth0 candidate at
 * 8-byte-aligned offsets (binary scans 0x9e000000..0xa0000000).
 * mem/base describe the window; on success *out_off is the offset
 * of the eth_device.  Returns 0 on success, -1 when none qualifies.
 * A name match whose function pointers fail validation does not
 * stop the scan (binary behaviour); the first fully valid
 * candidate wins.
 */
static inline int bw_hook_find_eth0(const uint8_t *mem, size_t len,
				    uintptr_t relocaddr, size_t *out_off)
{
	size_t off;

	if (mem == NULL || out_off == NULL || len < BW_ETH_HALT_OFF + 8U)
		return -1;
	for (off = 0; off + BW_ETH_HALT_OFF + 8U <= len; off += 8U) {
		const uint8_t *d = mem + off;

		if (!bw_hook_name_is_eth0(d + BW_ETH_NAME_OFF))
			continue;
		if (!bw_hook_eth_candidate_valid(
			    d + BW_ETH_NAME_OFF,
			    (uintptr_t)bw_hook_rd64le(d + BW_ETH_INIT_OFF),
			    (uintptr_t)bw_hook_rd64le(d + BW_ETH_SEND_OFF),
			    (uintptr_t)bw_hook_rd64le(d + BW_ETH_RECV_OFF),
			    (uintptr_t)bw_hook_rd64le(d + BW_ETH_HALT_OFF),
			    relocaddr))
			continue;
		*out_off = off;
		return 0;
	}
	return -1;
}

/* --- AArch64 instruction decoders for the hook-slot pattern --- */

/* ADRP Xd, imm21<<12.  Returns 1 and fills rd/byte offset. */
static inline int bw_hook_decode_adrp(uint32_t insn, uint32_t *rd,
				      int64_t *byte_off)
{
	uint32_t immlo, immhi;
	int64_t imm21;

	if ((insn & 0x9f000000U) != 0x90000000U)
		return 0;
	immlo = (insn >> 29) & 0x3U;
	immhi = (insn >> 5) & 0x7ffffU;
	imm21 = (int64_t)((immhi << 2) | immlo);
	if (imm21 & (1LL << 20))
		imm21 -= (1LL << 21);
	*rd = insn & 0x1fU;
	*byte_off = imm21 * 4096; /* imm21 may be negative: no left shift */
	return 1;
}

/* LDR Xt, [Xn, #imm12*8] (unsigned offset, 64-bit). */
static inline int bw_hook_decode_ldr64(uint32_t insn, uint32_t *rt,
				       uint32_t *rn, uint32_t *byte_off)
{
	if ((insn & 0xffc00000U) != 0xf9400000U)
		return 0;
	*byte_off = ((insn >> 10) & 0xfffU) * 8U;
	*rn = (insn >> 5) & 0x1fU;
	*rt = insn & 0x1fU;
	return 1;
}

/* CBNZ Xt, label (64-bit).  Top byte is exactly 0xb5. */
static inline int bw_hook_decode_cbnz(uint32_t insn, uint32_t *rt)
{
	if ((insn & 0xff000000U) != 0xb5000000U)
		return 0;
	*rt = insn & 0x1fU;
	return 1;
}

/* BLR Xn. */
static inline int bw_hook_decode_blr(uint32_t insn, uint32_t *rn)
{
	if ((insn & 0xfffffc1fU) != 0xd63f0000U)
		return 0;
	*rn = (insn >> 5) & 0x1fU;
	return 1;
}

/*
 * Find the RX-handler function-pointer slot referenced from recv():
 *
 *   adrp xB, page            (within 8 insns before the ldr)
 *   ldr  xR, [xB, #off]      ; slot = page + off
 *   cbnz xR, label           ; immediately after the ldr
 *   ... blr xR               ; within 15 insns after the cbnz
 *
 * This is the shape the binary scans for (VA 0x8f006854-0x8f006ad4):
 * adrp Rd must equal the ldr base Rn, cbnz/blr use the ldr Rt.
 * Strengthening over the binary: pattern registers may not be
 * x18 (gd) / x29 / x30 / sp, and the slot must be 8-byte aligned
 * inside [relocaddr, BW_HOOK_RAM_HI) (binary: no slot check).
 *
 * insns/recv_addr describe the recv() text; count is clamped to
 * BW_HOOK_SCAN_INSNS.  The first match whose slot qualifies wins.
 * Returns 0 and stores the slot address, or -1 when no match
 * qualifies.  Never reads outside insns[0..count).
 */
static inline int bw_hook_find_slot(const uint32_t *insns, size_t count,
				    uintptr_t recv_addr, uintptr_t relocaddr,
				    uintptr_t *out_slot)
{
	size_t i;

	if (insns == NULL || out_slot == NULL)
		return -1;
	if (count > BW_HOOK_SCAN_INSNS)
		count = BW_HOOK_SCAN_INSNS;
	/* Never scan past the RAM window top, however close recv
	 * sits to it: the caller passes a raw pointer into U-Boot
	 * text, and reads beyond the window may fault. */
	if (recv_addr >= BW_HOOK_RAM_HI)
		return -1;
	if (count > (size_t)((BW_HOOK_RAM_HI - recv_addr) / 4U))
		count = (size_t)((BW_HOOK_RAM_HI - recv_addr) / 4U);
	if (count < 4U)
		return -1;

	for (i = 1; i + 1U < count; i++) {
		uint32_t rt, rn, ldr_off, reg;
		size_t back, fwd;
		int have_blr = 0;

		if (!bw_hook_decode_ldr64(insns[i], &rt, &rn, &ldr_off))
			continue;
		if (rt == 18U || rt >= 29U || rn == 18U || rn >= 29U)
			continue;
		if (!bw_hook_decode_cbnz(insns[i + 1U], &reg) || reg != rt)
			continue;
		for (fwd = i + 2U;
		     fwd < count && fwd <= i + 1U + BW_HOOK_BLR_FWD; fwd++) {
			if (bw_hook_decode_blr(insns[fwd], &reg) && reg == rt) {
				have_blr = 1;
				break;
			}
		}
		if (!have_blr)
			continue;
		for (back = 1; back <= BW_HOOK_ADRP_BACK && back <= i; back++) {
			uint32_t rd;
			int64_t page_off;
			uintptr_t adrp_addr, slot;

			if (!bw_hook_decode_adrp(insns[i - back], &rd,
						 &page_off) || rd != rn)
				continue;
			/* The nearest adrp writing the base register is
			 * the adjudicator: at runtime it alone decides
			 * the base value.  If its slot is out of range
			 * this ldr candidate is dead; falling back to
			 * an older, redefined adrp would compute a
			 * slot recv never loads (review R1). */
			adrp_addr = recv_addr + (uintptr_t)(i - back) * 4U;
			slot = (uintptr_t)((int64_t)(adrp_addr &
						     ~(uintptr_t)0xfffU) +
					   page_off + (int64_t)ldr_off);
			if (!bw_hook_ptr_in(slot, relocaddr,
					    BW_HOOK_RAM_HI, 8U))
				break;
			*out_slot = slot;
			return 0;
		}
	}
	return -1;
}

#endif /* BOOTWEB_ETH_HOOK_LOGIC_H */
