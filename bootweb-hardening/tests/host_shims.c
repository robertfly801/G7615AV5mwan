/* SPDX-License-Identifier: GPL-2.0 */
/* Host equivalents of hw.c crc32/sha1 for pure-logic tests.
 * Algorithms are the standard ones; test_image_check.c asserts
 * known-answer vectors before trusting them. */
#include <stdint.h>
#include <stddef.h>
#include <string.h>

uint32_t crc32_ubi_raw(uint32_t init, const void *data, size_t len)
{
	const uint8_t *p = data;
	uint32_t crc = init;
	size_t i;
	int b;
	for (i = 0; i < len; i++) {
		crc ^= p[i];
		for (b = 0; b < 8; b++)
			crc = (crc & 1U) ? ((crc >> 1) ^ 0xedb88320U) : (crc >> 1);
	}
	return crc;
}

uint32_t crc32_ieee(const void *data, size_t len)
{
	return crc32_ubi_raw(0xffffffffU, data, len) ^ 0xffffffffU;
}

#define ROL(v, n) (((v) << (n)) | ((v) >> (32 - (n))))

void sha1_sum(const void *data, size_t len, uint8_t out[20])
{
	uint32_t h[5] = { 0x67452301U, 0xefcdab89U, 0x98badcfeU,
			  0x10325476U, 0xc3d2e1f0U };
	const uint8_t *p = data;
	uint64_t bitlen = (uint64_t)len * 8U;
	size_t total = ((len + 9U + 63U) / 64U) * 64U;
	size_t off;
	int i;

	for (off = 0; off < total; off += 64) {
		uint32_t w[80];
		uint32_t a, b, c, d, e;
		for (i = 0; i < 16; i++) {
			uint32_t v = 0;
			int j;
			for (j = 0; j < 4; j++) {
				size_t idx = off + (size_t)i * 4U + (size_t)j;
				uint8_t byte;
				if (idx < len)
					byte = p[idx];
				else if (idx == len)
					byte = 0x80U;
				else if (idx >= total - 8U)
					byte = (uint8_t)(bitlen >> (56 - 8 * (idx - (total - 8U))));
				else
					byte = 0;
				v = (v << 8) | byte;
			}
			w[i] = v;
		}
		for (i = 16; i < 80; i++)
			w[i] = ROL(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
		a = h[0]; b = h[1]; c = h[2]; d = h[3]; e = h[4];
		for (i = 0; i < 80; i++) {
			uint32_t f, k, tmp;
			if (i < 20) {
				f = (b & c) | ((~b) & d);
				k = 0x5a827999U;
			} else if (i < 40) {
				f = b ^ c ^ d;
				k = 0x6ed9eba1U;
			} else if (i < 60) {
				f = (b & c) | (b & d) | (c & d);
				k = 0x8f1bbcdcU;
			} else {
				f = b ^ c ^ d;
				k = 0xca62c1d6U;
			}
			tmp = ROL(a, 5) + f + e + k + w[i];
			e = d; d = c; c = ROL(b, 30); b = a; a = tmp;
		}
		h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
	}
	for (i = 0; i < 5; i++) {
		out[i * 4] = (uint8_t)(h[i] >> 24);
		out[i * 4 + 1] = (uint8_t)(h[i] >> 16);
		out[i * 4 + 2] = (uint8_t)(h[i] >> 8);
		out[i * 4 + 3] = (uint8_t)h[i];
	}
}
