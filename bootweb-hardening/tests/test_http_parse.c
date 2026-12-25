/* SPDX-License-Identifier: GPL-2.0 */
#include <stdio.h>
#include <string.h>
#include "http_parse.h"

static int failures, checks;
#define CHECK(cond, name) do { \
	checks++; \
	if (!(cond)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, name); } \
} while (0)

static int parse(const char *s, struct bw_http_req *r)
{
	return bw_http_parse((const uint8_t *)s, (uint32_t)strlen(s), r);
}

int main(void)
{
	struct bw_http_req r;
	uint32_t v;

	CHECK(parse("GET / HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n", &r) == BW_HTTP_OK, "basic get");
	CHECK(strcmp(r.method, "GET") == 0 && strcmp(r.path, "/") == 0, "basic fields");
	CHECK(parse("POST /api/flash HTTP/1.1\r\nHost: 192.168.1.1:80\r\nContent-Length: 123\r\nOrigin: http://192.168.1.1\r\n\r\n", &r) == BW_HTTP_OK && r.content_len == 123, "upload ok");
	/* Counterexamples: the audit attack shapes. */
	CHECK(parse("POST  /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: 1\r\n\r\n", &r) != BW_HTTP_OK, "double space rejected");
	CHECK(parse("POST /api/flash  HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n", &r) != BW_HTTP_OK, "double space 2 rejected");
	CHECK(parse("POST /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: 99999999999999999\r\n\r\n", &r) == BW_HTTP_E_CONTENT_LEN, "CL overflow");
	CHECK(parse("POST /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: 10\r\nContent-Length: 10\r\n\r\n", &r) == BW_HTTP_E_CONTENT_LEN, "CL duplicate");
	CHECK(parse("POST /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: 10x\r\n\r\n", &r) == BW_HTTP_E_CONTENT_LEN, "CL trailing junk");
	CHECK(parse("POST /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\nContent-Length: -5\r\n\r\n", &r) == BW_HTTP_E_CONTENT_LEN, "CL negative");
	CHECK(parse("POST /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\nTransfer-Encoding: chunked\r\n\r\n", &r) == BW_HTTP_E_TRANSFER_ENC, "TE rejected");
	CHECK(parse("GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n", &r) == BW_HTTP_E_HOST, "host rebinding");
	CHECK(parse("GET / HTTP/1.1\r\n\r\n", &r) == BW_HTTP_E_HOST, "host missing");
	CHECK(parse("POST /api/rebuild_ubi HTTP/1.1\r\nHost: 192.168.1.1\r\nOrigin: http://evil.example\r\n\r\n", &r) == BW_HTTP_E_ORIGIN, "origin csrf");
	CHECK(parse("POST /api/rebuild_ubi HTTP/1.1\r\nHost: 192.168.1.1\r\nReferer: http://192.168.1.1.evil.example/\r\n\r\n", &r) == BW_HTTP_E_ORIGIN, "referer suffix trick");
	CHECK(parse("GET / HTTP/1.1\r\nHost: 192.168.1.1\r\n folded\r\n\r\n", &r) == BW_HTTP_E_HEADER, "obs-fold");
	CHECK(parse("GET / HTTP/1.1\r\nHost: 192.168.1.1\r\n", &r) == BW_HTTP_E_INCOMPLETE, "incomplete");
	CHECK(parse("GET http://192.168.1.1/ HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n", &r) != BW_HTTP_OK, "absolute uri rejected");
	CHECK(parse("DELETE /api/flash HTTP/1.1\r\nHost: 192.168.1.1\r\n\r\n", &r) != BW_HTTP_OK || strcmp(r.method, "DELETE") == 0, "method parsed not dispatched here");
	{
		static char big[5000];
		int n = snprintf(big, sizeof(big), "GET / HTTP/1.1\r\nHost: 192.168.1.1\r\nX-Pad: ");
		memset(big + n, 'a', 4500);
		memcpy(big + n + 4500, "\r\n\r\n", 5);
		CHECK(bw_http_parse((const uint8_t *)big, (uint32_t)(n + 4504), &r) == BW_HTTP_E_TOO_LARGE, "header too large");
	}
	/* Query helpers. */
	CHECK(bw_http_path_is("/api/restore_mtd?mtd=7", "/api/restore_mtd"), "path query");
	CHECK(!bw_http_path_is("/api/restore_mtd_evil", "/api/restore_mtd"), "path prefix trick");
	CHECK(bw_http_query_u32("/api/arm_backup?mtd=10", "mtd", 99, &v) && v == 10, "query u32");
	CHECK(!bw_http_query_u32("/api/arm_backup?mtd=10x", "mtd", 99, &v), "query junk");
	CHECK(!bw_http_query_u32("/api/arm_backup?mtd=99999999999", "mtd", 99, &v), "query overflow");
	CHECK(!bw_http_query_u32("/api/arm_backup?xmtd=1", "mtd", 99, &v), "query name trick");
	CHECK(bw_http_query_token("/api/execute?token=0123abcd", &v) && v == 0x0123abcdU, "token");
	CHECK(!bw_http_query_token("/api/execute?token=0123abc", &v), "token short");
	CHECK(!bw_http_query_token("/api/execute?token=0123abcde", &v), "token long");
	CHECK(!bw_http_query_token("/api/execute?token=00000000", &v), "token zero");
	CHECK(!bw_http_query_token("/api/execute?token=zzzzzzzz", &v), "token nonhex");

	printf("test_http_parse: %d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
