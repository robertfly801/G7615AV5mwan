/* SPDX-License-Identifier: GPL-2.0 */
/*
 * http_parse.h — strict, single-pass HTTP request header parser.
 *
 * Pure logic: no I/O, no allocation, no libc calls. The same parse
 * result drives upload recognition and dispatch, which is what closes
 * the stale-buffer class (upload prefix matched one way, dispatch
 * parsed another). Host-tested in tests/test_http_parse.c.
 *
 * Grammar enforced:
 *   request-line = METHOD SP PATH SP "HTTP/1." ("0"|"1") CRLF
 *   exactly one SP between tokens; PATH printable, no spaces, <= 95
 *   headers: name ":" OWS value OWS CRLF; obs-fold rejected
 *   Content-Length: at most one, decimal digits only, no sign, no
 *     trailing junk, value <= BW_HTTP_MAX_CONTENT_LEN (overflow-safe)
 *   Transfer-Encoding: any occurrence rejected
 *   Host: required, exactly "192.168.1.1" or "192.168.1.1:80"
 *   Origin/Referer: if present, must be same-origin http://192.168.1.1
 * Header block must end CRLFCRLF within BW_HTTP_MAX_HDR bytes.
 */
#ifndef BOOTWEB_HTTP_PARSE_H
#define BOOTWEB_HTTP_PARSE_H

#include <stdint.h>
#include <stddef.h>

#define BW_HTTP_MAX_HDR		4096U
#define BW_HTTP_MAX_PATH	95U
#define BW_HTTP_MAX_CONTENT_LEN	(112U * 1024U * 1024U)

enum bw_http_err {
	BW_HTTP_OK = 0,
	BW_HTTP_E_INCOMPLETE = -1,	/* no CRLFCRLF yet within limit */
	BW_HTTP_E_TOO_LARGE = -2,	/* header block over limit */
	BW_HTTP_E_REQUEST_LINE = -3,
	BW_HTTP_E_HEADER = -4,
	BW_HTTP_E_CONTENT_LEN = -5,
	BW_HTTP_E_TRANSFER_ENC = -6,
	BW_HTTP_E_HOST = -7,
	BW_HTTP_E_ORIGIN = -8,
};

struct bw_http_req {
	char method[8];			/* NUL-terminated, e.g. "GET" */
	char path[BW_HTTP_MAX_PATH + 1U];
	uint32_t hdr_len;		/* incl. final CRLFCRLF */
	uint32_t content_len;
	int has_content_len;
};

static inline int bw_hp_lower(int c)
{
	return (c >= 'A' && c <= 'Z') ? c + ('a' - 'A') : c;
}

/* Case-insensitive compare of buf[0..len) with NUL-terminated lit. */
static inline int bw_hp_ci_eq(const uint8_t *buf, uint32_t len, const char *lit)
{
	uint32_t i;
	for (i = 0; lit[i] != '\0'; i++) {
		if (i >= len || bw_hp_lower(buf[i]) != bw_hp_lower((uint8_t)lit[i]))
			return 0;
	}
	return i == len;
}

static inline int bw_hp_host_ok(const uint8_t *v, uint32_t len)
{
	return bw_hp_ci_eq(v, len, "192.168.1.1") ||
	       bw_hp_ci_eq(v, len, "192.168.1.1:80");
}

static inline int bw_hp_origin_ok(const uint8_t *v, uint32_t len)
{
	static const char pfx[] = "http://192.168.1.1";
	uint32_t i, plen = (uint32_t)(sizeof(pfx) - 1U);
	if (len < plen)
		return 0;
	for (i = 0; i < plen; i++) {
		if (bw_hp_lower(v[i]) != (uint8_t)pfx[i])
			return 0;
	}
	if (len == plen)
		return 1;
	/* :80, /path, or :80/path */
	if (v[plen] == '/')
		return 1;
	if (v[plen] == ':' && len >= plen + 3U &&
	    v[plen + 1U] == '8' && v[plen + 2U] == '0' &&
	    (len == plen + 3U || v[plen + 3U] == '/'))
		return 1;
	return 0;
}

/*
 * Parse a header block. buf need not be NUL-terminated; len is the
 * number of valid bytes (may include body bytes after the header).
 * Returns BW_HTTP_OK and fills *out, BW_HTTP_E_INCOMPLETE if more
 * bytes could still complete the header within the limit, else a
 * specific error. On any error the caller must not dispatch.
 */
static inline int bw_http_parse(const uint8_t *buf, uint32_t len,
				struct bw_http_req *out)
{
	uint32_t i, hdr_end = 0, line_end, pos;
	int seen_host = 0;

	if (len > BW_HTTP_MAX_HDR + BW_HTTP_MAX_CONTENT_LEN)
		return BW_HTTP_E_TOO_LARGE;
	for (i = 0; i + 4U <= len && i + 4U <= BW_HTTP_MAX_HDR; i++) {
		if (buf[i] == '\r' && buf[i + 1U] == '\n' &&
		    buf[i + 2U] == '\r' && buf[i + 3U] == '\n') {
			hdr_end = i + 4U;
			break;
		}
	}
	if (hdr_end == 0U)
		return (len >= BW_HTTP_MAX_HDR) ? BW_HTTP_E_TOO_LARGE
						: BW_HTTP_E_INCOMPLETE;

	/* Request line: METHOD SP PATH SP HTTP/1.x CRLF, single spaces. */
	line_end = 0;
	while (line_end + 2U <= hdr_end &&
	       !(buf[line_end] == '\r' && buf[line_end + 1U] == '\n'))
		line_end++;
	if (line_end + 2U > hdr_end || line_end < 14U)
		return BW_HTTP_E_REQUEST_LINE;

	pos = 0;
	i = 0;
	while (pos < line_end && buf[pos] >= 'A' && buf[pos] <= 'Z') {
		if (i + 1U >= sizeof(out->method))
			return BW_HTTP_E_REQUEST_LINE;
		out->method[i++] = (char)buf[pos++];
	}
	out->method[i] = '\0';
	if (i == 0U || pos >= line_end || buf[pos] != ' ')
		return BW_HTTP_E_REQUEST_LINE;
	pos++;
	if (pos >= line_end || buf[pos] == ' ')
		return BW_HTTP_E_REQUEST_LINE;	/* double space / empty path */

	i = 0;
	while (pos < line_end && buf[pos] != ' ') {
		uint8_t ch = buf[pos];
		if (ch < 0x21U || ch > 0x7eU)
			return BW_HTTP_E_REQUEST_LINE;
		if (i >= BW_HTTP_MAX_PATH)
			return BW_HTTP_E_REQUEST_LINE;
		out->path[i++] = (char)ch;
		pos++;
	}
	out->path[i] = '\0';
	if (i == 0U || out->path[0] != '/')
		return BW_HTTP_E_REQUEST_LINE;
	if (pos >= line_end || buf[pos] != ' ')
		return BW_HTTP_E_REQUEST_LINE;
	pos++;
	/* Exactly "HTTP/1.0" or "HTTP/1.1" to end of line. */
	if (line_end - pos != 8U ||
	    buf[pos] != 'H' || buf[pos + 1U] != 'T' || buf[pos + 2U] != 'T' ||
	    buf[pos + 3U] != 'P' || buf[pos + 4U] != '/' || buf[pos + 5U] != '1' ||
	    buf[pos + 6U] != '.' || (buf[pos + 7U] != '0' && buf[pos + 7U] != '1'))
		return BW_HTTP_E_REQUEST_LINE;

	out->hdr_len = hdr_end;
	out->content_len = 0;
	out->has_content_len = 0;

	/* Header lines. */
	pos = line_end + 2U;
	while (pos + 2U <= hdr_end) {
		uint32_t ls = pos, le, colon, vs, ve;
		if (buf[pos] == '\r' && buf[pos + 1U] == '\n')
			break;	/* final empty line */
		le = pos;
		while (le + 2U <= hdr_end &&
		       !(buf[le] == '\r' && buf[le + 1U] == '\n'))
			le++;
		if (le + 2U > hdr_end || le == ls)
			return BW_HTTP_E_HEADER;
		if (buf[ls] == ' ' || buf[ls] == '\t')
			return BW_HTTP_E_HEADER;	/* obs-fold */
		colon = ls;
		while (colon < le && buf[colon] != ':') {
			uint8_t ch = buf[colon];
			if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
			      (ch >= '0' && ch <= '9') || ch == '-'))
				return BW_HTTP_E_HEADER;
			colon++;
		}
		if (colon == ls || colon >= le)
			return BW_HTTP_E_HEADER;
		vs = colon + 1U;
		while (vs < le && (buf[vs] == ' ' || buf[vs] == '\t'))
			vs++;
		ve = le;
		while (ve > vs && (buf[ve - 1U] == ' ' || buf[ve - 1U] == '\t'))
			ve--;

		if (bw_hp_ci_eq(buf + ls, colon - ls, "content-length")) {
			uint32_t v = 0, k;
			if (out->has_content_len || vs == ve)
				return BW_HTTP_E_CONTENT_LEN;
			for (k = vs; k < ve; k++) {
				uint32_t d;
				if (buf[k] < '0' || buf[k] > '9')
					return BW_HTTP_E_CONTENT_LEN;
				d = (uint32_t)(buf[k] - '0');
				if (v > (BW_HTTP_MAX_CONTENT_LEN - d) / 10U)
					return BW_HTTP_E_CONTENT_LEN;
				v = v * 10U + d;
			}
			out->content_len = v;
			out->has_content_len = 1;
		} else if (bw_hp_ci_eq(buf + ls, colon - ls, "transfer-encoding")) {
			return BW_HTTP_E_TRANSFER_ENC;
		} else if (bw_hp_ci_eq(buf + ls, colon - ls, "host")) {
			if (seen_host || !bw_hp_host_ok(buf + vs, ve - vs))
				return BW_HTTP_E_HOST;
			seen_host = 1;
		} else if (bw_hp_ci_eq(buf + ls, colon - ls, "origin") ||
			   bw_hp_ci_eq(buf + ls, colon - ls, "referer")) {
			if (!bw_hp_origin_ok(buf + vs, ve - vs))
				return BW_HTTP_E_ORIGIN;
		}
		/* Other headers are ignored but were syntax-checked. */
		pos = le + 2U;
	}
	if (!seen_host)
		return BW_HTTP_E_HOST;
	return BW_HTTP_OK;
}

/* Exact path match ignoring query string: path == route or route?... */
static inline int bw_http_path_is(const char *path, const char *route)
{
	uint32_t i;
	for (i = 0; route[i] != '\0'; i++) {
		if (path[i] != route[i])
			return 0;
	}
	return path[i] == '\0' || path[i] == '?';
}

/* Strict query parameter: ?key=<digits> or &key=<digits>, whole value
 * digits, bounded. Returns 1 and *out on success, 0 if absent/invalid.
 * A present-but-invalid value also returns 0; callers that require the
 * parameter treat both as rejection. */
static inline int bw_http_query_u32(const char *path, const char *key,
				    uint32_t max_val, uint32_t *out)
{
	uint32_t i, klen = 0;
	while (key[klen] != '\0')
		klen++;
	for (i = 0; path[i] != '\0'; i++) {
		uint32_t j, v = 0;
		int any = 0;
		if (path[i] != '?' && path[i] != '&')
			continue;
		for (j = 0; j < klen; j++) {
			if (path[i + 1U + j] != key[j])
				break;
		}
		if (j != klen || path[i + 1U + klen] != '=')
			continue;
		j = i + 2U + klen;
		while (path[j] >= '0' && path[j] <= '9') {
			uint32_t d = (uint32_t)(path[j] - '0');
			if (v > (max_val - d) / 10U)
				return 0;
			v = v * 10U + d;
			any = 1;
			j++;
		}
		if (!any || (path[j] != '\0' && path[j] != '&'))
			return 0;
		*out = v;
		return 1;
	}
	return 0;
}

/* Query token: exactly 8 lowercase/uppercase hex digits. */
static inline int bw_http_query_token(const char *path, uint32_t *out)
{
	uint32_t i, v = 0;
	static const char key[] = "token=";
	for (i = 0; path[i] != '\0'; i++) {
		uint32_t j;
		if (path[i] != '?' && path[i] != '&')
			continue;
		for (j = 0; key[j] != '\0'; j++) {
			if (path[i + 1U + j] != key[j])
				break;
		}
		if (key[j] != '\0')
			continue;
		j = i + 1U + 6U;
		v = 0;
		for (i = 0; i < 8U; i++) {
			char ch = path[j + i];
			uint32_t d;
			if (ch >= '0' && ch <= '9')
				d = (uint32_t)(ch - '0');
			else if (ch >= 'a' && ch <= 'f')
				d = (uint32_t)(ch - 'a' + 10);
			else if (ch >= 'A' && ch <= 'F')
				d = (uint32_t)(ch - 'A' + 10);
			else
				return 0;
			v = (v << 4) | d;
		}
		if (path[j + 8U] != '\0' && path[j + 8U] != '&')
			return 0;
		*out = v;
		return v != 0U;
	}
	return 0;
}

#endif /* BOOTWEB_HTTP_PARSE_H */
