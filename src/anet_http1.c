/*
 * anet_http1.c - HTTP/1.1 messages (RFC 9112) without I/O: the head of a request or a response
 * (CRLF only: a bare CR or LF, NUL, obs-fold, spaces before the colon and names that are not tokens
 * are refused), how the body is framed (Transfer-Encoding with Content-Length, conflicting
 * Content-Lengths and codings other than "chunked" are refused: no request smuggling), chunked
 * decoding and encoding with hard limits, and request heads with checked fields.
 */
#include "anet_internal.h"

#define LINE_MAX_ 8192
#define TRAILER_MAX 16384

int anet_h1_head_end(const uint8_t *p, size_t n, size_t *len) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (!p[i]) return -1;
        if (p[i] == '\n' && (i == 0 || p[i - 1] != '\r')) return -1; /* a bare LF */
        if (p[i] == '\r' && i + 1 < n && p[i + 1] != '\n') return -1; /* a bare CR */
        if (p[i] == '\n' && i >= 3 && p[i - 2] == '\n') {
            *len = i + 1;
            return 1;
        }
    }
    return 0;
}

static int version(const char *s, int *v) {
    if (strncmp(s, "HTTP/1.", 7) || (s[7] != '0' && s[7] != '1') || s[8]) return 0;
    *v = s[7] == '1' ? 11 : 10;
    return 1;
}

int anet_h1_parse(anet_h1_head *hd, char *text, size_t len, int request, anet_header *hs, size_t max) {
    char *p = text, *end = text + len, *line, *e;
    memset(hd, 0, sizeof *hd);
    hd->request = request, hd->h = hs;
    if (len < 4) return ANET_ERR_HTTP;
    text[len - 1] = 0; /* the head ends with CRLF CRLF: lines are cut at each CR */
    /* the first line */
    if (!(e = strstr(p, "\r\n"))) return ANET_ERR_HTTP;
    *e = 0, line = p, p = e + 2;
    if (request) {
        char *sp1 = strchr(line, ' '), *sp2;
        if (!sp1 || !(sp2 = strchr(sp1 + 1, ' ')) || strchr(sp2 + 1, ' ')) return ANET_ERR_HTTP;
        *sp1 = 0, *sp2 = 0;
        hd->method = line, hd->target = sp1 + 1;
        if (!anet_token_ok(hd->method) || !hd->target[0] || !version(sp2 + 1, &hd->version)) return ANET_ERR_HTTP;
        for (e = hd->target; *e; e++)
            if ((unsigned char)*e <= 0x20 || *e == 0x7f) return ANET_ERR_HTTP;
    } else {
        char *sp = strchr(line, ' ');
        if (!sp) return ANET_ERR_HTTP;
        *sp = 0;
        if (!version(line, &hd->version)) return ANET_ERR_HTTP;
        if (!(sp[1] >= '1' && sp[1] <= '5') || !(sp[2] >= '0' && sp[2] <= '9') || !(sp[3] >= '0' && sp[3] <= '9') || (sp[4] && sp[4] != ' '))
            return ANET_ERR_HTTP;
        hd->status = (sp[1] - '0') * 100 + (sp[2] - '0') * 10 + (sp[3] - '0');
        hd->reason = sp[4] ? sp + 5 : sp + 4;
        if (!anet_field_value_ok(hd->reason)) return ANET_ERR_HTTP;
    }
    /* the header lines */
    while (p < end) {
        char *colon, *v, *t;
        if (!(e = strstr(p, "\r\n"))) {
            if (p[0] == '\r' && p + 1 == end - 1) break; /* the final empty line (its LF was cut) */
            return ANET_ERR_HTTP;
        }
        if (e == p) break;
        *e = 0;
        if (p[0] == ' ' || p[0] == '\t') return ANET_ERR_HTTP; /* obs-fold */
        if (!(colon = strchr(p, ':')) || colon == p) return ANET_ERR_HTTP;
        *colon = 0;
        for (t = p; *t; t++) {
            if (!anet_tchar((unsigned char)*t)) return ANET_ERR_HTTP; /* "Name :" or other junk */
            if (*t >= 'A' && *t <= 'Z') *t = (char)(*t + 32);
        }
        v = colon + 1;
        while (*v == ' ' || *v == '\t') v++;
        for (t = v + strlen(v); t > v && (t[-1] == ' ' || t[-1] == '\t'); t--) {}
        *t = 0;
        if (!anet_field_value_ok(v)) return ANET_ERR_HTTP;
        if (hd->n >= max) return ANET_ERR_LIMIT;
        hs[hd->n].name = p, hs[hd->n].value = v;
        hd->n++;
        p = e + 2;
    }
    return ANET_OK;
}

static int is_method(const char *m, const char *x) { return m && !strcmp(m, x); }

int anet_content_length(const anet_header *h, size_t n, uint64_t *cl) {
    size_t i;
    int have = 0;
    for (i = 0; i < n; i++) {
        const char *v = h[i].value, *e;
        if (strcmp(h[i].name, "content-length")) continue;
        for (;; v = e + 1) { /* each element of the list: a number, the same every time */
            uint64_t x;
            size_t k;
            while (*v == ' ' || *v == '\t') v++;
            for (e = v; *e && *e != ','; e++) {}
            for (k = (size_t)(e - v); k && (v[k - 1] == ' ' || v[k - 1] == '\t'); k--) {}
            if (!anet_digits(v, k, (uint64_t)1 << 62, &x) || (have && x != *cl)) return ANET_ERR_HTTP;
            *cl = x, have = 1;
            if (!*e) break;
        }
    }
    return have;
}

int anet_h1_framing(const anet_h1_head *hd, const char *req_method, int *kind, uint64_t *len) {
    size_t i, nte = 0;
    int have_cl;
    uint64_t cl = 0;
    const char *te = 0;
    *kind = ANET_BODY_NONE, *len = 0;
    for (i = 0; i < hd->n; i++)
        if (!strcmp(hd->h[i].name, "transfer-encoding")) te = hd->h[i].value, nte++;
    if ((have_cl = anet_content_length(hd->h, hd->n, &cl)) < 0) return have_cl; /* an empty length counts: never TE past it */
    if (nte && (have_cl || nte > 1 || hd->version == 10)) return ANET_ERR_HTTP; /* smuggling: never both, body or not */
    if (!hd->request) {
        if (is_method(req_method, "HEAD") || hd->status < 200 || hd->status == 204 || hd->status == 304) return ANET_OK;
        if (is_method(req_method, "CONNECT") && hd->status < 300) return ANET_OK;
    }
    if (nte) {
        if (!anet_ieq(te, "chunked")) return ANET_ERR_HTTP;
        *kind = ANET_BODY_CHUNKED;
        return ANET_OK;
    }
    if (have_cl) {
        *kind = ANET_BODY_LENGTH, *len = cl;
        return ANET_OK;
    }
    *kind = hd->request ? ANET_BODY_NONE : ANET_BODY_CLOSE;
    return ANET_OK;
}

int anet_h1_keep_alive(const anet_h1_head *hd) {
    const char *c = anet_header_list_get(hd->h, hd->n, "connection");
    if (c && anet_list_has(c, "close")) return 0;
    if (hd->version == 10) return c && anet_list_has(c, "keep-alive");
    return 1;
}

/* ------------------------------------------------------------------ chunked */

enum { C_SIZE, C_EXT, C_SIZE_LF, C_DATA, C_DATA_CR, C_DATA_LF, C_TRAIL, C_TRAIL_LF, C_DONE };

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

int anet_chunked_step(anet_chunked *c, const uint8_t *in, size_t n, size_t *used, const uint8_t **data, size_t *dlen) {
    size_t i = 0;
    *data = 0, *dlen = 0, *used = 0;
    while (i < n) {
        int ch = in[i];
        switch (c->st) {
        case C_SIZE: {
            int h = hexv(ch);
            if (h >= 0) {
                if (++c->digits > 15) return ANET_ERR_LIMIT;
                c->left = c->left << 4 | (uint64_t)h;
            } else if (!c->digits) {
                return ANET_ERR_HTTP;
            } else if (ch == '\r') {
                c->st = C_SIZE_LF;
            } else if (ch == ';' || ch == ' ' || ch == '\t') {
                c->st = C_EXT;
            } else {
                return ANET_ERR_HTTP;
            }
            i++;
            break;
        }
        case C_EXT:
            if (ch == '\r') c->st = C_SIZE_LF;
            else if ((ch < 0x20 && ch != '\t') || ch == 0x7f || ++c->line > LINE_MAX_) return ANET_ERR_HTTP;
            i++;
            break;
        case C_SIZE_LF:
            if (ch != '\n') return ANET_ERR_HTTP;
            i++;
            c->digits = 0, c->line = 0;
            c->st = c->left ? C_DATA : C_TRAIL;
            break;
        case C_DATA: {
            size_t k = n - i < c->left ? n - i : (size_t)c->left;
            *data = in + i, *dlen = k;
            c->left -= k, i += k;
            if (!c->left) c->st = C_DATA_CR;
            *used = i;
            return ANET_OK;
        }
        case C_DATA_CR:
            if (ch != '\r') return ANET_ERR_HTTP;
            c->st = C_DATA_LF, i++;
            break;
        case C_DATA_LF:
            if (ch != '\n') return ANET_ERR_HTTP;
            c->st = C_SIZE, c->left = 0, i++;
            break;
        case C_TRAIL: /* trailer fields up to an empty line, dropped */
            if (ch == '\r') c->st = C_TRAIL_LF;
            else if ((ch < 0x20 && ch != '\t') || ch == 0x7f || ++c->trailer > TRAILER_MAX) return c->trailer > TRAILER_MAX ? ANET_ERR_LIMIT : ANET_ERR_HTTP;
            else c->line++;
            i++;
            break;
        case C_TRAIL_LF:
            if (ch != '\n') return ANET_ERR_HTTP;
            i++;
            if (!c->line) {
                c->st = C_DONE;
                *used = i;
                return ANET_CLOSED;
            }
            c->line = 0, c->st = C_TRAIL;
            break;
        default:
            *used = i;
            return ANET_CLOSED;
        }
    }
    *used = i;
    return c->st == C_DONE ? ANET_CLOSED : ANET_OK;
}

int anet_chunk_put(anet_buf *b, const void *d, size_t n) {
    int rc = anet_buf_hex(b, n);
    if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    if (!rc && n) rc = anet_buf_put(b, d, n);
    if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    return rc;
}

/* ------------------------------------------------------------------ heads */

int anet_http_header_ok(const char *name, const char *value) { return anet_token_ok(name) && anet_field_value_ok(value); }

/* status and phrase; each entry its own literal (a digit after \0 would make an octal escape) */
static const char REASONS[] = "100Continue\0" "101Switching Protocols\0" "200OK\0" "201Created\0" "204No Content\0" "206Partial Content\0"
                              "301Moved Permanently\0" "302Found\0" "303See Other\0" "304Not Modified\0" "307Temporary Redirect\0"
                              "308Permanent Redirect\0" "400Bad Request\0" "401Unauthorized\0" "403Forbidden\0" "404Not Found\0"
                              "405Method Not Allowed\0" "408Request Timeout\0" "411Length Required\0" "413Content Too Large\0"
                              "414URI Too Long\0" "416Range Not Satisfiable\0" "426Upgrade Required\0"
                              "431Request Header Fields Too Large\0" "500Internal Server Error\0" "501Not Implemented\0"
                              "503Service Unavailable\0" "505HTTP Version Not Supported\0";

const char *anet_http_reason(int s) {
    const char *p;
    for (p = REASONS; *p; p += strlen(p) + 1)
        if ((p[0] - '0') * 100 + (p[1] - '0') * 10 + (p[2] - '0') == s) return p + 3;
    return s < 200 ? "Informational" : s < 300 ? "OK" : s < 400 ? "Redirect" : s < 500 ? "Client Error" : "Server Error";
}

int anet_h1_status_line(anet_buf *b, int version, int status) {
    int rc = anet_buf_str(b, version == 10 ? "HTTP/1.0 " : "HTTP/1.1 ");
    if (!rc) rc = anet_buf_u64(b, (uint64_t)status);
    if (!rc) rc = anet_buf_put(b, " ", 1);
    if (!rc) rc = anet_buf_str(b, anet_http_reason(status));
    if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    return rc;
}

static int hdr(anet_buf *b, const char *name, const char *value) {
    int rc = anet_buf_str(b, name);
    if (!rc) rc = anet_buf_put(b, ": ", 2);
    if (!rc) rc = anet_buf_str(b, value);
    if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    return rc;
}

int anet_h1_basic(anet_buf *b, const char *name, const char *user, const char *pass) {
    char cred[520], enc[700];
    size_t ul = strlen(user), pl = pass ? strlen(pass) : 0;
    int rc;
    if (ul > 255 || pl > 255) return ANET_ERR_ARG;
    memcpy(cred, user, ul), cred[ul] = ':';
    if (pl) memcpy(cred + ul + 1, pass, pl);
    anet_b64_encode(enc, (const uint8_t *)cred, ul + 1 + pl);
    rc = anet_buf_str(b, name);
    if (!rc) rc = anet_buf_str(b, ": Basic ");
    if (!rc) rc = anet_buf_str(b, enc);
    if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    return rc;
}

int anet_h1_request_head(anet_buf *b, const char *method, const char *target, const char *host, const anet_header *h, size_t n,
                         const anet_header *lib, size_t nlib, int64_t body_len, const char *ua, int accept_gzip, const char *auth_user,
                         const char *auth_pass) {
    size_t i;
    int rc, has_host = 0, has_ua = 0, has_ae = 0;
    const char *t;
    if (!anet_token_ok(method) || !target || !*target || !host || !anet_field_value_ok(host)) return ANET_ERR_ARG;
    for (t = target; *t; t++)
        if ((unsigned char)*t <= 0x20 || *t == 0x7f) return ANET_ERR_ARG;
    for (i = 0; i < n; i++) {
        if (!h[i].name || !h[i].value || !anet_http_header_ok(h[i].name, h[i].value)) return ANET_ERR_ARG; /* CR, LF, NUL: no injection */
        if (anet_ieq(h[i].name, "content-length") || anet_ieq(h[i].name, "transfer-encoding") || anet_ieq(h[i].name, "connection") ||
            anet_ieq(h[i].name, "upgrade") || anet_ieq(h[i].name, "keep-alive"))
            return ANET_ERR_ARG; /* framing is the library's */
        has_host |= anet_ieq(h[i].name, "host");
        has_ua |= anet_ieq(h[i].name, "user-agent");
        has_ae |= anet_ieq(h[i].name, "accept-encoding");
    }
    rc = anet_buf_str(b, method);
    if (!rc) rc = anet_buf_put(b, " ", 1);
    if (!rc) rc = anet_buf_str(b, target);
    if (!rc) rc = anet_buf_str(b, " HTTP/1.1\r\n");
    if (!rc && !has_host) rc = hdr(b, "Host", host);
    for (i = 0; !rc && i < nlib; i++) rc = hdr(b, lib[i].name, lib[i].value);
    for (i = 0; !rc && i < n; i++) rc = hdr(b, h[i].name, h[i].value);
    if (!rc && !has_ua && ua) rc = hdr(b, "User-Agent", ua);
    if (!rc && !has_ae && accept_gzip) rc = hdr(b, "Accept-Encoding", "gzip, deflate");
    if (!rc && auth_user && auth_user[0]) rc = anet_h1_basic(b, "Proxy-Authorization", auth_user, auth_pass);
    if (!rc && body_len >= 0) {
        rc = anet_buf_str(b, "Content-Length: ");
        if (!rc) rc = anet_buf_u64(b, (uint64_t)body_len);
        if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    } else if (!rc && body_len == -1) {
        rc = hdr(b, "Transfer-Encoding", "chunked");
    }
    if (!rc) rc = anet_buf_put(b, "\r\n", 2);
    return rc;
}
