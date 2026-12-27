/*
 * anet_util.c - the library's plumbing: the allocator, status names, buffers, strings, base64,
 * UTF-8, deadlines and the address type (parse, RFC 5952 text, RFC 8305 order). No OS call: those
 * are in anet_os.c.
 */
#include "anet_internal.h"

/* ------------------------------------------------------------------ allocator, init */

static void *(*g_alloc)(void *, size_t);
static void (*g_free)(void *, void *);
static void *g_ctx;
static int g_refs;

void anet_set_allocator(void *(*alloc_fn)(void *ctx, size_t n), void (*free_fn)(void *ctx, void *p), void *ctx) {
    if (alloc_fn && free_fn) g_alloc = alloc_fn, g_free = free_fn, g_ctx = ctx;
    else g_alloc = 0, g_free = 0, g_ctx = 0;
#ifndef ANET_NO_TLS
    anet_tls_allocator(g_alloc, g_free, g_ctx);
#endif
}

void *anet_alloc(size_t n) {
    if (!n) n = 1;
    if (n > ((size_t)-1) / 2) return 0;
    return g_alloc ? g_alloc(g_ctx, n) : anet_os_malloc(n);
}

void anet_free(void *p) {
    if (!p) return;
    if (g_free) g_free(g_ctx, p);
    else anet_os_free(p);
}

void *anet_zalloc(size_t n) {
    void *p = anet_alloc(n);
    if (p) memset(p, 0, n);
    return p;
}

char *anet_strndup(const char *s, size_t n) {
    char *p = (char *)anet_alloc(n + 1);
    if (!p) return 0;
    if (n) memcpy(p, s, n);
    p[n] = 0;
    return p;
}

char *anet_strdup(const char *s) { return anet_strndup(s, strlen(s)); }

int anet_init(void) {
    int rc = ANET_OK;
    if (g_refs == 0) rc = anet_os_net_init();
    if (rc == ANET_OK) g_refs++;
    return rc;
}

void anet_cleanup(void) {
    if (g_refs > 0 && --g_refs == 0) anet_os_net_cleanup();
}

int anet_has_tls(void) {
#ifdef ANET_NO_TLS
    return 0;
#else
    return 1;
#endif
}

uint64_t anet_now_ms(void) { return anet_os_now_ns() / 1000000u; }

int anet_random(void *dst, size_t n) {
    if (!dst && n) return ANET_ERR_ARG;
#ifndef ANET_NO_TLS
    if (anet_tls_random(dst, n) == ANET_OK) return ANET_OK;
#endif
    return anet_os_random(dst, n);
}

static const char ERRS[] = "bad argument\0out of memory\0timed out\0cannot connect\0name resolution failed\0TLS failed\0protocol error\0"
                           "malformed or forbidden HTTP message\0HTTP/2 error\0WebSocket protocol error\0proxy failed\0limit exceeded\0"
                           "too many redirects or a bad Location\0corrupt compressed data\0I/O error\0not supported\0call out of order\0"
                           "ok\0would block (read)\0would block (write)\0closed\0";

const char *anet_strerror(int code) {
    const char *p = ERRS;
    int i = code < 0 ? -code - 1 : 17 + code;
    if (code < ANET_ERR_STATE || code > ANET_CLOSED) return "unknown status";
    while (i--) p += strlen(p) + 1;
    return p;
}

uint64_t anet_deadline(int timeout_ms) { return anet_now_ms() + (uint64_t)(timeout_ms > 0 ? timeout_ms : 0); }

int anet_left(uint64_t deadline) {
    uint64_t now = anet_now_ms();
    if (now >= deadline) return 0;
    return deadline - now > 0x7fffffffu ? 0x7fffffff : (int)(deadline - now);
}

/* ------------------------------------------------------------------ buffers */

int anet_buf_room(anet_buf *b, size_t more) {
    size_t need, cap;
    uint8_t *q;
    if (more > ((size_t)-1) / 4 - b->n) return ANET_ERR_LIMIT;
    need = b->n + more + 1;
    if (need <= b->cap) return ANET_OK;
    cap = b->cap ? b->cap : 256;
    while (cap < need) cap *= 2;
    if (!(q = (uint8_t *)anet_alloc(cap))) return ANET_ERR_NOMEM;
    if (b->n) memcpy(q, b->p, b->n);
    anet_free(b->p);
    b->p = q, b->cap = cap;
    return ANET_OK;
}

int anet_buf_put(anet_buf *b, const void *d, size_t n) {
    int rc = anet_buf_room(b, n);
    if (rc) return rc;
    if (n) memcpy(b->p + b->n, d, n);
    b->n += n;
    b->p[b->n] = 0;
    return ANET_OK;
}

int anet_buf_str(anet_buf *b, const char *s) { return anet_buf_put(b, s, strlen(s)); }

size_t anet_u64_text(char *out, uint64_t v) {
    char t[24];
    size_t n = 0, i;
    do t[n++] = (char)('0' + v % 10), v /= 10;
    while (v);
    for (i = 0; i < n; i++) out[i] = t[n - 1 - i];
    out[n] = 0;
    return n;
}

int anet_buf_u64(anet_buf *b, uint64_t v) {
    char t[24];
    return anet_buf_put(b, t, anet_u64_text(t, v));
}

int anet_buf_hex(anet_buf *b, uint64_t v) {
    char t[20];
    size_t n = 0, i;
    char r[20];
    do t[n++] = "0123456789abcdef"[v & 15], v >>= 4;
    while (v);
    for (i = 0; i < n; i++) r[i] = t[n - 1 - i];
    return anet_buf_put(b, r, n);
}

void anet_buf_drop(anet_buf *b, size_t n) {
    if (n >= b->n) {
        b->n = 0;
    } else if (n) {
        memmove(b->p, b->p + n, b->n - n);
        b->n -= n;
    }
    if (b->p) b->p[b->n] = 0;
}

void anet_buf_free(anet_buf *b) {
    anet_free(b->p);
    b->p = 0, b->n = b->cap = 0;
}

/* ------------------------------------------------------------------ strings */

int anet_digits(const char *s, size_t n, uint64_t max, uint64_t *v) {
    uint64_t x = 0;
    size_t i;
    if (!n || n > 19) return 0;
    for (i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return 0;
        x = x * 10 + (uint64_t)(s[i] - '0');
    }
    if (x > max) return 0;
    *v = x;
    return 1;
}

static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }

int anet_ieqn(const char *a, const char *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (lower((unsigned char)a[i]) != lower((unsigned char)b[i])) return 0;
    return 1;
}

int anet_ieq(const char *a, const char *b) {
    size_t n = strlen(a);
    return n == strlen(b) && anet_ieqn(a, b, n);
}

int anet_copy(char *dst, size_t cap, const char *s, size_t n) {
    if (!cap) return ANET_ERR_LIMIT;
    if (n >= cap) {
        dst[0] = 0;
        return ANET_ERR_LIMIT;
    }
    if (n) memcpy(dst, s, n);
    dst[n] = 0;
    return ANET_OK;
}

int anet_tchar(int c) {
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')) return 1;
    return c && strchr("!#$%&'*+-.^_`|~", c) != 0;
}

int anet_token_ok(const char *s) {
    if (!s || !*s) return 0;
    for (; *s; s++)
        if (!anet_tchar((unsigned char)*s)) return 0;
    return 1;
}

int anet_field_value_ok(const char *v) {
    if (!v) return 0;
    for (; *v; v++) {
        unsigned char c = (unsigned char)*v;
        if ((c < 0x20 && c != '\t') || c == 0x7f) return 0;
    }
    return 1;
}

const char *anet_header_list_get(const anet_header *h, size_t n, const char *name) {
    size_t i;
    for (i = 0; i < n; i++)
        if (h[i].name && anet_ieq(h[i].name, name)) return h[i].value;
    return 0;
}

const char *anet_header_get(const anet_header *h, size_t n, const char *name) {
    if (!h || !name) return 0;
    return anet_header_list_get(h, n, name);
}

int anet_list_has(const char *v, const char *tok) {
    size_t tl = strlen(tok);
    while (v && *v) {
        const char *e;
        size_t n;
        while (*v == ' ' || *v == '\t' || *v == ',') v++;
        e = v;
        while (*e && *e != ',' && *e != ';') e++;
        n = (size_t)(e - v);
        while (n && (v[n - 1] == ' ' || v[n - 1] == '\t')) n--;
        if (n == tl && anet_ieqn(v, tok, tl)) return 1;
        while (*e && *e != ',') e++;
        v = e;
    }
    return 0;
}

size_t anet_utf8_len(const uint8_t *s, size_t n) {
    unsigned c = s[0], k, i, v;
    if (c < 0x80) return 1;
    if (c >= 0xc2 && c <= 0xdf) k = 2, v = c & 0x1f;
    else if (c >= 0xe0 && c <= 0xef) k = 3, v = c & 0x0f;
    else if (c >= 0xf0 && c <= 0xf4) k = 4, v = c & 0x07;
    else return 0;
    if (n < k) return 0;
    for (i = 1; i < k; i++) {
        if ((s[i] & 0xc0) != 0x80) return 0;
        v = v << 6 | (s[i] & 0x3f);
    }
    if ((k == 3 && v < 0x800) || (k == 4 && (v < 0x10000 || v > 0x10ffff)) || (v >= 0xd800 && v < 0xe000)) return 0;
    return k;
}

int anet_utf8_ok(const uint8_t *s, size_t n) {
    size_t i = 0;
    while (i < n) {
        size_t k = anet_utf8_len(s + i, n - i);
        if (!k) return 0;
        i += k;
    }
    return 1;
}

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t anet_b64_encode(char *out, const uint8_t *in, size_t n) {
    size_t i, o = 0;
    for (i = 0; i + 2 < n; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8 | in[i + 2];
        out[o++] = B64[v >> 18], out[o++] = B64[(v >> 12) & 63], out[o++] = B64[(v >> 6) & 63], out[o++] = B64[v & 63];
    }
    if (n - i == 1) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64[v >> 18], out[o++] = B64[(v >> 12) & 63], out[o++] = '=', out[o++] = '=';
    } else if (n - i == 2) {
        uint32_t v = (uint32_t)in[i] << 16 | (uint32_t)in[i + 1] << 8;
        out[o++] = B64[v >> 18], out[o++] = B64[(v >> 12) & 63], out[o++] = B64[(v >> 6) & 63], out[o++] = '=';
    }
    out[o] = 0;
    return o;
}

static int b64v(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int anet_b64_decode(uint8_t *out, size_t cap, size_t *len, const char *in, size_t n) {
    size_t i, o = 0;
    if (n % 4) return ANET_ERR_ARG;
    for (i = 0; i < n; i += 4) {
        int a = b64v((unsigned char)in[i]), b = b64v((unsigned char)in[i + 1]), c, d, pad = 0;
        uint32_t v;
        c = in[i + 2] == '=' && i + 4 == n ? (pad++, 0) : b64v((unsigned char)in[i + 2]);
        d = in[i + 3] == '=' && i + 4 == n ? (pad++, 0) : b64v((unsigned char)in[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0 || (pad == 1 && in[i + 2] == '=')) return ANET_ERR_ARG;
        v = (uint32_t)a << 18 | (uint32_t)b << 12 | (uint32_t)c << 6 | (uint32_t)d;
        if (o + 3 - (size_t)pad > cap) return ANET_ERR_LIMIT;
        out[o++] = (uint8_t)(v >> 16);
        if (pad < 2) out[o++] = (uint8_t)(v >> 8);
        if (pad < 1) out[o++] = (uint8_t)v;
        if ((pad == 2 && (v & 0xffff)) || (pad == 1 && (v & 0xff))) return ANET_ERR_ARG; /* non-canonical bits */
    }
    *len = o;
    return ANET_OK;
}

/* ------------------------------------------------------------------ addresses */

static int parse_v4(const char *s, size_t n, uint8_t ip[4]) {
    size_t i = 0;
    int part;
    for (part = 0; part < 4; part++) {
        unsigned v = 0, digits = 0;
        if (part) {
            if (i >= n || s[i] != '.') return 0;
            i++;
        }
        while (i < n && s[i] >= '0' && s[i] <= '9') {
            if (digits && v == 0) return 0; /* no leading zero */
            v = v * 10 + (unsigned)(s[i] - '0');
            if (v > 255 || ++digits > 3) return 0;
            i++;
        }
        if (!digits) return 0;
        ip[part] = (uint8_t)v;
    }
    return i == n;
}

static int hexv(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static int parse_v6(const char *s, size_t n, uint8_t ip[16]) {
    uint16_t g[8];
    int ng = 0, gap = -1;
    size_t i = 0;
    if (n >= 2 && s[0] == ':' && s[1] == ':') gap = 0, i = 2;
    else if (n && s[0] == ':') return 0;
    while (i < n) {
        size_t j = i;
        unsigned v = 0;
        int d;
        if (ng >= 8) return 0;
        while (j < n && (d = hexv((unsigned char)s[j])) >= 0 && j - i < 4) v = v << 4 | (unsigned)d, j++;
        if (j < n && s[j] == '.') { /* a dotted IPv4 tail */
            uint8_t v4[4];
            if (ng > 6 || !parse_v4(s + i, n - i, v4)) return 0;
            g[ng++] = (uint16_t)(v4[0] << 8 | v4[1]);
            g[ng++] = (uint16_t)(v4[2] << 8 | v4[3]);
            i = n;
            break;
        }
        if (j == i) return 0;
        g[ng++] = (uint16_t)v;
        i = j;
        if (i == n) break;
        if (s[i] != ':') return 0;
        i++;
        if (i < n && s[i] == ':') {
            if (gap >= 0) return 0;
            gap = ng, i++;
        } else if (i == n) {
            return 0; /* a trailing single colon */
        }
    }
    if (gap < 0 ? ng != 8 : ng > 7) return 0;
    memset(ip, 0, 16);
    {
        int k, at = 0;
        for (k = 0; k < ng; k++) {
            if (k == gap) at = 8 - (ng - gap);
            ip[2 * at] = (uint8_t)(g[k] >> 8), ip[2 * at + 1] = (uint8_t)g[k];
            at++;
        }
    }
    return 1;
}

static void normalize(anet_addr *a) {
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    if (a->family == ANET_AF_INET6 && !memcmp(a->ip, mapped, 12)) {
        memmove(a->ip, a->ip + 12, 4);
        memset(a->ip + 4, 0, 12);
        a->family = ANET_AF_INET, a->scope = 0;
    }
}

int anet_addr_parse(anet_addr *a, const char *s, uint16_t default_port) {
    size_t n, hl;
    const char *host = s, *port = 0, *zone = 0;
    uint64_t pv;
    if (!a || !s) return ANET_ERR_ARG;
    memset(a, 0, sizeof *a);
    n = strlen(s);
    if (!n || n > 64) return ANET_ERR_ARG;
    if (s[0] == '[') {
        const char *e = strchr(s, ']');
        if (!e) return ANET_ERR_ARG;
        host = s + 1, hl = (size_t)(e - host);
        if (e[1] == ':') port = e + 2;
        else if (e[1]) return ANET_ERR_ARG;
        a->family = ANET_AF_INET6;
    } else {
        const char *c = strchr(s, ':');
        if (c && strchr(c + 1, ':')) {
            hl = n, a->family = ANET_AF_INET6;
        } else {
            hl = c ? (size_t)(c - s) : n;
            if (c) port = c + 1;
            a->family = ANET_AF_INET;
        }
    }
    if (a->family == ANET_AF_INET6) {
        const char *pct = (const char *)memchr(host, '%', hl);
        if (pct) {
            uint64_t z;
            zone = pct + 1;
            if (!anet_digits(zone, hl - (size_t)(zone - host), 0xffffffffu, &z)) return ANET_ERR_ARG;
            a->scope = (uint32_t)z;
            hl = (size_t)(pct - host);
        }
        if (!parse_v6(host, hl, a->ip)) return ANET_ERR_ARG;
    } else if (!parse_v4(host, hl, a->ip)) {
        return ANET_ERR_ARG;
    }
    if (port) {
        if (!anet_digits(port, strlen(port), 65535, &pv) || (strlen(port) > 1 && port[0] == '0')) return ANET_ERR_ARG;
        a->port = (uint16_t)pv;
    } else {
        a->port = default_port;
    }
    normalize(a);
    return ANET_OK;
}

int anet_addr_format(const anet_addr *a, char *buf, size_t cap, int with_port) {
    char t[80], *p = t;
    if (!a || !buf) return ANET_ERR_ARG;
    if (a->family == ANET_AF_INET) {
        int i;
        for (i = 0; i < 4; i++) {
            if (i) *p++ = '.';
            p += anet_u64_text(p, a->ip[i]);
        }
    } else if (a->family == ANET_AF_INET6) {
        int i, best = -1, blen = 0, run = 0;
        uint16_t g[8];
        for (i = 0; i < 8; i++) g[i] = (uint16_t)(a->ip[2 * i] << 8 | a->ip[2 * i + 1]);
        for (i = 0; i < 8; i++) {
            run = g[i] ? 0 : run + 1;
            if (run > blen) blen = run, best = i - run + 1;
        }
        if (blen < 2) best = -1;
        if (with_port) *p++ = '[';
        for (i = 0; i < 8; i++) {
            if (i == best) {
                *p++ = ':', *p++ = ':';
                i += blen - 1;
                continue;
            }
            if (i && !(best >= 0 && i == best + blen)) *p++ = ':';
            {
                int sh, started = 0;
                for (sh = 12; sh >= 0; sh -= 4) {
                    int d = (g[i] >> sh) & 15;
                    if (d || started || sh == 0) *p++ = "0123456789abcdef"[d], started = 1;
                }
            }
        }
        if (a->scope) *p++ = '%', p += anet_u64_text(p, a->scope);
        if (with_port) *p++ = ']';
    } else {
        return ANET_ERR_ARG;
    }
    if (with_port) *p++ = ':', p += anet_u64_text(p, a->port);
    *p = 0;
    return anet_copy(buf, cap, t, (size_t)(p - t));
}

int anet_addr_is_loopback(const anet_addr *a) {
    static const uint8_t one[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    if (!a) return 0;
    if (a->family == ANET_AF_INET) return a->ip[0] == 127;
    return a->family == ANET_AF_INET6 && !memcmp(a->ip, one, 16);
}

void anet_addr_sort(anet_addr *a, size_t n) {
    size_t i, j;
    int want = ANET_AF_INET6, any6 = 0;
    for (i = 0; i < n; i++) any6 |= a[i].family == ANET_AF_INET6;
    if (!any6) return;
    for (i = 0; i < n; i++, want = want == ANET_AF_INET6 ? ANET_AF_INET : ANET_AF_INET6) {
        for (j = i; j < n && a[j].family != want; j++) {}
        if (j == n) return; /* only the other family is left: already in order */
        if (j > i) {
            anet_addr t = a[j];
            memmove(a + i + 1, a + i, (j - i) * sizeof *a);
            a[i] = t;
        }
    }
}
