/*
 * anet_url.c - RFC 3986 URLs: parse (scheme, userinfo, host as reg-name, IPv4 or [IPv6], port with
 * the scheme's default, path, query, fragment), resolve a reference against a base (5.2 with
 * remove_dot_segments, as for a Location header), format, percent-encode and decode. Control
 * characters, spaces, CR, LF and NUL are refused anywhere; bytes above 0x7f in the path, query and
 * fragment are percent-encoded; no heap.
 */
#include "anet_internal.h"

typedef struct span {
    const char *p;
    size_t n;
    int has;
} span;

typedef struct parts {
    span scheme, auth, path, query, frag;
} parts;

static int scheme_ok(const char *s, size_t n) {
    size_t i;
    if (!n || n > 15 || !((s[0] | 32) >= 'a' && (s[0] | 32) <= 'z')) return 0;
    for (i = 1; i < n; i++) {
        int c = (unsigned char)s[i];
        if (!(((c | 32) >= 'a' && (c | 32) <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.')) return 0;
    }
    return 1;
}

static int ctl_free(const char *s, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if ((unsigned char)s[i] <= 0x20 || s[i] == 0x7f) return 0;
    return 1;
}

static int hexd(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static int pct_ok(const char *s, size_t n) {
    size_t i;
    for (i = 0; i < n; i++)
        if (s[i] == '%' && (i + 2 >= n || hexd((unsigned char)s[i + 1]) < 0 || hexd((unsigned char)s[i + 2]) < 0)) return 0;
    return 1;
}

/* RFC 3986 appendix B, no checks beyond the split */
static void split(const char *s, parts *p) {
    const char *e;
    size_t i, n = strlen(s);
    memset(p, 0, sizeof *p);
    for (i = 0; i < n && s[i] != ':' && s[i] != '/' && s[i] != '?' && s[i] != '#'; i++) {}
    if (i < n && s[i] == ':' && scheme_ok(s, i)) {
        p->scheme.p = s, p->scheme.n = i, p->scheme.has = 1;
        s += i + 1;
    }
    if (s[0] == '/' && s[1] == '/') {
        s += 2;
        for (e = s; *e && *e != '/' && *e != '?' && *e != '#'; e++) {}
        p->auth.p = s, p->auth.n = (size_t)(e - s), p->auth.has = 1;
        s = e;
    }
    for (e = s; *e && *e != '?' && *e != '#'; e++) {}
    p->path.p = s, p->path.n = (size_t)(e - s), p->path.has = 1;
    s = e;
    if (*s == '?') {
        for (e = ++s; *e && *e != '#'; e++) {}
        p->query.p = s, p->query.n = (size_t)(e - s), p->query.has = 1;
        s = e;
    }
    if (*s == '#') p->frag.p = s + 1, p->frag.n = strlen(s + 1), p->frag.has = 1;
}

/* text into dst: bytes above 0x7f percent-encoded */
static int put_enc(char *dst, size_t cap, const char *s, size_t n) {
    size_t i, o = 0;
    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x80) {
            if (o + 3 >= cap) return ANET_ERR_LIMIT;
            dst[o++] = '%', dst[o++] = "0123456789ABCDEF"[c >> 4], dst[o++] = "0123456789ABCDEF"[c & 15];
        } else {
            if (o + 1 >= cap) return ANET_ERR_LIMIT;
            dst[o++] = (char)c;
        }
    }
    dst[o] = 0;
    return ANET_OK;
}

static int host_char(int c) {
    return ((c | 32) >= 'a' && (c | 32) <= 'z') || (c >= '0' && c <= '9') || (c && strchr("-._~!$&'()*+,;=", c));
}

static uint16_t default_port(const char *scheme) {
    if (!strcmp(scheme, "http") || !strcmp(scheme, "ws")) return 80;
    if (!strcmp(scheme, "https") || !strcmp(scheme, "wss")) return 443;
    return 0;
}

int anet_url_parse(anet_url *u, const char *s) {
    parts p;
    size_t i, n;
    int rc;
    if (!u || !s) return ANET_ERR_ARG;
    memset(u, 0, sizeof *u);
    n = strlen(s);
    if (!n || n > 8192) return ANET_ERR_ARG;
    for (i = 0; i < n; i++)
        if ((unsigned char)s[i] <= 0x20 || s[i] == 0x7f) return ANET_ERR_ARG; /* CR, LF, NUL, space, controls */
    if (!pct_ok(s, n)) return ANET_ERR_ARG;
    split(s, &p);
    if (!p.scheme.has) return ANET_ERR_ARG;
    for (i = 0; i < p.scheme.n; i++) u->scheme[i] = (char)(p.scheme.p[i] | (p.scheme.p[i] >= 'A' && p.scheme.p[i] <= 'Z' ? 32 : 0));
    u->scheme[p.scheme.n] = 0;
    u->port = default_port(u->scheme);
    if (p.auth.has) {
        const char *a = p.auth.p, *at = 0, *h, *e = p.auth.p + p.auth.n, *colon = 0;
        u->has_authority = 1;
        for (i = 0; i < p.auth.n; i++)
            if (a[i] == '@') {
                if (at) return ANET_ERR_ARG; /* one "@" at most: "a@b@c" is ambiguous */
                at = a + i;
            }
        if (at) {
            for (i = 0; a + i < at; i++)
                if (!host_char((unsigned char)a[i]) && a[i] != ':' && a[i] != '%') return ANET_ERR_ARG;
            if ((rc = anet_copy(u->userinfo, sizeof u->userinfo, a, (size_t)(at - a))) != 0) return rc;
            a = at + 1;
        }
        h = a;
        if (*h == '[') {
            const char *rb = (const char *)memchr(h, ']', (size_t)(e - h));
            anet_addr ad;
            char tmp[64];
            if (!rb || (size_t)(rb - h - 1) >= sizeof tmp) return ANET_ERR_ARG;
            memcpy(tmp, h + 1, (size_t)(rb - h - 1));
            tmp[rb - h - 1] = 0;
            if (strchr(tmp, '%') || anet_addr_parse(&ad, tmp, 0) || ad.family != ANET_AF_INET6) return ANET_ERR_ARG; /* no zone, no IPvFuture */
            anet_copy(u->host, sizeof u->host, tmp, strlen(tmp));
            for (i = 0; u->host[i]; i++)
                if (u->host[i] >= 'A' && u->host[i] <= 'Z') u->host[i] = (char)(u->host[i] + 32);
            u->host_ipv6 = 1;
            if (rb + 1 < e) {
                if (rb[1] != ':') return ANET_ERR_ARG;
                colon = rb + 1;
            }
        } else {
            for (colon = h; colon < e && *colon != ':'; colon++) {}
            if (colon == e) colon = 0;
            n = (size_t)((colon ? colon : e) - h);
            if (n >= sizeof u->host) return ANET_ERR_LIMIT;
            for (i = 0; i < n; i++) {
                int c = (unsigned char)h[i];
                if (!host_char(c)) return ANET_ERR_ARG;
                u->host[i] = (char)(c >= 'A' && c <= 'Z' ? c + 32 : c);
            }
            u->host[n] = 0;
        }
        if (colon && colon + 1 < e) {
            uint64_t v;
            if (!anet_digits(colon + 1, (size_t)(e - colon - 1), 65535, &v)) return ANET_ERR_ARG;
            u->port = (uint16_t)v, u->has_port = 1;
        }
        if (!u->host[0] && default_port(u->scheme)) return ANET_ERR_ARG; /* http, https, ws, wss need a host, with a port or without */
    }
    if (p.path.n && (rc = put_enc(u->path, sizeof u->path, p.path.p, p.path.n)) != 0) return rc;
    if (p.query.has) {
        u->has_query = 1;
        if ((rc = put_enc(u->query, sizeof u->query, p.query.p, p.query.n)) != 0) return rc;
    }
    if (p.frag.has) {
        u->has_fragment = 1;
        if ((rc = put_enc(u->fragment, sizeof u->fragment, p.frag.p, p.frag.n)) != 0) return rc;
    }
    return ANET_OK;
}

/* RFC 3986 5.2.4 over in[0..n), into out (at least n + 1 bytes) */
static size_t remove_dots(const char *in, size_t n, char *out) {
    size_t i = 0, o = 0;
    while (i < n) {
        const char *s = in + i;
        size_t left = n - i;
        if (left >= 3 && !memcmp(s, "../", 3)) i += 3;
        else if (left >= 2 && !memcmp(s, "./", 2)) i += 2;
        else if (left >= 3 && !memcmp(s, "/./", 3)) i += 2;
        else if (left == 2 && !memcmp(s, "/.", 2)) {
            out[o++] = '/';
            i += 2;
        } else if ((left >= 4 && !memcmp(s, "/../", 4)) || (left == 3 && !memcmp(s, "/..", 3))) {
            while (o && out[o - 1] != '/') o--;
            if (o) o--;
            if (left == 3) {
                out[o++] = '/';
                i += 3;
            } else {
                i += 3;
            }
        } else if ((left == 1 && s[0] == '.') || (left == 2 && !memcmp(s, "..", 2))) {
            i = n;
        } else {
            size_t j = i + (in[i] == '/' ? 1 : 0);
            while (j < n && in[j] != '/') j++;
            memcpy(out + o, in + i, j - i);
            o += j - i;
            i = j;
        }
    }
    out[o] = 0;
    return o;
}

typedef struct wbuf {
    char *p;
    size_t n, cap;
    int bad;
} wbuf;

static void w_put(wbuf *w, const char *s, size_t n) {
    if (w->bad || w->n + n + 1 > w->cap) {
        w->bad = 1;
        return;
    }
    memcpy(w->p + w->n, s, n);
    w->n += n;
    w->p[w->n] = 0;
}

int anet_url_resolve(char *out, size_t cap, const char *base, const char *ref) {
    parts b, r;
    span scheme, auth, query, frag;
    char path[8192 + 2], merged[8192 + 2];
    size_t pl = 0;
    wbuf w;
    if (!out || !cap || !base || !ref) return ANET_ERR_ARG;
    out[0] = 0;
    if (strlen(base) > 8192 || strlen(ref) > 8192 || !ctl_free(base, strlen(base)) || !ctl_free(ref, strlen(ref))) return ANET_ERR_ARG;
    split(base, &b);
    split(ref, &r);
    if (!b.scheme.has) return ANET_ERR_ARG;
    if (r.scheme.has) {
        scheme = r.scheme, auth = r.auth, query = r.query;
        pl = remove_dots(r.path.p, r.path.n, path);
    } else {
        scheme = b.scheme;
        if (r.auth.has) {
            auth = r.auth, query = r.query;
            pl = remove_dots(r.path.p, r.path.n, path);
        } else {
            auth = b.auth;
            if (!r.path.n) {
                memcpy(path, b.path.p, b.path.n);
                pl = b.path.n;
                path[pl] = 0;
                query = r.query.has ? r.query : b.query;
            } else {
                size_t m = 0;
                if (r.path.p[0] == '/') {
                    memcpy(merged, r.path.p, r.path.n), m = r.path.n;
                } else {
                    size_t keep = 0;
                    if (b.auth.has && !b.path.n) {
                        merged[0] = '/', m = 1;
                    } else {
                        size_t k;
                        for (k = 0; k < b.path.n; k++)
                            if (b.path.p[k] == '/') keep = k + 1;
                        memcpy(merged, b.path.p, keep), m = keep;
                    }
                    if (m + r.path.n > 8192) return ANET_ERR_LIMIT;
                    memcpy(merged + m, r.path.p, r.path.n), m += r.path.n;
                }
                pl = remove_dots(merged, m, path);
                query = r.query;
            }
        }
    }
    frag = r.frag;
    w.p = out, w.n = 0, w.cap = cap, w.bad = 0;
    w_put(&w, scheme.p, scheme.n);
    w_put(&w, ":", 1);
    if (auth.has) {
        w_put(&w, "//", 2);
        w_put(&w, auth.p, auth.n);
    }
    w_put(&w, path, pl);
    if (query.has) {
        w_put(&w, "?", 1);
        w_put(&w, query.p, query.n);
    }
    if (frag.has) {
        w_put(&w, "#", 1);
        w_put(&w, frag.p, frag.n);
    }
    if (w.bad) {
        out[0] = 0;
        return ANET_ERR_LIMIT;
    }
    return ANET_OK;
}

int anet_url_format(const anet_url *u, char *buf, size_t cap, int with_fragment) {
    wbuf w;
    char port[8];
    if (!u || !buf || !cap) return ANET_ERR_ARG;
    w.p = buf, w.n = 0, w.cap = cap, w.bad = 0;
    buf[0] = 0;
    w_put(&w, u->scheme, strlen(u->scheme));
    w_put(&w, ":", 1);
    if (u->has_authority) {
        w_put(&w, "//", 2);
        if (u->userinfo[0]) {
            w_put(&w, u->userinfo, strlen(u->userinfo));
            w_put(&w, "@", 1);
        }
        if (u->host_ipv6) w_put(&w, "[", 1);
        w_put(&w, u->host, strlen(u->host));
        if (u->host_ipv6) w_put(&w, "]", 1);
        if (u->has_port) {
            w_put(&w, ":", 1);
            w_put(&w, port, anet_u64_text(port, u->port));
        }
    }
    w_put(&w, u->path, strlen(u->path));
    if (u->has_query) {
        w_put(&w, "?", 1);
        w_put(&w, u->query, strlen(u->query));
    }
    if (with_fragment && u->has_fragment) {
        w_put(&w, "#", 1);
        w_put(&w, u->fragment, strlen(u->fragment));
    }
    if (w.bad) {
        buf[0] = 0;
        return ANET_ERR_LIMIT;
    }
    return ANET_OK;
}

size_t anet_url_authority(const anet_url *u, char *buf) {
    size_t n = 0, hl = strlen(u->host);
    if (u->host_ipv6) buf[n++] = '[';
    memcpy(buf + n, u->host, hl), n += hl;
    if (u->host_ipv6) buf[n++] = ']';
    if (u->has_port && u->port != default_port(u->scheme)) buf[n++] = ':', n += anet_u64_text(buf + n, u->port);
    buf[n] = 0;
    return n;
}

int anet_url_target(const anet_url *u, char *buf, size_t cap) {
    wbuf w;
    if (!u || !buf || !cap) return ANET_ERR_ARG;
    w.p = buf, w.n = 0, w.cap = cap, w.bad = 0;
    buf[0] = 0;
    if (u->path[0] == '/') w_put(&w, u->path, strlen(u->path));
    else {
        w_put(&w, "/", 1);
        w_put(&w, u->path, strlen(u->path));
    }
    if (u->has_query) {
        w_put(&w, "?", 1);
        w_put(&w, u->query, strlen(u->query));
    }
    return w.bad ? ANET_ERR_LIMIT : ANET_OK;
}

int anet_url_encode(char *out, size_t cap, const void *in, size_t n, int keep_slash) {
    const unsigned char *s = (const unsigned char *)in;
    size_t i, o = 0;
    if (!out || !cap || (!in && n)) return ANET_ERR_ARG;
    for (i = 0; i < n; i++) {
        int c = s[i];
        if (((c | 32) >= 'a' && (c | 32) <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' || c == '~' ||
            (keep_slash && c == '/')) {
            if (o + 1 >= cap) goto full;
            out[o++] = (char)c;
        } else {
            if (o + 3 >= cap) goto full;
            out[o++] = '%', out[o++] = "0123456789ABCDEF"[c >> 4], out[o++] = "0123456789ABCDEF"[c & 15];
        }
    }
    out[o] = 0;
    return ANET_OK;
full:
    out[0] = 0;
    return ANET_ERR_LIMIT;
}

int anet_url_decode(char *out, size_t cap, size_t *len, const char *in, size_t n, int plus_space) {
    size_t i, o = 0;
    if (len) *len = 0;
    if (!out || !cap || (!in && n)) return ANET_ERR_ARG;
    for (i = 0; i < n; i++) {
        int c = (unsigned char)in[i];
        if (c == '%') {
            int a, b;
            if (i + 2 >= n) return ANET_ERR_ARG;
            a = hexd((unsigned char)in[i + 1]);
            b = hexd((unsigned char)in[i + 2]);
            if (a < 0 || b < 0) return ANET_ERR_ARG;
            c = a << 4 | b;
            if (!c) return ANET_ERR_ARG; /* an encoded NUL */
            i += 2;
        } else if (c == '+' && plus_space) {
            c = ' ';
        } else if (!c) {
            return ANET_ERR_ARG;
        }
        if (o + 1 >= cap) {
            out[0] = 0;
            return ANET_ERR_LIMIT;
        }
        out[o++] = (char)c;
    }
    out[o] = 0;
    if (len) *len = o;
    return ANET_OK;
}
