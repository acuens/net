/*
 * anet_conn.c - a blocking client stream with a deadline: a TCP or IPC socket, with TLS 1.3 on top
 * when asked, and a read-ahead buffer for parsing. Dialing: a local IPC path, a proxy tunnel, or
 * the resolved addresses raced with Happy Eyeballs.
 */
#include "anet_internal.h"

const char *anet_tls_group_name(uint16_t g) {
    return g == 0x11EC ? "x25519mlkem768" : g == 0x001D ? "x25519" : g == 0x0017 ? "secp256r1" : g ? "other" : "";
}

const char *anet_tls_cipher_name(uint16_t c) {
    return c == 0x1301 ? "TLS_AES_128_GCM_SHA256" : c == 0x1302 ? "TLS_AES_256_GCM_SHA384" : c == 0x1303 ? "TLS_CHACHA20_POLY1305_SHA256" : c ? "other" : "";
}

int anet_conn_init(anet_conn *c, anet_sock *s) {
    memset(c, 0, sizeof *c);
    c->s = s;
    return ANET_OK;
}

static int left_or_timeout(uint64_t dl) { return anet_left(dl); }

static int sock_read(anet_conn *c, void *buf, size_t cap, size_t *n, uint64_t dl, int wait) {
    int ms = left_or_timeout(dl), rc;
    if (!ms) return ANET_ERR_TIMEOUT;
    rc = anet_sock_read(c->s, buf, cap, n, wait ? ms : 0);
    return rc == ANET_WANT_READ && wait ? ANET_ERR_TIMEOUT : rc;
}

static int sock_write(anet_conn *c, const void *d, size_t n, uint64_t dl) {
    size_t done;
    int ms = left_or_timeout(dl), rc;
    if (!n) return ANET_OK;
    if (!ms) return ANET_ERR_TIMEOUT;
    rc = anet_sock_write(c->s, d, n, &done, ms);
    return rc == ANET_WANT_WRITE ? ANET_ERR_TIMEOUT : rc;
}

#ifndef ANET_NO_TLS
static int tls_out(anet_conn *c, uint64_t dl) {
    for (;;) {
        const uint8_t *p;
        size_t n;
        int rc = anet_tls_out_buf(c->tls, &p, &n);
        if (rc < 0) return rc;
        if (!n) return ANET_OK;
        if ((rc = sock_write(c, p, n, dl)) != 0) return rc;
        anet_tls_out_commit(c->tls, n);
    }
}

static int tls_in(anet_conn *c, uint64_t dl, int wait) {
    uint8_t *p;
    size_t cap, n;
    int rc = anet_tls_in_buf(c->tls, &p, &cap);
    if (rc < 0) return rc;
    if (!cap) return ANET_ERR_TLS;
    if ((rc = sock_read(c, p, cap, &n, dl, wait)) != ANET_OK) return rc;
    return anet_tls_in_commit(c->tls, n);
}
#endif

int anet_conn_tls(anet_conn *c, anet_tls_ctx *x, const char *host, int alpn, uint64_t deadline) {
#ifdef ANET_NO_TLS
    (void)c, (void)x, (void)host, (void)alpn, (void)deadline;
    return ANET_ERR_UNSUPPORTED;
#else
    int rc;
    if ((rc = anet_tls_new(&c->tls, x, host, alpn)) != 0) return rc;
    for (;;) {
        rc = anet_tls_step(c->tls);
        if (rc == ANET_OK) break;
        if (rc == ANET_WANT_WRITE) rc = tls_out(c, deadline);
        else if (rc == ANET_WANT_READ) {
            if ((rc = tls_out(c, deadline)) == 0) rc = tls_in(c, deadline, 1);
            if (rc == ANET_CLOSED) rc = ANET_ERR_TLS;
        }
        if (rc < 0) {
            const char *w = anet_tls_why(c->tls);
            anet_copy(c->why, sizeof c->why, w, strlen(w) < sizeof c->why ? strlen(w) : sizeof c->why - 1);
            return rc == ANET_ERR_TIMEOUT || rc == ANET_ERR_NOMEM ? rc : ANET_ERR_TLS;
        }
    }
    if ((rc = tls_out(c, deadline)) != 0) return rc;
    anet_tls_info(c->tls, c->alpn, sizeof c->alpn, &c->group, &c->cipher);
    return ANET_OK;
#endif
}

static int room(anet_conn *c, size_t want) {
    if (c->rpos && c->rpos == c->rlen) c->rpos = c->rlen = 0;
    if (c->rcap - c->rlen >= want) return ANET_OK;
    if (c->rpos) {
        memmove(c->rb, c->rb + c->rpos, c->rlen - c->rpos);
        c->rlen -= c->rpos, c->rpos = 0;
        if (c->rcap - c->rlen >= want) return ANET_OK;
    }
    {
        size_t cap = c->rcap ? c->rcap : 16384;
        uint8_t *q;
        while (cap - c->rlen < want) cap *= 2;
        if (cap > (1u << 22)) return ANET_ERR_LIMIT;
        if (!(q = (uint8_t *)anet_alloc(cap))) return ANET_ERR_NOMEM;
        if (c->rlen) memcpy(q, c->rb, c->rlen);
        anet_free(c->rb);
        c->rb = q, c->rcap = cap;
    }
    return ANET_OK;
}

/* TLS records without data (a session ticket, a KeyUpdate) are taken in and more is read: without wait that
   ends in ANET_WANT_READ as soon as the socket is empty, whatever came before */
int anet_conn_fill_ex(anet_conn *c, uint64_t deadline, int wait) {
    size_t n = 0;
    int rc;
    if (c->eof) return ANET_CLOSED;
    if ((rc = room(c, 4096)) != 0) return rc;
#ifndef ANET_NO_TLS
    if (c->tls) {
        for (;;) {
            rc = anet_tls_read(c->tls, c->rb + c->rlen, c->rcap - c->rlen, &n);
            if (rc == ANET_OK && n) break;
            if (rc == ANET_OK) continue;
            if (rc == ANET_CLOSED) {
                c->eof = 1;
                return ANET_CLOSED;
            }
            if (rc != ANET_WANT_READ) return rc;
            if ((rc = tls_out(c, deadline)) != 0) return rc; /* a KeyUpdate answer, a ticket ack */
            if ((rc = tls_in(c, deadline, wait)) != 0) {
                if (rc == ANET_CLOSED) c->eof = 1, rc = ANET_ERR_TLS; /* TCP closed without close_notify: truncated (RFC 8446 6.1) */
                return rc;
            }
        }
        c->rlen += n;
        return ANET_OK;
    }
#endif
    rc = sock_read(c, c->rb + c->rlen, c->rcap - c->rlen, &n, deadline, wait);
    if (rc == ANET_CLOSED) c->eof = 1;
    if (rc) return rc;
    c->rlen += n;
    return ANET_OK;
}

int anet_conn_fill(anet_conn *c, uint64_t deadline) { return anet_conn_fill_ex(c, deadline, 1); }

int anet_conn_read(anet_conn *c, void *buf, size_t cap, size_t *n, uint64_t deadline) {
    int rc;
    *n = 0;
    if (c->rpos == c->rlen && (rc = anet_conn_fill(c, deadline)) != 0) return rc;
    *n = ANET_MIN(cap, c->rlen - c->rpos);
    memcpy(buf, c->rb + c->rpos, *n);
    c->rpos += *n;
    return ANET_OK;
}

int anet_conn_write(anet_conn *c, const void *d, size_t n, uint64_t deadline) {
#ifndef ANET_NO_TLS
    if (c->tls) {
        size_t off = 0;
        while (off < n) {
            size_t taken = 0;
            int rc = anet_tls_write(c->tls, (const uint8_t *)d + off, n - off, &taken);
            if (rc < 0) return rc;
            off += taken;
            if ((rc = tls_out(c, deadline)) != 0) return rc;
        }
        return ANET_OK;
    }
#endif
    return sock_write(c, d, n, deadline);
}

int anet_conn_flush(anet_conn *c, uint64_t deadline) {
#ifndef ANET_NO_TLS
    if (c->tls) return tls_out(c, deadline);
#endif
    (void)c, (void)deadline;
    return ANET_OK;
}

int anet_conn_head(anet_conn *c, size_t max, size_t *len, uint64_t deadline) {
    size_t scanned = 0;
    for (;;) {
        size_t avail = c->rlen - c->rpos;
        int r = avail ? anet_h1_head_end(c->rb + c->rpos, avail, len) : 0, rc; /* no buffer yet: no arithmetic on NULL */
        if (r > 0) return *len > max ? ANET_ERR_LIMIT : ANET_OK;
        if (r < 0) return ANET_ERR_HTTP;
        if (avail >= max) return ANET_ERR_LIMIT;
        scanned = avail;
        (void)scanned;
        if ((rc = anet_conn_fill(c, deadline)) != 0) return rc == ANET_CLOSED ? (avail ? ANET_ERR_HTTP : ANET_CLOSED) : rc;
    }
}

void anet_conn_close(anet_conn *c) {
#ifndef ANET_NO_TLS
    if (c->tls) {
        if (anet_tls_close(c->tls) == ANET_OK) tls_out(c, anet_deadline(100));
        anet_tls_free(c->tls);
    }
#endif
    anet_sock_close(c->s);
    anet_free(c->rb);
    memset(c, 0, sizeof *c);
}

int anet_conn_stale(anet_conn *c) {
    if (c->eof || c->rpos < c->rlen) return 1;
    return anet_sock_readable_now(c->s);
}

static void why_set(char *why, size_t cap, const char *a, const char *b) {
    size_t n = 0, k;
    if (!why || !cap) return;
    why[0] = 0;
    for (k = 0; a[k] && n + 1 < cap; k++) why[n++] = a[k];
    for (k = 0; b && b[k] && n + 1 < cap; k++) why[n++] = b[k];
    why[n] = 0;
}

static void why_set(char *why, size_t cap, const char *a, const char *b);

int anet_conn_open(anet_conn *c, const char *host, uint16_t port, const anet_proxy *proxy, const anet_dns_opts *dns, const char *ipc, anet_tls_ctx *x,
                   const char *tls_host, int alpn, uint64_t deadline, char *why, size_t cap) {
    anet_sock *s;
    int rc = anet_dial(&s, host, port, proxy, dns, ipc, deadline, why, cap);
    memset(c, 0, sizeof *c);
    if (rc) return rc;
    anet_conn_init(c, s);
    if (x && (rc = anet_conn_tls(c, x, tls_host, alpn, deadline)) != 0) {
        why_set(why, cap, "TLS handshake: ", c->why);
        anet_conn_close(c);
    }
    return rc;
}

int anet_dial(anet_sock **out, const char *host, uint16_t port, const anet_proxy *proxy, const anet_dns_opts *dns, const char *ipc,
              uint64_t deadline, char *why, size_t cap) {
    anet_addr addrs[16];
    size_t n = 0, i, w;
    int rc, ms = anet_left(deadline);
    anet_dns_opts o;
    *out = 0;
    if (!ms) return ANET_ERR_TIMEOUT;
    if (ipc) {
        if ((rc = anet_ipc_connect(out, ipc, ms)) != 0) why_set(why, cap, "cannot connect to the local endpoint ", ipc);
        return rc;
    }
    if (proxy && proxy->type != ANET_PROXY_NONE) {
        if ((rc = anet_proxy_connect(out, proxy, host, port, ms)) != 0) why_set(why, cap, "proxy tunnel to ", host);
        return rc;
    }
    memset(&o, 0, sizeof o);
    if (dns) o = *dns;
    if (!o.timeout_ms || o.timeout_ms > ms) o.timeout_ms = ms;
    if ((rc = anet_dns_resolve(host, 0, addrs, 16, &n, &o)) != 0) {
        why_set(why, cap, "cannot resolve ", host);
        return rc == ANET_ERR_TIMEOUT ? rc : rc == ANET_ERR_ARG ? rc : ANET_ERR_DNS;
    }
    for (i = 0; i < n; i++) addrs[i].port = port;
    if ((rc = anet_tcp_connect_happy(out, addrs, n, anet_left(deadline), &w)) != 0) why_set(why, cap, "cannot connect to ", host);
    return rc;
}
