/*
 * anet_ws.c - WebSocket (RFC 6455). The handshake key check uses a private SHA-1 (no hash API is
 * exported). The frame parser enforces: masked frames from clients only, unmasked from servers
 * (1002); RSV bits 0; known opcodes; control frames whole (FIN) and at most 125 bytes; the
 * shortest length encoding; fragments only inside a message; TEXT checked as UTF-8 across
 * fragments (1007); CLOSE codes and reasons checked; a message above the limit (1009).
 */
#include "anet_internal.h"

/* ------------------------------------------------------------------ SHA-1, for Sec-WebSocket-Accept only */

static uint32_t rol(uint32_t x, int n) { return x << n | x >> (32 - n); }

static void sha1_block(uint32_t h[5], const uint8_t *p) {
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], t;
    int i;
    for (i = 0; i < 16; i++) w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
    for (; i < 80; i++) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (i = 0; i < 80; i++) {
        uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
        uint32_t k = i < 20 ? 0x5a827999u : i < 40 ? 0x6ed9eba1u : i < 60 ? 0x8f1bbcdcu : 0xca62c1d6u;
        t = rol(a, 5) + f + e + k + w[i];
        e = d, d = c, c = rol(b, 30), b = a, a = t;
    }
    h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
}

static void sha1(const uint8_t *m, size_t n, uint8_t out[20]) {
    uint32_t h[5] = {0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u, 0xc3d2e1f0u};
    uint8_t blk[64];
    size_t i, r;
    uint64_t bits = (uint64_t)n * 8;
    for (i = 0; i + 64 <= n; i += 64) sha1_block(h, m + i);
    r = n - i;
    memset(blk, 0, 64);
    memcpy(blk, m + i, r);
    blk[r] = 0x80;
    if (r >= 56) {
        sha1_block(h, blk);
        memset(blk, 0, 64);
    }
    for (i = 0; i < 8; i++) blk[63 - i] = (uint8_t)(bits >> (8 * i));
    sha1_block(h, blk);
    for (i = 0; i < 20; i++) out[i] = (uint8_t)(h[i / 4] >> (24 - 8 * (i % 4)));
}

int anet_ws_accept_key(const char *key, char out[29]) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    uint8_t buf[128], d[20];
    size_t kl;
    if (!key || !out || (kl = strlen(key)) == 0 || kl > 64) return ANET_ERR_ARG;
    memcpy(buf, key, kl);
    memcpy(buf + kl, guid, 36);
    sha1(buf, kl + 36, d);
    anet_b64_encode(out, d, 20);
    return ANET_OK;
}

/* ------------------------------------------------------------------ frames */

int anet_ws_frame(uint8_t *out, size_t cap, size_t *len, int fin, int opcode, const uint8_t mask[4], const void *payload, size_t n) {
    size_t h = 2, i;
    const uint8_t *p = (const uint8_t *)payload;
    if (len) *len = 0;
    if (!out || !len || (!payload && n) || opcode < 0 || opcode > 15 || (opcode >= 8 && (n > 125 || !fin))) return ANET_ERR_ARG;
    h += n < 126 ? 0 : n < 65536 ? 2 : 8;
    h += mask ? 4 : 0;
    if (cap < h || cap - h < n) return ANET_ERR_LIMIT;
    out[0] = (uint8_t)((fin ? 0x80 : 0) | opcode);
    if (n < 126) {
        out[1] = (uint8_t)n;
    } else if (n < 65536) {
        out[1] = 126, out[2] = (uint8_t)(n >> 8), out[3] = (uint8_t)n;
    } else {
        out[1] = 127;
        for (i = 0; i < 8; i++) out[2 + i] = (uint8_t)((uint64_t)n >> (56 - 8 * i));
    }
    if (mask) {
        out[1] |= 0x80;
        memcpy(out + h - 4, mask, 4);
        for (i = 0; i < n; i++) out[h + i] = p[i] ^ mask[i & 3];
    } else if (n) {
        memcpy(out + h, p, n);
    }
    *len = h + n;
    return ANET_OK;
}

int anet_ws_close_ok(int code) {
    return (code >= 1000 && code <= 1003) || (code >= 1007 && code <= 1014) || (code >= 3000 && code <= 4999);
}

/* one byte of UTF-8 across fragments: st holds the bytes still due and the range of the next one */
static int utf8_step(uint32_t *st, unsigned c) {
    unsigned need = *st & 0xff, lo = (*st >> 8) & 0xff, hi = (*st >> 16) & 0xff;
    if (!need) {
        if (c < 0x80) return 1;
        if (c >= 0xc2 && c <= 0xdf) need = 1, lo = 0x80, hi = 0xbf;
        else if (c == 0xe0) need = 2, lo = 0xa0, hi = 0xbf;
        else if (c == 0xed) need = 2, lo = 0x80, hi = 0x9f; /* no surrogates */
        else if (c >= 0xe1 && c <= 0xef) need = 2, lo = 0x80, hi = 0xbf;
        else if (c == 0xf0) need = 3, lo = 0x90, hi = 0xbf;
        else if (c >= 0xf1 && c <= 0xf3) need = 3, lo = 0x80, hi = 0xbf;
        else if (c == 0xf4) need = 3, lo = 0x80, hi = 0x8f;
        else return 0;
    } else {
        if (c < lo || c > hi) return 0;
        need--, lo = 0x80, hi = 0xbf;
    }
    *st = need | lo << 8 | hi << 16;
    return 1;
}

void anet_ws_parser_init(anet_ws_parser *p, int server, size_t max_message) {
    memset(p, 0, sizeof *p);
    p->server = server;
    p->max_message = max_message ? max_message : (16u << 20);
    p->hneed = 2;
}

void anet_ws_parser_free(anet_ws_parser *p) { anet_buf_free(&p->msg); }

static int fail(anet_ws_parser *p, int code) {
    p->close_code = code;
    p->st = -1;
    return ANET_ERR_WS;
}

/* the header is whole: check it */
static int header(anet_ws_parser *p) {
    uint8_t b0 = p->hdr[0], b1 = p->hdr[1];
    size_t l7 = b1 & 0x7f, i, o = 2;
    p->fin = (b0 & 0x80) != 0, p->op = b0 & 15, p->masked = (b1 & 0x80) != 0;
    if (b0 & 0x70) return fail(p, 1002); /* RSV bits: no extension was agreed */
    if ((p->op > 2 && p->op < 8) || p->op > 10) return fail(p, 1002);
    if (p->masked != p->server) return fail(p, 1002); /* clients mask, servers never */
    if (l7 == 126) {
        p->plen = (uint64_t)p->hdr[2] << 8 | p->hdr[3], o = 4;
        if (p->plen < 126) return fail(p, 1002);
    } else if (l7 == 127) {
        p->plen = 0;
        for (i = 0; i < 8; i++) p->plen = p->plen << 8 | p->hdr[2 + i];
        o = 10;
        if (p->plen >> 63 || p->plen < 65536) return fail(p, 1002);
    } else {
        p->plen = l7;
    }
    if (p->masked) memcpy(p->mask, p->hdr + o, 4);
    if (p->op >= 8) {
        if (!p->fin || p->plen > 125) return fail(p, 1002);
        p->ctl_len = 0;
    } else {
        if (p->op == ANET_WS_CONT ? !p->msg_op : p->msg_op != 0) return fail(p, 1002);
        if (p->op != ANET_WS_CONT) p->msg_op = p->op, p->msg.n = 0, p->u8st = 0;
        if (p->plen > p->max_message - p->msg.n) return fail(p, 1009);
    }
    p->pgot = 0;
    return ANET_OK;
}

int anet_ws_parse(anet_ws_parser *p, const uint8_t *in, size_t n, size_t *used, anet_ws_msg *m) {
    size_t i = 0;
    int rc;
    *used = 0;
    memset(m, 0, sizeof *m);
    if (p->st < 0) return ANET_ERR_WS;
    while (i < n || (p->st == 1 && p->pgot == p->plen)) {
        if (p->st == 0) { /* the header: 2 bytes, then what they announce */
            p->hdr[p->hlen++] = in[i++];
            if (p->hlen == 2) {
                size_t l7 = p->hdr[1] & 0x7f;
                p->hneed = 2 + (l7 == 126 ? 2 : l7 == 127 ? 8 : 0) + ((p->hdr[1] & 0x80) ? 4 : 0);
            }
            if (p->hlen < p->hneed) continue;
            if ((rc = header(p)) != 0) {
                *used = i;
                return rc;
            }
            p->hlen = 0, p->hneed = 2, p->st = 1;
            continue;
        }
        if (p->pgot < p->plen) { /* the payload */
            size_t k = n - i, j;
            if ((uint64_t)k > p->plen - p->pgot) k = (size_t)(p->plen - p->pgot);
            if (p->op >= 8) {
                for (j = 0; j < k; j++) p->ctl[p->ctl_len++] = in[i + j] ^ (p->masked ? p->mask[(p->pgot + j) & 3] : 0);
            } else {
                size_t at = p->msg.n;
                if ((rc = anet_buf_room(&p->msg, k)) != 0) {
                    *used = i;
                    return rc;
                }
                for (j = 0; j < k; j++) {
                    uint8_t c = in[i + j] ^ (p->masked ? p->mask[(p->pgot + j) & 3] : 0);
                    p->msg.p[at + j] = c;
                    if (p->msg_op == ANET_WS_TEXT && !utf8_step(&p->u8st, c)) {
                        *used = i + j;
                        return fail(p, 1007);
                    }
                }
                p->msg.n += k;
                p->msg.p[p->msg.n] = 0;
            }
            p->pgot += k, i += k;
            if (p->pgot < p->plen) break;
        }
        /* the frame is whole */
        p->st = 0;
        *used = i;
        if (p->op >= 8) {
            m->op = p->op, m->data = p->ctl, m->len = p->ctl_len;
            if (p->op == ANET_WS_CLOSE) {
                if (p->ctl_len == 1) return fail(p, 1002);
                m->code = 1005;
                if (p->ctl_len >= 2) {
                    m->code = p->ctl[0] << 8 | p->ctl[1];
                    if (!anet_ws_close_ok(m->code)) return fail(p, 1002);
                    if (!anet_utf8_ok(p->ctl + 2, p->ctl_len - 2)) return fail(p, 1007);
                    m->data = p->ctl + 2, m->len = p->ctl_len - 2;
                }
            }
            return ANET_OK;
        }
        if (!p->fin) continue;
        if (p->msg_op == ANET_WS_TEXT && (p->u8st & 0xff)) return fail(p, 1007); /* a sequence cut at the end */
        m->op = p->msg_op, m->data = p->msg.p ? p->msg.p : (const uint8_t *)"", m->len = p->msg.n;
        p->msg_op = 0;
        return ANET_OK;
    }
    *used = i;
    return ANET_WANT_READ;
}

/* ------------------------------------------------------------------ connections */

struct anet_ws {
    int server, close_sent, close_recv, failed, peer_code;
    anet_conn conn;
    int (*sink)(void *ctx, const void *d, size_t n);
    void *sink_ctx;
    anet_ws_parser p;
    anet_buf msg;
};

static int send_frame(anet_ws *w, int op, const void *d, size_t n) {
    uint8_t mask[4], *f;
    size_t len, cap = n + 14;
    int rc;
    if (!(f = (uint8_t *)anet_alloc(cap))) return ANET_ERR_NOMEM;
    if (!w->server && anet_random(mask, 4) != ANET_OK) {
        anet_free(f);
        return ANET_ERR_IO;
    }
    rc = anet_ws_frame(f, cap, &len, 1, op, w->server ? 0 : mask, d, n);
    if (!rc) rc = w->server ? w->sink(w->sink_ctx, f, len) : anet_conn_write(&w->conn, f, len, anet_deadline(30000));
    anet_free(f);
    return rc;
}

static int send_close(anet_ws *w, int code, const char *reason) {
    uint8_t b[125];
    size_t rl = reason ? strlen(reason) : 0;
    if (w->close_sent) return ANET_OK;
    w->close_sent = 1;
    if (code == 1005 || !code) return send_frame(w, ANET_WS_CLOSE, 0, 0);
    if (rl > 123) rl = 123;
    b[0] = (uint8_t)(code >> 8), b[1] = (uint8_t)code;
    if (rl) memcpy(b + 2, reason, rl);
    return send_frame(w, ANET_WS_CLOSE, b, 2 + rl);
}

int anet_ws_send(anet_ws *w, int opcode, const void *data, size_t n) {
    if (!w || (!data && n) || (opcode != ANET_WS_TEXT && opcode != ANET_WS_BINARY && opcode != ANET_WS_PING && opcode != ANET_WS_PONG)) return ANET_ERR_ARG;
    if (opcode == ANET_WS_TEXT && !anet_utf8_ok((const uint8_t *)data, n)) return ANET_ERR_ARG;
    if (w->close_sent || w->failed) return ANET_ERR_STATE;
    return send_frame(w, opcode, data, n);
}

int anet_ws_ping(anet_ws *w, const void *data, size_t n) {
    if (n > 125) return ANET_ERR_ARG;
    return anet_ws_send(w, ANET_WS_PING, data, n);
}

int anet_ws_close_code(const anet_ws *w) { return !w ? 0 : w->close_recv ? w->peer_code : w->failed ? 1006 : 0; }
int anet_ws_closed(const anet_ws *w) { return w && ((w->close_sent && w->close_recv) || w->failed); }

/* a message out of the parser: control frames answered here */
static int handle(anet_ws *w, const anet_ws_msg *m, int *data_msg) {
    *data_msg = 0;
    if (m->op == ANET_WS_PING) return w->close_sent ? ANET_OK : send_frame(w, ANET_WS_PONG, m->data, m->len);
    if (m->op == ANET_WS_PONG) return ANET_OK;
    if (m->op == ANET_WS_CLOSE) {
        int rc = ANET_OK;
        w->close_recv = 1, w->peer_code = m->code;
        if (!w->close_sent) rc = send_close(w, m->code == 1005 ? 1000 : m->code, 0); /* echo it */
        return rc ? rc : ANET_CLOSED;
    }
    *data_msg = 1;
    return ANET_OK;
}

int anet_ws_recv(anet_ws *w, int *opcode, const uint8_t **data, size_t *n, int timeout_ms) {
    uint64_t dl = anet_deadline(timeout_ms);
    if (!w || !opcode || !data || !n || w->server || timeout_ms < 0) return ANET_ERR_ARG;
    *data = 0, *n = 0, *opcode = 0;
    if (w->close_recv) return ANET_CLOSED;
    if (w->failed) return ANET_ERR_WS;
    for (;;) {
        anet_conn *c = &w->conn;
        anet_ws_msg m;
        size_t used = 0;
        int rc = c->rpos < c->rlen ? anet_ws_parse(&w->p, c->rb + c->rpos, c->rlen - c->rpos, &used, &m) : ANET_WANT_READ, dm;
        c->rpos += used;
        if (rc == ANET_ERR_WS) {
            send_close(w, w->p.close_code, 0);
            w->failed = 1;
            return ANET_ERR_WS;
        }
        if (rc < 0) return rc;
        if (rc == ANET_OK) {
            if ((rc = handle(w, &m, &dm)) != ANET_OK) return rc;
            if (!dm) continue;
            w->msg.n = 0;
            if ((rc = anet_buf_put(&w->msg, m.data, m.len)) != 0) return rc;
            *opcode = m.op, *data = w->msg.p, *n = w->msg.n;
            return ANET_OK;
        }
        if ((rc = anet_conn_fill(c, dl)) != 0) {
            if (rc == ANET_CLOSED) w->failed = 1, rc = ANET_ERR_WS; /* no closing handshake: 1006 */
            return rc;
        }
    }
}

int anet_ws_close(anet_ws *w, int code, const char *reason) {
    int rc, op;
    const uint8_t *d;
    size_t n;
    if (!w) return ANET_ERR_ARG;
    if (code != 1005 && !anet_ws_close_ok(code)) return ANET_ERR_ARG;
    if (reason && (strlen(reason) > 123 || !anet_utf8_ok((const uint8_t *)reason, strlen(reason)))) return ANET_ERR_ARG;
    if ((rc = send_close(w, code, reason)) != 0 || w->server) return rc;
    while (!w->close_recv && !w->failed) { /* the peer's CLOSE, data before it dropped */
        rc = anet_ws_recv(w, &op, &d, &n, 2000);
        if (rc < 0 || rc == ANET_CLOSED) break;
    }
    return ANET_OK;
}

void anet_ws_free(anet_ws *w) {
    if (!w) return;
    if (!w->server) anet_conn_close(&w->conn);
    anet_ws_parser_free(&w->p);
    anet_buf_free(&w->msg);
    anet_free(w);
}

int anet_ws_new_server(anet_ws **out, int (*sink)(void *ctx, const void *d, size_t n), void *ctx, size_t max_message) {
    anet_ws *w = (anet_ws *)anet_zalloc(sizeof *w);
    if (!w) return ANET_ERR_NOMEM;
    w->server = 1, w->sink = sink, w->sink_ctx = ctx;
    anet_ws_parser_init(&w->p, 1, max_message);
    *out = w;
    return ANET_OK;
}

int anet_ws_server_input(anet_ws *w, const uint8_t *in, size_t n, size_t *used, anet_ws_handler h, void *hctx) {
    size_t off = 0;
    *used = 0;
    while (!w->close_recv && !w->failed) {
        anet_ws_msg m;
        size_t u;
        int rc = anet_ws_parse(&w->p, in + off, n - off, &u, &m), dm;
        off += u;
        if (rc == ANET_ERR_WS) {
            send_close(w, w->p.close_code, 0);
            w->failed = 1;
            break;
        }
        if (rc < 0) {
            *used = off;
            return rc;
        }
        if (rc == ANET_WANT_READ) break;
        if ((rc = handle(w, &m, &dm)) != ANET_OK) {
            if (rc == ANET_CLOSED) break;
            *used = off;
            return rc;
        }
        if (dm && h && (rc = h(hctx, w, m.op, m.data, m.len)) != 0) {
            send_close(w, 1011, 0);
            w->failed = 1;
            break;
        }
    }
    *used = off;
    return w->close_recv || w->failed ? ANET_CLOSED : ANET_OK;
}

/* ------------------------------------------------------------------ the client handshake */

int anet_ws_connect(anet_ws **out, const char *url, const anet_ws_opts *o) {
    static const char want[] = "upgrade\0websocket\0connection\0upgrade\0";
    anet_url *u;
    anet_ws *w;
    anet_buf req;
    anet_tls_ctx *x = 0;
    char key[32], acc[29], target[8192 + 2], host[300], why[200];
    uint8_t nonce[16];
    anet_header hs[64], hdrs[5];
    size_t i, len;
    int rc, tls;
    uint64_t dl = anet_deadline(o && o->timeout_ms > 0 ? o->timeout_ms : 30000);
    anet_h1_head hd;
    if (!out || !url) return ANET_ERR_ARG;
    *out = 0;
    if (!(u = (anet_url *)anet_alloc(sizeof *u))) return ANET_ERR_NOMEM;
    if (!(w = (anet_ws *)anet_zalloc(sizeof *w))) {
        anet_free(u);
        return ANET_ERR_NOMEM;
    }
    anet_ws_parser_init(&w->p, 0, o ? o->max_message : 0);
    memset(&req, 0, sizeof req);
    if ((rc = anet_url_parse(u, url)) == 0 && ((strcmp(u->scheme, "ws") && strcmp(u->scheme, "wss")) || !u->host[0])) rc = ANET_ERR_ARG;
    tls = !rc && !strcmp(u->scheme, "wss");
    for (i = 0; !rc && o && i < o->n_headers; i++)
        if (!o->headers[i].name || anet_ieq(o->headers[i].name, "host") || anet_ieqn(o->headers[i].name, "sec-websocket-", 14)) rc = ANET_ERR_ARG;
#ifdef ANET_NO_TLS
    if (tls) rc = ANET_ERR_UNSUPPORTED;
#else
    if (tls && !rc) rc = anet_tls_ctx_client(&x, o ? &o->tls : 0, ANET_ALPN_H1);
#endif
    if (!rc) {
        anet_url_target(u, target, sizeof target);
        anet_url_authority(u, host);
        rc = anet_conn_open(&w->conn, u->host, u->port, o ? o->proxy : 0, o ? &o->dns : 0, 0, x, u->host, ANET_ALPN_H1, dl, why, sizeof why);
    }
#ifndef ANET_NO_TLS
    anet_tls_ctx_free(x);
#endif
    if (!rc && (rc = anet_random(nonce, 16)) == 0) {
        anet_b64_encode(key, nonce, 16);
        hdrs[0].name = "Upgrade", hdrs[0].value = "websocket";
        hdrs[1].name = "Connection", hdrs[1].value = "Upgrade";
        hdrs[2].name = "Sec-WebSocket-Key", hdrs[2].value = key;
        hdrs[3].name = "Sec-WebSocket-Version", hdrs[3].value = "13";
        hdrs[4].name = "Sec-WebSocket-Protocol", hdrs[4].value = o && o->protocol ? o->protocol : "";
        rc = anet_h1_request_head(&req, "GET", target, host, o ? o->headers : 0, o ? o->n_headers : 0, hdrs, o && o->protocol ? 5 : 4, -2, ANET_UA, 0, 0, 0);
        if (!rc) rc = anet_conn_write(&w->conn, req.p, req.n, dl);
        if (!rc && (rc = anet_conn_head(&w->conn, 65536, &len, dl)) == ANET_CLOSED) rc = ANET_ERR_WS;
        if (!rc && anet_h1_parse(&hd, (char *)w->conn.rb + w->conn.rpos, len, 0, hs, 64) != ANET_OK) rc = ANET_ERR_WS;
        if (!rc) { /* 101 with Upgrade: websocket, Connection: upgrade, our accept key, no extension, our protocol */
            const char *ac = anet_header_list_get(hs, hd.n, "sec-websocket-accept"), *pr = anet_header_list_get(hs, hd.n, "sec-websocket-protocol"), *p;
            anet_ws_accept_key(key, acc);
            if (hd.status != 101 || !ac || strcmp(ac, acc) || anet_header_list_get(hs, hd.n, "sec-websocket-extensions") ||
                (pr && (!o || !o->protocol || strcmp(pr, o->protocol))))
                rc = ANET_ERR_WS;
            for (p = want; !rc && *p; p += strlen(p) + 1) {
                const char *v = anet_header_list_get(hs, hd.n, p);
                p += strlen(p) + 1;
                if (!v || !anet_list_has(v, p)) rc = ANET_ERR_WS;
            }
            w->conn.rpos += len; /* what follows the head is frames */
        }
        if (rc) anet_conn_close(&w->conn);
    }
    anet_buf_free(&req);
    anet_free(u);
    if (rc) {
        anet_ws_parser_free(&w->p);
        anet_free(w);
        return rc;
    }
    *out = w;
    return ANET_OK;
}
