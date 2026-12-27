/*
 * anet_self.c - anet_selftest: known answers for every layer, in memory, with no socket: addresses
 * (RFC 5952, IPv4-mapped), URLs (RFC 3986 5.4), the DNS codec (and a compression loop refused),
 * inflate (gzip, zlib, raw; a decompression bomb stopped at its limit), HPACK (RFC 7541 C.4.1) and
 * strict Huffman, an HTTP/2 exchange between two sessions, SSE, WebSocket (RFC 6455 1.3 and 5.7),
 * HTTP/1.1 smuggling guards and chunked decoding, the event loop (which one this system has, timers in
 * their order, one cancelled, a wake-up from a thread), and with TLS a TLS 1.3 handshake through the bridge
 * in memory (an ephemeral Ed25519 certificate, ALPN h2, X25519MLKEM768, "ping" sent and read).
 */
#include "anet_internal.h"

typedef struct rep {
    char *p;
    size_t cap, n;
    int checks, fails, group_fails;
} rep;

static void say(rep *r, const char *s) {
    size_t k = strlen(s);
    if (r->n + k + 1 > r->cap) k = r->cap > r->n + 1 ? r->cap - r->n - 1 : 0;
    memcpy(r->p + r->n, s, k);
    r->n += k;
    r->p[r->n] = 0;
}

static void ok(rep *r, int c) {
    r->checks++;
    if (!c) r->fails++, r->group_fails++;
}

static void group(rep *r, const char *name, int n) {
    char t[24];
    say(r, name);
    say(r, ": ");
    anet_u64_text(t, (uint64_t)n);
    say(r, t);
    say(r, r->group_fails ? " checks, FAIL\n" : " checks PASS\n");
    r->group_fails = 0;
}

static size_t unhex(const char *h, uint8_t *out) {
    size_t n = 0;
    while (h[0] && h[1]) {
        int a = h[0] <= '9' ? h[0] - '0' : h[0] - 'a' + 10, b = h[1] <= '9' ? h[1] - '0' : h[1] - 'a' + 10;
        out[n++] = (uint8_t)(a << 4 | b);
        h += 2;
    }
    return n;
}

static int addr_text(const char *in, const char *want) {
    anet_addr a;
    char t[80];
    return anet_addr_parse(&a, in, 0) == ANET_OK && anet_addr_format(&a, t, sizeof t, a.port != 0) == ANET_OK && !strcmp(t, want);
}

static void t_addr(rep *r) {
    int c0 = r->checks;
    anet_addr a;
    ok(r, addr_text("[2001:db8::1]:443", "[2001:db8::1]:443"));
    ok(r, addr_text("2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"));
    ok(r, addr_text("::ffff:192.0.2.1", "192.0.2.1"));
    ok(r, anet_addr_parse(&a, "::ffff:192.0.2.1", 0) == ANET_OK && a.family == ANET_AF_INET);
    ok(r, addr_text("2001:0db8:0000:0000:0000:ff00:0042:8329", "2001:db8::ff00:42:8329"));
    ok(r, anet_addr_parse(&a, "1.2.3.04", 0) != ANET_OK && anet_addr_parse(&a, "1::2::3", 0) != ANET_OK && anet_addr_parse(&a, "1.2.3.4:65536", 0) != ANET_OK);
    group(r, "addresses", r->checks - c0);
}

static void t_url(rep *r) {
    static const char *const v[][2] = {{"g", "http://a/b/c/g"},     {"../../g", "http://a/g"},      {"//g", "http://g"},
                                       {"?y", "http://a/b/c/d;p?y"}, {"g;x=1/../y", "http://a/b/c/y"}, {"../../../g", "http://a/g"},
                                       {"", "http://a/b/c/d;p?q"},   {"g#s/../x", "http://a/b/c/g#s/../x"}};
    char out[256];
    anet_url u;
    size_t i;
    int c0 = r->checks;
    for (i = 0; i < sizeof v / sizeof *v; i++) ok(r, anet_url_resolve(out, sizeof out, "http://a/b/c/d;p?q", v[i][0]) == ANET_OK && !strcmp(out, v[i][1]));
    ok(r, anet_url_parse(&u, "HTTPS://user@[::1]:8443/p?q#f") == ANET_OK && !strcmp(u.scheme, "https") && !strcmp(u.host, "::1") && u.port == 8443 &&
              !strcmp(u.userinfo, "user") && !strcmp(u.path, "/p") && !strcmp(u.query, "q") && !strcmp(u.fragment, "f"));
    ok(r, anet_url_parse(&u, "http://example.com/a\r\nX: y") != ANET_OK && anet_url_parse(&u, "http://a@b@c/") != ANET_OK);
    group(r, "URLs (RFC 3986 5.4)", r->checks - c0);
}

static void t_dns(rep *r) {
    uint8_t b[64], want[64];
    size_t n, k;
    anet_dns_msg m;
    anet_dns_rr rr[2];
    int c0 = r->checks;
    ok(r, anet_dns_encode_query(b, sizeof b, &n, 0x1234, "example.com", ANET_DNS_A) == ANET_OK && n == 29 &&
              unhex("123401000001000000000000076578616d706c6503636f6d0000010001", want) == 29 && !memcmp(b, want, 29));
    n = unhex("123481800001000100000000076578616d706c6503636f6d0000010001c00c000100010000012c0004c0000207", b);
    ok(r, anet_dns_decode_reply(b, n, 0x1234, "EXAMPLE.com.", ANET_DNS_A, &m, rr, 2, &k) == ANET_OK && k == 1 && rr[0].ip[3] == 7 && rr[0].ttl == 300);
    ok(r, anet_dns_decode_reply(b, n, 0x4321, "example.com", ANET_DNS_A, &m, rr, 2, &k) != ANET_OK); /* another id */
    n = unhex("123481800001000000000000c00c00010001", b); /* a question name that points at itself */
    ok(r, anet_dns_decode(b, n, &m, rr, 2, &k) != ANET_OK);
    group(r, "DNS codec (RFC 1035)", r->checks - c0);
}

typedef struct bits {
    uint8_t *out;
    size_t o;
    uint32_t bb;
    int bc;
} bits;

static void put_bits(bits *w, uint32_t v, int n) {
    w->bb |= v << w->bc, w->bc += n;
    while (w->bc >= 8) w->out[w->o++] = (uint8_t)w->bb, w->bb >>= 8, w->bc -= 8;
}

/* fixed Huffman: one literal 0, then count matches of 258 at distance 1 (13 bits each) */
static size_t bomb(uint8_t *out, size_t count) {
    bits w;
    size_t i;
    w.out = out, w.o = 0, w.bb = 0, w.bc = 0;
    put_bits(&w, 1, 1), put_bits(&w, 1, 2); /* final, fixed */
    put_bits(&w, 0x0c, 8);                  /* literal 0: code 00110000, bit-reversed */
    for (i = 0; i < count; i++) {
        put_bits(&w, 0xa3, 8); /* length 258: symbol 285, code 11000101 reversed */
        put_bits(&w, 0, 5);    /* distance 1: code 00000 */
    }
    put_bits(&w, 0, 7); /* end of block */
    if (w.bc) out[w.o++] = (uint8_t)w.bb;
    return w.o;
}

static void t_inflate(rep *r) {
    static const char *const v[3] = {"1f8b08000000000002ff4b4c2e4dcd2bd6cd4b2d51284ecd49d32d492d2eb15248494dcb492c49d551a8cac94c5248cc4b5148afca2ce04aa4996200318c60b087000000",
                                     "78da4b4c2e4dcd2bd6cd4b2d51284ecd49d32d492d2eb15248494dcb492c49d551a8cac94c5248cc4b5148afca2ce04aa4996200eded3028",
                                     "4b4c2e4dcd2bd6cd4b2d51284ecd49d32d492d2eb15248494dcb492c49d551a8cac94c5248cc4b5148afca2ce04aa4996200"};
    static const int fmt[3] = {ANET_INFLATE_GZIP, ANET_INFLATE_ZLIB, ANET_INFLATE_RAW};
    static const char line[] = "acuens-net self-test: deflate, zlib and gzip\n";
    static uint8_t in[4096];
    uint8_t *out;
    size_t n, len, i;
    int c0 = r->checks, rc;
    for (i = 0; i < 3; i++) {
        n = unhex(v[i], in);
        rc = anet_inflate_buf(i ? fmt[i] : ANET_INFLATE_AUTO, in, n, 1 << 20, &out, &len);
        ok(r, rc == ANET_OK && len == 135 && !memcmp(out, line, 45) && !memcmp(out + 90, line, 45));
        anet_free(out);
    }
    n = unhex(v[0], in);
    in[n - 8] ^= 1; /* the CRC-32 */
    ok(r, anet_inflate_buf(ANET_INFLATE_GZIP, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS);
    ok(r, anet_crc32(0, "123456789", 9) == 0xcbf43926u);
    ok(r, anet_adler32(1, "Wikipedia", 9) == 0x11e60398u);
    n = bomb(in, 2000); /* 3.3 KB that would inflate to 516 KB */
    ok(r, anet_inflate_buf(ANET_INFLATE_RAW, in, n, 65536, &out, &len) == ANET_ERR_LIMIT);
    group(r, "inflate (RFC 1950-1952, bomb limit)", r->checks - c0);
}

static void t_hpack(rep *r) {
    static const anet_header req[4] = {{":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}};
    uint8_t out[128], want[64];
    char store[512], s[64];
    anet_header got[8];
    size_t len, c;
    anet_hpack *e = 0, *d = 0;
    int c0 = r->checks;
    if (anet_hpack_new(&e, 4096) || anet_hpack_new(&d, 4096)) {
        ok(r, 0);
    } else {
        size_t wl = unhex("828684418cf1e3c2e5f23a6ba0ab90f4ff", want);
        ok(r, anet_hpack_encode(e, req, 4, 1, out, sizeof out, &len) == ANET_OK && len == wl && !memcmp(out, want, wl));
        ok(r, anet_hpack_decode(d, want, wl, got, 8, &c, store, sizeof store) == ANET_OK && c == 4 && !strcmp(got[3].value, "www.example.com"));
        ok(r, anet_hpack_table_size(e) == 57 && anet_hpack_table_size(d) == 57);
        wl = unhex("f1e3c2e5f23a6ba0ab90f4ff", want);
        ok(r, anet_huffman_decode(want, wl, s, sizeof s, &len) == ANET_OK && !strcmp(s, "www.example.com"));
        want[wl - 1] = 0xfe; /* a zero bit in the padding */
        ok(r, anet_huffman_decode(want, wl, s, sizeof s, &len) != ANET_OK);
    }
    anet_hpack_free(e), anet_hpack_free(d);
    group(r, "HPACK (RFC 7541 C.4.1, strict Huffman)", r->checks - c0);
}

typedef struct h2t {
    anet_h2 *peer;
    int status, got_req, body_ok;
} h2t;

static int h2_srv(void *ctx, const anet_h2_event *ev) {
    h2t *t = (h2t *)ctx;
    static const anet_header resp[2] = {{":status", "200"}, {"content-type", "text/plain"}};
    if (ev->type == ANET_H2_HEADERS && ev->end_stream) {
        t->got_req = 1;
        if (anet_h2_response(t->peer, ev->stream, resp, 2, 0) == ANET_OK) anet_h2_data(t->peer, ev->stream, "ok", 2, 1);
    }
    return 0;
}

static int h2_cli(void *ctx, const anet_h2_event *ev) {
    h2t *t = (h2t *)ctx;
    if (ev->type == ANET_H2_HEADERS) t->status = ev->n_headers && !strcmp(ev->headers[0].value, "200") ? 200 : -1;
    if (ev->type == ANET_H2_DATA && ev->len == 2 && !memcmp(ev->data, "ok", 2) && ev->end_stream) t->body_ok = 1;
    return 0;
}

static int pump(anet_h2 *from, anet_h2 *to) {
    const uint8_t *p;
    size_t n;
    int rc = anet_h2_out(from, &p, &n);
    if (rc || !n) return rc;
    rc = anet_h2_recv(to, p, n);
    anet_h2_out_commit(from, n);
    return rc;
}

static void t_h2(rep *r) {
    static const anet_header req[4] = {{":method", "GET"}, {":scheme", "https"}, {":authority", "a.example"}, {":path", "/"}};
    h2t st, ct;
    anet_h2 *s = 0, *c = 0;
    uint32_t id = 0;
    int i, c0 = r->checks;
    memset(&st, 0, sizeof st), memset(&ct, 0, sizeof ct);
    if (anet_h2_new(&s, 1, 0, h2_srv, &st) || anet_h2_new(&c, 0, 0, h2_cli, &ct)) {
        ok(r, 0);
    } else {
        st.peer = s;
        ok(r, anet_h2_request(c, req, 4, 1, &id) == ANET_OK && id == 1);
        for (i = 0; i < 4; i++) pump(c, s), pump(s, c);
        ok(r, st.got_req && ct.status == 200 && ct.body_ok);
        ok(r, anet_h2_active(c) == 0 && anet_h2_active(s) == 0);
    }
    anet_h2_free(s), anet_h2_free(c);
    group(r, "HTTP/2 sessions (RFC 9113)", r->checks - c0);
}

typedef struct sset {
    int n;
    char data[2][16];
    char id[2][8];
} sset;

static int sse_cb(void *ctx, const anet_sse_event *ev) {
    sset *s = (sset *)ctx;
    if (s->n < 2 && ev->data_len < 16 && strlen(ev->id) < 8) {
        memcpy(s->data[s->n], ev->data, ev->data_len + 1);
        memcpy(s->id[s->n], ev->id, strlen(ev->id) + 1);
    }
    s->n++;
    return 0;
}

static void t_sse(rep *r) {
    static const char in[] = "\xEF\xBB\xBF" "data: a\r\ndata:b\n\n: comment\nid: 7\ndata: c\r\r";
    anet_sse_parser *p = 0;
    sset s;
    size_t i;
    int c0 = r->checks;
    memset(&s, 0, sizeof s);
    if (anet_sse_new(&p, 0, sse_cb, &s) == ANET_OK) {
        for (i = 0; i < sizeof in - 1; i++) anet_sse_feed(p, in + i, 1); /* a byte at a time */
        ok(r, s.n == 2 && !strcmp(s.data[0], "a\nb") && !strcmp(s.data[1], "c") && !strcmp(s.id[1], "7") && !strcmp(s.id[0], ""));
    } else {
        ok(r, 0);
    }
    anet_sse_free(p);
    group(r, "SSE (WHATWG)", r->checks - c0);
}

static void t_ws(rep *r) {
    char acc[29];
    uint8_t f[16];
    size_t n, used;
    anet_ws_parser p;
    anet_ws_msg m;
    int c0 = r->checks;
    ok(r, anet_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", acc) == ANET_OK && !strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    n = unhex("818537fa213d7f9f4d5158", f); /* RFC 6455 5.7: a masked "Hello" */
    anet_ws_parser_init(&p, 1, 0);
    ok(r, anet_ws_parse(&p, f, n, &used, &m) == ANET_OK && m.op == ANET_WS_TEXT && m.len == 5 && !memcmp(m.data, "Hello", 5));
    anet_ws_parser_free(&p);
    n = unhex("810548656c6c6f", f); /* unmasked from a client */
    anet_ws_parser_init(&p, 1, 0);
    ok(r, anet_ws_parse(&p, f, n, &used, &m) == ANET_ERR_WS && p.close_code == 1002);
    anet_ws_parser_free(&p);
    n = unhex("8102c328", f); /* invalid UTF-8 from a server */
    anet_ws_parser_init(&p, 0, 0);
    ok(r, anet_ws_parse(&p, f, n, &used, &m) == ANET_ERR_WS && p.close_code == 1007);
    anet_ws_parser_free(&p);
    group(r, "WebSocket (RFC 6455)", r->checks - c0);
}

static void t_http1(rep *r) {
    /* parsed in place, so parsed from copies: memcpy is smaller code than stack arrays filled from literals */
    static const char T1[] = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n";
    static const char T2[] = "GET / HTTP/1.1\r\nHost: a\r\nX: 1\r\n folded\r\n\r\n";
    char t1[sizeof T1], t2[sizeof T2];
    static const uint8_t ch[] = "5;x=1\r\nhello\r\n0\r\n\r\n";
    anet_header hs[8];
    anet_h1_head hd;
    anet_chunked c;
    const uint8_t *d;
    size_t used, dl, off = 0;
    uint64_t len;
    int kind, rc, c0 = r->checks;
    char got[8];
    size_t gl = 0;
    memcpy(t1, T1, sizeof T1), memcpy(t2, T2, sizeof T2);
    ok(r, anet_h1_parse(&hd, t1, sizeof t1 - 1, 0, hs, 8) == ANET_OK && anet_h1_framing(&hd, "GET", &kind, &len) == ANET_ERR_HTTP);
    ok(r, anet_h1_parse(&hd, t2, sizeof t2 - 1, 1, hs, 8) == ANET_ERR_HTTP); /* obs-fold */
    memset(&c, 0, sizeof c);
    do {
        rc = anet_chunked_step(&c, ch + off, sizeof ch - 1 - off, &used, &d, &dl);
        if (dl && gl + dl < sizeof got) memcpy(got + gl, d, dl), gl += dl;
        off += used;
    } while (rc == ANET_OK && off < sizeof ch - 1);
    ok(r, rc == ANET_CLOSED && gl == 5 && !memcmp(got, "hello", 5));
    group(r, "HTTP/1.1 (smuggling guards, chunked)", r->checks - c0);
}

typedef struct mark { /* a timer that writes its letter */
    char *to, letter;
} mark;

static void on_mark(anet_loop *l, anet_timer_id id, void *u) {
    const mark *m = (const mark *)u;
    char *p = m->to + strlen(m->to);
    (void)l, (void)id;
    p[0] = m->letter, p[1] = 0;
}

static void waker(void *p) {
    anet_sleep_ms(5);
    anet_loop_wake((anet_loop *)p);
}

static void t_loop(rep *r) {
    static const uint8_t delay[5] = {6, 0, 3, 3, 1};
    int c0 = r->checks, i;
    char order[8] = "", name[32] = "event loop (";
    anet_timer_id id[5];
    anet_thread *t = 0;
    anet_loop *l = 0;
    mark m[5];
    uint64_t t0;
    ok(r, anet_loop_new(&l, 0) == ANET_OK);
    if (l) {
        anet_copy(name + 12, sizeof name - 13, anet_loop_backend(l), strlen(anet_loop_backend(l)));
        for (i = 0; i < 5; i++) {
            m[i].to = order, m[i].letter = (char)('a' + i);
            ok(r, anet_timer_add(l, &id[i], delay[i], 0, on_mark, &m[i]) == ANET_OK);
        }
        ok(r, anet_timer_cancel(l, id[4]) == ANET_OK && anet_timer_cancel(l, id[4]) == ANET_CLOSED);
        t0 = anet_now_ms();
        while (!strchr(order, 'a') && anet_now_ms() - t0 < 5000) anet_loop_run(l, 100);
        ok(r, !strcmp(order, "bcda") && anet_now_ms() - t0 >= 5);
        t0 = anet_now_ms();
        ok(r, anet_thread_start(&t, waker, l) == ANET_OK && anet_loop_run(l, 5000) == 0 && anet_now_ms() - t0 < 4000);
        anet_thread_join(t);
        anet_loop_stop(l);
        ok(r, anet_loop_run(l, 5000) == ANET_CLOSED);
        anet_loop_free(l);
    }
    memcpy(name + strlen(name), ")", 2);
    group(r, name, r->checks - c0);
}

int anet_selftest(char *report, size_t cap) {
    static char scratch[4096];
    rep r;
    char t[24];
    memset(&r, 0, sizeof r);
    r.p = report && cap ? report : scratch, r.cap = report && cap ? cap : sizeof scratch;
    r.p[0] = 0;
    t_addr(&r);
    t_url(&r);
    t_dns(&r);
    t_inflate(&r);
    t_hpack(&r);
    t_h2(&r);
    t_sse(&r);
    t_ws(&r);
    t_http1(&r);
    t_loop(&r);
#ifndef ANET_NO_TLS
    {
        char why[200];
        r.checks++;
        if (anet_tls_selftest(why, sizeof why) != ANET_OK) r.fails++, say(&r, "TLS: "), say(&r, why), say(&r, ", FAIL\n");
        else say(&r, "TLS: "), say(&r, why), say(&r, " PASS\n");
    }
#else
    say(&r, "TLS: not built in (-DANET_NO_TLS)\n");
#endif
    say(&r, "acuens-net " ANET_VERSION " self-test: ");
    anet_u64_text(t, (uint64_t)r.checks);
    say(&r, t);
    if (r.fails) {
        say(&r, " checks, ");
        anet_u64_text(t, (uint64_t)r.fails);
        say(&r, t);
        say(&r, " FAILED");
    } else {
        say(&r, " checks, all PASS");
    }
    return r.fails ? ANET_ERR_STATE : ANET_OK;
}
