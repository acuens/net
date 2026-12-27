/*
 * fuzz_entry.c - a target for a coverage-guided fuzzer: the first byte picks a parser (or the event
 * loop's timers), the second one an option and the size of the pieces, the rest is its input, in a
 * block of exactly its size. What comes out is read to its last byte; a broken promise aborts.
 */
#include "../src/anet_internal.h"

#include <stdlib.h>

static volatile uint32_t sum; /* every byte given out is read */
static void eat(const void *p, size_t n) {
    while (n--) sum += ((const uint8_t *)p)[n];
}
static void eat_headers(const anet_header *h, size_t n) {
    while (n--) eat(h[n].name, strlen(h[n].name)), eat(h[n].value, strlen(h[n].value));
}

static int on_h2(void *ctx, const anet_h2_event *ev) {
    static const anet_header ok[1] = {{":status", "200"}};
    eat_headers(ev->headers, ev->n_headers), eat(ev->data, ev->len);
    if (ev->end_stream && !anet_h2_response(*(anet_h2 **)ctx, ev->stream, ok, 1, 0)) anet_h2_data(*(anet_h2 **)ctx, ev->stream, "answer", 6, 1);
    return 0;
}
static int on_sse(void *ctx, const anet_sse_event *ev) { return (void)ctx, eat(ev->type, strlen(ev->type)), eat(ev->data, strlen(ev->data)), 0; }
static int on_ws(void *ctx, anet_ws *w, int op, const uint8_t *d, size_t n) { return (void)ctx, eat(d, n), anet_ws_send(w, op, d, n); }
static int on_out(void *ctx, const void *d, size_t n) { return (void)ctx, eat(d, n), 0; }

/* timers that are due at once or never, against a model of them: add, cancel, a turn, ids that are no more */
typedef struct beat {
    anet_timer_id id;
    int live, due;
    uint32_t seq;
} beat;
static uint32_t fired_seq;
static void on_beat(anet_loop *l, anet_timer_id id, void *u) {
    beat *b = (beat *)u;
    if (!l || id != b->id || !b->live || !b->due || b->seq <= fired_seq) abort(); /* once, only when due, in order */
    b->live = 0, fired_seq = b->seq;
}
static void timers(const uint8_t *p, size_t n) {
    static anet_loop *l;
    static uint32_t seq;
    beat b[32];
    int i, want;
    memset(b, 0, sizeof b);
    if (!l && anet_loop_new(&l, 0)) return;
    for (; n >= 2; p += 2, n -= 2) {
        beat *t = &b[p[1] % 32];
        if (p[0] % 4 < 2) {
            if (anet_timer_cancel(l, t->id) != (t->live ? ANET_OK : ANET_CLOSED)) abort();
            t->live = p[0] % 4, t->due = p[0] >> 2 & 1, t->seq = ++seq;
            if (t->live && anet_timer_add(l, &t->id, t->due ? 0 : UINT64_MAX - p[1], 0, on_beat, t)) abort();
        } else if (p[0] % 4 == 2) {
            for (want = i = 0; i < 32; i++) want += b[i].live && b[i].due;
            if (anet_loop_run(l, 0) != (want == ANET_CLOSED ? want + 1 : want)) abort();
            for (i = 0; i < 32; i++)
                if (b[i].live && b[i].due) abort();
        } else if (anet_timer_cancel(l, t->id - ((uint64_t)1 << 32)) != ANET_CLOSED || anet_loop_cancel(l, t->id) != ANET_CLOSED || anet_loop_sock(l, t->id)) {
            abort();
        }
    }
    for (i = 0; i < 32; i++) anet_timer_cancel(l, b[i].id);
}

int ac_fuzz_target(const uint8_t *data, size_t size);
int ac_fuzz_target(const uint8_t *data, size_t size) {
    static char text[65536];
    static anet_header hs[32];
    static anet_dns_rr rr[ANET_DNS_MAX_RR];
    size_t n = size > 2 ? size - 2 : 0, off = 0, k, used, got, step = size > 1 ? 1 + (size_t)(data[1] >> 1) : 1;
    int opt = size > 1 ? data[1] & 1 : 0, rc = ANET_OK, kind;
    uint64_t len;
    char *in = (char *)malloc(n + 1); /* one more: a zero, for those that take a string */
    uint8_t *raw = (uint8_t *)malloc(n ? n : 1);
    if (!in || !raw) abort();
    if (n) memcpy(in, data + 2, n), memcpy(raw, data + 2, n);
    in[n] = 0;
    switch (size ? data[0] % 9 : 9) {
    case 0: { /* an HTTP/1.1 head, how its body is framed, a chunked one */
        anet_h1_head hd;
        anet_chunked c;
        const uint8_t *d;
        if (anet_h1_head_end(raw, n, &off) <= 0 || anet_h1_parse(&hd, in, off, opt, hs, 32)) break;
        eat_headers(hs, hd.n);
        if (anet_h1_framing(&hd, opt ? 0 : "GET", &kind, &len) || kind != ANET_BODY_CHUNKED) break;
        for (memset(&c, 0, sizeof c); rc == ANET_OK && off < n; off += used) {
            rc = anet_chunked_step(&c, raw + off, ANET_MIN(step, n - off), &used, &d, &k);
            if (rc >= 0) eat(d, k);
            if (!used) break;
        }
        break;
    }
    case 1: { /* HPACK: two blocks, one dynamic table */
        anet_hpack *h = 0;
        if (anet_hpack_new(&h, opt ? 4096 : 128)) abort();
        for (k = ANET_MIN(step, n); !rc && off < n; off += k, k = n - off)
            if (!(rc = anet_hpack_decode(h, raw + off, k, hs, 32, &got, text, sizeof text))) eat_headers(hs, got);
        anet_hpack_free(h);
        break;
    }
    case 2: { /* HTTP/2, a server that answers, or a client */
        anet_h2 *h = 0;
        const uint8_t *p;
        if (anet_h2_new(&h, opt, 0, on_h2, &h)) abort();
        for (; !rc && off < n; off += k) k = ANET_MIN(step, n - off), rc = anet_h2_recv(h, raw + off, k);
        if (!anet_h2_out(h, &p, &got)) eat(p, got);
        anet_h2_free(h);
        break;
    }
    case 3: {
        anet_dns_msg m;
        if (!anet_dns_decode(raw, n, &m, rr, ANET_DNS_MAX_RR, &got))
            while (got--) eat(rr[got].name, strlen(rr[got].name));
        break;
    }
    case 4: {
        anet_url u;
        if (!anet_url_parse(&u, in) && !anet_url_format(&u, text, sizeof text, 1) && anet_url_parse(&u, text)) abort(); /* what it writes it reads */
        if (!anet_url_resolve(text, sizeof text, "http://a/b/c/d;p?q", in)) eat(text, strlen(text));
        if (!anet_url_decode(text, sizeof text, &got, in, n, opt)) eat(text, got);
        break;
    }
    case 5: {
        anet_sse_parser *s = 0;
        if (anet_sse_new(&s, opt ? 64 : 0, on_sse, 0)) abort();
        for (; !rc && off < n; off += k) k = ANET_MIN(step, n - off), rc = anet_sse_feed(s, raw + off, k);
        anet_sse_free(s);
        break;
    }
    case 6: {
        anet_ws *w = 0;
        if (anet_ws_new_server(&w, on_out, 0, 4096)) abort();
        for (; !rc && off < n; off += used)
            if (rc = anet_ws_server_input(w, raw + off, n - off, &used, on_ws, 0), !used) break;
        anet_ws_free(w);
        break;
    }
    case 7: { /* a bomb stops at its limit */
        uint8_t *out = 0;
        if (!anet_inflate_buf((int)(step % 4), raw, n, 1u << 20, &out, &got)) {
            if (got > 1u << 20) abort();
            eat(out, got), anet_free(out);
        }
        break;
    }
    case 8: timers(raw, n); break;
    default: break;
    }
    free(in), free(raw);
    return 0;
}
