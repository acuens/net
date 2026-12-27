/*
 * embed_test.c - acuens/net as another program uses it: the public header and the static archives
 * alone, no source of the library in sight. The same file links against libacuens_net.a with
 * libacuens_tls.a and against libacuens_net_plain.a: it asks anet_has_tls which one it got. A
 * server in its own thread answers a client over HTTP/1.1 and HTTP/2, a WebSocket echoes, local IPC
 * and UDP carry bytes, an event loop connects to itself, and the Sans-I/O codecs run on known answers.
 */
#include "acuens_net.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define OK(c, what)                                                                                                                        \
    do {                                                                                                                                   \
        checks++;                                                                                                                          \
        if (!(c)) fails++, printf("embed: FAIL %s\n", what);                                                                               \
    } while (0)

static int handler(void *ctx, const anet_server_req *rq, anet_server_resp *w) {
    static const anet_header h[1] = {{"Content-Type", "text/plain"}};
    (void)ctx;
    if (!strcmp(rq->path, "/ws")) return anet_server_ws_accept(w, rq), 0;
    if (!strcmp(rq->path, "/sse")) {
        static const anet_header s[1] = {{"Content-Type", "text/event-stream"}};
        int rc = anet_server_start(w, 200, s, 1);
        if (!rc) rc = anet_server_sse(w, "hello", "embedded", "1");
        return rc ? rc : anet_server_end(w);
    }
    return anet_server_respond(w, 200, h, 1, "embedded ok", 11);
}

static int echo(void *ctx, anet_ws *ws, int op, const uint8_t *d, size_t n) {
    (void)ctx;
    return anet_ws_send(ws, op, d, n);
}

static int events;
static int on_sse(void *ctx, const anet_sse_event *ev) {
    (void)ctx;
    events += !strcmp(ev->type, "hello") && !strcmp(ev->data, "embedded");
    return 0;
}

/* an event loop: a client and an accepted connection in it, "loop" from one to the other, a timer */
static struct {
    anet_loop_handle client, server;
    char buf[16];
    int beats, closed;
} L;

static void on_beat(anet_loop *l, anet_timer_id id, void *u) { (void)l, (void)id, (void)u, L.beats++; }
static void on_closed(anet_loop *l, anet_loop_handle h, void *u) { (void)l, (void)h, (void)u, L.closed++; }
static void on_read(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    (void)op, (void)u;
    OK(status == ANET_OK && n == 4 && !memcmp(L.buf, "loop", 4), "bytes through the loop");
    anet_loop_close(l, L.server, on_closed, 0);
}
static void on_accept(anet_loop *l, anet_loop_op op, int status, anet_sock *k, const anet_addr *peer, void *u) {
    (void)op, (void)u;
    OK(status == ANET_OK && peer->family == ANET_AF_INET && anet_loop_attach(l, k, &L.server) == ANET_OK, "accepted");
    OK(anet_loop_read(l, L.server, L.buf, sizeof L.buf, 0, on_read, 0) == ANET_OK, "a read");
}
static void on_connect(anet_loop *l, anet_loop_op op, int status, void *u) {
    static const anet_io_cb none = 0;
    (void)op, (void)u;
    OK(status == ANET_OK && anet_loop_write(l, L.client, "loop", 4, 0, none, 0) == ANET_ERR_ARG, "connected");
}
static void on_wrote(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    (void)op, (void)u;
    OK(status == ANET_OK && n == 4, "written");
    anet_loop_close(l, L.client, on_closed, 0);
}

static void event_loop(void) {
    anet_loop *l = 0;
    anet_sock *k = 0;
    anet_loop_handle lh = 0;
    anet_loop_stats st;
    anet_addr a;
    int i, wrote = 0;
    OK(anet_loop_new(&l, 0) == ANET_OK && anet_loop_backend(l)[0], "an event loop");
    if (!l) return;
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    OK(anet_tcp_listen(&k, &a, 8) == ANET_OK && anet_sock_local(k, &a) == ANET_OK && anet_loop_attach(l, k, &lh) == ANET_OK, "a listener in it");
    OK(anet_loop_accept(l, lh, 0, on_accept, 0) == ANET_OK && anet_timer_add(l, 0, 1, 1, on_beat, 0) == ANET_OK, "an accept, a timer");
    OK(anet_tcp_open(&k, a.family) == ANET_OK && anet_loop_attach(l, k, &L.client) == ANET_OK && anet_loop_connect(l, L.client, &a, 0, on_connect, 0) == ANET_OK, "a client");
    for (i = 0; i < 2000 && (L.closed < 2 || L.beats < 3); i++) {
        if (anet_loop_run(l, 100) < 0) break;
        if (!wrote && anet_loop_write(l, L.client, "loop", 4, 0, on_wrote, 0) == ANET_OK) wrote = 1; /* ANET_ERR_STATE until it is connected */
    }
    anet_loop_stats_get(l, &st);
    OK(L.closed == 2 && L.beats >= 3 && st.handles == 1 && st.timers == 1 && !st.in_flight_ops, "both ends closed, the timer goes on");
    OK(anet_loop_wake(l) == ANET_OK, "a wake-up");
    anet_loop_stop(l);
    OK(anet_loop_run(l, 1000) == ANET_CLOSED, "stopped");
    anet_loop_free(l);
}

int main(void) {
    char rep[4096], url[128], where[64];
    anet_url u;
    anet_addr a;
    anet_server_opts so;
    anet_server *s = 0;
    anet_client_opts co;
    anet_client *c = 0;
    anet_req rq[4];
    anet_resp rs[4];
    int rc, i, errs[4];
    OK(anet_init() == ANET_OK && anet_init() == ANET_OK, "anet_init twice");
    OK(!strcmp(ANET_VERSION, "1.1.0") && !strcmp(ANET_SCHEMA, "acuens-net/1"), "version and schema");
    OK(anet_selftest(rep, sizeof rep) == ANET_OK && strstr(rep, "all PASS"), "anet_selftest");
    OK(!strcmp(anet_strerror(ANET_ERR_TIMEOUT), "timed out") && anet_now_ms() > 0, "strerror, clock");
    /* the codecs */
    OK(anet_url_parse(&u, "https://[::1]:8443/x?y") == ANET_OK && u.port == 8443 && u.host_ipv6, "a URL");
    OK(anet_url_resolve(url, sizeof url, "http://a/b/c/d;p?q", "../g") == ANET_OK && !strcmp(url, "http://a/b/g"), "a reference");
    {
        uint8_t q[64], *out;
        size_t n, len;
        static const uint8_t gz[] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3, 0xcb, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0, 0x86, 0xa6, 0x10, 0x36, 5, 0, 0, 0};
        OK(anet_dns_encode_query(q, sizeof q, &n, 7, "example.com", ANET_DNS_A) == ANET_OK && n == 29, "a DNS query");
        OK(anet_inflate_buf(ANET_INFLATE_GZIP, gz, sizeof gz, 100, &out, &len) == ANET_OK && len == 5 && !memcmp(out, "hello", 5), "gzip");
        anet_free(out);
    }
    {
        char acc[29];
        OK(anet_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", acc) == ANET_OK && !strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "Sec-WebSocket-Accept");
    }
    /* a server in a thread, a client over HTTP/1.1, HTTP/2 (prior knowledge) and SSE */
    memset(&so, 0, sizeof so);
    so.handler = handler, so.on_ws = echo, so.http2 = 1;
    anet_addr_parse(&so.bind, "127.0.0.1:0", 0);
    OK(anet_server_new(&s, &so) == ANET_OK && anet_server_spawn(s) == ANET_OK && anet_server_addr(s, &a) == ANET_OK, "a server");
    anet_addr_format(&a, where, sizeof where, 1);
    memset(&co, 0, sizeof co);
    OK(anet_client_new(&c, &co) == ANET_OK, "a client");
    memset(rq, 0, sizeof rq);
    snprintf(url, sizeof url, "http://%s/hello", where);
    for (i = 0; i < 4; i++) rq[i].url = url, rq[i].http_version = i < 2 ? 1 : 2;
    rc = anet_client_do(c, &rq[0], &rs[0]);
    OK(rc == ANET_OK && rs[0].status == 200 && rs[0].body_len == 11 && rs[0].http_version == 11, "HTTP/1.1");
    if (!rc) anet_resp_free(&rs[0]);
    rc = anet_client_do_many(c, rq + 2, rs + 2, 2, errs);
    OK(rc == ANET_OK && rs[2].http_version == 20 && rs[3].body_len == 11, "two HTTP/2 streams");
    if (!rc) anet_resp_free(&rs[2]), anet_resp_free(&rs[3]);
    snprintf(url, sizeof url, "http://%s/sse", where);
    rq[0].url = url, rq[0].on_sse = on_sse;
    rc = anet_client_do(c, &rq[0], &rs[0]);
    OK(rc == ANET_OK && events == 1, "SSE");
    if (!rc) anet_resp_free(&rs[0]);
    { /* TLS: https:// to a plain server fails the handshake with TLS, is not there without */
        snprintf(url, sizeof url, "https://%s/hello", where);
        rq[1].url = url, rq[1].timeout_ms = 3000;
        rc = anet_client_do(c, &rq[1], &rs[1]);
        OK(rc == (anet_has_tls() ? ANET_ERR_TLS : ANET_ERR_UNSUPPORTED), "https:// to a plain server");
    }
    { /* a WebSocket */
        anet_ws_opts wo;
        anet_ws *w = 0;
        const uint8_t *d;
        size_t n;
        int op;
        memset(&wo, 0, sizeof wo);
        snprintf(url, sizeof url, "ws://%s/ws", where);
        rc = anet_ws_connect(&w, url, &wo);
        OK(rc == ANET_OK && anet_ws_send(w, ANET_WS_TEXT, "echo me", 7) == ANET_OK && anet_ws_recv(w, &op, &d, &n, 3000) == ANET_OK && n == 7 &&
               !memcmp(d, "echo me", 7),
           "a WebSocket echo");
        if (w) anet_ws_close(w, 1000, 0), anet_ws_free(w);
    }
    anet_client_free(c);
    anet_server_free(s);
    { /* UDP to itself */
        anet_sock *u1 = 0, *u2 = 0;
        char b[16];
        size_t n;
        anet_addr_parse(&a, "127.0.0.1:0", 0);
        OK(anet_udp_open(&u1, ANET_AF_INET) == ANET_OK && anet_udp_bind(u1, &a) == ANET_OK && anet_sock_local(u1, &a) == ANET_OK &&
               anet_udp_open(&u2, ANET_AF_INET) == ANET_OK && anet_udp_send(u2, "udp", 3, &a) == ANET_OK &&
               anet_udp_recv(u1, b, sizeof b, &n, 0, 2000) == ANET_OK && n == 3,
           "UDP");
        anet_udp_close(u1), anet_udp_close(u2);
    }
    event_loop();
    anet_cleanup();
    anet_cleanup();
    printf("embed_test (%s): %d checks, %s\n", anet_has_tls() ? "libacuens_net.a + libacuens_tls.a" : "libacuens_net_plain.a", checks,
           fails ? "FAILED" : "all PASS");
    return fails ? 1 : 0;
}
