/*
 * anet_server.c - an event-driven server on anet_loop: TCP or local IPC, plain or TLS 1.3, HTTP/1.1
 * (pipelined requests, chunked bodies, Expect: 100-continue) and HTTP/2 (by ALPN, or h2c with prior
 * knowledge), handlers that answer whole, stream (chunked or DATA frames), push SSE events, serve
 * files under a root (no "..", no encoded separator, no link out of the root; one Range) or switch to
 * a WebSocket. Nothing blocks: every connection has at most one read and one write in flight, what
 * is answered meanwhile waits behind the write, files are read as the output drains. Malformed or
 * smuggling-shaped requests get 400 and the connection closes.
 */
#include "anet_internal.h"

enum { M_H1, M_H2, M_WS };

typedef struct sreq { /* an HTTP/2 request on its way in, or whole and waiting (h2_ready) */
    uint32_t id;
    int whole;
    anet_header *h;
    size_t n;
    anet_buf body;
    struct sreq *next;
} sreq;

typedef struct fsrc { /* a file feeding a response */
    uint32_t id;
    anet_file *f;
    uint64_t off, left;
    struct fsrc *next;
} fsrc;

typedef struct sconn {
    anet_server *srv;
    anet_loop_handle h;
    anet_tls *tls;
    int hs_done, mode, continued;
    int held;      /* requests in c->in wait for the answers before them to go out */
    int eof;       /* the peer sends nothing more: what is there is answered, then it closes */
    int closing;   /* no more answers: what is pending goes out, then it closes */
    int fault;     /* closing before the peer expects it: it may be sending still */
    int bye;       /* TLS: close_notify or an alert was the last record */
    int leaving;   /* FIN is out: the peer has LAST_MS to read the answer and close */
    int dead;      /* closed by the next pump() */
    int gone;      /* anet_loop_close was called: only its callbacks are to come */
    int reading, writing, stirred;
    anet_buf in, out;
    anet_buf ct;   /* TLS: records for the peer */
    anet_buf wb;   /* the write in flight, from woff on: nothing else touches it */
    size_t woff;
    anet_h2 *h2;
    anet_ws *ws;
    anet_addr peer;
    uint64_t last; /* when bytes moved */
    anet_timer_id timer;
    sreq *reqs;
    fsrc *files;
    struct sconn *next, *prev;
    uint8_t rb[16384]; /* the read in flight */
} sconn;

struct anet_server_resp {
    sconn *c;
    uint32_t stream;
    int state; /* 0 nothing sent, 1 streaming, 2 done, 3 a head without its whole body */
    int head, chunked, version, close, ws_ok;
};

#define ACCEPTS 16        /* in flight at once */
#define OUT_HIGH 65536    /* output enough: files and further requests wait */
#define WRITE_MAX 131072  /* one write: its end is how a slow reader shows it is alive */
#define H2_TRANSIT 524288 /* HTTP/2: frames, records and the write under way take less; more is a backlog */
#define LAST_MS 1000

struct anet_server {
    anet_server_opts o;
    anet_loop *loop;
    anet_loop_handle lh;
    anet_sock *l;
    anet_tls_ctx *tls;
    sconn *conns;
    size_t nconns, naccepts;
    anet_loop_op accepts[ACCEPTS];
    anet_timer_id retry; /* accepting failed: again in a moment */
    uint64_t served;     /* read by any thread */
    int over, stirred;
    anet_thread *th;
};

/* ------------------------------------------------------------------ setup */

int anet_server_new(anet_server **out, const anet_server_opts *o) {
    anet_server *s;
    int rc;
    if (!out || !o || !o->handler) return ANET_ERR_ARG;
    *out = 0;
    if (!(s = (anet_server *)anet_zalloc(sizeof *s))) return ANET_ERR_NOMEM;
    s->o = *o;
    if (!s->o.max_conns) s->o.max_conns = 256;
    if (!s->o.max_header_bytes) s->o.max_header_bytes = 65536;
    if (!s->o.max_headers) s->o.max_headers = 128;
    if (!s->o.max_body) s->o.max_body = 16u << 20;
    s->o.max_body = ANET_MIN(s->o.max_body, (size_t)-1 / 4); /* sums with them stay sums */
    s->o.max_header_bytes = ANET_MIN(s->o.max_header_bytes, (size_t)-1 / 4);
    if (!s->o.idle_timeout_ms) s->o.idle_timeout_ms = 30000;
    if ((o->cert_pem != 0) != (o->key_pem != 0)) rc = ANET_ERR_ARG;
#ifdef ANET_NO_TLS
    else if (o->cert_pem) rc = ANET_ERR_UNSUPPORTED;
#else
    else if (o->cert_pem) rc = anet_tls_ctx_server(&s->tls, o->cert_pem, o->cert_len, o->key_pem, o->key_len, o->http2);
#endif
    else rc = ANET_OK;
    if (!rc) {
        if (o->ipc_name) rc = anet_ipc_listen(&s->l, o->ipc_name);
        else {
            anet_addr a = o->bind;
            if (!a.family) anet_addr_parse(&a, "127.0.0.1", 0);
            rc = anet_tcp_listen(&s->l, &a, 128);
        }
    }
    if (!rc) {
        anet_loop_opts lo;
        uint32_t n = (uint32_t)ANET_MIN(s->o.max_conns, (size_t)1 << 26);
        memset(&lo, 0, sizeof lo);
        lo.max_handles = n + 1, lo.max_ops = 2 * n + ACCEPTS, lo.max_timers = n + 1;
        rc = anet_loop_new(&s->loop, &lo);
    }
    if (!rc) rc = anet_loop_attach(s->loop, s->l, &s->lh);
    if (rc) {
        anet_loop_free(s->loop);
        anet_sock_close(s->l);
#ifndef ANET_NO_TLS
        anet_tls_ctx_free(s->tls);
#endif
        anet_free(s);
        return rc;
    }
    *out = s;
    return ANET_OK;
}

int anet_server_addr(const anet_server *s, anet_addr *a) {
    if (!s || !a) return ANET_ERR_ARG;
    return anet_sock_local(s->l, a);
}

uint64_t anet_server_served(const anet_server *s) { return s ? __atomic_load_n(&s->served, __ATOMIC_RELAXED) : 0; }
const char *anet_server_backend(const anet_server *s) { return anet_loop_backend(s->loop); }
void anet_server_stop(anet_server *s) {
    if (s) anet_loop_stop(s->loop);
}

/* the answers of max_requests were given */
static int spent(const anet_server *s) { return s->o.max_requests && s->served >= s->o.max_requests; }

static void conn_free(sconn *c) {
    while (c->reqs) {
        sreq *r = c->reqs;
        c->reqs = r->next;
        anet_free(r->h), anet_buf_free(&r->body), anet_free(r);
    }
    while (c->files) {
        fsrc *f = c->files;
        c->files = f->next;
        anet_file_close(f->f), anet_free(f);
    }
    anet_h2_free(c->h2);
    anet_ws_free(c->ws);
#ifndef ANET_NO_TLS
    anet_tls_free(c->tls);
#endif
    anet_buf_free(&c->in), anet_buf_free(&c->out), anet_buf_free(&c->ct), anet_buf_free(&c->wb);
    anet_free(c);
}

static void thread_main(void *p) {
    anet_server *s = (anet_server *)p;
    int rc;
    while ((rc = anet_server_run(s, 1000)) != ANET_CLOSED)
        if (rc < 0) anet_sleep_ms(10);
}

int anet_server_spawn(anet_server *s) {
    if (!s || s->th) return ANET_ERR_ARG;
    return anet_thread_start(&s->th, thread_main, s);
}

static void drop(sconn *c);

void anet_server_free(anet_server *s) {
    sconn *c;
    if (!s) return;
    anet_server_stop(s);
    anet_thread_join(s->th);
    for (c = s->conns; c; c = c->next) drop(c);
    anet_loop_free(s->loop); /* the listener, too */
#ifndef ANET_NO_TLS
    anet_tls_ctx_free(s->tls);
#endif
    anet_free(s);
}

/* ------------------------------------------------------------------ output */

static int out_put(sconn *c, const void *d, size_t n) { return anet_buf_put(&c->out, d, n); }
static int out_str(sconn *c, const char *s) { return anet_buf_str(&c->out, s); }

/* anet_ws_send, from on_ws or from anywhere else in the thread of the loop: anet_server_run sends it */
static int ws_sink(void *ctx, const void *d, size_t n) {
    sconn *c = (sconn *)ctx;
    c->stirred = c->srv->stirred = 1;
    return out_put(c, d, n);
}

static void h1_process(sconn *c);

static void top_up(sconn *c) { /* file data as the output drains */
    fsrc *f, **pp;
    for (pp = &c->files; (f = *pp) != 0;) {
        while (f->left && !c->dead && (c->mode == M_H2 ? anet_h2_queued(c->h2, f->id) : c->out.n) < OUT_HIGH) {
            uint8_t b[16384];
            size_t got = 0;
            if (anet_file_read(f->f, f->off, b, (size_t)ANET_MIN(f->left, (uint64_t)sizeof b), &got) != ANET_OK || !got) {
                c->dead = 1; /* the file changed under us: the response cannot be completed */
                break;
            }
            f->off += got, f->left -= got;
            if (c->mode == M_H2 ? anet_h2_data(c->h2, f->id, b, got, !f->left) : out_put(c, b, got)) c->dead = 1; /* never a body with a hole */
        }
        if (c->dead) return;
        if (f->left) {
            pp = &f->next;
        } else {
            *pp = f->next;
            anet_file_close(f->f), anet_free(f);
        }
    }
}

#ifndef ANET_NO_TLS
/* the records made up to now, out of the TLS connection */
static void drain(sconn *c) {
    const uint8_t *p;
    size_t n;
    if (anet_tls_out_buf(c->tls, &p, &n) < 0 || (n && anet_buf_put(&c->ct, p, n))) c->dead = 1;
    else if (n) anet_tls_out_commit(c->tls, n);
}

/* the TLS connection is broken: its alert goes out, and nothing else */
static void tls_fail(sconn *c) {
    drain(c);
    c->out.n = c->in.n = 0;
    c->closing = c->fault = c->bye = 1;
}
#endif

/* the frames that may go out now. No memory for more of them: what is there goes first, then it is tried
   again; with nothing there nothing would bring it back here, so the connection ends */
static size_t frames(sconn *c, const uint8_t **p) {
    size_t n = 0;
    if (anet_h2_out_most(c->h2, p, &n, WRITE_MAX) != ANET_OK && !n) c->dead = 1;
    return n;
}

/* what waits for the peer is more than one answer may be. Not counted: files, of which every stream holds a
   piece at most (top_up) */
static int backlog(const sconn *c) {
    const fsrc *f;
    size_t n = c->out.n + (c->wb.n - c->woff) + c->ct.n, most = c->srv->o.max_body + OUT_HIGH;
    if (c->mode == M_H2) {
        n += anet_h2_queued(c->h2, 0), most += H2_TRANSIT;
        for (f = c->files; f; f = f->next) n -= anet_h2_queued(c->h2, f->id);
    }
    return n > most;
}

static void h2_ready(sconn *c);

/* the next bytes for the peer into c->wb, which nobody uses now; none are left when it stays empty */
static void fill(sconn *c) {
    anet_buf *next = &c->out, t;
    const uint8_t *p;
    size_t n;
    if (c->mode == M_H2) h2_ready(c);
    for (;;) { /* files, and the requests that waited for them or for the output to drain */
        top_up(c);
        if (c->dead || !c->held || c->files || c->out.n >= OUT_HIGH) break;
        h1_process(c);
    }
#ifndef ANET_NO_TLS
    if (c->tls) {
        next = &c->ct;
        while (!c->dead && !c->bye && c->hs_done && c->ct.n < WRITE_MAX) {
            size_t taken = 0;
            if (c->mode == M_H2) n = frames(c, &p);
            else p = c->out.p, n = c->out.n;
            if (!n) break;
            if (anet_tls_write(c->tls, p, n, &taken) < 0 || !taken) c->dead = 1;
            if (c->mode == M_H2) anet_h2_out_commit(c->h2, taken);
            else anet_buf_drop(&c->out, taken);
            drain(c);
            if (c->mode == M_H2) top_up(c);
        }
        drain(c); /* key updates */
    } else
#endif
        if (c->mode == M_H2 && (n = frames(c, &p)) != 0) {
            n = ANET_MIN(n, WRITE_MAX);
            if (anet_buf_put(&c->out, p, n)) c->dead = 1;
            else anet_h2_out_commit(c->h2, n);
        }
    t = c->wb, c->wb = *next, *next = t;
}

/* ------------------------------------------------------------------ the response writer */

static int head_fields_ok(const anet_header *h, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (!h[i].name || !h[i].value || !anet_http_header_ok(h[i].name, h[i].value)) return 0;
        if (anet_ieq(h[i].name, "content-length") || anet_ieq(h[i].name, "transfer-encoding") || anet_ieq(h[i].name, "connection") ||
            anet_ieq(h[i].name, "keep-alive") || anet_ieq(h[i].name, "upgrade"))
            return 0;
    }
    return 1;
}

static int no_body(int status) { return status < 200 || status == 204 || status == 304; }

/* the head; len -1: streamed */
static int write_head(anet_server_resp *w, int status, const anet_header *h, size_t n, int64_t len) {
    sconn *c = w->c;
    size_t i, mark = c->out.n;
    int rc;
    if (w->state) return ANET_ERR_STATE;
    if (status < 100 || status > 599 || (!h && n) || !head_fields_ok(h, n)) return ANET_ERR_ARG;
    if (c->mode == M_H2) {
        anet_header *f;
        char *names, clen[24];
        size_t k = 0, end;
        char st[4];
        if (!(f = (anet_header *)anet_alloc((n + 2) * sizeof *f)) || !(names = (char *)anet_alloc(n * 64 + 1))) {
            anet_free(f);
            return ANET_ERR_NOMEM;
        }
        st[0] = (char)('0' + status / 100), st[1] = (char)('0' + status / 10 % 10), st[2] = (char)('0' + status % 10), st[3] = 0;
        f[k].name = ":status", f[k++].value = st;
        for (i = 0; i < n; i++) {
            size_t l = strlen(h[i].name), j;
            if (l >= 64) {
                anet_free(f), anet_free(names);
                return ANET_ERR_ARG;
            }
            for (j = 0; j <= l; j++) names[i * 64 + j] = (char)(h[i].name[j] >= 'A' && h[i].name[j] <= 'Z' ? h[i].name[j] + 32 : h[i].name[j]);
            f[k].name = names + i * 64, f[k++].value = h[i].value;
        }
        if (len >= 0 && !no_body(status)) {
            anet_u64_text(clen, (uint64_t)len);
            f[k].name = "content-length", f[k++].value = clen;
        }
        end = len == 0 || no_body(status) || (w->head && len >= 0);
        rc = anet_h2_response(c->h2, w->stream, f, k, (int)end);
        anet_free(f), anet_free(names);
        if (rc) return rc;
        w->state = end || len >= 0 ? 2 : 1; /* a known length: the body follows (respond, a file), never an end of its own */
        return ANET_OK;
    }
    rc = anet_h1_status_line(&c->out, w->version, status);
    for (i = 0; !rc && i < n; i++) {
        rc = out_str(c, h[i].name);
        if (!rc) rc = out_str(c, ": ");
        if (!rc) rc = out_str(c, h[i].value);
        if (!rc) rc = out_str(c, "\r\n");
    }
    if (!rc && !no_body(status)) {
        if (len >= 0) {
            rc = out_str(c, "Content-Length: ");
            if (!rc) rc = anet_buf_u64(&c->out, (uint64_t)len);
            if (!rc) rc = out_str(c, "\r\n");
        } else if (w->version == 11) {
            w->chunked = 1;
            rc = out_str(c, "Transfer-Encoding: chunked\r\n");
        } else {
            w->close = 1; /* HTTP/1.0: the end of the body is the end of the connection */
        }
    }
    if (!rc && w->close) rc = out_str(c, "Connection: close\r\n");
    if (!rc) rc = out_str(c, "\r\n");
    if (rc) {
        c->out.n = mark; /* never half a head */
        return rc;
    }
    w->state = len >= 0 || no_body(status) ? 2 : 1;
    if (no_body(status)) w->head = 1;
    return ANET_OK;
}

/* a write after the head failed: the response can no longer be whole (dispatch resets or closes) */
static int broke(anet_server_resp *w, int rc) {
    if (rc) w->state = 3;
    return rc;
}

int anet_server_respond(anet_server_resp *w, int status, const anet_header *h, size_t n, const void *body, size_t len) {
    int rc;
    if (!w || (!body && len)) return ANET_ERR_ARG;
    if ((rc = write_head(w, status, h, n, (int64_t)len)) != 0) return rc;
    if (!len || w->head || no_body(status)) return ANET_OK;
    return broke(w, w->c->mode == M_H2 ? anet_h2_data(w->c->h2, w->stream, body, len, 1) : out_put(w->c, body, len));
}

int anet_server_start(anet_server_resp *w, int status, const anet_header *h, size_t n) {
    if (!w) return ANET_ERR_ARG;
    return write_head(w, status, h, n, -1);
}

int anet_server_write(anet_server_resp *w, const void *data, size_t n) {
    if (!w || (!data && n)) return ANET_ERR_ARG;
    if (w->state != 1) return ANET_ERR_STATE;
    if (!n || w->head) return ANET_OK;
    return broke(w, w->c->mode == M_H2 ? anet_h2_data(w->c->h2, w->stream, data, n, 0) : w->chunked ? anet_chunk_put(&w->c->out, data, n) : out_put(w->c, data, n));
}

int anet_server_end(anet_server_resp *w) {
    int rc = ANET_OK;
    if (!w) return ANET_ERR_ARG;
    if (w->state != 1) return w->state == 2 ? ANET_OK : ANET_ERR_STATE;
    if (w->c->mode == M_H2) rc = anet_h2_data(w->c->h2, w->stream, 0, 0, 1);
    else if (w->chunked && !w->head) rc = anet_chunk_put(&w->c->out, 0, 0);
    w->state = 2;
    return broke(w, rc);
}

int anet_server_sse(anet_server_resp *w, const char *event, const char *data, const char *id) {
    anet_buf b;
    const char *p;
    int rc = ANET_OK;
    if (!w || !data || (event && (strchr(event, '\r') || strchr(event, '\n'))) || (id && (strchr(id, '\r') || strchr(id, '\n'))))
        return ANET_ERR_ARG;
    memset(&b, 0, sizeof b);
    if (event) {
        rc = anet_buf_str(&b, "event: ");
        if (!rc) rc = anet_buf_str(&b, event);
        if (!rc) rc = anet_buf_str(&b, "\n");
    }
    if (!rc && id) {
        rc = anet_buf_str(&b, "id: ");
        if (!rc) rc = anet_buf_str(&b, id);
        if (!rc) rc = anet_buf_str(&b, "\n");
    }
    for (p = data; !rc;) { /* one data line per line of data */
        const char *e = p + strcspn(p, "\r\n");
        rc = anet_buf_str(&b, "data: ");
        if (!rc) rc = anet_buf_put(&b, p, (size_t)(e - p));
        if (!rc) rc = anet_buf_str(&b, "\n");
        if (!*e) break;
        p = e + (e[0] == '\r' && e[1] == '\n' ? 2 : 1);
    }
    if (!rc) rc = anet_buf_str(&b, "\n");
    if (!rc) rc = anet_server_write(w, b.p, b.n);
    anet_buf_free(&b);
    return rc;
}

/* extension and type pairs */
static const char MIME[] = ".html\0text/html; charset=utf-8\0.txt\0text/plain; charset=utf-8\0.css\0text/css\0.js\0text/javascript\0"
                           ".json\0application/json\0.svg\0image/svg+xml\0.png\0image/png\0.jpg\0image/jpeg\0.gif\0image/gif\0"
                           ".wasm\0application/wasm\0";

static const char *mime(const char *path) {
    const char *dot = strrchr(path, '.'), *p;
    if (dot && !strchr(dot, '/'))
        for (p = MIME; *p; p += strlen(p) + 1) {
            const char *t = p + strlen(p) + 1;
            if (anet_ieq(dot, p)) return t;
            p = t;
        }
    return "application/octet-stream";
}

/* "bytes=a-b", "bytes=a-", "bytes=-n": 1 with the range, 0 none or ignored, -1 unsatisfiable */
static int range(const char *v, uint64_t size, uint64_t *a, uint64_t *b) {
    const char *dash, *e;
    uint64_t x = 0, y = 0;
    int hx, hy;
    if (!v || strncmp(v, "bytes=", 6) || strchr(v, ',')) return 0;
    v += 6;
    if (!(dash = strchr(v, '-'))) return 0;
    e = dash + strlen(dash);
    hx = dash > v, hy = e > dash + 1;
    if ((hx && !anet_digits(v, (size_t)(dash - v), (uint64_t)1 << 62, &x)) || (hy && !anet_digits(dash + 1, (size_t)(e - dash - 1), (uint64_t)1 << 62, &y)) ||
        (!hx && !hy))
        return 0;
    if (!hx) { /* the last y bytes */
        if (!y || !size) return -1;
        *a = y >= size ? 0 : size - y, *b = size - 1;
        return 1;
    }
    if (x >= size || (hy && y < x)) return -1;
    *a = x, *b = hy && y < size ? y : size - 1;
    return 1;
}

static int status_only(anet_server_resp *w, int status) {
    static const anet_header ct[1] = {{"Content-Type", "text/plain; charset=utf-8"}};
    const char *r = anet_http_reason(status);
    return anet_server_respond(w, status, ct, 1, r, strlen(r));
}

int anet_server_file(anet_server_resp *w, const char *root, const anet_server_req *req) {
    char *rel, *p;
    size_t pl, len, i, o = 0;
    anet_file *f = 0;
    uint64_t size = 0, a = 0, b = 0;
    int kind = 0, rc, rr;
    anet_header h[4];
    char cr[80];
    if (!w || !root || !req) return ANET_ERR_ARG;
    if (strcmp(req->method, "GET") && strcmp(req->method, "HEAD")) {
        static const anet_header allow[2] = {{"Allow", "GET, HEAD"}, {"Content-Type", "text/plain; charset=utf-8"}};
        return anet_server_respond(w, 405, allow, 2, "Method Not Allowed", 18);
    }
    pl = strlen(req->path);
    for (i = 0; i + 2 < pl; i++) /* encoded separators are refused, not decoded */
        if (req->path[i] == '%' && (anet_ieqn(req->path + i, "%2f", 3) || anet_ieqn(req->path + i, "%5c", 3))) return status_only(w, 403);
    if (!(rel = (char *)anet_alloc(pl + 16))) return ANET_ERR_NOMEM;
    if (anet_url_decode(rel, pl + 16, &len, req->path, pl, 0) != ANET_OK || strchr(rel, '\\')) {
        anet_free(rel);
        return status_only(w, 400);
    }
    for (p = rel; *p;) { /* segments: empty and "." dropped, ".." refused */
        char *e = strchr(p, '/'), *seg = p;
        size_t sl = e ? (size_t)(e - p) : strlen(p);
        p = e ? e + 1 : p + sl;
        if (!sl || (sl == 1 && seg[0] == '.')) continue;
        if (sl == 2 && seg[0] == '.' && seg[1] == '.') {
            anet_free(rel);
            return status_only(w, 403);
        }
        if (o) rel[o++] = '/';
        memmove(rel + o, seg, sl), o += sl;
    }
    rel[o] = 0;
    rc = anet_file_open(&f, root, rel, &size, &kind);
    if (!rc && kind == ANET_FILE_DIR) {
        anet_file_close(f), f = 0;
        memcpy(rel + o, o ? "/index.html" : "index.html", o ? 12 : 11);
        rc = anet_file_open(&f, root, rel, &size, &kind);
        if (!rc && kind != ANET_FILE_REG) anet_file_close(f), f = 0, rc = ANET_ERR_IO;
    }
    h[0].name = "Content-Type", h[0].value = mime(rel);
    anet_free(rel);
    if (rc) return status_only(w, rc == ANET_ERR_ARG ? 403 : rc == ANET_ERR_NOMEM ? 500 : 404);
    h[1].name = "Accept-Ranges", h[1].value = "bytes";
    rr = range(anet_header_get(req->headers, req->n_headers, "range"), size, &a, &b);
    if (rr < 0) {
        char *q = cr;
        memcpy(q, "bytes */", 8), q += 8;
        anet_u64_text(q, size);
        h[2].name = "Content-Range", h[2].value = cr;
        anet_file_close(f);
        return anet_server_respond(w, 416, h + 1, 2, 0, 0);
    }
    if (rr > 0) {
        char *q = cr;
        memcpy(q, "bytes ", 6), q += 6;
        q += anet_u64_text(q, a), *q++ = '-';
        q += anet_u64_text(q, b), *q++ = '/';
        anet_u64_text(q, size);
        h[2].name = "Content-Range", h[2].value = cr;
    } else {
        a = 0, b = size ? size - 1 : 0;
    }
    if ((rc = write_head(w, rr > 0 ? 206 : 200, h, rr > 0 ? 3 : 2, (int64_t)(size ? b - a + 1 : 0))) != 0 || w->head || !size) {
        anet_file_close(f);
        return rc;
    }
    {
        fsrc *s = (fsrc *)anet_zalloc(sizeof *s);
        if (!s) {
            anet_file_close(f);
            w->c->dead = 1;
            return ANET_ERR_NOMEM;
        }
        s->id = w->stream, s->f = f, s->off = a, s->left = b - a + 1;
        s->next = w->c->files, w->c->files = s;
    }
    return ANET_OK;
}

int anet_server_ws_accept(anet_server_resp *w, const anet_server_req *req) {
    const char *up, *cn, *key, *ver;
    char acc[29];
    uint8_t raw[32];
    size_t kl;
    int rc;
    if (!w || !req) return ANET_ERR_ARG;
    if (w->c->mode != M_H1 || w->state || !w->c->srv->o.on_ws) return ANET_ERR_UNSUPPORTED;
    up = anet_header_get(req->headers, req->n_headers, "upgrade");
    cn = anet_header_get(req->headers, req->n_headers, "connection");
    key = anet_header_get(req->headers, req->n_headers, "sec-websocket-key");
    ver = anet_header_get(req->headers, req->n_headers, "sec-websocket-version");
    if (strcmp(req->method, "GET") || req->http_version != 11 || !up || !anet_ieq(up, "websocket") || !cn || !anet_list_has(cn, "upgrade") || !key ||
        anet_b64_decode(raw, sizeof raw, &kl, key, strlen(key)) || kl != 16) {
        status_only(w, 400);
        return ANET_ERR_WS;
    }
    if (!ver || strcmp(ver, "13")) {
        static const anet_header v[1] = {{"Sec-WebSocket-Version", "13"}};
        anet_server_respond(w, 426, v, 1, 0, 0);
        return ANET_ERR_WS;
    }
    anet_ws_accept_key(key, acc);
    /* room for the whole 101 first, then the session: the head below cannot fail half written. Messages: 16 MiB
       at most, on purpose not max_body, which is for the bodies of HTTP requests */
    if ((rc = anet_buf_room(&w->c->out, 160)) != 0 || (rc = anet_ws_new_server(&w->c->ws, ws_sink, w->c, 0)) != 0) return rc;
    out_str(w->c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ");
    out_str(w->c, acc), out_str(w->c, "\r\n\r\n");
    w->state = 2, w->ws_ok = 1;
    return ANET_OK;
}

/* ------------------------------------------------------------------ requests */

static void dispatch(sconn *c, anet_server_req *rq, uint32_t stream, int version, int *close) {
    anet_server_resp w;
    anet_server *s = c->srv;
    size_t mark = c->out.n; /* where this response starts (HTTP/1.1) */
    memset(&w, 0, sizeof w);
    w.c = c, w.stream = stream, w.version = version, w.head = !strcmp(rq->method, "HEAD");
    w.close = *close;
    rq->peer = c->peer, rq->tls = c->tls != 0, rq->stream = stream, rq->http_version = version;
    if (s->o.handler(s->o.ctx, rq, &w) != 0 && w.state == 1) w.state = 3; /* it gave up in the middle */
    if (!w.state) status_only(&w, 500);
    if (w.state == 1) anet_server_end(&w);
    if (w.state != 2) { /* a head without its whole body, or not even a 500: never a cut response that looks whole */
        if (c->mode == M_H2) {
            if (anet_h2_reset(c->h2, stream, 2)) c->dead = 1;
        } else {
            c->out.n = mark, c->closing = 1; /* the responses before it still go out, then the connection closes */
        }
    }
    if (w.ws_ok) c->mode = M_WS;
    *close = w.close;
    __atomic_fetch_add(&s->served, 1, __ATOMIC_RELAXED);
}

static void split_target(anet_server_req *rq, char *buf, size_t cap) {
    const char *q = strchr(rq->target, '?');
    size_t pl = q ? (size_t)(q - rq->target) : strlen(rq->target);
    if (pl >= cap) pl = cap - 1;
    memcpy(buf, rq->target, pl);
    buf[pl] = 0;
    rq->path = buf;
    rq->query = q ? q + 1 : "";
}

static void h1_error(sconn *c, int status) {
    anet_server_resp w;
    memset(&w, 0, sizeof w);
    w.c = c, w.version = 11, w.close = 1;
    status_only(&w, status);
    c->closing = c->fault = 1;
    c->in.n = 0;
}

/* the frames in c->in, to on_ws */
static void ws_input(sconn *c) {
    size_t used = 0;
    int rc = anet_ws_server_input(c->ws, c->in.p, c->in.n, &used, c->srv->o.on_ws, c->srv->o.ctx);
    if (rc == ANET_CLOSED) c->closing = c->fault = 1;
    else if (rc < 0) c->dead = 1; /* no memory: a message or an answer is lost, the session cannot go on */
    anet_buf_drop(&c->in, used);
}

static void h1_process(sconn *c) {
    anet_server *s = c->srv;
    anet_header *hs;
    c->held = 0;
    if (!(hs = (anet_header *)anet_alloc(s->o.max_headers * sizeof *hs))) {
        c->dead = 1;
        return;
    }
    while (!c->dead && !c->closing && !spent(s) && c->mode == M_H1 && c->in.n) {
        anet_h1_head hd;
        size_t hl, body_at, total;
        int r = anet_h1_head_end(c->in.p, c->in.n, &hl), kind, close, rc;
        uint64_t blen;
        anet_buf body;
        anet_server_req rq;
        char path[8192];
        if (c->files || c->out.n >= OUT_HIGH) { /* a file or much else still going out: the next request waits (fill) */
            c->held = 1;
            break;
        }
        if (r < 0) {
            h1_error(c, 400);
            break;
        }
        if (!r) {
            if (c->in.n > s->o.max_header_bytes) h1_error(c, 431);
            break;
        }
        if (hl > s->o.max_header_bytes) {
            h1_error(c, 431);
            break;
        }
        {
            /* the head is parsed in a copy: a request whose body has not arrived is parsed again later */
            char *text = anet_strndup((const char *)c->in.p, hl);
            if (!text) {
                c->dead = 1;
                break;
            }
            rc = anet_h1_parse(&hd, text, hl, 1, hs, s->o.max_headers);
            if (rc) {
                anet_free(text);
                h1_error(c, rc == ANET_ERR_LIMIT ? 431 : 400);
                break;
            }
            if ((rc = anet_h1_framing(&hd, 0, &kind, &blen)) != 0) { /* Transfer-Encoding with Content-Length and the like */
                anet_free(text);
                h1_error(c, 400);
                break;
            }
            memset(&body, 0, sizeof body);
            body_at = hl, total = hl;
            if (kind == ANET_BODY_LENGTH) {
                if (blen > s->o.max_body) {
                    anet_free(text);
                    h1_error(c, 413);
                    break;
                }
                if (c->in.n - hl < blen) {
                    const char *ex = anet_header_list_get(hs, hd.n, "expect");
                    if (ex && anet_ieq(ex, "100-continue") && !c->continued) out_str(c, "HTTP/1.1 100 Continue\r\n\r\n"), c->continued = 1;
                    anet_free(text);
                    break; /* the rest of the body later */
                }
                total = hl + (size_t)blen;
            } else if (kind == ANET_BODY_CHUNKED) {
                anet_chunked ck;
                size_t pos = hl;
                int done = 0;
                memset(&ck, 0, sizeof ck);
                while (pos < c->in.n) {
                    const uint8_t *d;
                    size_t used, dl;
                    r = anet_chunked_step(&ck, c->in.p + pos, c->in.n - pos, &used, &d, &dl);
                    pos += used;
                    if (r < 0) break;
                    if (dl && (body.n + dl > s->o.max_body || anet_buf_put(&body, d, dl))) {
                        r = ANET_ERR_LIMIT;
                        break;
                    }
                    if (r == ANET_CLOSED) {
                        done = 1;
                        break;
                    }
                }
                if (r < 0) {
                    anet_free(text), anet_buf_free(&body);
                    h1_error(c, r == ANET_ERR_LIMIT ? 413 : 400);
                    break;
                }
                if (!done) {
                    const char *ex = anet_header_list_get(hs, hd.n, "expect");
                    if (ex && anet_ieq(ex, "100-continue") && !c->continued) out_str(c, "HTTP/1.1 100 Continue\r\n\r\n"), c->continued = 1;
                    anet_free(text), anet_buf_free(&body);
                    if (c->in.n > s->o.max_body + s->o.max_header_bytes + 65536) h1_error(c, 413);
                    break;
                }
                total = pos;
            }
            memset(&rq, 0, sizeof rq);
            rq.method = hd.method, rq.target = hd.target;
            rq.headers = hs, rq.n_headers = hd.n;
            rq.authority = anet_header_list_get(hs, hd.n, "host");
            if (!rq.authority) rq.authority = "";
            if (hd.version == 11 && !anet_header_list_get(hs, hd.n, "host")) { /* RFC 9112 3.2: Host is required */
                anet_free(text), anet_buf_free(&body);
                h1_error(c, 400);
                break;
            }
            split_target(&rq, path, sizeof path);
            if (kind == ANET_BODY_LENGTH) rq.body = c->in.p + body_at, rq.body_len = (size_t)blen;
            else if (kind == ANET_BODY_CHUNKED) rq.body = body.p, rq.body_len = body.n;
            close = !anet_h1_keep_alive(&hd);
            dispatch(c, &rq, 0, hd.version, &close);
            anet_free(text), anet_buf_free(&body);
            anet_buf_drop(&c->in, total);
            c->continued = 0;
            if (close) c->closing = 1;
            if (c->mode == M_WS && c->in.n) ws_input(c); /* frames right behind the upgrade */
            if (spent(s) && c->mode == M_H1) c->closing = c->fault = 1; /* the peer does not know: more may be on its way */
        }
    }
    anet_free(hs);
}

static sreq *sreq_find(sconn *c, uint32_t id, int unlink) {
    sreq **pp;
    for (pp = &c->reqs; *pp; pp = &(*pp)->next)
        if ((*pp)->id == id) {
            sreq *r = *pp;
            if (unlink) *pp = r->next;
            return r;
        }
    return 0;
}

static void sreq_free(sreq *r) {
    if (!r) return;
    anet_free(r->h), anet_buf_free(&r->body), anet_free(r);
}

static void fsrc_drop(sconn *c, uint32_t id) {
    fsrc **pp;
    for (pp = &c->files; *pp;)
        if ((*pp)->id == id) {
            fsrc *f = *pp;
            *pp = f->next;
            anet_file_close(f->f), anet_free(f);
        } else {
            pp = &(*pp)->next;
        }
}

static void h2_dispatch(sconn *c, sreq *r) {
    anet_server_req rq;
    char path[8192];
    int close = 0;
    const char *m = anet_header_list_get(r->h, r->n, ":method"), *t = anet_header_list_get(r->h, r->n, ":path");
    memset(&rq, 0, sizeof rq);
    rq.method = m, rq.target = t ? t : "/";
    rq.authority = anet_header_list_get(r->h, r->n, ":authority");
    if (!rq.authority) rq.authority = "";
    rq.headers = r->h, rq.n_headers = r->n;
    rq.body = r->body.p, rq.body_len = r->body.n;
    split_target(&rq, path, sizeof path);
    dispatch(c, &rq, r->id, 20, &close);
}

/* the whole requests, the oldest first. Behind a backlog they wait: a peer that never reads, or never opens a
   window, has its answers in memory up to there and not one more. The connection is read all the same, since
   the WINDOW_UPDATE or RST_STREAM that ends the backlog comes that way (RFC 9113 5.2.2) */
static void h2_ready(sconn *c) {
    while (!c->dead && !c->closing && !backlog(c)) {
        sreq *r, *old = 0;
        for (r = c->reqs; r; r = r->next)
            if (r->whole) old = r; /* the newest is first */
        if (!old) return;
        sreq_find(c, old->id, 1);
        if (!spent(c->srv)) h2_dispatch(c, old);
        else if (anet_h2_reset(c->h2, old->id, 7)) c->dead = 1; /* REFUSED_STREAM: never looked at, to be asked elsewhere */
        sreq_free(old);
        if (anet_h2_broken(c->h2)) c->closing = c->fault = 1; /* no memory for a header block */
        else if (spent(c->srv)) anet_h2_goaway(c->h2, 0);
    }
}

static int h2_event(void *ctx, const anet_h2_event *ev) {
    sconn *c = (sconn *)ctx;
    sreq *r;
    switch (ev->type) {
    case ANET_H2_HEADERS:
        if ((r = sreq_find(c, ev->stream, 0)) == 0) {
            size_t need = ev->n_headers * sizeof(anet_header), i;
            char *p;
            for (i = 0; i < ev->n_headers; i++) need += strlen(ev->headers[i].name) + strlen(ev->headers[i].value) + 2;
            if (!(r = (sreq *)anet_zalloc(sizeof *r)) || !(r->h = (anet_header *)anet_alloc(need))) {
                anet_free(r);
                if (anet_h2_reset(c->h2, ev->stream, 2)) c->dead = 1;
                return 0;
            }
            p = (char *)(r->h + ev->n_headers);
            for (i = 0; i < ev->n_headers; i++) {
                size_t nl = strlen(ev->headers[i].name) + 1, vl = strlen(ev->headers[i].value) + 1;
                memcpy(p, ev->headers[i].name, nl), r->h[i].name = p, p += nl;
                memcpy(p, ev->headers[i].value, vl), r->h[i].value = p, p += vl;
            }
            r->n = ev->n_headers, r->id = ev->stream;
            r->next = c->reqs, c->reqs = r;
        }
        break;
    case ANET_H2_DATA:
        if (!(r = sreq_find(c, ev->stream, 0))) return 0;
        if (r->body.n + ev->len > c->srv->o.max_body || anet_buf_put(&r->body, ev->data, ev->len)) {
            sreq_free(sreq_find(c, ev->stream, 1));
            if (anet_h2_reset(c->h2, ev->stream, 11)) c->dead = 1;
            return 0;
        }
        break;
    case ANET_H2_RESET:
    case ANET_H2_CLOSED:
        sreq_free(sreq_find(c, ev->stream, 1));
        fsrc_drop(c, ev->stream);
        return 0;
    default: return 0;
    }
    if (ev->end_stream && (r = sreq_find(c, ev->stream, 0)) != 0) {
        r->whole = 1;
        h2_ready(c);
    }
    return 0;
}

static int start_h2(sconn *c) {
    anet_h2_settings st;
    memset(&st, 0, sizeof st);
    st.initial_window_size = 1u << 20;
    c->mode = M_H2;
    return anet_h2_new(&c->h2, 1, &st, h2_event, c);
}

static void process(sconn *c) {
    if (c->mode == M_H1 && c->srv->o.http2 && c->in.n && !c->h2) {
        static const char pre[] = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        size_t k = ANET_MIN(c->in.n, sizeof pre - 1);
        if (!memcmp(c->in.p, pre, k)) { /* h2c with prior knowledge */
            if (k < sizeof pre - 1) return;
            if (start_h2(c)) {
                c->dead = 1;
                return;
            }
        }
    }
    if (c->mode == M_H1) {
        h1_process(c);
    } else if (c->mode == M_H2) {
        if (c->in.n && anet_h2_recv(c->h2, c->in.p, c->in.n) != ANET_OK) c->closing = c->fault = 1; /* GOAWAY is queued, it goes out first */
        c->in.n = 0;
    } else if (c->mode == M_WS && c->in.n) {
        ws_input(c);
    }
}

/* ------------------------------------------------------------------ connections in the loop */

static void pump(sconn *c);
static void accept_more(anet_server *s);

static void conn_gone(anet_loop *l, anet_loop_handle h, void *u) { /* nothing of it is in flight any more */
    sconn *c = (sconn *)u;
    anet_server *s = c->srv;
    (void)l, (void)h;
    if (c->prev) c->prev->next = c->next;
    else s->conns = c->next;
    if (c->next) c->next->prev = c->prev;
    s->nconns--;
    conn_free(c);
    accept_more(s);
}

static void drop(sconn *c) {
    if (c->gone) return;
    c->gone = 1;
    anet_timer_cancel(c->srv->loop, c->timer);
    anet_loop_close(c->srv->loop, c->h, conn_gone, c);
}

static void on_time(anet_loop *l, anet_timer_id id, void *u);

static void arm(sconn *c, uint64_t ms) {
    anet_timer_cancel(c->srv->loop, c->timer);
    if (anet_timer_add(c->srv->loop, &c->timer, ms, 0, on_time, c)) c->dead = 1;
}

static void on_time(anet_loop *l, anet_timer_id id, void *u) {
    sconn *c = (sconn *)u;
    uint64_t quiet = anet_now_ms() - c->last, most = (uint64_t)c->srv->o.idle_timeout_ms;
    (void)l, (void)id;
    if (c->closing && c->bye) {
        c->dead = 1; /* its last second is over */
    } else if (quiet < most) {
        arm(c, most - quiet);
    } else { /* idle: a graceful close where the output can take it */
        if (!c->tls || !c->hs_done || c->writing) c->dead = 1;
        c->closing = 1;
        arm(c, LAST_MS);
    }
    pump(c);
}

#ifndef ANET_NO_TLS
static void tls_input(sconn *c, const uint8_t *d, size_t n) {
    while (!c->dead && !c->closing) {
        uint8_t *p;
        size_t k;
        int r = ANET_OK;
        if (n) {
            if (anet_tls_in_buf(c->tls, &p, &k) < 0 || !k) {
                c->dead = 1;
                return;
            }
            k = ANET_MIN(k, n);
            memcpy(p, d, k), d += k, n -= k;
            anet_tls_in_commit(c->tls, k);
        }
        if (!c->hs_done) {
            char alpn[16] = "";
            do r = anet_tls_step(c->tls), drain(c);
            while (r == ANET_WANT_WRITE && !c->dead);
            if (r == ANET_OK) {
                c->hs_done = 1;
                anet_tls_info(c->tls, alpn, sizeof alpn, 0, 0);
                if (!strcmp(alpn, "h2") && start_h2(c)) c->dead = 1;
            }
        }
        while (r == ANET_OK && !c->dead) { /* the plaintext out of the records */
            size_t got = 0;
            if (anet_buf_room(&c->in, 16384)) {
                c->dead = 1;
                return;
            }
            r = anet_tls_read(c->tls, c->in.p + c->in.n, c->in.cap - c->in.n - 1, &got);
            c->in.n += got;
        }
        if (r == ANET_CLOSED) c->eof = 1;
        else if (r < 0) tls_fail(c);
        if (!n) return;
    }
}
#endif

static void got(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    sconn *c = (sconn *)u;
    (void)l, (void)op;
    c->reading = 0;
    if (c->gone) return;
    if (status == ANET_OK) {
        c->last = anet_now_ms();
        if (!c->leaving) { /* else nobody wants it any more */
#ifndef ANET_NO_TLS
            if (c->tls) tls_input(c, c->rb, n);
            else
#endif
                if (anet_buf_put(&c->in, c->rb, n)) c->dead = 1;
            if (!c->dead && !c->closing && !c->held && c->in.n) process(c);
        }
    } else {
        c->eof = 1;
        if (status != ANET_CLOSED || c->leaving || (c->tls && !c->hs_done)) c->dead = 1;
    }
    pump(c);
}

static void wrote(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    sconn *c = (sconn *)u;
    (void)l, (void)op;
    c->writing = 0;
    if (c->gone) return;
    if (status) c->dead = 1;
    c->last = anet_now_ms();
    if ((c->woff += n) >= c->wb.n) {
        c->woff = c->wb.n = 0;
        if (c->wb.cap > 4 * OUT_HIGH) anet_buf_free(&c->wb); /* one large answer is no reason to keep it */
    }
    pump(c);
}

/* a peer that sends and never reads: nothing more is read until its answers go out. HTTP/2 is, up to CTRL_MAX of
   control frames in anet_h2.c, its requests wait in h2_ready; only answers to key updates are bounded here */
static int choked(const sconn *c) { return c->writing && (c->mode == M_H2 ? c->ct.n > OUT_HIGH : backlog(c)); }

/* on with a connection, whatever happened to it: the next write, the end, the next read */
static void pump(sconn *c) {
    anet_server *s = c->srv;
    anet_loop *l = s->loop;
    while (!c->gone && !c->dead && !c->writing) {
        if (!c->wb.n) fill(c);
        if (c->dead) break;
        if (c->wb.n) {
            if (anet_loop_write(l, c->h, c->wb.p + c->woff, ANET_MIN(c->wb.n - c->woff, WRITE_MAX), 0, wrote, c)) c->dead = 1;
            else c->writing = 1;
            break;
        }
        /* everything is out */
        if (c->eof || (c->mode == M_H2 && spent(s) && !anet_h2_active(c->h2))) c->closing = 1; /* the last request was answered: GOAWAY went out */
        if (!c->closing || c->leaving) break;
#ifndef ANET_NO_TLS
        if (c->tls && c->hs_done && !c->bye) { /* a graceful close: close_notify once */
            c->bye = 1;
            if (anet_tls_close(c->tls) != ANET_OK) c->dead = 1;
            arm(c, LAST_MS);
            continue;
        }
#endif
        /* closed with bytes of the peer unread, a socket is reset, and the answer may be lost with it */
        if (!c->fault || c->eof || anet_tcp_shutdown(anet_loop_sock(l, c->h)) != ANET_OK) {
            c->dead = 1;
        } else {
            c->leaving = c->bye = 1;
            arm(c, LAST_MS);
        }
        break;
    }
    if (!c->gone && !c->dead && !c->reading && !c->eof && !c->held && (c->leaving || !c->closing) && !choked(c)) {
        if (anet_loop_read(l, c->h, c->rb, sizeof c->rb, 0, got, c)) c->dead = 1;
        else c->reading = 1;
    }
    if (c->dead) drop(c);
}

static void accept_again(anet_loop *l, anet_timer_id id, void *u) {
    anet_server *s = (anet_server *)u;
    (void)l, (void)id;
    s->retry = 0;
    accept_more(s);
}

static void accepted(anet_loop *l, anet_loop_op op, int status, anet_sock *k, const anet_addr *peer, void *u) {
    anet_server *s = (anet_server *)u;
    sconn *c = 0;
    size_t i = 0;
    while (i + 1 < s->naccepts && s->accepts[i] != op) i++;
    s->accepts[i] = s->accepts[--s->naccepts];
    if (status == ANET_OK && !spent(s) && !(c = (sconn *)anet_zalloc(sizeof *c))) status = ANET_ERR_NOMEM;
    if (c) {
        c->srv = s, c->peer = *peer, c->last = anet_now_ms();
#ifndef ANET_NO_TLS
        if (s->tls && anet_tls_new(&c->tls, s->tls, 0, 0) != ANET_OK) status = ANET_ERR_NOMEM;
#endif
        if (status || (status = anet_loop_attach(l, k, &c->h)) != 0) conn_free(c), c = 0;
    }
    if (c) {
        if ((c->next = s->conns) != 0) c->next->prev = c;
        s->conns = c, s->nconns++;
        arm(c, (uint64_t)s->o.idle_timeout_ms);
        pump(c);
    } else {
        anet_sock_close(k);
        /* out of descriptors or memory: the others go on, this waits a moment */
        if (status < 0 && !s->retry) anet_timer_add(l, &s->retry, 50, 0, accept_again, s);
    }
    accept_more(s);
}

/* never more connections than max_conns: the ones that may come count already, the rest wait in the backlog */
static void accept_more(anet_server *s) {
    while (!s->retry && !spent(s) && s->naccepts < ACCEPTS && s->nconns + s->naccepts < s->o.max_conns) {
        if (anet_loop_accept(s->loop, s->lh, &s->accepts[s->naccepts], accepted, s)) break; /* anet_server_run tries again */
        s->naccepts++;
    }
}

/* connections somebody else gave output to */
static void stir(anet_server *s) {
    sconn *c;
    if (!s->stirred) return;
    s->stirred = 0;
    for (c = s->conns; c; c = c->next)
        if (c->stirred) c->stirred = 0, pump(c);
}

int anet_server_run(anet_server *s, int timeout_ms) {
    int rc;
    if (!s || timeout_ms < 0) return ANET_ERR_ARG;
    accept_more(s);
    stir(s);
    rc = anet_loop_run(s->loop, timeout_ms);
    stir(s);
    if (rc == ANET_CLOSED) return rc;
    if (spent(s)) {
        if (!s->over) { /* no new connections and no more answers: HTTP/1.1 ends after what is going out, HTTP/2 when its streams have */
            size_t i;
            sconn *c;
            s->over = 1;
            for (i = 0; i < s->naccepts; i++) anet_loop_cancel(s->loop, s->accepts[i]);
            for (c = s->conns; c; c = c->next) {
                if (c->mode == M_H1) c->closing = 1, c->fault |= c->in.n || c->writing;
                if (c->mode == M_H2) anet_h2_goaway(c->h2, 0);
                if (c->mode != M_WS) pump(c);
            }
        }
        if (!s->conns) {
            anet_server_stop(s);
            return ANET_CLOSED;
        }
    }
    return rc < 0 ? rc : ANET_OK;
}
