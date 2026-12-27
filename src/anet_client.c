/*
 * anet_client.c - the HTTP client: HTTP/1.1 and HTTP/2 chosen by ALPN (or forced: h2 over TLS,
 * prior-knowledge h2c over TCP), a pool keyed by (scheme, host, port, proxy) with an idle timeout,
 * one retry on a new connection when a pooled HTTP/1.1 connection fails before the response of an
 * idempotent request starts, chunked bodies, gzip and deflate decoded as they arrive under the body
 * limit, redirects (301/302/303 turn POST into GET, 307/308 keep the method; Authorization,
 * Proxy-Authorization and Cookie dropped when the origin changes), SSE, and several requests at
 * once as streams of one HTTP/2 connection.
 */
#include "anet_internal.h"

typedef struct pconn {
    anet_conn c;
    char key[600];
    anet_h2 *h2;
    uint64_t idle_since;
    int busy;
    struct pconn *next;
} pconn;

struct anet_client {
    anet_client_opts o;
    anet_tls_ctx *tls;
    pconn *pool;
    char why[256];
};

/* the state of one request on its way */
typedef struct rstate {
    const anet_req *req;
    anet_resp *resp;
    const char *method;
    int follow_this;   /* a redirect that will be followed: no callbacks, body dropped */
    int head_done, done, err, h2;
    uint32_t stream;
    anet_inflate *z;
    anet_sse_parser *sse;
    anet_buf body;
    uint64_t max_body, decoded;
    int (*body_read)(void *, void *, size_t, size_t *);
    int body_eof;
    int redirects_left;
} rstate;

static void set_why(anet_client *c, const char *a, const char *b) {
    size_t n = 0, k;
    for (k = 0; a && a[k] && n + 1 < sizeof c->why; k++) c->why[n++] = a[k];
    for (k = 0; b && b[k] && n + 1 < sizeof c->why; k++) c->why[n++] = b[k];
    c->why[n] = 0;
}

const char *anet_client_error(const anet_client *c) { return c ? c->why : ""; }

int anet_client_new(anet_client **out, const anet_client_opts *o) {
    anet_client *c;
    if (!out) return ANET_ERR_ARG;
    *out = 0;
    if (!(c = (anet_client *)anet_zalloc(sizeof *c))) return ANET_ERR_NOMEM;
    if (o) c->o = *o;
    if (!c->o.max_idle) c->o.max_idle = 8;
    if (!c->o.idle_timeout_ms) c->o.idle_timeout_ms = 30000;
    if (!c->o.max_header_bytes) c->o.max_header_bytes = 65536;
    if (!c->o.max_headers) c->o.max_headers = 128;
    if (!c->o.max_body) c->o.max_body = (uint64_t)256 << 20;
    if (!c->o.user_agent) c->o.user_agent = ANET_UA;
    *out = c;
    return ANET_OK;
}

static void pc_free(pconn *p) {
    anet_h2_free(p->h2);
    anet_conn_close(&p->c);
    anet_free(p);
}

void anet_client_free(anet_client *c) {
    if (!c) return;
    while (c->pool) {
        pconn *p = c->pool;
        c->pool = p->next;
        if (p->h2) { /* a polite end: GOAWAY */
            const uint8_t *d;
            size_t n;
            anet_h2_goaway(p->h2, 0);
            if (anet_h2_out(p->h2, &d, &n) == ANET_OK && n) anet_conn_write(&p->c, d, n, anet_deadline(100));
        }
        pc_free(p);
    }
#ifndef ANET_NO_TLS
    anet_tls_ctx_free(c->tls);
#endif
    anet_free(c);
}

size_t anet_client_pooled(const anet_client *c) {
    size_t n = 0;
    const pconn *p;
    for (p = c ? c->pool : 0; p; p = p->next) n++;
    return n;
}

void anet_resp_free(anet_resp *r) {
    if (!r) return;
    anet_free(r->mem_);
    anet_free(r->body);
    anet_free(r->url);
    memset(r, 0, sizeof *r);
}

const char *anet_resp_header(const anet_resp *r, const char *name) { return r ? anet_header_get(r->headers, r->n_headers, name) : 0; }

static int set_headers(anet_resp *r, const anet_header *hs, size_t n) {
    size_t need = n * sizeof(anet_header), i, k = 0;
    char *p;
    anet_header *a;
    for (i = 0; i < n; i++) need += strlen(hs[i].name) + strlen(hs[i].value) + 2;
    if (!(a = (anet_header *)anet_alloc(need))) return ANET_ERR_NOMEM;
    p = (char *)(a + n);
    for (i = 0; i < n; i++) {
        size_t nl = strlen(hs[i].name) + 1, vl = strlen(hs[i].value) + 1;
        if (hs[i].name[0] == ':') continue; /* pseudo-headers: the status is a field */
        memcpy(p, hs[i].name, nl), a[k].name = p, p += nl;
        memcpy(p, hs[i].value, vl), a[k].value = p, p += vl;
        k++;
    }
    anet_free(r->mem_);
    r->mem_ = a, r->headers = a, r->n_headers = k;
    return ANET_OK;
}

/* ------------------------------------------------------------------ the body sink */

static int deliver(rstate *s, const uint8_t *d, size_t n) {
    const anet_req *q = s->req;
    if (!n) return ANET_OK;
    if (n > s->max_body - s->decoded) return ANET_ERR_LIMIT;
    s->decoded += n;
    if (s->follow_this) return ANET_OK;
    if (s->sse) return anet_sse_feed(s->sse, d, n);
    if (q->on_body) return q->on_body(q->ctx, d, n) ? ANET_ERR_STATE : ANET_OK;
    return anet_buf_put(&s->body, d, n);
}

static int sink(rstate *s, const uint8_t *d, size_t n) {
    s->resp->wire_bytes += n;
    if (!s->z) return deliver(s, d, n);
    while (n) {
        uint8_t out[16384];
        size_t used, made;
        int rc = anet_inflate_run(s->z, d, n, &used, out, sizeof out, &made);
        if (rc < 0) return rc == ANET_ERR_LIMIT ? rc : ANET_ERR_DECOMPRESS;
        if ((rc = deliver(s, out, made)) != 0) return rc;
        d += used, n -= used;
        if (!used && !made) break;
    }
    if (n) return ANET_ERR_DECOMPRESS; /* bytes after the end of the compressed stream */
    return ANET_OK;
}

static int finish(rstate *s) {
    int rc = ANET_OK;
    if (s->z) {
        uint8_t out[16384];
        size_t used, made;
        do {
            rc = anet_inflate_run(s->z, 0, 0, &used, out, sizeof out, &made); /* the last of the output */
            if (rc >= 0 && made) rc = deliver(s, out, made);
        } while (rc >= 0 && made);
        if (rc >= 0) rc = anet_inflate_finish(s->z);
    }
    if (rc) return rc;
    if (!s->follow_this && !s->sse && !s->req->on_body) {
        if (!s->body.p && (rc = anet_buf_room(&s->body, 0)) != 0) return rc;
        s->resp->body = s->body.p, s->resp->body_len = s->body.n;
        s->body.p = 0, s->body.n = s->body.cap = 0;
    }
    return ANET_OK;
}

static int sse_cb(void *ctx, const anet_sse_event *ev) {
    rstate *s = (rstate *)ctx;
    return s->req->on_sse(s->req->ctx, ev) ? ANET_ERR_STATE : 0;
}

static int is_redirect(int st) { return st == 301 || st == 302 || st == 303 || st == 307 || st == 308; }

/* the head is known: decoders and callbacks */
static int on_head(rstate *s, const anet_header *hs, size_t n, int status, int version) {
    const char *ce;
    int rc;
    s->resp->status = status, s->resp->http_version = version;
    if ((rc = set_headers(s->resp, hs, n)) != 0) return rc;
    s->follow_this = is_redirect(status) && s->redirects_left > 0 && anet_resp_header(s->resp, "location");
    ce = anet_resp_header(s->resp, "content-encoding");
    /* HEAD, 1xx, 204 and 304 carry the representation's headers but never a body: nothing to inflate */
    if (ce && !s->req->raw && !s->z && strcmp(s->method, "HEAD") && status >= 200 && status != 204 && status != 304) {
        int fmt = anet_ieq(ce, "gzip") || anet_ieq(ce, "x-gzip") ? ANET_INFLATE_GZIP : anet_ieq(ce, "deflate") ? ANET_INFLATE_AUTO : -1;
        if (fmt >= 0 && (rc = anet_inflate_new(&s->z, fmt, s->max_body)) != 0) return rc;
    }
    if (!s->follow_this && s->req->on_sse && !s->sse && (rc = anet_sse_new(&s->sse, 0, sse_cb, s)) != 0) return rc;
    s->head_done = 1;
    if (!s->follow_this && s->req->on_head && s->req->on_head(s->req->ctx, s->resp)) return ANET_ERR_STATE;
    return ANET_OK;
}

static void rs_free(rstate *s) {
    anet_inflate_free(s->z), s->z = 0;
    anet_sse_free(s->sse), s->sse = 0;
    anet_buf_free(&s->body);
}

/* ------------------------------------------------------------------ connections */

typedef struct target {
    anet_url u;
    int tls;
    char authority[300]; /* host[:port] as for Host and :authority */
    char key[600];       /* scheme://authority[|type proxy-host:port]: at most 535 bytes */
    const anet_proxy *proxy; /* NULL: direct */
    anet_proxy envp;
    int absolute;            /* plain HTTP through an HTTP proxy: absolute-form requests */
} target;

/* text onto the pool key, its NUL kept in room */
static int key_put(target *t, size_t *k, const char *s, size_t n) {
    if (n >= sizeof t->key - *k) return ANET_ERR_LIMIT;
    memcpy(t->key + *k, s, n), *k += n;
    return ANET_OK;
}

static int make_target(anet_client *c, const char *url, target *t) {
    size_t n, k = 0;
    int rc;
    memset(t, 0, sizeof *t);
    if ((rc = anet_url_parse(&t->u, url)) != 0) return rc;
    if (strcmp(t->u.scheme, "http") && strcmp(t->u.scheme, "https")) return ANET_ERR_UNSUPPORTED;
    if (!t->u.host[0]) return ANET_ERR_ARG;
    t->tls = !strcmp(t->u.scheme, "https");
#ifdef ANET_NO_TLS
    if (t->tls) return ANET_ERR_UNSUPPORTED;
#endif
    n = anet_url_authority(&t->u, t->authority);
    if (c->o.proxy && c->o.proxy->type) t->proxy = c->o.proxy;
    else if (c->o.env_proxy && anet_proxy_from_env(&t->envp, t->u.scheme, t->u.host) == ANET_OK) t->proxy = &t->envp;
    if (c->o.ipc_path) t->proxy = 0;
    t->absolute = t->proxy && t->proxy->type == ANET_PROXY_HTTP && !t->tls;
    if ((rc = key_put(t, &k, t->u.scheme, strlen(t->u.scheme))) != 0 || (rc = key_put(t, &k, "://", 3)) != 0 ||
        (rc = key_put(t, &k, t->authority, n)) != 0)
        return rc;
    if (t->proxy) {
        const char *end = (const char *)memchr(t->proxy->host, 0, sizeof t->proxy->host);
        char head[2], tail[24];
        size_t m = 1;
        if (!end) return ANET_ERR_ARG; /* a proxy host without its NUL */
        head[0] = '|', head[1] = (char)('0' + t->proxy->type);
        tail[0] = ':', m += anet_u64_text(tail + 1, t->proxy->port);
        if ((rc = key_put(t, &k, head, 2)) != 0 || (rc = key_put(t, &k, t->proxy->host, (size_t)(end - t->proxy->host))) != 0 ||
            (rc = key_put(t, &k, tail, m)) != 0)
            return rc;
    }
    t->key[k] = 0;
    return ANET_OK;
}

static void pool_put(anet_client *c, pconn *p) {
    pconn **pp, *old = 0;
    size_t n = 0;
    p->busy = 0, p->idle_since = anet_now_ms();
    for (pp = &c->pool; *pp; pp = &(*pp)->next) n++;
    if (n >= c->o.max_idle) { /* the oldest idle one goes */
        uint64_t t = (uint64_t)-1;
        pconn *q;
        for (q = c->pool; q; q = q->next)
            if (!q->busy && q->idle_since < t) t = q->idle_since, old = q;
        if (old) {
            for (pp = &c->pool; *pp != old; pp = &(*pp)->next) {}
            *pp = old->next;
            pc_free(old);
        }
    }
    p->next = c->pool, c->pool = p;
}

static void pool_remove(anet_client *c, pconn *p) {
    pconn **pp;
    for (pp = &c->pool; *pp; pp = &(*pp)->next)
        if (*pp == p) {
            *pp = p->next;
            return;
        }
}

/* drop expired and dead idle connections */
static void pool_sweep(anet_client *c) {
    pconn **pp = &c->pool;
    uint64_t now = anet_now_ms();
    while (*pp) {
        pconn *p = *pp;
        int dead = !p->busy && now - p->idle_since > (uint64_t)c->o.idle_timeout_ms;
        if (!dead && !p->busy && !p->h2 && anet_conn_stale(&p->c)) dead = 1;
        if (dead) {
            *pp = p->next;
            pc_free(p);
        } else {
            pp = &p->next;
        }
    }
}

static int h2_event(void *ctx, const anet_h2_event *ev);

typedef struct h2ctx {
    rstate **rs;
    size_t n;
} h2ctx;

static int h2_session(pconn *p) {
    anet_h2_settings st;
    memset(&st, 0, sizeof st);
    st.initial_window_size = 1u << 20;
    return anet_h2_new(&p->h2, 0, &st, h2_event, 0);
}

/* read what is already waiting on an idle HTTP/2 connection (PING, GOAWAY, SETTINGS) */
static int h2_idle_check(pconn *p) {
    anet_conn *c = &p->c;
    anet_h2_set_ctx(p->h2, 0);
    while (c->rpos < c->rlen || anet_sock_readable_now(c->s)) {
        int rc = ANET_OK;
        if (c->rpos == c->rlen) rc = anet_conn_fill_ex(c, anet_deadline(50), 0);
        if (rc == ANET_WANT_READ) break; /* a session ticket alone, or a part of a record */
        if (rc || (rc = anet_h2_recv(p->h2, c->rb + c->rpos, c->rlen - c->rpos)) != 0) return rc;
        c->rpos = c->rlen;
    }
    return anet_h2_can_open(p->h2) ? ANET_OK : ANET_ERR_STATE;
}

static int dial(anet_client *c, const target *t, int version, uint64_t dl, pconn **out) {
    pconn *p;
    int rc;
    char why[200] = "";
    *out = 0;
#ifndef ANET_NO_TLS
    if (t->tls && !c->tls && (rc = anet_tls_ctx_client(&c->tls, &c->o.tls, 0)) != 0) {
        set_why(c, "TLS setup (CA file?)", 0);
        return rc;
    }
#endif
    if (!(p = (pconn *)anet_zalloc(sizeof *p))) return ANET_ERR_NOMEM;
    memcpy(p->key, t->key, sizeof p->key);
    rc = anet_conn_open(&p->c, t->absolute ? t->proxy->host : t->u.host, t->absolute ? t->proxy->port : t->u.port, t->absolute ? 0 : t->proxy,
                        &c->o.dns, c->o.ipc_path, t->tls ? c->tls : 0, t->u.host, version == 1 ? ANET_ALPN_H1 : version == 2 ? ANET_ALPN_H2 : ANET_ALPN_AUTO,
                        dl, why, sizeof why);
    if (!rc && t->tls && version == 2 && strcmp(p->c.alpn, "h2")) {
        anet_copy(why, sizeof why, "the server did not agree to h2", 30);
        anet_conn_close(&p->c);
        rc = ANET_ERR_H2;
    }
    if (!rc && ((t->tls && !strcmp(p->c.alpn, "h2")) || (!t->tls && version == 2 && !c->o.ipc_path)) && (rc = h2_session(p)) != 0) anet_conn_close(&p->c);
    if (rc) {
        set_why(c, why, 0);
        anet_free(p);
        return rc;
    }
    p->busy = 1;
    *out = p;
    return ANET_OK;
}

/* a pooled connection for t, or a new one; HTTP/2 connections stay in the pool while in use */
static int get_conn(anet_client *c, const target *t, int version, uint64_t dl, pconn **out, int *reused) {
    pconn *p, *next;
    int rc;
    *reused = 0;
    pool_sweep(c);
    for (p = c->pool; p; p = next) {
        next = p->next;
        if ((p->busy && !p->h2) || strcmp(p->key, t->key)) continue;
        if (p->h2) {
            if (version == 1) continue;
            if (h2_idle_check(p) != ANET_OK) {
                if (!p->busy) pool_remove(c, p), pc_free(p);
                continue;
            }
        } else {
            if (version == 2) continue;
            pool_remove(c, p);
        }
        p->busy = 1;
        *out = p, *reused = 1;
        return ANET_OK;
    }
    if ((rc = dial(c, t, version, dl, out)) != 0) return rc;
    if ((*out)->h2) {
        pool_put(c, *out);
        (*out)->busy = 1;
    }
    return ANET_OK;
}

static int in_pool(const anet_client *c, const pconn *p) {
    const pconn *q;
    for (q = c->pool; q; q = q->next)
        if (q == p) return 1;
    return 0;
}

static void release(anet_client *c, pconn *p, int keep) {
    if (p->h2) {
        p->busy = 0, p->idle_since = anet_now_ms();
        if (!keep || !anet_h2_can_open(p->h2)) {
            if (in_pool(c, p)) pool_remove(c, p);
            pc_free(p);
        }
        return;
    }
    if (keep) pool_put(c, p);
    else pc_free(p);
}

/* ------------------------------------------------------------------ HTTP/1.1 */

static int idempotent(const char *m) {
    return !strcmp(m, "GET") || !strcmp(m, "HEAD") || !strcmp(m, "PUT") || !strcmp(m, "DELETE") || !strcmp(m, "OPTIONS") || !strcmp(m, "TRACE");
}

static int send_body(anet_conn *cn, rstate *s, uint64_t dl, int chunked) {
    const anet_req *q = s->req;
    int rc = ANET_OK;
    if (q->body && q->body_len) return anet_conn_write(cn, q->body, q->body_len, dl);
    if (!q->body_read) return ANET_OK;
    for (;;) {
        uint8_t b[16384];
        size_t n = 0;
        if (q->body_read(q->ctx, b, sizeof b, &n) != 0) return ANET_ERR_IO;
        if (chunked) {
            anet_buf ch;
            memset(&ch, 0, sizeof ch);
            rc = anet_chunk_put(&ch, b, n);
            if (!rc) rc = anet_conn_write(cn, ch.p, ch.n, dl);
            anet_buf_free(&ch);
        } else if (n) {
            rc = anet_conn_write(cn, b, n, dl);
        }
        if (rc || !n) return rc;
    }
}

/* one exchange on an HTTP/1.1 connection: *retry set when the pooled connection failed early */
static int h1_exchange(anet_client *c, pconn *p, const target *t, rstate *s, const anet_header *h, size_t nh, uint64_t dl, int *keep, int *early) {
    const anet_req *q = s->req;
    anet_conn *cn = &p->c;
    anet_buf head;
    char target_buf[8192 + 320];
    int64_t blen = -2;
    int rc, informational = 0;
    anet_header *hs = 0;
    *keep = 0, *early = 1;
    memset(&head, 0, sizeof head);
    if (t->absolute) rc = anet_url_format(&t->u, target_buf, sizeof target_buf, 0);
    else rc = anet_url_target(&t->u, target_buf, sizeof target_buf);
    if (rc) return rc;
    if (q->body_read) blen = q->body_size >= 0 ? q->body_size : -1;
    else if (q->body_len || !strcmp(s->method, "POST") || !strcmp(s->method, "PUT") || !strcmp(s->method, "PATCH")) blen = (int64_t)q->body_len;
    rc = anet_h1_request_head(&head, s->method, target_buf, t->authority, h, nh, 0, 0, blen, c->o.user_agent, !q->raw,
                              t->absolute ? t->proxy->user : 0, t->absolute ? t->proxy->pass : 0);
    if (rc) {
        anet_buf_free(&head);
        return rc;
    }
    rc = anet_conn_write(cn, head.p, head.n, dl);
    anet_buf_free(&head);
    if (!rc) rc = send_body(cn, s, dl, blen == -1);
    if (rc) return rc;
    if (!(hs = (anet_header *)anet_alloc(c->o.max_headers * sizeof *hs))) return ANET_ERR_NOMEM;
    for (;;) { /* 1xx heads first (100 Continue, 103 Early Hints): skipped */
        anet_h1_head hd;
        size_t len;
        int kind, ka;
        uint64_t clen;
        if ((rc = anet_conn_head(cn, c->o.max_header_bytes, &len, dl)) != 0) {
            if (rc == ANET_CLOSED) rc = ANET_ERR_IO, set_why(c, "the server closed the connection before a response", 0);
            break;
        }
        *early = 0;
        if ((rc = anet_h1_parse(&hd, (char *)cn->rb + cn->rpos, len, 0, hs, c->o.max_headers)) != 0) {
            set_why(c, "malformed response head", 0);
            break;
        }
        cn->rpos += len;
        if (hd.status < 200) {
            if (hd.status == 101 || ++informational > 8) {
                rc = ANET_ERR_HTTP;
                break;
            }
            *early = 1;
            continue;
        }
        if ((rc = anet_h1_framing(&hd, s->method, &kind, &clen)) != 0) {
            set_why(c, "response framing refused (smuggling guard)", 0);
            break;
        }
        ka = anet_h1_keep_alive(&hd); /* now: hd points into cn->rb, and the body is read over it */
        if ((rc = on_head(s, hs, hd.n, hd.status, hd.version)) != 0) break;
        if (kind == ANET_BODY_LENGTH) {
            while (clen && !rc) {
                size_t k;
                if (cn->rpos == cn->rlen && (rc = anet_conn_fill(cn, dl)) != 0) {
                    if (rc == ANET_CLOSED) rc = ANET_ERR_HTTP; /* shorter than Content-Length */
                    break;
                }
                k = ANET_MIN(clen, (uint64_t)(cn->rlen - cn->rpos));
                rc = sink(s, cn->rb + cn->rpos, k);
                cn->rpos += k, clen -= k;
            }
        } else if (kind == ANET_BODY_CHUNKED) {
            anet_chunked ck;
            memset(&ck, 0, sizeof ck);
            for (;;) {
                const uint8_t *d;
                size_t used, dlen;
                int r;
                if (cn->rpos == cn->rlen && (rc = anet_conn_fill(cn, dl)) != 0) {
                    if (rc == ANET_CLOSED) rc = ANET_ERR_HTTP;
                    break;
                }
                r = anet_chunked_step(&ck, cn->rb + cn->rpos, cn->rlen - cn->rpos, &used, &d, &dlen);
                cn->rpos += used;
                if (r < 0) {
                    rc = r;
                    break;
                }
                if (dlen && (rc = sink(s, d, dlen)) != 0) break;
                if (r == ANET_CLOSED) break;
            }
        } else if (kind == ANET_BODY_CLOSE) {
            for (;;) {
                if (cn->rpos < cn->rlen) {
                    size_t k = cn->rlen - cn->rpos;
                    if ((rc = sink(s, cn->rb + cn->rpos, k)) != 0) break;
                    cn->rpos += k;
                }
                if ((rc = anet_conn_fill(cn, dl)) != 0) {
                    if (rc == ANET_CLOSED) rc = ANET_OK;
                    break;
                }
            }
        }
        if (!rc) rc = finish(s);
        *keep = !rc && kind != ANET_BODY_CLOSE && ka && cn->rpos == cn->rlen;
        break;
    }
    anet_free(hs);
    return rc;
}

/* ------------------------------------------------------------------ HTTP/2 */

static rstate *by_stream(h2ctx *x, uint32_t id) {
    size_t i;
    for (i = 0; x && i < x->n; i++)
        if (x->rs[i]->stream == id && !x->rs[i]->done) return x->rs[i];
    return 0;
}

static int h2_event(void *ctx, const anet_h2_event *ev) {
    h2ctx *x = (h2ctx *)ctx;
    rstate *s;
    int rc = ANET_OK;
    if (ev->type == ANET_H2_GOAWAY || ev->type == ANET_H2_SETTINGS || ev->type == ANET_H2_PING_ACK) return 0;
    if (!(s = by_stream(x, ev->stream))) return 0;
    switch (ev->type) {
    case ANET_H2_HEADERS:
        if (!s->head_done) {
            const char *st = anet_header_list_get(ev->headers, ev->n_headers, ":status");
            rc = on_head(s, ev->headers, ev->n_headers, st ? (st[0] - '0') * 100 + (st[1] - '0') * 10 + (st[2] - '0') : 0, 20);
        }
        if (!rc && ev->end_stream) rc = finish(s), s->done = 1;
        break;
    case ANET_H2_DATA:
        rc = sink(s, ev->data, ev->len);
        if (!rc && ev->end_stream) rc = finish(s), s->done = 1;
        break;
    case ANET_H2_RESET:
        s->err = ANET_ERR_H2, s->done = 1;
        break;
    default: break;
    }
    if (rc) s->err = rc, s->done = 1;
    return 0;
}

static int lower_copy(char *dst, size_t cap, const char *s) {
    size_t n = strlen(s), i;
    if (n >= cap) return ANET_ERR_LIMIT;
    for (i = 0; i <= n; i++) dst[i] = (char)(s[i] >= 'A' && s[i] <= 'Z' ? s[i] + 32 : s[i]);
    return ANET_OK;
}

/* the request's HEADERS on a new stream */
static int h2_submit(anet_client *c, pconn *p, const target *t, rstate *s, const anet_header *h, size_t nh) {
    const anet_req *q = s->req;
    anet_header *f;
    char *names, path[8192 + 2], len[24];
    size_t n = 0, i;
    int rc, has_ua = 0, has_ae = 0, body;
    if (!(f = (anet_header *)anet_alloc((nh + 8) * sizeof *f))) return ANET_ERR_NOMEM;
    if (!(names = (char *)anet_alloc(nh * 64 + 1))) {
        anet_free(f);
        return ANET_ERR_NOMEM;
    }
    if ((rc = anet_url_target(&t->u, path, sizeof path)) != 0) goto done;
    f[n].name = ":method", f[n++].value = s->method;
    f[n].name = ":scheme", f[n++].value = t->u.scheme;
    f[n].name = ":authority", f[n++].value = t->authority;
    f[n].name = ":path", f[n++].value = path;
    for (i = 0; i < nh; i++) {
        char *nm = names + i * 64;
        if (!h[i].name || !h[i].value || !anet_http_header_ok(h[i].name, h[i].value) || lower_copy(nm, 64, h[i].name)) {
            rc = ANET_ERR_ARG;
            goto done;
        }
        if (!strcmp(nm, "host")) continue; /* :authority */
        if (!strcmp(nm, "connection") || !strcmp(nm, "keep-alive") || !strcmp(nm, "proxy-connection") || !strcmp(nm, "transfer-encoding") ||
            !strcmp(nm, "upgrade") || !strcmp(nm, "content-length") || (!strcmp(nm, "te") && strcmp(h[i].value, "trailers"))) {
            rc = ANET_ERR_ARG;
            goto done;
        }
        has_ua |= !strcmp(nm, "user-agent"), has_ae |= !strcmp(nm, "accept-encoding");
        f[n].name = nm, f[n++].value = h[i].value;
    }
    if (!has_ua) f[n].name = "user-agent", f[n++].value = c->o.user_agent;
    if (!has_ae && !q->raw) f[n].name = "accept-encoding", f[n++].value = "gzip, deflate";
    body = q->body_len || q->body_read;
    if (q->body_len || (q->body_read && q->body_size >= 0)) {
        anet_u64_text(len, q->body_read ? (uint64_t)q->body_size : (uint64_t)q->body_len);
        f[n].name = "content-length", f[n++].value = len;
    }
    if ((rc = anet_h2_request(p->h2, f, n, !body, &s->stream)) != 0) goto done;
    s->h2 = 1;
    if (q->body_len) rc = anet_h2_data(p->h2, s->stream, q->body, q->body_len, 1);
    s->body_read = q->body_read, s->body_eof = !q->body_read;
done:
    anet_free(names);
    anet_free(f);
    return rc;
}

/* drive the connection until every request in rs is done */
static int h2_pump(pconn *p, rstate **rs, size_t n, uint64_t dl) {
    h2ctx x;
    anet_conn *cn = &p->c;
    int rc = ANET_OK;
    x.rs = rs, x.n = n;
    anet_h2_set_ctx(p->h2, &x); /* the session's callbacks reach this batch */
    for (;;) {
        const uint8_t *d;
        size_t k, i, left = 0;
        int more = 0; /* a body goes on at once: its window took all there was */
        for (i = 0; i < n && !rc; i++) { /* streamed bodies: more as the queue drains */
            rstate *s = rs[i];
            while (!s->done && !s->body_eof && anet_h2_queued(p->h2, s->stream) < 65536) {
                uint8_t b[16384];
                size_t got = 0;
                if (s->body_read(s->req->ctx, b, sizeof b, &got) != 0) {
                    s->err = ANET_ERR_IO, s->done = 1;
                    break;
                }
                s->body_eof = !got;
                if ((rc = anet_h2_data(p->h2, s->stream, b, got, !got)) != 0) break;
            }
            /* over before its body was sent (it could not be read, or the answer came early): the rest is called off,
               else the stream stays open on a pooled connection. Not reset: the connection goes */
            if (!rc && s->done && s->h2 && (!s->body_eof || anet_h2_queued(p->h2, s->stream)) &&
                (rc = anet_h2_reset(p->h2, s->stream, 8)) == ANET_ERR_STATE)
                rc = ANET_OK; /* gone already */
            left += !s->done;
        }
        if (!rc && (rc = anet_h2_out(p->h2, &d, &k)) == 0 && k) { /* a block not queued is never lost quietly */
            rc = anet_conn_write(cn, d, k, dl);
            if (!rc) anet_h2_out_commit(p->h2, k);
        }
        if (rc || !left) break;
        for (i = 0; i < n; i++) more |= !rs[i]->done && !rs[i]->body_eof && anet_h2_queued(p->h2, rs[i]->stream) < 65536;
        do { /* the peer may have nothing to say before it has the whole body: while there is more of it, only what has
                come is read (all of it: an early answer, a reset, a window), and nothing is waited for */
            if (cn->rpos == cn->rlen && (rc = anet_conn_fill_ex(cn, dl, !more)) != 0) break;
            rc = anet_h2_recv(p->h2, cn->rb + cn->rpos, cn->rlen - cn->rpos);
            cn->rpos = cn->rlen;
        } while (!rc && more);
        if (rc == ANET_WANT_READ) rc = ANET_OK;
        if (rc == ANET_CLOSED) rc = ANET_ERR_H2;
        if (rc) break;
    }
    anet_h2_set_ctx(p->h2, 0);
    if (rc) {
        size_t i;
        for (i = 0; i < n; i++)
            if (!rs[i]->done) rs[i]->err = rc, rs[i]->done = 1;
    }
    return rc;
}

/* ------------------------------------------------------------------ requests */

static int filter_headers(const anet_req *q, int strip, anet_header *out, size_t cap, size_t *n) {
    size_t i;
    *n = 0;
    for (i = 0; i < q->n_headers; i++) {
        const anet_header *h = &q->headers[i];
        if (!h->name) return ANET_ERR_ARG;
        if (strip && (anet_ieq(h->name, "authorization") || anet_ieq(h->name, "proxy-authorization") || anet_ieq(h->name, "cookie"))) continue;
        if (*n >= cap) return ANET_ERR_LIMIT;
        out[(*n)++] = *h;
    }
    return ANET_OK;
}

static int one(anet_client *c, const target *t, rstate *s, const anet_header *h, size_t nh, uint64_t dl) {
    const anet_req *q = s->req;
    int version = q->http_version ? q->http_version : c->o.http_version, reused, rc, attempt;
    pconn *p;
    for (attempt = 0; attempt < 2; attempt++) {
        int keep = 0, early = 0;
        if ((rc = get_conn(c, t, version, dl, &p, &reused)) != 0) return rc;
        s->resp->reused = reused;
        if (t->tls) {
            memcpy(s->resp->alpn, p->c.alpn, sizeof s->resp->alpn);
            s->resp->tls_group = p->c.group, s->resp->tls_cipher = p->c.cipher;
        } else if (p->h2) {
            memcpy(s->resp->alpn, "h2c", 4);
        }
        if (p->h2) {
            rstate *one_rs[1];
            one_rs[0] = s;
            int prc = 0;
            if (!(rc = h2_submit(c, p, t, s, h, nh))) prc = h2_pump(p, one_rs, 1, dl), rc = s->err;
            else if (s->h2) prc = rc; /* the stream is open, its request not whole: the connection is not pooled */
            release(c, p, !prc);
            return rc;
        }
        rc = h1_exchange(c, p, t, s, h, nh, dl, &keep, &early);
        release(c, p, keep && !rc);
        if (rc && reused && early && attempt == 0 && idempotent(s->method) && !q->body_read && rc != ANET_ERR_TIMEOUT && rc != ANET_ERR_NOMEM) {
            s->resp->retried = 1; /* the pooled connection was gone: once more on a new one */
            continue;
        }
        return rc;
    }
    return rc;
}

static int same_origin(const target *a, const target *b) {
    return !strcmp(a->u.scheme, b->u.scheme) && !strcmp(a->u.host, b->u.host) && a->u.port == b->u.port;
}

int anet_client_do(anet_client *c, const anet_req *req, anet_resp *resp) {
    target *t, *prev;
    rstate s;
    anet_req nob;
    anet_header *hs = 0;
    size_t nh = 0;
    char *url = 0, *next = 0;
    int rc, strip = 0, follow = req ? req->follow : 0;
    uint64_t dl;
    if (!c || !req || !resp || !req->url || follow < 0 || follow > 20) return ANET_ERR_ARG;
    memset(resp, 0, sizeof *resp);
    c->why[0] = 0;
    dl = anet_deadline(req->timeout_ms > 0 ? req->timeout_ms : 30000);
    memset(&s, 0, sizeof s);
    s.req = req, s.resp = resp, s.max_body = c->o.max_body, s.redirects_left = follow;
    s.method = req->method ? req->method : (req->body_len || req->body_read) ? "POST" : "GET";
    if (!anet_token_ok(s.method)) return ANET_ERR_ARG;
    if (!(t = (target *)anet_alloc(2 * sizeof *t)) || !(url = anet_strdup(req->url)) || !(hs = (anet_header *)anet_alloc((req->n_headers + 1) * sizeof *hs))) {
        anet_free(t), anet_free(url);
        return ANET_ERR_NOMEM;
    }
    prev = t + 1;
    for (;;) {
        const char *loc;
        size_t cap;
        if ((rc = make_target(c, url, t)) != 0) {
            set_why(c, "bad or unsupported URL: ", url);
            break;
        }
        if (resp->redirects && !same_origin(prev, t)) strip = 1;
        if ((rc = filter_headers(req, strip, hs, req->n_headers + 1, &nh)) != 0) break;
        anet_free(resp->url);
        resp->url = url, url = 0;
        rc = one(c, t, &s, hs, nh, dl);
        if (rc) break;
        if (!s.follow_this) break;
        /* a redirect to follow */
        loc = anet_resp_header(resp, "location");
        cap = strlen(resp->url) + strlen(loc) + 16;
        if (!(next = (char *)anet_alloc(cap > 8200 ? cap : 8200))) {
            rc = ANET_ERR_NOMEM;
            break;
        }
        if (anet_url_resolve(next, cap > 8200 ? cap : 8200, resp->url, loc) != ANET_OK) {
            rc = ANET_ERR_REDIRECT;
            set_why(c, "bad Location: ", loc);
            break;
        }
        {
            char *hash = strchr(next, '#');
            if (hash) *hash = 0; /* fragments stay on the client */
        }
        if (resp->status == 303 || ((resp->status == 301 || resp->status == 302) && !strcmp(s.method, "POST"))) {
            if (strcmp(s.method, "HEAD")) s.method = "GET";
            if (req->body_len || req->body_read) { /* no body after the method changed */
                nob = *req;
                nob.body = 0, nob.body_len = 0, nob.body_read = 0;
                s.req = &nob;
            }
        } else if (req->body_read) {
            rc = ANET_ERR_REDIRECT; /* a streamed body cannot be sent twice */
            set_why(c, "307/308 with a streamed body", 0);
            break;
        }
        memcpy(prev, t, sizeof *t);
        url = next, next = 0;
        rs_free(&s);
        s.head_done = 0, s.follow_this = 0, s.decoded = 0, s.done = 0, s.err = 0;
        resp->redirects++;
        s.redirects_left--;
        anet_free(resp->mem_), resp->mem_ = 0, resp->headers = 0, resp->n_headers = 0;
        resp->wire_bytes = 0;
    }
    if (!rc && s.follow_this) rc = ANET_ERR_REDIRECT;
    if (!rc && is_redirect(resp->status) && follow && resp->redirects >= follow && anet_resp_header(resp, "location")) {
        rc = ANET_ERR_REDIRECT;
        set_why(c, "too many redirects", 0);
    }
    rs_free(&s);
    anet_free(next), anet_free(url), anet_free(hs), anet_free(t);
    if (rc && !c->why[0]) set_why(c, anet_strerror(rc), 0);
    if (rc) anet_resp_free(resp); /* a failed request leaves nothing to free */
    return rc;
}

int anet_client_do_many(anet_client *c, const anet_req *reqs, anet_resp *resps, size_t n, int *errors) {
    target *t = 0, *t2 = 0;
    rstate *st = 0, **ptr = 0;
    anet_header *hs = 0;
    size_t i, nh, batch = 0;
    pconn *p = 0;
    int rc = ANET_OK, first = ANET_OK, reused, version;
    uint64_t dl;
    if (!c || (!reqs && n) || (!resps && n)) return ANET_ERR_ARG;
    if (!n) return ANET_OK;
    for (i = 0; i < n; i++) {
        memset(&resps[i], 0, sizeof resps[i]);
        if (errors) errors[i] = 0;
    }
    version = reqs[0].http_version ? reqs[0].http_version : c->o.http_version;
    t = (target *)anet_alloc(2 * sizeof *t);
    st = (rstate *)anet_zalloc(n * sizeof *st);
    ptr = (rstate **)anet_alloc(n * sizeof *ptr);
    if (!t || !st || !ptr) {
        rc = ANET_ERR_NOMEM;
        goto out;
    }
    t2 = t + 1;
    dl = anet_deadline(reqs[0].timeout_ms > 0 ? reqs[0].timeout_ms : 30000);
    if (version != 1 && make_target(c, reqs[0].url, t) == ANET_OK && get_conn(c, t, version, dl, &p, &reused) == ANET_OK) {
        if (p->h2) {
            int prc = 0, bad = 0;
            for (i = 0; i < n && !prc; i++) { /* the batch: one origin, no redirects, no streamed bodies */
                const anet_req *q = &reqs[i];
                rstate *s = &st[i];
                if (q->follow || q->body_read || make_target(c, q->url, t2) != ANET_OK || !same_origin(t, t2)) continue;
                if (!anet_h2_can_open(p->h2) && batch) prc = h2_pump(p, ptr, batch, dl); /* full: let this wave finish */
                s->req = q, s->resp = &resps[i], s->max_body = c->o.max_body;
                s->method = q->method ? q->method : q->body_len ? "POST" : "GET";
                resps[i].reused = reused;
                if (p->c.alpn[0]) memcpy(resps[i].alpn, p->c.alpn, sizeof resps[i].alpn);
                else memcpy(resps[i].alpn, "h2c", 4);
                resps[i].tls_group = p->c.group, resps[i].tls_cipher = p->c.cipher;
                if (prc) {
                    s->err = prc, s->done = 1;
                } else if (!(resps[i].url = anet_strdup(q->url))) {
                    s->err = ANET_ERR_NOMEM, s->done = 1;
                } else if (!(hs = (anet_header *)anet_alloc((q->n_headers + 1) * sizeof *hs))) {
                    s->err = ANET_ERR_NOMEM, s->done = 1;
                } else if ((s->err = filter_headers(q, 0, hs, q->n_headers + 1, &nh)) != 0 || (s->err = h2_submit(c, p, t2, s, hs, nh)) != 0) {
                    s->done = 1, bad |= s->h2; /* its own target and error; opened but not whole: the connection is not pooled */
                }
                anet_free(hs), hs = 0;
                ptr[batch++] = s;
            }
            if (batch && !prc) prc = h2_pump(p, ptr, batch, dl);
            release(c, p, !prc && !bad);
            p = 0;
        } else {
            release(c, p, 1); /* HTTP/1.1: back to the pool for the requests one by one */
            p = 0;
        }
    }
    for (i = 0; i < n; i++) {
        int e;
        if (st[i].req) {
            e = st[i].err;
            if (!e && !st[i].done) e = ANET_ERR_H2;
            rs_free(&st[i]);
        } else {
            e = anet_client_do(c, &reqs[i], &resps[i]);
        }
        if (errors) errors[i] = e;
        if (e) anet_resp_free(&resps[i]);
        if (e && !first) first = e;
    }
    rc = first;
out:
    anet_free(t), anet_free(st), anet_free(ptr);
    return rc;
}
