/*
 * anet_sse.c - the WHATWG "text/event-stream" parser, fed any split of the bytes: lines end with
 * CRLF, LF or CR (a CR at the end of one feed and an LF at the start of the next are one line end);
 * a UTF-8 BOM at the very start is dropped; ":" starts a comment; one space after the colon is
 * dropped; data lines are joined with LF; "id" with a NUL is ignored; "retry" counts only when it is
 * all ASCII digits; an empty line dispatches (nothing when there is no data). One event (its lines
 * so far) above max_event_bytes is ANET_ERR_LIMIT, and the parser stays failed.
 */
#include "anet_internal.h"

struct anet_sse_parser {
    size_t max;
    anet_sse_cb cb;
    void *ctx;
    int bom, cr, err;
    anet_buf line, data, type, id;
    int64_t retry;
};

int anet_sse_new(anet_sse_parser **out, size_t max_event_bytes, anet_sse_cb cb, void *ctx) {
    anet_sse_parser *p;
    if (!out) return ANET_ERR_ARG;
    *out = 0;
    if (!(p = (anet_sse_parser *)anet_zalloc(sizeof *p))) return ANET_ERR_NOMEM;
    p->max = max_event_bytes ? max_event_bytes : (1u << 20);
    p->cb = cb, p->ctx = ctx, p->retry = -1;
    *out = p;
    return ANET_OK;
}

void anet_sse_free(anet_sse_parser *p) {
    if (!p) return;
    anet_buf_free(&p->line), anet_buf_free(&p->data), anet_buf_free(&p->type), anet_buf_free(&p->id);
    anet_free(p);
}

const char *anet_sse_last_id(const anet_sse_parser *p) { return p && p->id.p ? (const char *)p->id.p : ""; }

static int dispatch(anet_sse_parser *p) {
    anet_sse_event ev;
    int rc = 0;
    if (!p->data.n) {
        p->type.n = 0;
        return ANET_OK;
    }
    p->data.n--; /* the last LF */
    p->data.p[p->data.n] = 0;
    ev.type = p->type.n ? (const char *)p->type.p : "message";
    ev.data = (const char *)p->data.p, ev.data_len = p->data.n;
    ev.id = anet_sse_last_id(p);
    ev.retry_ms = p->retry;
    if (p->cb) rc = p->cb(p->ctx, &ev);
    p->data.n = 0, p->type.n = 0;
    if (p->data.p) p->data.p[0] = 0;
    if (p->type.p) p->type.p[0] = 0;
    return rc;
}

static int field(anet_sse_parser *p) {
    const char *l = (const char *)p->line.p, *v;
    size_t n = p->line.n, fl, vl;
    int rc = ANET_OK;
    if (!n) return dispatch(p);
    if (l[0] == ':') return ANET_OK; /* a comment */
    v = (const char *)memchr(l, ':', n);
    fl = v ? (size_t)(v - l) : n;
    if (v) {
        v++;
        if (v < l + n && *v == ' ') v++;
        vl = n - (size_t)(v - l);
    } else {
        v = l + n, vl = 0;
    }
    if (fl == 4 && !memcmp(l, "data", 4)) {
        rc = anet_buf_put(&p->data, v, vl);
        if (!rc) rc = anet_buf_put(&p->data, "\n", 1);
    } else if (fl == 5 && !memcmp(l, "event", 5)) {
        p->type.n = 0;
        rc = anet_buf_put(&p->type, v, vl);
    } else if (fl == 2 && !memcmp(l, "id", 2)) {
        if (!memchr(v, 0, vl)) {
            p->id.n = 0;
            rc = anet_buf_put(&p->id, v, vl);
            if (!rc && !vl && p->id.p) p->id.p[0] = 0;
        }
    } else if (fl == 5 && !memcmp(l, "retry", 5)) {
        uint64_t ms;
        if (anet_digits(v, vl, (uint64_t)1 << 53, &ms)) p->retry = (int64_t)ms;
    }
    return rc;
}

int anet_sse_feed(anet_sse_parser *p, const void *data, size_t n) {
    static const uint8_t BOM[3] = {0xef, 0xbb, 0xbf};
    const uint8_t *s = (const uint8_t *)data;
    size_t i = 0;
    int rc;
    if (!p || (!data && n)) return ANET_ERR_ARG;
    if (p->err) return p->err;
    while (p->bom >= 0 && p->bom < 3 && i < n) { /* the BOM, possibly split across feeds */
        if (s[i] != BOM[p->bom]) {
            int k = p->bom;
            p->bom = -1;
            if (k && (rc = anet_buf_put(&p->line, BOM, (size_t)k)) != 0) return p->err = rc;
            break;
        }
        p->bom++, i++;
        if (p->bom == 3) p->bom = -1;
    }
    for (; i < n; i++) {
        uint8_t c = s[i];
        if (p->bom >= 0 && p->bom < 3) p->bom = -1;
        if (p->cr && c == '\n') {
            p->cr = 0;
            continue;
        }
        p->cr = 0;
        if (c == '\r' || c == '\n') {
            p->cr = c == '\r';
            rc = field(p);
            p->line.n = 0;
            if (rc) return p->err = rc;
            continue;
        }
        if (p->line.n + p->data.n + p->type.n + 1 > p->max) return p->err = ANET_ERR_LIMIT;
        if ((rc = anet_buf_put(&p->line, &c, 1)) != 0) return p->err = rc;
    }
    return ANET_OK;
}
