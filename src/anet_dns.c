/*
 * anet_dns.c - DNS without getaddrinfo: a Sans-I/O RFC 1035 codec (A, AAAA, CNAME, PTR, TXT, SRV)
 * and a resolver. Names: labels of 1..63 printable bytes, at most 255 on the wire; compression
 * pointers only backwards, 32 jumps at most; every count and length checked against the message.
 * Resolution: IP literals, "localhost", the hosts file, then A and AAAA at once over UDP to each
 * server (waits doubling from 500 ms), replies only from the server and only with our id and
 * question, TCP (RFC 7766) when a reply is truncated, CNAME chains followed.
 */
#include "anet_internal.h"

#define DNS_HDR 12
#define DNS_MAX 65535
#define JUMPS 32

/* ------------------------------------------------------------------ names */

static int label_char(int c) { return c > 0x20 && c < 0x7f && c != '.' && c != '\\'; }

/* dotted name to wire labels; "" and "." are the root */
static int put_name(uint8_t *b, size_t cap, size_t *o, const char *name) {
    size_t n = strlen(name), i = 0, start = *o;
    if (n && name[n - 1] == '.') n--;
    if (n > 253) return ANET_ERR_ARG;
    while (i < n) {
        size_t j = i;
        while (j < n && name[j] != '.') {
            if (!label_char((unsigned char)name[j])) return ANET_ERR_ARG;
            j++;
        }
        if (j == i || j - i > 63) return ANET_ERR_ARG;
        if (*o + 1 + (j - i) + 1 > cap) return ANET_ERR_LIMIT;
        b[(*o)++] = (uint8_t)(j - i);
        memcpy(b + *o, name + i, j - i);
        *o += j - i;
        i = j + 1;
        if (j < n && i == n) return ANET_ERR_ARG; /* "a..": empty label */
    }
    if (*o + 1 > cap) return ANET_ERR_LIMIT;
    b[(*o)++] = 0;
    return *o - start > 255 ? ANET_ERR_ARG : ANET_OK;
}

/* a name at *pos (compressed or not) into out[256]; *pos moves past it */
static int get_name(const uint8_t *m, size_t len, size_t *pos, char *out) {
    size_t p = *pos, o = 0, end = 0, lowest = *pos, wire = 1;
    int jumps = 0;
    for (;;) {
        unsigned c;
        if (p >= len) return ANET_ERR_DNS;
        c = m[p];
        if (!c) {
            p++;
            break;
        }
        if ((c & 0xc0) == 0xc0) {
            size_t ptr;
            if (p + 1 >= len) return ANET_ERR_DNS;
            ptr = (size_t)(c & 0x3f) << 8 | m[p + 1];
            if (!jumps) end = p + 2;
            if (ptr >= lowest || ++jumps > JUMPS) return ANET_ERR_DNS; /* backwards only: no loop */
            lowest = p = ptr;
            continue;
        }
        if (c > 63) return ANET_ERR_DNS; /* 0x40 and 0x80: reserved label types */
        if (p + 1 + c > len || (wire += c + 1) > 255) return ANET_ERR_DNS;
        if (o) out[o++] = '.';
        {
            size_t k;
            for (k = 0; k < c; k++) {
                if (!label_char(m[p + 1 + k])) return ANET_ERR_DNS;
                out[o++] = (char)m[p + 1 + k];
            }
        }
        p += 1 + c;
    }
    out[o] = 0;
    *pos = jumps ? end : p;
    return ANET_OK;
}

static int name_eq(const char *a, const char *b) {
    size_t x = strlen(a), y = strlen(b);
    if (x && a[x - 1] == '.') x--;
    if (y && b[y - 1] == '.') y--;
    return x == y && anet_ieqn(a, b, x);
}

static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)(v >> 8), p[1] = (uint8_t)v; }
static unsigned get16(const uint8_t *p) { return (unsigned)p[0] << 8 | p[1]; }

/* ------------------------------------------------------------------ the codec */

int anet_dns_encode_query(uint8_t *buf, size_t cap, size_t *len, uint16_t id, const char *name, uint16_t qtype) {
    size_t o = DNS_HDR;
    int rc;
    if (!buf || !len || !name) return ANET_ERR_ARG;
    *len = 0;
    if (cap < DNS_HDR + 5) return ANET_ERR_LIMIT;
    memset(buf, 0, DNS_HDR);
    put16(buf, id);
    put16(buf + 2, 0x0100); /* RD */
    put16(buf + 4, 1);
    if ((rc = put_name(buf, cap, &o, name)) != 0) return rc;
    if (o + 4 > cap) return ANET_ERR_LIMIT;
    put16(buf + o, qtype), put16(buf + o + 2, 1);
    *len = o + 4;
    return ANET_OK;
}

int anet_dns_encode_reply(uint8_t *buf, size_t cap, size_t *len, uint16_t id, const char *qname, uint16_t qtype, int rcode, int tc,
                          const anet_dns_rr *rr, size_t n) {
    size_t o, i;
    int rc;
    if (!buf || !len || !qname || (!rr && n) || rcode < 0 || rcode > 15 || n > 0xffff) return ANET_ERR_ARG;
    if ((rc = anet_dns_encode_query(buf, cap, &o, id, qname, qtype)) != 0) return rc;
    put16(buf + 2, 0x8180u | (tc ? 0x0200u : 0) | (unsigned)rcode);
    put16(buf + 6, (unsigned)n);
    for (i = 0; i < n; i++) {
        const anet_dns_rr *r = &rr[i];
        size_t rd;
        if (name_eq(r->name, qname)) {
            if (o + 2 > cap) return ANET_ERR_LIMIT;
            put16(buf + o, 0xc00c), o += 2;
        } else if ((rc = put_name(buf, cap, &o, r->name)) != 0) {
            return rc;
        }
        if (o + 10 > cap) return ANET_ERR_LIMIT;
        put16(buf + o, r->type), put16(buf + o + 2, r->rclass ? r->rclass : 1);
        buf[o + 4] = (uint8_t)(r->ttl >> 24), buf[o + 5] = (uint8_t)(r->ttl >> 16), buf[o + 6] = (uint8_t)(r->ttl >> 8), buf[o + 7] = (uint8_t)r->ttl;
        o += 10, rd = o;
        switch (r->type) {
        case ANET_DNS_A:
        case ANET_DNS_AAAA: {
            size_t k = r->type == ANET_DNS_A ? 4 : 16;
            if (o + k > cap) return ANET_ERR_LIMIT;
            memcpy(buf + o, r->ip, k), o += k;
            break;
        }
        case ANET_DNS_SRV:
            if (o + 6 > cap) return ANET_ERR_LIMIT;
            put16(buf + o, r->priority), put16(buf + o + 2, r->weight), put16(buf + o + 4, r->port), o += 6;
            /* fall through */
        case ANET_DNS_CNAME:
        case ANET_DNS_PTR:
            if (r->type != ANET_DNS_SRV && name_eq(r->target, qname)) {
                if (o + 2 > cap) return ANET_ERR_LIMIT;
                put16(buf + o, 0xc00c), o += 2;
            } else if ((rc = put_name(buf, cap, &o, r->target)) != 0) {
                return rc;
            }
            break;
        case ANET_DNS_TXT: {
            size_t t = 0;
            do {
                size_t k = r->txt_len - t > 255 ? 255 : r->txt_len - t;
                if (o + 1 + k > cap) return ANET_ERR_LIMIT;
                buf[o++] = (uint8_t)k;
                memcpy(buf + o, r->txt + t, k), o += k, t += k;
            } while (t < r->txt_len);
            break;
        }
        default: return ANET_ERR_UNSUPPORTED;
        }
        if (o - rd > 0xffff) return ANET_ERR_LIMIT;
        put16(buf + rd - 2, (unsigned)(o - rd));
    }
    *len = o;
    return ANET_OK;
}

/* one resource record at *pos; into r when r is not NULL */
static int get_rr(const uint8_t *m, size_t len, size_t *pos, anet_dns_rr *r) {
    char name[256];
    size_t p = *pos, rdl, end;
    unsigned type;
    int rc;
    if ((rc = get_name(m, len, &p, name)) != 0) return rc;
    if (p + 10 > len) return ANET_ERR_DNS;
    type = get16(m + p);
    rdl = get16(m + p + 8);
    end = p + 10 + rdl;
    if (end > len) return ANET_ERR_DNS;
    if (r) {
        memset(r, 0, sizeof *r);
        memcpy(r->name, name, strlen(name) + 1);
        r->type = (uint16_t)type, r->rclass = (uint16_t)get16(m + p + 2);
        r->ttl = (uint32_t)m[p + 4] << 24 | (uint32_t)m[p + 5] << 16 | (uint32_t)m[p + 6] << 8 | m[p + 7];
    }
    p += 10;
    switch (type) {
    case ANET_DNS_A:
    case ANET_DNS_AAAA:
        if (rdl != (type == ANET_DNS_A ? 4u : 16u)) return ANET_ERR_DNS;
        if (r) memcpy(r->ip, m + p, rdl);
        break;
    case ANET_DNS_SRV:
        if (rdl < 7) return ANET_ERR_DNS;
        if (r) r->priority = (uint16_t)get16(m + p), r->weight = (uint16_t)get16(m + p + 2), r->port = (uint16_t)get16(m + p + 4);
        p += 6;
        /* fall through */
    case ANET_DNS_CNAME:
    case ANET_DNS_PTR: {
        char t[256];
        size_t q = p;
        if ((rc = get_name(m, end, &q, t)) != 0) return rc; /* the name ends inside the record */
        if (q != end) return ANET_ERR_DNS;
        if (r) memcpy(r->target, t, strlen(t) + 1);
        break;
    }
    case ANET_DNS_TXT:
        if (!rdl) return ANET_ERR_DNS;
        while (p < end) {
            size_t k = m[p++];
            if (p + k > end) return ANET_ERR_DNS;
            if (r) {
                size_t room = sizeof r->txt - 1 - r->txt_len, c = k < room ? k : room;
                memcpy(r->txt + r->txt_len, m + p, c);
                r->txt_len += c;
                if (c < k) r->txt_cut = 1;
            }
            p += k;
        }
        break;
    default: break; /* other types: skipped whole */
    }
    *pos = end;
    return ANET_OK;
}

int anet_dns_decode(const uint8_t *msg, size_t len, anet_dns_msg *m, anet_dns_rr *rr, size_t max, size_t *n) {
    size_t p = DNS_HDR, i, total, qd;
    int rc;
    if (n) *n = 0;
    if (!msg || !m || (!rr && max)) return ANET_ERR_ARG;
    memset(m, 0, sizeof *m);
    if (len < DNS_HDR || len > DNS_MAX) return ANET_ERR_DNS;
    m->id = (uint16_t)get16(msg), m->flags = (uint16_t)get16(msg + 2);
    m->qr = m->flags >> 15, m->tc = (m->flags >> 9) & 1, m->rcode = m->flags & 15;
    qd = get16(msg + 4);
    m->n_answer = get16(msg + 6), m->n_authority = get16(msg + 8), m->n_additional = get16(msg + 10);
    if (qd > 1) return ANET_ERR_DNS;
    if (qd) {
        if ((rc = get_name(msg, len, &p, m->qname)) != 0) return rc;
        if (p + 4 > len) return ANET_ERR_DNS;
        m->qtype = (uint16_t)get16(msg + p), m->qclass = (uint16_t)get16(msg + p + 2);
        p += 4;
    }
    if (m->tc) return ANET_OK; /* truncated: the records are not read (TCP gets them whole) */
    total = m->n_answer + m->n_authority + m->n_additional;
    if (total * 11 > len - p) return ANET_ERR_DNS; /* more records than the message can hold */
    for (i = 0; i < total; i++) {
        anet_dns_rr *r = i < m->n_answer && n && *n < max ? &rr[*n] : 0;
        if ((rc = get_rr(msg, len, &p, r)) != 0) {
            if (n) *n = 0;
            return rc;
        }
        if (r) (*n)++;
    }
    return ANET_OK;
}

int anet_dns_decode_reply(const uint8_t *msg, size_t len, uint16_t id, const char *qname, uint16_t qtype, anet_dns_msg *m, anet_dns_rr *rr,
                          size_t max, size_t *n) {
    int rc;
    if (!qname) return ANET_ERR_ARG;
    if (len >= 2 && get16(msg) != id) return ANET_ERR_DNS; /* not ours: never even parsed */
    if ((rc = anet_dns_decode(msg, len, m, rr, max, n)) != 0) return rc;
    if (!m->qr || m->id != id || ((m->flags >> 11) & 15) != 0 || !name_eq(m->qname, qname) || m->qtype != qtype || m->qclass != 1) {
        if (n) *n = 0;
        return ANET_ERR_DNS;
    }
    return ANET_OK;
}

/* ------------------------------------------------------------------ hosts and servers */

static int add_addr(anet_addr *out, size_t max, size_t *n, const anet_addr *a) {
    size_t i;
    for (i = 0; i < *n; i++)
        if (out[i].family == a->family && !memcmp(out[i].ip, a->ip, 16)) return 0;
    if (*n >= max) return 0;
    out[(*n)++] = *a;
    return 1;
}

static int hosts_lookup(const char *path, const char *host, int family, anet_addr *out, size_t max, size_t *n) {
    char hp[300], *t, *line;
    size_t len;
    if (!path) {
        if (anet_os_hosts_path(hp, sizeof hp)) return 0;
        path = hp;
    }
    if (anet_os_read_file(path, 1u << 20, &t, &len) != ANET_OK) return 0;
    for (line = t; *line;) {
        char *e = strchr(line, '\n'), *c, *tok, *ip = 0;
        anet_addr a;
        if (e) *e = 0;
        if ((c = strchr(line, '#')) != 0) *c = 0;
        for (tok = line; *tok;) {
            char *w;
            while (*tok == ' ' || *tok == '\t' || *tok == '\r') tok++;
            if (!*tok) break;
            for (w = tok; *w && *w != ' ' && *w != '\t' && *w != '\r'; w++) {}
            if (*w) *w++ = 0;
            if (!ip) {
                ip = tok;
                if (anet_addr_parse(&a, ip, 0) != ANET_OK) break;
            } else if (name_eq(tok, host) && (!family || a.family == family)) {
                add_addr(out, max, n, &a);
                break;
            }
            tok = w;
        }
        if (!e) break;
        line = e + 1;
    }
    anet_free(t);
    return *n > 0;
}

int anet_dns_system_servers(anet_addr *out, size_t max, size_t *n) {
    if (!out || !n) return ANET_ERR_ARG;
    return anet_os_dns_servers(out, max, n);
}

/* ------------------------------------------------------------------ queries over UDP and TCP */

#define RR_EACH 32

typedef struct dq {
    uint16_t type, id;
    int done, rcode, tc, via_tcp;
    anet_dns_msg m;
    anet_dns_rr *rr;
    size_t n;
    anet_addr from;
} dq;

static uint16_t new_id(void) {
    uint8_t b[2];
    if (anet_random(b, 2) != ANET_OK) {
        uint64_t t = anet_os_now_ns();
        b[0] = (uint8_t)(t ^ (t >> 17)), b[1] = (uint8_t)((t >> 8) ^ (t >> 29));
    }
    return (uint16_t)(b[0] << 8 | b[1]);
}

static int tcp_query(const anet_addr *srv, const char *name, dq *q, uint64_t dl) {
    uint8_t *buf;
    size_t len, got, need = 0, off = 0; /* set before use; GCC -Os cannot tell */
    anet_sock *s;
    int rc;
    if (!(buf = (uint8_t *)anet_alloc(DNS_MAX + 2))) return ANET_ERR_NOMEM;
    if ((rc = anet_dns_encode_query(buf + 2, 512, &len, q->id, name, q->type)) != 0) goto done;
    put16(buf, (unsigned)len);
    if ((rc = anet_tcp_connect(&s, srv, anet_left(dl))) != 0) goto done;
    if ((rc = anet_tcp_write(s, buf, len + 2, &got, anet_left(dl))) == 0) {
        need = 2;
        while (off < need) { /* the 2-byte length, then the message */
            if ((rc = anet_tcp_read(s, buf + off, need - off, &got, anet_left(dl))) != ANET_OK) {
                if (rc == ANET_CLOSED || rc == ANET_WANT_READ) rc = ANET_ERR_DNS;
                break;
            }
            off += got;
            if (off == 2 && need == 2) {
                need = 2 + get16(buf);
                if (need < 2 + DNS_HDR) rc = ANET_ERR_DNS;
                if (rc) break;
            }
        }
    }
    anet_tcp_close(s);
    if (!rc) {
        rc = anet_dns_decode_reply(buf + 2, need - 2, q->id, name, q->type, &q->m, q->rr, RR_EACH, &q->n);
        if (!rc) q->done = 1, q->rcode = q->m.rcode, q->via_tcp = 1, q->from = *srv;
    }
done:
    anet_free(buf);
    return rc;
}

/* every query of qs to the servers until each has an answer: ANET_OK when at least one is done */
static int run(const char *name, dq *qs, int nq, const anet_dns_opts *o) {
    anet_addr sys[8];
    const anet_addr *srv = o && o->n_servers ? o->servers : sys;
    size_t ns = o && o->n_servers ? o->n_servers : 0, si;
    int attempts = o && o->attempts > 0 ? o->attempts : 2, a, i, last = ANET_ERR_DNS;
    uint64_t dl = anet_deadline(o && o->timeout_ms > 0 ? o->timeout_ms : 5000);
    uint8_t buf[4096];
    if (!ns && anet_os_dns_servers(sys, 8, &ns) != ANET_OK) return ANET_ERR_DNS;
    for (i = 0; i < nq; i++) qs[i].id = new_id(), qs[i].done = 0, qs[i].n = 0;
    for (a = 0; a < attempts; a++) {
        for (si = 0; si < ns; si++) {
            anet_sock *s = 0;
            int pending = 0, wait = 500 << (a < 4 ? a : 4);
            uint64_t until;
            if (!anet_left(dl)) return ANET_ERR_TIMEOUT;
            if (o && o->tcp) {
                for (i = 0; i < nq; i++)
                    if (!qs[i].done) {
                        int rc = tcp_query(&srv[si], name, &qs[i], dl);
                        if (rc) last = rc;
                    }
            } else {
                if (anet_udp_open(&s, srv[si].family) != ANET_OK) continue;
                for (i = 0; i < nq; i++) {
                    size_t len;
                    if (qs[i].done) continue;
                    if (anet_dns_encode_query(buf, sizeof buf, &len, qs[i].id, name, qs[i].type) != ANET_OK) {
                        anet_udp_close(s);
                        return ANET_ERR_ARG;
                    }
                    if (anet_udp_send(s, buf, len, &srv[si]) == ANET_OK) pending++;
                }
                until = anet_now_ms() + (uint64_t)wait;
                if (until > dl) until = dl;
                while (pending) {
                    size_t got;
                    anet_addr from;
                    int rc = anet_udp_recv(s, buf, sizeof buf, &got, &from, anet_left(until));
                    if (rc != ANET_OK) break;
                    if (from.family != srv[si].family || memcmp(from.ip, srv[si].ip, from.family == ANET_AF_INET ? 4 : 16) || from.port != srv[si].port) continue; /* not the server */
                    for (i = 0; i < nq; i++) {
                        if (qs[i].done || got < 2 || get16(buf) != qs[i].id) continue;
                        if (anet_dns_decode_reply(buf, got, qs[i].id, name, qs[i].type, &qs[i].m, qs[i].rr, RR_EACH, &qs[i].n) != ANET_OK) continue;
                        pending--;
                        if (qs[i].m.tc) { /* RFC 7766: the whole answer over TCP */
                            if ((rc = tcp_query(&srv[si], name, &qs[i], dl)) != 0) last = rc;
                        } else {
                            qs[i].done = 1, qs[i].rcode = qs[i].m.rcode, qs[i].from = srv[si];
                        }
                        break;
                    }
                }
                anet_udp_close(s);
            }
            for (i = 0; i < nq; i++) /* SERVFAIL, REFUSED and the like: ask the next server */
                if (qs[i].done && qs[i].rcode != 0 && qs[i].rcode != 3) qs[i].done = 0, last = ANET_ERR_DNS;
            for (i = 0; i < nq && qs[i].done; i++) {}
            if (i == nq) return ANET_OK;
        }
    }
    for (i = 0; i < nq; i++)
        if (qs[i].done) return ANET_OK;
    return anet_left(dl) ? last : ANET_ERR_TIMEOUT;
}

int anet_dns_query(const char *name, uint16_t qtype, const anet_dns_opts *o, anet_dns_msg *m, anet_dns_rr *rr, size_t max, size_t *n,
                   anet_addr *used, int *via_tcp) {
    dq q;
    int rc;
    uint8_t probe[300];
    size_t pl;
    if (n) *n = 0;
    if (!name || !m || !n || (!rr && max)) return ANET_ERR_ARG;
    if ((rc = anet_dns_encode_query(probe, sizeof probe, &pl, 0, name, qtype)) != 0) return rc;
    memset(&q, 0, sizeof q);
    q.type = qtype;
    if (!(q.rr = (anet_dns_rr *)anet_alloc(RR_EACH * sizeof *q.rr))) return ANET_ERR_NOMEM;
    rc = run(name, &q, 1, o);
    if (!rc) {
        *m = q.m;
        *n = q.n < max ? q.n : max;
        if (*n) memcpy(rr, q.rr, *n * sizeof *rr);
        if (used) *used = q.from;
        if (via_tcp) *via_tcp = q.via_tcp;
        if (q.rcode == 3) rc = ANET_ERR_DNS;
    }
    anet_free(q.rr);
    return rc;
}

/* addresses for name (and the CNAME chain from it) out of a reply */
static void collect(const dq *q, const char *name, anet_addr *out, size_t max, size_t *n, char *cname) {
    char chain[8][256];
    size_t nc = 1, i, k;
    memcpy(chain[0], name, strlen(name) + 1);
    cname[0] = 0;
    for (k = 0; k < 8 && nc < 8; k++) { /* follow CNAMEs inside the answer */
        size_t before = nc;
        for (i = 0; i < q->n && nc < 8; i++) {
            const anet_dns_rr *r = &q->rr[i];
            if (r->type == ANET_DNS_CNAME && name_eq(r->name, chain[nc - 1])) memcpy(chain[nc++], r->target, strlen(r->target) + 1);
        }
        if (nc == before) break;
    }
    if (nc > 1) memcpy(cname, chain[nc - 1], strlen(chain[nc - 1]) + 1);
    for (i = 0; i < q->n; i++) {
        const anet_dns_rr *r = &q->rr[i];
        anet_addr a;
        if ((r->type != ANET_DNS_A && r->type != ANET_DNS_AAAA) || r->type != q->type) continue;
        for (k = 0; k < nc && !name_eq(r->name, chain[k]); k++) {}
        if (k == nc) continue;
        memset(&a, 0, sizeof a);
        a.family = r->type == ANET_DNS_A ? ANET_AF_INET : ANET_AF_INET6;
        memcpy(a.ip, r->ip, r->type == ANET_DNS_A ? 4 : 16);
        add_addr(out, max, n, &a);
    }
}

int anet_dns_resolve(const char *host, int family, anet_addr *out, size_t max, size_t *n, const anet_dns_opts *o) {
    char name[256], next[256];
    dq q[2];
    size_t hl, i;
    int rc = ANET_ERR_DNS, depth, nq;
    anet_addr lit;
    if (n) *n = 0;
    if (!host || !out || !n || !max || (family && family != ANET_AF_INET && family != ANET_AF_INET6)) return ANET_ERR_ARG;
    hl = strlen(host);
    if (!hl || hl > 255) return ANET_ERR_ARG;
    if (host[0] == '[' && host[hl - 1] == ']') { /* [IPv6] */
        char t[64];
        if (hl - 2 >= sizeof t) return ANET_ERR_ARG;
        memcpy(t, host + 1, hl - 2), t[hl - 2] = 0;
        if (anet_addr_parse(&lit, t, 0) != ANET_OK) return ANET_ERR_ARG;
    } else if (anet_addr_parse(&lit, host, 0) != ANET_OK) {
        lit.family = 0;
    }
    if (lit.family) {
        if (family && lit.family != family) return ANET_ERR_DNS;
        out[0] = lit, *n = 1;
        return ANET_OK;
    }
    if (anet_ieq(host, "localhost") || anet_ieq(host, "localhost.") || (hl > 10 && anet_ieq(host + hl - 10, ".localhost"))) {
        anet_addr a;
        if (family != ANET_AF_INET) anet_addr_parse(&a, "::1", 0), add_addr(out, max, n, &a);
        if (family != ANET_AF_INET6) anet_addr_parse(&a, "127.0.0.1", 0), add_addr(out, max, n, &a);
        return ANET_OK;
    }
    if (!(o && o->no_hosts) && hosts_lookup(o ? o->hosts_path : 0, host, family, out, max, n)) {
        anet_addr_sort(out, *n);
        return ANET_OK;
    }
    memset(q, 0, sizeof q);
    if (!(q[0].rr = (anet_dns_rr *)anet_alloc(2 * RR_EACH * sizeof *q[0].rr))) return ANET_ERR_NOMEM;
    q[1].rr = q[0].rr + RR_EACH;
    if (anet_copy(name, sizeof name, host, hl)) {
        anet_free(q[0].rr);
        return ANET_ERR_ARG;
    }
    for (depth = 0; depth < 4; depth++) {
        nq = 0;
        if (family != ANET_AF_INET) q[nq++].type = ANET_DNS_AAAA;
        if (family != ANET_AF_INET6) q[nq++].type = ANET_DNS_A;
        if ((rc = run(name, q, nq, o)) != 0) break;
        next[0] = 0;
        for (i = 0; i < (size_t)nq; i++) {
            char cn[256];
            if (!q[i].done || q[i].rcode) continue;
            collect(&q[i], name, out, max, n, cn);
            if (cn[0]) memcpy(next, cn, sizeof cn);
        }
        if (*n || !next[0]) break;
        memcpy(name, next, sizeof name); /* only a CNAME came back: ask for its target */
    }
    anet_free(q[0].rr);
    if (rc) return rc;
    if (!*n) return ANET_ERR_DNS;
    anet_addr_sort(out, *n);
    return ANET_OK;
}
