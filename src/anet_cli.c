/*
 * anet_cli.c - acuens-net, the command line: dns, get, req, ws, serve, loopback, --selftest,
 * --bench, --version, --help. All but --version and --help take --json, anywhere on the line:
 * exactly one RFC 8259 object on stdout ("schema": "acuens-net/1", "version", "command", "ok"),
 * errors too, and nothing on stderr; without --json the same fields print as "key: value" lines
 * (get and req print the body itself). Exit status: 0 success, 1 a network, file or runtime
 * error, 2 bad arguments: an option given twice (but -H), an option of another command, a value
 * that starts with "-", a number that is not a whole decimal in its range, a missing or extra
 * argument. After "--" every argument is positional. Windows: UTF-8 arguments through wmain,
 * UTF-8 output, LF line ends. Proxies come from --proxy, else from the environment.
 */
#include "anet_internal.h"

#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#endif

/* ------------------------------------------------------------------ output */

typedef struct out {
    char *p;
    size_t n, cap;
    int oom, json;
    const char *cmd;
} out;

static void put(out *o, const char *s, size_t n) {
    if (o->oom) return;
    if (o->n + n + 1 > o->cap) {
        size_t cap = o->cap ? o->cap : 4096;
        char *q;
        while (cap < o->n + n + 1) cap *= 2;
        if (!(q = (char *)realloc(o->p, cap))) {
            o->oom = 1;
            return;
        }
        o->p = q, o->cap = cap;
    }
    memcpy(o->p + o->n, s, n);
    o->n += n;
    o->p[o->n] = 0;
}

static void puts_(out *o, const char *s) { put(o, s, strlen(s)); }

static void putf(out *o, const char *fmt, ...) {
    char b[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    if (n > 0) put(o, b, (size_t)n < sizeof b ? (size_t)n : sizeof b - 1);
}

/* bytes as whole UTF-8 (bad bytes become '?'), cut after max bytes at a character with "..." */
static void text(out *o, const char *s, size_t n, size_t max) {
    const unsigned char *p = (const unsigned char *)s;
    size_t i = 0, used = 0;
    while (i < n) {
        size_t k = anet_utf8_len(p + i, n - i);
        if (used + (k ? k : 1) > max) {
            put(o, "...", 3);
            return;
        }
        if (!k) {
            put(o, "?", 1), i++, used++;
            continue;
        }
        if (o->json && (p[i] == '"' || p[i] == '\\')) {
            put(o, "\\", 1), put(o, s + i, 1);
        } else if (p[i] < 0x20 || p[i] == 0x7f) {
            if (o->json) putf(o, p[i] == '\n' ? "\\n" : "\\u%04x", p[i]);
            else put(o, p[i] == '\n' || p[i] == '\t' ? s + i : "?", 1);
        } else {
            put(o, s + i, k);
        }
        i += k, used += k;
    }
}

static void jstr(out *o, const char *s, size_t n, size_t max) {
    if (o->json) put(o, "\"", 1);
    text(o, s, n, max);
    if (o->json) put(o, "\"", 1);
}

#define JS(o, s) jstr((o), (s), strlen(s), 4096)

/* fields: ,"k": in JSON, "k: " lines otherwise */
static void key(out *o, const char *k) {
    if (o->json) put(o, ",\"", 2), puts_(o, k), put(o, "\":", 2);
    else puts_(o, k), put(o, ": ", 2);
}

static void endf(out *o) {
    if (!o->json) put(o, "\n", 1);
}

static void fstr(out *o, const char *k, const char *v) {
    key(o, k);
    if (v) JS(o, v);
    else puts_(o, o->json ? "null" : "-");
    endf(o);
}

static void fnum(out *o, const char *k, const char *fmt, double v) {
    key(o, k);
    putf(o, fmt, v);
    endf(o);
}

static void fint(out *o, const char *k, long long v) {
    key(o, k);
    putf(o, "%lld", v);
    endf(o);
}

static void fbool(out *o, const char *k, int v) {
    key(o, k);
    puts_(o, v < 0 ? (o->json ? "null" : "-") : v ? "true" : "false");
    endf(o);
}

static void b64(out *o, const uint8_t *d, size_t n) {
    char t[400];
    size_t i;
    if (o->json) put(o, "\"", 1);
    for (i = 0; i < n; i += 297) put(o, t, anet_b64_encode(t, d + i, n - i < 297 ? n - i : 297));
    if (o->json) put(o, "\"", 1);
}

static void head(out *o, const char *cmd, int json) {
    memset(o, 0, sizeof *o);
    o->json = json, o->cmd = cmd;
    if (json) puts_(o, "{\"schema\":\"" ANET_SCHEMA "\",\"version\":\"" ANET_VERSION "\",\"command\":"), JS(o, cmd), puts_(o, ",\"ok\":true");
}

static int flush_out(out *o, FILE *f) {
    int rc = 0;
    if (o->json && !o->oom) puts_(o, "}\n");
    if (o->oom) {
        const char *s = o->cmd ? o->cmd : "";
        if (o->json) {
            fputs("{\"schema\":\"" ANET_SCHEMA "\",\"version\":\"" ANET_VERSION "\",\"command\":\"", stdout);
            for (; *s; s++) fputc(*s >= 0x20 && *s < 0x7f && *s != '"' && *s != '\\' ? *s : '?', stdout);
            fputs("\",\"ok\":false,\"error\":\"out of memory\"}\n", stdout);
        } else {
            fputs("acuens-net: out of memory\n", stderr);
        }
        rc = 1;
    } else if (o->n && fwrite(o->p, 1, o->n, f) != o->n) {
        rc = 1;
    }
    fflush(f);
    free(o->p);
    memset(o, 0, sizeof *o);
    return rc;
}

static int fail(int code, int json, const char *cmd, const char *msg) {
    out o;
    head(&o, cmd, json);
    if (json) {
        o.n -= 4; /* "true" becomes false */
        puts_(&o, "false");
        fstr(&o, "error", msg);
        flush_out(&o, stdout);
    } else {
        puts_(&o, "acuens-net: ");
        JS(&o, msg);
        puts_(&o, "\n");
        flush_out(&o, stderr);
    }
    return code;
}

/* "reason: thing", the thing whole UTF-8 and at most 300 bytes */
static int why(char *buf, size_t cap, const char *reason, const char *thing) {
    out o;
    memset(&o, 0, sizeof o);
    puts_(&o, reason);
    if (thing) puts_(&o, ": "), text(&o, thing, strlen(thing), 300);
    snprintf(buf, cap, "%s", o.oom ? reason : o.p);
    free(o.p);
    return -1;
}

/* ------------------------------------------------------------------ files */

static FILE *open_file(const char *path, const char *mode) {
#if defined(_WIN32)
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    WCHAR *w, wm[3];
    FILE *f;
    if (n <= 0) {
        errno = ENOENT;
        return NULL;
    }
    if (!(w = (WCHAR *)malloc((size_t)n * sizeof *w))) return NULL;
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, n);
    wm[0] = (WCHAR)mode[0], wm[1] = (WCHAR)mode[1], wm[2] = 0;
    f = _wfopen(w, wm);
    free(w);
    return f;
#else
    return fopen(path, mode);
#endif
}

static int read_all(const char *path, size_t max, char **data, size_t *len, char *err, size_t cap) {
    FILE *f = open_file(path, "rb");
    size_t n = 0, sz = 65536;
    char *b = 0, *nb;
    *data = 0, *len = 0;
    if (!f) return why(err, cap, errno == ENOENT ? "cannot open (not found)" : "cannot open", path);
    for (;;) {
        if (!(nb = (char *)realloc(b, sz + 1))) {
            free(b), fclose(f);
            return why(err, cap, "out of memory", 0);
        }
        b = nb;
        n += fread(b + n, 1, sz - n, f);
        if (n < sz || ferror(f)) break;
        if (sz >= max) {
            free(b), fclose(f);
            return why(err, cap, "file too large", path);
        }
        sz *= 2;
    }
    if (ferror(f)) {
        free(b), fclose(f);
        return why(err, cap, "cannot read (a directory or a device?)", path);
    }
    fclose(f);
    b[n] = 0;
    *data = b, *len = n;
    return 0;
}

/* ------------------------------------------------------------------ arguments */

static const char CMDS[] = "dns\0get\0req\0ws\0serve\0loopback\0--selftest\0--bench\0";
enum { C_DNS, C_GET, C_REQ, C_WS, C_SERVE, C_LOOP, C_SELF, C_BENCH, NCMD };
static const char NPOS[NCMD] = {1, 1, 2, 1, 0, 0, 0, 0};
static const char ONAMES[] = "-H\0--type\0--server\0--tcp\0--timeout\0--http1\0--http2\0--ca\0--insecure\0--proxy\0--follow\0--out\0--sse\0--data\0"
                             "--data-file\0--send\0--bind\0--dir\0--tls-cert\0--tls-key\0--echo-ws\0--sse-demo\0--max-requests\0--tls\0--ws\0"
                             "--gzip\0--ipc\0--streams\0--bytes\0";
enum { O_H, O_TYPE, O_SERVER, O_TCP, O_TIMEOUT, O_HTTP1, O_HTTP2, O_CA, O_INSECURE, O_PROXY, O_FOLLOW, O_OUT, O_SSE, O_DATA, O_DATAFILE, O_SEND,
       O_BIND, O_DIR, O_CERT, O_KEY, O_ECHOWS, O_SSEDEMO, O_MAXREQ, O_TLS, O_WS, O_GZIP, O_IPC, O_STREAMS, O_BYTES, NOPT };
#define B(c) (1u << (c))
#define WEB (B(C_GET) | B(C_REQ))
#define NETC (WEB | B(C_WS))
/* commands, then kind: 0 flag, 1 text, 2 number, 3 repeatable -H */
static const uint16_t OMASK[NOPT] = {NETC, B(C_DNS), B(C_DNS), B(C_DNS), NETC | B(C_DNS), WEB, WEB | B(C_SERVE) | B(C_LOOP), NETC, NETC, NETC, WEB, WEB,
                                     WEB | B(C_LOOP), B(C_REQ), B(C_REQ), B(C_WS), B(C_SERVE), B(C_SERVE), B(C_SERVE), B(C_SERVE), B(C_SERVE),
                                     B(C_SERVE), B(C_SERVE), B(C_LOOP), B(C_LOOP), B(C_LOOP), B(C_LOOP), B(C_LOOP), B(C_LOOP)};
static const char OKIND[NOPT] = {3, 1, 1, 0, 2, 0, 0, 1, 0, 1, 2, 1, 0, 1, 1, 1, 1, 1, 1, 1, 0, 0, 2, 0, 0, 0, 0, 2, 2};
static const int64_t HI[NOPT] = {0, 0, 0, 0, 3600000, 0, 0, 0, 0, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1000000000, 0, 0, 0, 0, 64, 1073741824};
static const char TYPES[] = "A\0AAAA\0CNAME\0TXT\0SRV\0PTR\0";
static const uint16_t TYPEV[6] = {ANET_DNS_A, ANET_DNS_AAAA, ANET_DNS_CNAME, ANET_DNS_TXT, ANET_DNS_SRV, ANET_DNS_PTR};

#define MAX_H 64

typedef struct args {
    const char *cmd, *pos[2], *str[NOPT];
    int ci, npos, json, set[NOPT];
    int64_t num[NOPT];
    anet_header h[MAX_H];
    char *hbuf[MAX_H];
    size_t nh;
    uint16_t qtype;   /* dns --type */
    anet_addr addr;   /* dns --server, serve --bind */
    anet_proxy proxy; /* --proxy */
} args;

static int find(const char *names, const char *s) {
    int k = 0;
    for (; *names && strcmp(s, names); k++) names += strlen(names) + 1;
    return k;
}

static int whole(const char *s, int64_t *v) {
    int64_t x = 0;
    if (!*s) return 0;
    for (; *s; s++) {
        if (*s < '0' || *s > '9' || x > (INT64_MAX - 9) / 10) return 0;
        x = x * 10 + (*s - '0');
    }
    *v = x;
    return 1;
}

static void usage(FILE *f) {
    fputs("acuens-net " ANET_VERSION " - DNS, HTTP/1.1, HTTP/2, SSE, WebSocket and TLS 1.3 in pure C99\n\nusage:\n"
          "  acuens-net dns HOST [--type A|AAAA|CNAME|TXT|SRV|PTR] [--server IP[:PORT]] [--tcp] [--timeout MS]\n"
          "  acuens-net get URL [-H \"K: V\"]... [--http1|--http2] [--ca PEM] [--insecure] [--proxy URL] [--follow N]\n"
          "             [--timeout MS] [--out PATH] [--sse]\n"
          "  acuens-net req METHOD URL [the options of get] [--data TEXT|--data-file PATH]\n"
          "  acuens-net ws URL [-H \"K: V\"]... [--send TEXT] [--ca PEM] [--insecure] [--proxy URL] [--timeout MS]\n"
          "  acuens-net serve [--bind ADDR:PORT] [--dir ROOT] [--tls-cert PEM --tls-key PEM] [--http2] [--echo-ws]\n"
          "             [--sse-demo] [--max-requests N]\n"
          "  acuens-net loopback [--tls] [--http2] [--ws] [--sse] [--gzip] [--ipc] [--streams N] [--bytes N]\n"
          "  acuens-net --selftest | --bench | --version | --help\n\n"
          "All but --version and --help take --json (one object on stdout, errors too). A value never\n"
          "starts with \"-\"; after \"--\" all is positional. Exit: 0 ok, 1 error, 2 bad arguments.\n",
          f);
}

static int parse(int argc, char **argv, args *a, char *err, size_t cap) {
    int i, k, dd = 0;
    const char *url;
    memset(a, 0, sizeof *a);
    a->ci = -1;
    for (i = 1; i < argc; i++) {
        const char *s = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!dd && !strcmp(s, "--json")) {
            if (a->json) return why(err, cap, "option given twice: --json", 0);
            a->json = 1;
            continue;
        }
        if (!a->cmd) {
            if ((a->ci = find(CMDS, s)) == NCMD) return a->ci = -1, why(err, cap, "unknown command", s);
            a->cmd = s;
            continue;
        }
        if (!dd && !strcmp(s, "--")) {
            dd = 1;
            continue;
        }
        if (dd || s[0] != '-' || !s[1]) {
            if (a->npos < 2) a->pos[a->npos] = s;
            a->npos++;
            continue;
        }
        if ((k = find(ONAMES, s)) == NOPT) return why(err, cap, "unknown option", s);
        if (!((OMASK[k] >> a->ci) & 1)) return why(err, cap, "option not valid for this command", s);
        if (a->set[k] && OKIND[k] != 3) return why(err, cap, "option given twice", s);
        a->set[k] = 1;
        if (!OKIND[k]) continue;
        if (!v || v[0] == '-' || !v[0]) return why(err, cap, "missing value (a value never starts with \"-\") for", s);
        i++;
        a->str[k] = v;
        if (OKIND[k] == 3) { /* -H "Name: value" */
            const char *c = strchr(v, ':');
            size_t nl = c ? (size_t)(c - v) : 0;
            char *b;
            if (a->nh >= MAX_H) return why(err, cap, "too many -H", 0);
            if (!nl || !(b = (char *)malloc(strlen(v) + 2))) return why(err, cap, "bad value for -H (\"Name: value\")", v);
            memcpy(b, v, nl), b[nl] = 0;
            for (c++; *c == ' ' || *c == '\t'; c++) {}
            memcpy(b + nl + 1, c, strlen(c) + 1);
            a->hbuf[a->nh] = b;
            a->h[a->nh].name = b, a->h[a->nh++].value = b + nl + 1;
            if (!anet_http_header_ok(b, b + nl + 1)) return why(err, cap, "bad value for -H (a token name, no CR, LF or NUL)", v);
            for (c = "content-length\0transfer-encoding\0connection\0upgrade\0keep-alive\0"; *c && !anet_ieq(c, b); c += strlen(c) + 1) {}
            if (*c) return why(err, cap, "bad value for -H (framing headers are the library's)", v);
        } else if (OKIND[k] == 2 && (!whole(v, &a->num[k]) || a->num[k] < (k == O_FOLLOW || k == O_BYTES ? 0 : 1) || a->num[k] > HI[k])) {
            char t[80];
            snprintf(t, sizeof t, "bad value for %s (a whole number, %d to %lld)", s, k == O_FOLLOW || k == O_BYTES ? 0 : 1, (long long)HI[k]);
            return why(err, cap, t, v);
        }
    }
    if (!a->cmd) return why(err, cap, "no command (try --help)", 0);
    if (a->npos != NPOS[a->ci]) return why(err, cap, "wrong number of arguments (see --help) for", a->cmd);
    if ((a->set[O_HTTP1] && a->set[O_HTTP2]) || (a->set[O_DATA] && a->set[O_DATAFILE]) || (a->set[O_OUT] && a->set[O_SSE] && a->ci != C_LOOP))
        return why(err, cap, "options that exclude each other: --http1 / --http2, --data / --data-file, --out / --sse", 0);
    if (a->set[O_CERT] != a->set[O_KEY]) return why(err, cap, "--tls-cert and --tls-key go together", 0);
    a->qtype = ANET_DNS_A;
    if (a->set[O_TYPE]) {
        const char *t = TYPES;
        for (k = 0; k < 6 && !anet_ieq(t, a->str[O_TYPE]); k++) t += strlen(t) + 1;
        if (k == 6) return why(err, cap, "bad value for --type (A, AAAA, CNAME, TXT, SRV or PTR)", a->str[O_TYPE]);
        a->qtype = TYPEV[k];
    }
    if (a->set[O_SERVER] && anet_addr_parse(&a->addr, a->str[O_SERVER], 53)) return why(err, cap, "bad value for --server (IP[:PORT])", a->str[O_SERVER]);
    if (a->ci == C_SERVE && anet_addr_parse(&a->addr, a->set[O_BIND] ? a->str[O_BIND] : "127.0.0.1:8080", 8080))
        return why(err, cap, "bad value for --bind (ADDR:PORT)", a->str[O_BIND]);
    if (a->set[O_PROXY] && anet_proxy_parse(&a->proxy, a->str[O_PROXY])) return why(err, cap, "bad value for --proxy (http://, socks5://, socks5h://)", a->str[O_PROXY]);
    if (a->ci == C_DNS && (!a->pos[0][0] || strlen(a->pos[0]) > 253)) return why(err, cap, "bad host name", a->pos[0]);
    if ((url = a->ci == C_REQ ? a->pos[1] : a->ci == C_GET || a->ci == C_WS ? a->pos[0] : 0) != 0) {
        anet_url *u = (anet_url *)malloc(sizeof *u);
        int bad = !u || anet_url_parse(u, url) || !u->host[0] || (strcmp(u->scheme, a->ci == C_WS ? "ws" : "http") && strcmp(u->scheme, a->ci == C_WS ? "wss" : "https"));
        free(u);
        if (bad) return why(err, cap, a->ci == C_WS ? "bad URL (ws:// or wss://)" : "bad URL (http:// or https://)", url);
        if (a->ci == C_REQ && !anet_token_ok(a->pos[0])) return why(err, cap, "bad method", a->pos[0]);
    }
    return 0;
}

static void args_free(args *a) {
    size_t i;
    for (i = 0; i < a->nh; i++) free(a->hbuf[i]);
}

static int tmo(const args *a, int dflt) { return a->set[O_TIMEOUT] ? (int)a->num[O_TIMEOUT] : dflt; }

static const char *ver_name(int v) { return v == 20 ? "2" : v == 10 ? "1.0" : "1.1"; }

/* the CA file (--ca replaces the system roots), --insecure; 0 or -1 with err */
static int tls_opts(const args *a, anet_tls_opts *t, char **ca, char *err, size_t cap) {
    size_t n = 0;
    *ca = 0;
    t->insecure = a->set[O_INSECURE];
    if (!a->set[O_CA]) return 0;
    if (read_all(a->str[O_CA], 16u << 20, ca, &n, err, cap)) return -1;
    t->ca_pem = *ca, t->ca_len = n, t->no_system_roots = 1;
    return 0;
}

static void errtext(char *err, size_t cap, int rc, const char *detail) {
    snprintf(err, cap, "%s%s%s%s", anet_strerror(rc), detail && detail[0] && strcmp(detail, anet_strerror(rc)) ? ": " : "",
             detail && strcmp(detail, anet_strerror(rc)) ? detail : "", rc == ANET_ERR_UNSUPPORTED && !anet_has_tls() ? " (built without TLS)" : "");
}

/* ------------------------------------------------------------------ dns */

static const char *type_name(unsigned t) {
    const char *p = TYPES;
    int k;
    for (k = 0; k < 6; k++, p += strlen(p) + 1)
        if (TYPEV[k] == t) return p;
    return "OTHER";
}

static const char *rcode_name(int r) {
    static const char n[] = "NOERROR\0FORMERR\0SERVFAIL\0NXDOMAIN\0NOTIMP\0REFUSED\0OTHER";
    const char *p = n;
    if (r < 0 || r > 6) r = 6;
    while (r--) p += strlen(p) + 1;
    return p;
}

static int cmd_dns(const args *a) {
    anet_dns_opts o;
    anet_dns_msg m;
    anet_dns_rr *rr;
    anet_addr used;
    size_t n = 0, i;
    int rc, tcp = 0;
    char t[1200];
    out w;
    memset(&o, 0, sizeof o), memset(&m, 0, sizeof m), memset(&used, 0, sizeof used);
    if (a->set[O_SERVER]) o.servers = &a->addr, o.n_servers = 1;
    o.tcp = a->set[O_TCP], o.timeout_ms = tmo(a, 5000);
    if (!(rr = (anet_dns_rr *)malloc(ANET_DNS_MAX_RR * sizeof *rr))) return fail(1, a->json, "dns", "out of memory");
    if ((rc = anet_dns_query(a->pos[0], a->qtype, &o, &m, rr, ANET_DNS_MAX_RR, &n, &used, &tcp)) != 0) {
        free(rr);
        errtext(t, sizeof t, rc, rc == ANET_ERR_DNS && m.qr ? rcode_name(m.rcode) : rc == ANET_ERR_ARG ? "bad host name" : 0);
        return fail(1, a->json, "dns", t);
    }
    head(&w, "dns", a->json);
    fstr(&w, "host", a->pos[0]);
    fstr(&w, "type", type_name(a->qtype));
    anet_addr_format(&used, t, sizeof t, 1);
    fstr(&w, "server", t);
    fstr(&w, "transport", tcp ? "tcp" : "udp");
    fstr(&w, "rcode", rcode_name(m.rcode));
    key(&w, "answers");
    if (w.json) puts_(&w, "[");
    else putf(&w, "%lu\n", (unsigned long)n);
    for (i = 0; i < n; i++) {
        const anet_dns_rr *r = &rr[i];
        anet_addr ad;
        memset(&ad, 0, sizeof ad);
        t[0] = 0;
        if (r->type == ANET_DNS_A || r->type == ANET_DNS_AAAA) {
            ad.family = r->type == ANET_DNS_A ? ANET_AF_INET : ANET_AF_INET6;
            memcpy(ad.ip, r->ip, 16);
            anet_addr_format(&ad, t, sizeof t, 0);
        } else if (r->type == ANET_DNS_SRV) {
            snprintf(t, sizeof t, "%u %u %u %s", r->priority, r->weight, r->port, r->target);
        } else if (r->type != ANET_DNS_TXT) {
            snprintf(t, sizeof t, "%s", r->target);
        }
        if (w.json) {
            puts_(&w, i ? ",{\"name\":" : "{\"name\":");
            JS(&w, r->name);
            putf(&w, ",\"type\":\"%s\",\"ttl\":%lu,\"data\":", type_name(r->type), (unsigned long)r->ttl);
        } else {
            puts_(&w, "  "), JS(&w, r->name), putf(&w, "\t%lu\t%s\t", (unsigned long)r->ttl, type_name(r->type));
        }
        if (r->type == ANET_DNS_TXT) jstr(&w, r->txt, r->txt_len, 4096);
        else JS(&w, t);
        if (w.json && r->type == ANET_DNS_SRV) putf(&w, ",\"priority\":%u,\"weight\":%u,\"port\":%u", r->priority, r->weight, r->port), fstr(&w, "target", r->target);
        puts_(&w, w.json ? "}" : "\n");
    }
    if (w.json) puts_(&w, "]");
    free(rr);
    return flush_out(&w, stdout);
}

/* ------------------------------------------------------------------ get, req */

typedef struct fetch {
    FILE *f; /* --out, or stdout for a plain get */
    uint64_t written;
    int ferr;
    out *ev;  /* --sse: the events (JSON) */
    size_t nev;
} fetch;

static int on_body(void *ctx, const void *d, size_t n) {
    fetch *x = (fetch *)ctx;
    if (fwrite(d, 1, n, x->f) != n) x->ferr = 1;
    x->written += n;
    return x->ferr;
}

static int on_sse(void *ctx, const anet_sse_event *e) {
    fetch *x = (fetch *)ctx;
    out *o = x->ev, tmp;
    if (!o->json) memset(&tmp, 0, sizeof tmp), o = &tmp;
    if (o->json) puts_(o, x->nev ? ",{\"type\":" : "{\"type\":"), JS(o, e->type);
    else fstr(o, "event", e->type);
    key(o, "data"), jstr(o, e->data, e->data_len, 1 << 20), endf(o);
    fstr(o, "id", e->id);
    puts_(o, o->json ? "}" : "\n");
    if (o == &tmp) flush_out(&tmp, stdout);
    x->nev++;
    return 0;
}

static int cmd_fetch(const args *a) {
    const char *cmd = a->ci == C_REQ ? "req" : "get";
    anet_client_opts co;
    anet_client *cl = 0;
    anet_req rq;
    anet_resp rs;
    fetch x;
    out w, ev;
    char err[700], *ca = 0, *body = 0; /* strings: only the first byte needs a 0, not all 700 */
    size_t bl = 0, i;
    int rc;
    err[0] = 0;
    memset(&co, 0, sizeof co), memset(&rq, 0, sizeof rq), memset(&rs, 0, sizeof rs), memset(&x, 0, sizeof x), memset(&ev, 0, sizeof ev);
    if (tls_opts(a, &co.tls, &ca, err, sizeof err) || (a->set[O_DATAFILE] && read_all(a->str[O_DATAFILE], 256u << 20, &body, &bl, err, sizeof err))) {
        free(ca);
        return fail(1, a->json, cmd, err);
    }
    if (a->set[O_PROXY]) co.proxy = &a->proxy;
    else co.env_proxy = 1;
    rq.body = a->set[O_DATA] ? a->str[O_DATA] : body;
    rq.body_len = a->set[O_DATA] ? strlen(a->str[O_DATA]) : bl;
    rq.method = a->ci == C_REQ ? a->pos[0] : "GET";
    rq.url = a->pos[a->ci == C_REQ];
    rq.headers = a->h, rq.n_headers = a->nh;
    rq.http_version = a->set[O_HTTP1] ? 1 : a->set[O_HTTP2] ? 2 : 0;
    rq.follow = (int)a->num[O_FOLLOW];
    rq.timeout_ms = tmo(a, 30000);
    rq.ctx = &x;
    ev.json = a->json, x.ev = &ev;
    if (a->set[O_SSE]) {
        rq.on_sse = on_sse;
    } else if (a->set[O_OUT]) {
        if (!(x.f = open_file(a->str[O_OUT], "wb"))) {
            free(ca), free(body);
            why(err, sizeof err, "cannot create", a->str[O_OUT]);
            return fail(1, a->json, cmd, err);
        }
        rq.on_body = on_body;
    } else if (!a->json) {
        x.f = stdout, rq.on_body = on_body;
    }
    if ((rc = anet_client_new(&cl, &co)) == 0) rc = anet_client_do(cl, &rq, &rs);
    if (x.f && x.f != stdout && fclose(x.f) != 0) x.ferr = 1;
    if (rc || x.ferr) {
        errtext(err, sizeof err, rc ? rc : ANET_ERR_IO, x.ferr ? "cannot write the body" : anet_client_error(cl));
        rc = 1;
    } else if (!a->json && !a->set[O_OUT]) {
        rc = 0; /* the body went to stdout as it came */
    } else {
        head(&w, cmd, a->json);
        fstr(&w, "url", rq.url);
        fstr(&w, "final_url", rs.url);
        fint(&w, "status", rs.status);
        fstr(&w, "http_version", ver_name(rs.http_version));
        fstr(&w, "alpn", rs.alpn);
        fstr(&w, "tls_group", rs.tls_cipher ? anet_tls_group_name(rs.tls_group) : 0);
        fstr(&w, "tls_cipher", rs.tls_cipher ? anet_tls_cipher_name(rs.tls_cipher) : 0);
        fint(&w, "redirects", rs.redirects);
        if (w.json) {
            puts_(&w, ",\"headers\":[");
            for (i = 0; i < rs.n_headers; i++) puts_(&w, i ? ",[" : "["), JS(&w, rs.headers[i].name), puts_(&w, ","), JS(&w, rs.headers[i].value), puts_(&w, "]");
            puts_(&w, "]");
        }
        fint(&w, "wire_bytes", (long long)rs.wire_bytes);
        if (a->set[O_SSE]) {
            if (ev.oom) w.oom = 1; /* events lost to memory: the error object, not half an array */
            puts_(&w, ",\"events\":["), puts_(&w, ev.p ? ev.p : ""), puts_(&w, "]");
        } else if (a->set[O_OUT]) {
            fstr(&w, "out", a->str[O_OUT]);
            fint(&w, "bytes", (long long)x.written);
        } else {
            fint(&w, "bytes", (long long)rs.body_len);
            if (anet_utf8_ok(rs.body, rs.body_len)) key(&w, "body"), jstr(&w, (const char *)rs.body, rs.body_len, (size_t)-1);
            else key(&w, "body_base64"), b64(&w, rs.body, rs.body_len);
        }
        rc = flush_out(&w, stdout);
    }
    anet_resp_free(&rs);
    anet_client_free(cl);
    free(ca), free(body), free(ev.p);
    return rc == 1 && err[0] ? fail(1, a->json, cmd, err) : rc;
}

/* ------------------------------------------------------------------ ws */

static int cmd_ws(const args *a) {
    anet_ws_opts o;
    anet_ws *ws = 0;
    anet_proxy px;
    anet_url *u;
    const uint8_t *d = 0;
    size_t n = 0;
    int rc, op = 0;
    char err[700], *ca = 0;
    out w;
    memset(&o, 0, sizeof o);
    if (tls_opts(a, &o.tls, &ca, err, sizeof err)) return fail(1, a->json, "ws", err);
    if (a->set[O_PROXY]) o.proxy = &a->proxy;
    else if ((u = (anet_url *)malloc(sizeof *u)) != 0) {
        if (!anet_url_parse(u, a->pos[0]) && anet_proxy_from_env(&px, u->scheme, u->host) == ANET_OK) o.proxy = &px;
        free(u);
    }
    o.headers = a->h, o.n_headers = a->nh, o.timeout_ms = tmo(a, 30000);
    if ((rc = anet_ws_connect(&ws, a->pos[0], &o)) == 0 && a->set[O_SEND]) rc = anet_ws_send(ws, ANET_WS_TEXT, a->str[O_SEND], strlen(a->str[O_SEND]));
    if (!rc) rc = anet_ws_recv(ws, &op, &d, &n, o.timeout_ms);
    if (rc) {
        char t[64];
        snprintf(t, sizeof t, "the server closed before a message (code %d)", anet_ws_close_code(ws));
        errtext(err, sizeof err, rc == ANET_CLOSED ? ANET_ERR_WS : rc, rc == ANET_CLOSED ? t : rc == ANET_ERR_ARG && ws ? "the text to send is not UTF-8" : 0);
        anet_ws_free(ws), free(ca);
        return fail(1, a->json, "ws", err);
    }
    head(&w, "ws", a->json);
    fstr(&w, "url", a->pos[0]);
    fstr(&w, "sent", a->str[O_SEND]);
    fstr(&w, "received_type", op == ANET_WS_TEXT ? "text" : "binary");
    key(&w, "received");
    if (op == ANET_WS_TEXT) jstr(&w, (const char *)d, n, (size_t)-1);
    else b64(&w, d, n);
    endf(&w);
    anet_ws_close(ws, 1000, "bye");
    fint(&w, "close_code", anet_ws_close_code(ws));
    anet_ws_free(ws), free(ca);
    return flush_out(&w, stdout);
}

/* ------------------------------------------------------------------ gzip for loopback and bench (fixed Huffman, greedy LZ77) */

static const uint16_t ZLBASE[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint16_t ZDBASE[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                    8193, 12289, 16385, 24577};

typedef struct bw {
    anet_buf b;
    uint32_t bb;
    int bc, oom;
} bw;

static void bits(bw *w, uint32_t v, int n) {
    w->bb |= v << w->bc, w->bc += n;
    while (w->bc >= 8) {
        uint8_t c = (uint8_t)w->bb;
        w->oom |= anet_buf_put(&w->b, &c, 1);
        w->bb >>= 8, w->bc -= 8;
    }
}

static void code(bw *w, uint32_t c, int n) { /* Huffman codes go most significant bit first */
    uint32_t r = 0;
    int i;
    for (i = 0; i < n; i++) r = r << 1 | ((c >> i) & 1u);
    bits(w, r, n);
}

static void lit(bw *w, int s) {
    if (s < 144) code(w, 0x30u + (uint32_t)s, 8);
    else if (s < 256) code(w, 0x190u + (uint32_t)(s - 144), 9);
    else if (s < 280) code(w, (uint32_t)(s - 256), 7);
    else code(w, 0xc0u + (uint32_t)(s - 280), 8);
}

/* gzip of in: *out from anet_alloc */
static int gzip_fixed(const uint8_t *in, size_t n, uint8_t **outp, size_t *len) {
    static int32_t head_[4096];
    bw w;
    size_t i;
    uint32_t crc = anet_crc32(0, in, n);
    uint8_t t[10] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff};
    memset(&w, 0, sizeof w);
    for (i = 0; i < 4096; i++) head_[i] = -1;
    anet_buf_put(&w.b, t, 10);
    bits(&w, 3, 3); /* final, fixed Huffman */
    for (i = 0; i < n;) {
        size_t best = 0, dist = 0, k = 0;
        if (i + 3 <= n) {
            unsigned h = ((unsigned)in[i] << 8 ^ (unsigned)in[i + 1] << 4 ^ in[i + 2]) & 4095u;
            int32_t c = head_[h];
            head_[h] = (int32_t)i;
            if (c >= 0 && i - (size_t)c <= 32768) {
                while (k < 258 && i + k < n && in[(size_t)c + k] == in[i + k]) k++;
                if (k >= 3) best = k, dist = i - (size_t)c;
            }
        }
        if (best) {
            int s, d;
            for (s = 28; ZLBASE[s] > best; s--) {}
            lit(&w, 257 + s);
            bits(&w, (uint32_t)(best - ZLBASE[s]), s >= 8 && s < 28 ? (s - 4) / 4 : 0);
            for (d = 29; ZDBASE[d] > dist; d--) {}
            code(&w, (uint32_t)d, 5);
            bits(&w, (uint32_t)(dist - ZDBASE[d]), d >= 4 ? (d - 2) / 2 : 0);
            i += best;
        } else {
            lit(&w, in[i++]);
        }
    }
    lit(&w, 256);
    if (w.bc) bits(&w, 0, 8 - w.bc);
    for (i = 0; i < 4; i++) t[i] = (uint8_t)(crc >> (8 * i)), t[4 + i] = (uint8_t)((uint32_t)n >> (8 * i));
    w.oom |= anet_buf_put(&w.b, t, 8);
    if (w.oom) {
        anet_buf_free(&w.b);
        return ANET_ERR_NOMEM;
    }
    *outp = w.b.p, *len = w.b.n;
    return ANET_OK;
}

/* ------------------------------------------------------------------ serve */

typedef struct srvctx {
    const char *dir;
    int echo_ws, sse_demo, gzip, loop; /* loop: loopback's own server, /bytes up to 1 GiB */
} srvctx;

static uint8_t pattern(uint64_t i) { return (uint8_t)("acuens-net loopback payload: 0123456789abcdefghijklmnopqrstuvwxyz\n"[i % 65]); }

static int echo_ws(void *ctx, anet_ws *ws, int opcode, const uint8_t *data, size_t n) {
    (void)ctx;
    return anet_ws_send(ws, opcode, data, n);
}

static uint64_t query_n(const anet_server_req *rq, uint64_t dflt, uint64_t max) {
    uint64_t n = dflt;
    if (!strncmp(rq->query, "n=", 2)) anet_digits(rq->query + 2, strlen(rq->query + 2), max, &n);
    return n;
}

static int serve_handler(void *ctx, const anet_server_req *rq, anet_server_resp *w) {
    static const anet_header hd[4] = {{"Content-Type", "text/plain; charset=utf-8"}, {"Content-Type", "application/json"},
                                      {"Content-Type", "application/octet-stream"}, {"Content-Encoding", "gzip"}};
    static const anet_header sse[2] = {{"Content-Type", "text/event-stream"}, {"Cache-Control", "no-cache"}};
    srvctx *x = (srvctx *)ctx;
    const char *ae = anet_header_get(rq->headers, rq->n_headers, "accept-encoding");
    uint64_t n, i;
    uint8_t *b, *z;
    size_t zl;
    int rc;
    out o;
    if (x->echo_ws && !strcmp(rq->path, "/ws")) return anet_server_ws_accept(w, rq), 0; /* a bad upgrade gets its 400 or 426 there */
    if (x->sse_demo && !strcmp(rq->path, "/sse")) { /* /sse?n=N: N events */
        n = query_n(rq, 5, 10000);
        rc = anet_server_start(w, 200, sse, 2);
        for (i = 1; !rc && i <= n; i++) {
            char id[24], data[64];
            snprintf(id, sizeof id, "%lu", (unsigned long)i);
            snprintf(data, sizeof data, "tick %s of %lu", id, (unsigned long)n);
            rc = anet_server_sse(w, "tick", data, id);
        }
        return rc ? rc : anet_server_end(w);
    }
    if (!strcmp(rq->path, "/echo")) { /* the request, described as JSON */
        memset(&o, 0, sizeof o);
        o.json = 1;
        puts_(&o, "{\"method\":"), JS(&o, rq->method);
        fstr(&o, "target", rq->target);
        fstr(&o, "http_version", ver_name(rq->http_version));
        fbool(&o, "tls", rq->tls);
        puts_(&o, ",\"headers\":[");
        for (i = 0; i < rq->n_headers; i++) puts_(&o, i ? ",[" : "["), JS(&o, rq->headers[i].name), puts_(&o, ","), JS(&o, rq->headers[i].value), puts_(&o, "]");
        putf(&o, "],\"body_length\":%lu,\"body_crc32\":\"%08lx\"}\n", (unsigned long)rq->body_len, (unsigned long)anet_crc32(0, rq->body, rq->body_len));
        rc = o.oom ? 1 : anet_server_respond(w, 200, hd + 1, 1, o.p, o.n);
        free(o.p);
        return rc;
    }
    if (!strcmp(rq->path, "/bytes")) { /* /bytes?n=N: N bytes of a known pattern, gzip when asked; serve: N up to 16 MiB */
        n = query_n(rq, 0, x->loop ? 1u << 30 : 16u << 20);
        if (!(b = (uint8_t *)malloc(n ? n : 1))) return 1;
        for (i = 0; i < n; i++) b[i] = pattern(i);
        if (x->gzip && ae && anet_list_has(ae, "gzip") && gzip_fixed(b, (size_t)n, &z, &zl) == ANET_OK) {
            rc = anet_server_respond(w, 200, hd + 2, 2, z, zl);
            anet_free(z);
        } else {
            rc = anet_server_respond(w, 200, hd + 2, 1, b, (size_t)n);
        }
        free(b);
        return rc;
    }
    if (x->dir) return anet_server_file(w, x->dir, rq);
    if (!strcmp(rq->path, "/")) return anet_server_respond(w, 200, hd, 1, "acuens-net " ANET_VERSION "\n", sizeof("acuens-net " ANET_VERSION "\n") - 1);
    return anet_server_respond(w, 404, hd, 1, "Not Found\n", 10);
}

static anet_server *g_srv;

static void on_signal(int sig) {
    (void)sig;
    if (g_srv) anet_server_stop(g_srv);
}

static int cmd_serve(const args *a) {
    anet_server_opts so;
    anet_server *s = 0;
    srvctx x;
    char err[700], *cert = 0, *key = 0, where[96];
    size_t cl = 0, kl = 0;
    anet_addr ad;
    int rc;
    out w;
    memset(&so, 0, sizeof so), memset(&x, 0, sizeof x);
    so.bind = a->addr;
    if (a->set[O_CERT] && (read_all(a->str[O_CERT], 1u << 20, &cert, &cl, err, sizeof err) || read_all(a->str[O_KEY], 1u << 20, &key, &kl, err, sizeof err))) {
        free(cert);
        return fail(1, a->json, "serve", err);
    }
    so.cert_pem = cert, so.cert_len = cl, so.key_pem = key, so.key_len = kl;
    x.dir = a->str[O_DIR], x.echo_ws = a->set[O_ECHOWS], x.sse_demo = a->set[O_SSEDEMO], x.gzip = 1;
    so.http2 = a->set[O_HTTP2], so.handler = serve_handler, so.on_ws = echo_ws, so.ctx = &x;
    so.max_requests = (uint64_t)a->num[O_MAXREQ];
    rc = anet_server_new(&s, &so);
    if (key) memset(key, 0, kl);
    free(cert), free(key);
    if (rc) {
        errtext(err, sizeof err, rc, rc == ANET_ERR_IO ? "cannot listen there" : rc == ANET_ERR_TLS ? "cannot load the certificate and key" : 0);
        return fail(1, a->json, "serve", err);
    }
    anet_server_addr(s, &ad);
    anet_addr_format(&ad, where, sizeof where, 1);
    if (!a->json) printf("listening: %s://%s\n", so.cert_pem ? "https" : "http", where), fflush(stdout);
    g_srv = s;
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    while ((rc = anet_server_run(s, 500)) == ANET_OK) {}
    head(&w, "serve", a->json);
    fstr(&w, "listening", where);
    fbool(&w, "tls", so.cert_pem != 0);
    fbool(&w, "http2", so.http2);
    fint(&w, "served", (long long)anet_server_served(s));
    fstr(&w, "loop_backend", anet_server_backend(s));
    g_srv = 0;
    anet_server_free(s);
    return flush_out(&w, stdout) || rc < 0;
}

/* ------------------------------------------------------------------ loopback, self-test, bench */

static double ms_since(uint64_t t0) { return (double)(anet_os_now_ns() - t0) / 1e6; }

/* a server in a thread of its own on 127.0.0.1:0 (or IPC); *where: its address */
static int spawn(anet_server **s, anet_server_opts *so, char *where, size_t cap) {
    anet_addr ad;
    int rc;
    if (!so->ipc_name) anet_addr_parse(&so->bind, "127.0.0.1:0", 0);
    if ((rc = anet_server_new(s, so)) == 0 && (rc = anet_server_spawn(*s)) == 0 && !so->ipc_name) {
        anet_server_addr(*s, &ad);
        anet_addr_format(&ad, where, cap, 1);
    }
    return rc;
}

/* a certificate for localhost, trusted by the client options (TLS builds) */
static int ephemeral(anet_server_opts *so, anet_tls_opts *t, char **cert, char **key) {
#ifdef ANET_NO_TLS
    (void)so, (void)t, (void)cert, (void)key;
    return ANET_ERR_UNSUPPORTED;
#else
    size_t cl = 0, kl = 0;
    int rc = anet_tls_ephemeral(cert, &cl, key, &kl);
    if (!rc) so->cert_pem = *cert, so->cert_len = cl, so->key_pem = *key, so->key_len = kl, t->ca_pem = *cert, t->ca_len = cl, t->no_system_roots = 1;
    return rc;
#endif
}

static int count_sse(void *ctx, const anet_sse_event *ev) {
    (void)ev;
    ++*(int *)ctx;
    return 0;
}

/* a WebSocket to url echoes a UTF-8 text and a binary message, then closes with 1000 */
static int ws_echo(const char *url, const anet_tls_opts *tls) {
    static const char msg[] = "ping \xe4\xb8\xad\xe6\x96\x87";
    anet_ws_opts wo;
    anet_ws *ws = 0;
    const uint8_t *d;
    size_t n;
    int op, rc, k;
    memset(&wo, 0, sizeof wo);
    wo.tls = *tls;
    if ((rc = anet_ws_connect(&ws, url, &wo)) != 0) return rc;
    for (k = 0; !rc && k < 2; k++) {
        const char *m = k ? "\x00\x01\x02" : msg;
        size_t ml = k ? 3 : sizeof msg - 1;
        if ((rc = anet_ws_send(ws, k ? ANET_WS_BINARY : ANET_WS_TEXT, m, ml)) == 0 && (rc = anet_ws_recv(ws, &op, &d, &n, 10000)) == 0 &&
            (op != (k ? ANET_WS_BINARY : ANET_WS_TEXT) || n != ml || memcmp(d, m, ml)))
            rc = ANET_ERR_WS;
    }
    if (!rc) anet_ws_close(ws, 1000, 0), rc = anet_ws_close_code(ws) == 1000 ? 0 : ANET_ERR_WS;
    anet_ws_free(ws);
    return rc;
}

static int cmd_loopback(const args *a) {
    static anet_req rq[64];
    static anet_resp rs[64];
    anet_server_opts so;
    anet_client_opts co;
    anet_server *s = 0;
    anet_client *cl = 0;
    srvctx x;
    char *cert = 0, *key = 0, base[96], where[96], url[160], err[400]; /* strings: a 0 first byte each, below */
    size_t i, nreq = a->set[O_STREAMS] ? (size_t)a->num[O_STREAMS] : a->set[O_HTTP2] ? 8 : 1;
    int rc = 0, tls = a->set[O_TLS], ipc = a->set[O_IPC], gz = a->set[O_GZIP], sse_n = -1, ws_ok = -1;
    uint64_t bytes = a->set[O_BYTES] ? (uint64_t)a->num[O_BYTES] : 1048576u, wire = 0, t0, k;
    double xfer;
    out w;
    where[0] = err[0] = 0;
    memset(&so, 0, sizeof so), memset(&co, 0, sizeof co), memset(&x, 0, sizeof x), memset(rq, 0, sizeof rq), memset(rs, 0, sizeof rs);
    if (tls && ephemeral(&so, &co.tls, &cert, &key)) return fail(1, a->json, "loopback", anet_has_tls() ? "cannot make a certificate" : "TLS is not built in (-DANET_NO_TLS)");
    x.echo_ws = x.sse_demo = x.loop = 1, x.gzip = gz;
    so.http2 = a->set[O_HTTP2], so.handler = serve_handler, so.on_ws = echo_ws, so.ctx = &x;
    if (ipc) {
        uint8_t r[6];
        anet_random(r, 6);
#if defined(_WIN32)
        snprintf(where, sizeof where, "acuens-net-%02x%02x%02x%02x%02x%02x", r[0], r[1], r[2], r[3], r[4], r[5]);
#else
        snprintf(where, sizeof where, "/tmp/acuens-net-%02x%02x%02x%02x%02x%02x.sock", r[0], r[1], r[2], r[3], r[4], r[5]);
#endif
        so.ipc_name = co.ipc_path = where;
    }
    if ((rc = spawn(&s, &so, where, sizeof where)) != 0) {
        snprintf(err, sizeof err, "cannot start the server (%s)", anet_strerror(rc));
        goto done;
    }
    /* the certificate names localhost; plain TCP goes to the address itself */
    snprintf(base, sizeof base, "%s://%.48s%.8s", tls ? "https" : "http", ipc || tls ? "localhost" : where, !ipc && tls ? strrchr(where, ':') : "");
    co.http_version = so.http2 ? 2 : 1;
    if ((rc = anet_client_new(&cl, &co)) != 0) goto done;
    snprintf(url, sizeof url, "%s/bytes?n=%llu", base, (unsigned long long)bytes);
    for (i = 0; i < nreq; i++) rq[i].url = url, rq[i].raw = !gz, rq[i].timeout_ms = 120000;
    t0 = anet_os_now_ns();
    rc = anet_client_do_many(cl, rq, rs, nreq, 0);
    xfer = ms_since(t0);
    for (i = 0; !rc && i < nreq; i++) {
        if (rs[i].status != 200 || rs[i].body_len != bytes) rc = ANET_ERR_PROTOCOL;
        for (k = 0; !rc && k < bytes; k++)
            if (rs[i].body[k] != pattern(k)) rc = ANET_ERR_PROTOCOL;
        wire += rs[i].wire_bytes;
    }
    if (rc) {
        errtext(err, sizeof err, rc, anet_client_error(cl));
        goto done;
    }
    if (a->set[O_SSE]) {
        anet_req q;
        anet_resp r;
        memset(&q, 0, sizeof q);
        snprintf(url, sizeof url, "%s/sse?n=5", base);
        sse_n = 0, q.url = url, q.on_sse = count_sse, q.ctx = &sse_n;
        if ((rc = anet_client_do(cl, &q, &r)) != 0) {
            errtext(err, sizeof err, rc, "SSE");
            goto done;
        }
        anet_resp_free(&r);
    }
    if (a->set[O_WS] && !ipc) {
        snprintf(url, sizeof url, "ws%s/ws", base + 4); /* http:// -> ws://, https:// -> wss:// */
        if ((rc = ws_echo(url, &co.tls)) != 0) {
            errtext(err, sizeof err, rc, "WebSocket echo");
            goto done;
        }
        ws_ok = 1;
    }
    head(&w, "loopback", a->json);
    fstr(&w, "transport", ipc ? "ipc" : "tcp");
    fstr(&w, "endpoint", where);
    fstr(&w, "tls_group", rs[0].tls_cipher ? anet_tls_group_name(rs[0].tls_group) : 0);
    fstr(&w, "tls_cipher", rs[0].tls_cipher ? anet_tls_cipher_name(rs[0].tls_cipher) : 0);
    fstr(&w, "http_version", ver_name(rs[0].http_version));
    fstr(&w, "alpn", rs[0].alpn);
    fint(&w, "streams", (long long)nreq);
    fint(&w, "bytes_each", (long long)bytes);
    fbool(&w, "verified", 1);
    fbool(&w, "gzip", gz);
    fint(&w, "wire_bytes", (long long)wire);
    if (sse_n >= 0) fint(&w, "sse_events", sse_n);
    else fbool(&w, "sse_events", -1);
    fbool(&w, "ws_echo", ws_ok);
    fnum(&w, "transfer_ms", "%.3f", xfer);
    fnum(&w, "throughput_mb_s", "%.1f", xfer > 0 ? (double)bytes * (double)nreq / 1e3 / xfer : 0.0);
done:
    for (i = 0; i < nreq; i++) anet_resp_free(&rs[i]);
    anet_client_free(cl);
    anet_server_free(s);
    anet_free(cert), anet_free(key);
    if (err[0] || rc) return fail(1, a->json, "loopback", err[0] ? err : anet_strerror(rc));
    return flush_out(&w, stdout);
}

static int cmd_selftest(const args *a) {
    static char rep[8192];
    int rc = anet_selftest(rep, sizeof rep);
    out o;
    head(&o, "selftest", a->json);
    if (rc && a->json) o.n -= 4, puts_(&o, "false");
    if (a->json) fbool(&o, "tls", anet_has_tls()), fstr(&o, "report", rep);
    else puts_(&o, rep), puts_(&o, "\n");
    flush_out(&o, stdout);
    return rc ? 1 : 0;
}

/* the event loop alone: timers, then connections of 127.0.0.1 with both ends in it, and what they carry */
enum { LB_TIMERS = 10000, LB_CONNS = 512, LB_BLOCK = 65536, LB_BLOCKS = 8 };
static struct lbench {
    uint8_t block[LB_BLOCK], scrap[LB_BLOCK]; /* every read goes to scrap */
    anet_loop_handle lh, c[LB_CONNS], s[LB_CONNS];
    int left[LB_CONNS], fired, accepted, connected, bad;
    uint64_t moved;
} LB;

static void lb_tick(anet_loop *l, anet_timer_id id, void *u) { (void)l, (void)id, (void)u, LB.fired++; }

static void lb_wrote(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    int *left = (int *)u;
    (void)op, (void)n;
    if (status) LB.bad = 1;
    else if (--*left) LB.bad |= anet_loop_write(l, LB.c[left - LB.left], LB.block, LB_BLOCK, 0, lb_wrote, u);
}

static void lb_read(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    (void)op;
    LB.moved += n;
    LB.bad |= status ? status : anet_loop_read(l, *(anet_loop_handle *)u, LB.scrap, LB_BLOCK, 0, lb_read, u);
}

static void lb_accept(anet_loop *l, anet_loop_op op, int status, anet_sock *k, const anet_addr *peer, void *u) {
    (void)op, (void)peer;
    if (status || anet_loop_attach(l, k, &LB.s[LB.accepted])) {
        LB.bad = 1;
        anet_sock_close(k);
    } else if (++LB.accepted + 32 <= LB_CONNS) {
        LB.bad |= anet_loop_accept(l, LB.lh, 0, lb_accept, u);
    }
}

static void lb_connect(anet_loop *l, anet_loop_op op, int status, void *u) {
    (void)l, (void)op, (void)u;
    LB.connected++, LB.bad |= status;
}

/* v: timers, connections and MB a second; returns the name of the backend */
static const char *bench_loop(double v[3]) {
    static anet_timer_id id[LB_TIMERS];
    anet_loop *l = 0;
    anet_sock *k = 0;
    anet_addr ad;
    const char *name;
    uint64_t t0 = anet_os_now_ns(), dl = anet_deadline(60000);
    int i;
    memset(&LB, 0, sizeof LB);
    anet_os_fd_room(2 * LB_CONNS + 64);
    if (anet_loop_new(&l, 0) != ANET_OK) return "";
    name = anet_loop_backend(l);
    for (i = 0; i < LB_TIMERS; i++) { /* one that is cancelled, one that fires */
        LB.bad |= anet_timer_add(l, &id[i], 60000 + (uint64_t)(i * 7919 % 10007), 0, lb_tick, 0);
        LB.bad |= anet_timer_add(l, 0, 0, 0, lb_tick, 0);
    }
    for (i = 0; i < LB_TIMERS; i++) LB.bad |= anet_timer_cancel(l, id[i]);
    while (!LB.bad && LB.fired < LB_TIMERS && anet_left(dl)) anet_loop_run(l, 100);
    v[0] = 2e3 * LB_TIMERS / ms_since(t0);
    anet_addr_parse(&ad, "127.0.0.1:0", 0);
    t0 = anet_os_now_ns();
    if (anet_tcp_listen(&k, &ad, 1024) || anet_sock_local(k, &ad) || anet_loop_attach(l, k, &LB.lh)) LB.bad = 1, anet_sock_close(k);
    for (i = 0; !LB.bad && i < 32; i++) LB.bad |= anet_loop_accept(l, LB.lh, 0, lb_accept, 0);
    for (i = 0; !LB.bad && i < LB_CONNS; i++) {
        if ((LB.bad = anet_tcp_open(&k, ad.family)) != 0) break;
        if ((LB.bad = anet_loop_attach(l, k, &LB.c[i])) != 0) anet_sock_close(k);
        else LB.bad = anet_loop_connect(l, LB.c[i], &ad, 0, lb_connect, 0);
    }
    while (!LB.bad && (LB.connected < LB_CONNS || LB.accepted < LB_CONNS) && anet_left(dl)) anet_loop_run(l, 100);
    v[1] = 1e3 * LB_CONNS / ms_since(t0);
    t0 = anet_os_now_ns();
    for (i = 0; !LB.bad && i < LB_CONNS; i++) {
        LB.left[i] = LB_BLOCKS;
        LB.bad |= anet_loop_read(l, LB.s[i], LB.scrap, LB_BLOCK, 0, lb_read, &LB.s[i]);
        LB.bad |= anet_loop_write(l, LB.c[i], LB.block, LB_BLOCK, 0, lb_wrote, &LB.left[i]);
    }
    while (!LB.bad && LB.moved < (uint64_t)LB_CONNS * LB_BLOCKS * LB_BLOCK && anet_left(dl)) anet_loop_run(l, 100);
    v[2] = (double)LB.moved / 1e3 / ms_since(t0);
    if (LB.bad || !anet_left(dl)) v[0] = v[1] = v[2] = 0;
    LB.bad = 1; /* what is still in flight comes back now */
    anet_loop_free(l);
    return name;
}

static int cmd_bench(const args *a) {
    static const char keys[] = "inflate_mb_s\0\0http1_requests_s\0h2_requests_s\0tls_handshakes_s\0loop_timers_s\0loop_connects_s\0loop_mb_s\0";
    static anet_req rq[32];
    static anet_resp rs[32];
    double v[8] = {0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t *raw, *gz = 0, *dec;
    size_t n = 4u << 20, gl = 0, dl, i, k;
    uint64_t t0;
    char url[96], where[96];
    const char *kp;
    anet_server_opts so;
    anet_client_opts co;
    anet_server *s = 0;
    anet_client *cl = 0;
    srvctx x;
    out o;
    if (!(raw = (uint8_t *)malloc(n))) return fail(1, a->json, "bench", "out of memory");
    for (i = 0; i < n; i++) raw[i] = pattern(i * 7 + i / 977);
    if (gzip_fixed(raw, n, &gz, &gl) == ANET_OK) { /* inflate: 4 MiB of text-like data, four times */
        t0 = anet_os_now_ns();
        for (k = 0; k < 4; k++)
            if (anet_inflate_buf(ANET_INFLATE_GZIP, gz, gl, 0, &dec, &dl) == ANET_OK) anet_free(dec);
        v[0] = 4.0 * (double)n / 1e3 / ms_since(t0);
    }
    free(raw), anet_free(gz);
    memset(&so, 0, sizeof so), memset(&x, 0, sizeof x);
    so.handler = serve_handler, so.ctx = &x, so.http2 = 1;
    for (k = 0; k < 3; k++) { /* requests over 127.0.0.1: HTTP/1.1 keep-alive, HTTP/2 streams, TLS handshakes */
        char *cert = 0, *key = 0;
        size_t reps = k == 0 ? 2000 : k == 1 ? 100 : 40, per = k == 1 ? 32 : 1;
        memset(&co, 0, sizeof co), memset(rq, 0, sizeof rq);
        if (k == 2 && ephemeral(&so, &co.tls, &cert, &key)) break;
        co.http_version = k == 1 ? 2 : 1;
        if (spawn(&s, &so, where, sizeof where) == ANET_OK) {
            /* 127.0.0.1, not localhost: ::1 first would add Happy Eyeballs' 250 ms to every handshake */
            snprintf(url, sizeof url, k == 2 ? "https://%.64s/" : "http://%.64s/", where); /* where: 127.0.0.1:port */
            for (i = 0; i < 32; i++) rq[i].url = url;
            t0 = anet_os_now_ns();
            for (i = 0; i < reps; i++) {
                if (k == 2 || !cl) anet_client_free(cl), cl = 0, anet_client_new(&cl, &co); /* TLS: a new client, a full handshake */
                anet_client_do_many(cl, rq, rs, per, 0);
                for (n = 0; n < per; n++) anet_resp_free(&rs[n]);
            }
            v[2 + k] = (double)(reps * per) * 1e3 / ms_since(t0);
        }
        anet_client_free(cl), cl = 0;
        anet_server_free(s), s = 0;
        anet_free(cert), anet_free(key);
    }
    kp = bench_loop(v + 5);
    head(&o, "bench", a->json);
    fstr(&o, "loop_backend", kp);
    for (i = 0, kp = keys; i < 8; i++, kp += strlen(kp) + 1)
        if (*kp) fnum(&o, kp, "%.1f", v[i]);
    return flush_out(&o, stdout);
}

/* ------------------------------------------------------------------ main */

static int meta_flag(const char *s) { return !strcmp(s, "--version") || !strcmp(s, "-V") ? 1 : !strcmp(s, "--help") || !strcmp(s, "-h") ? 2 : 0; }

static int run_main(int argc, char **argv) {
    args a;
    char err[700];
    int i, j = 0, meta = 0, n_meta = 0, n_json = 0, other = 0, rc;
    for (i = 1; i < argc && strcmp(argv[i], "--"); i++) j |= !strcmp(argv[i], "--json");
    for (i = 1; i < argc && !strcmp(argv[i], "--json"); i++) {}
    if (i < argc && meta_flag(argv[i])) { /* --version and --help: plain text, alone (one --json at most) */
        for (i = 1; i < argc; i++) {
            int k = meta_flag(argv[i]);
            if (k) meta = k, n_meta++;
            else if (!strcmp(argv[i], "--json")) n_json++;
            else other++;
        }
        if (n_meta > 1 || n_json > 1 || other) {
            if (!j) usage(stderr);
            return fail(2, j, "", n_json > 1 ? "option given twice: --json" : "--help and --version take no other argument (one --json at most)");
        }
        if (meta == 1) fputs("acuens-net " ANET_VERSION "\n", stdout);
        else usage(stdout);
        return 0;
    }
    if (parse(argc, argv, &a, err, sizeof err)) {
        int ci = a.ci;
        const char *name = a.cmd;
        for (i = 1; ci < 0 && !a.cmd && i < argc && strcmp(argv[i], "--"); i++)
            if (find(CMDS, argv[i]) != NCMD) ci = find(CMDS, argv[i]), name = argv[i];
        args_free(&a);
        if (!j) usage(stderr);
        return fail(2, j, ci < 0 ? "" : ci == C_SELF ? "selftest" : ci == C_BENCH ? "bench" : name, err);
    }
    if (anet_init() != ANET_OK) {
        args_free(&a);
        return fail(1, a.json, a.cmd, "cannot start the network layer");
    }
    switch (a.ci) {
    case C_DNS: rc = cmd_dns(&a); break;
    case C_GET:
    case C_REQ: rc = cmd_fetch(&a); break;
    case C_WS: rc = cmd_ws(&a); break;
    case C_SERVE: rc = cmd_serve(&a); break;
    case C_LOOP: rc = cmd_loopback(&a); break;
    case C_SELF: rc = cmd_selftest(&a); break;
    default: rc = cmd_bench(&a); break;
    }
    args_free(&a);
    anet_cleanup();
    return rc;
}

#if defined(_WIN32)
/* UTF-16 to UTF-8 by hand: a lone surrogate becomes '?', never U+FFFD */
static char *utf8_of(const WCHAR *w) {
    size_t n = 0, i, o = 0;
    char *s;
    while (w[n]) n++;
    if (!(s = (char *)malloc(3 * n + 1))) return NULL;
    for (i = 0; i < n; i++) {
        uint32_t c = (uint16_t)w[i];
        if (c >= 0xd800 && c < 0xdc00 && i + 1 < n && (uint16_t)w[i + 1] >= 0xdc00 && (uint16_t)w[i + 1] < 0xe000)
            c = 0x10000 + ((c - 0xd800) << 10) + ((uint16_t)w[++i] - 0xdc00);
        else if (c >= 0xd800 && c < 0xe000)
            c = '?';
        if (c < 0x80) {
            s[o++] = (char)c;
        } else if (c < 0x800) {
            s[o++] = (char)(0xc0 | c >> 6), s[o++] = (char)(0x80 | (c & 63));
        } else if (c < 0x10000) {
            s[o++] = (char)(0xe0 | c >> 12), s[o++] = (char)(0x80 | ((c >> 6) & 63)), s[o++] = (char)(0x80 | (c & 63));
        } else {
            s[o++] = (char)(0xf0 | c >> 18), s[o++] = (char)(0x80 | ((c >> 12) & 63)), s[o++] = (char)(0x80 | ((c >> 6) & 63));
            s[o++] = (char)(0x80 | (c & 63));
        }
    }
    s[o] = 0;
    return s;
}

int wmain(int argc, WCHAR **wargv) {
    char **argv = (char **)calloc((size_t)argc + 1, sizeof(char *));
    int i, rc;
    if (!argv) return 1;
    for (i = 0; i < argc; i++)
        if (!(argv[i] = utf8_of(wargv[i]))) {
            while (i--) free(argv[i]);
            free(argv);
            return 1;
        }
    SetConsoleOutputCP(CP_UTF8);
    _setmode(_fileno(stdout), _O_BINARY);
    _setmode(_fileno(stderr), _O_BINARY);
    rc = run_main(argc, argv);
    for (i = 0; i < argc; i++) free(argv[i]);
    free(argv);
    return rc;
}
#else
int main(int argc, char **argv) { return run_main(argc, argv); }
#endif
