/*
 * anet_proxy.c - tunnels through a proxy: HTTP CONNECT (Basic credentials, the response head read
 * byte by byte so no tunnel byte is lost, 16 KiB at most) and SOCKS5 (RFC 1928, RFC 1929
 * user/password; IPv4, IPv6 and domain targets). The target host is checked first: no CR, LF, NUL,
 * space or other control can reach the proxy. The environment (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY,
 * NO_PROXY) is read only when asked.
 */
#include "anet_internal.h"

int anet_proxy_parse(anet_proxy *p, const char *url) {
    anet_url *u;
    int rc = ANET_OK;
    if (!p || !url) return ANET_ERR_ARG;
    memset(p, 0, sizeof *p);
    if (!(u = (anet_url *)anet_alloc(sizeof *u))) return ANET_ERR_NOMEM;
    if (anet_url_parse(u, url) != ANET_OK || !u->has_authority || !u->host[0]) {
        rc = ANET_ERR_ARG;
    } else if (!strcmp(u->scheme, "http")) {
        p->type = ANET_PROXY_HTTP;
    } else if (!strcmp(u->scheme, "socks5")) {
        p->type = ANET_PROXY_SOCKS5;
    } else if (!strcmp(u->scheme, "socks5h")) {
        p->type = ANET_PROXY_SOCKS5H;
    } else {
        rc = ANET_ERR_UNSUPPORTED;
    }
    if (!rc && ((u->path[0] && strcmp(u->path, "/")) || u->has_query)) rc = ANET_ERR_ARG;
    if (!rc) {
        size_t n;
        char *colon = strchr(u->userinfo, ':');
        anet_copy(p->host, sizeof p->host, u->host, strlen(u->host));
        p->port = u->has_port ? u->port : 1080;
        if (u->userinfo[0]) {
            if (colon) *colon = 0;
            if (anet_url_decode(p->user, sizeof p->user, &n, u->userinfo, strlen(u->userinfo), 0) ||
                (colon && anet_url_decode(p->pass, sizeof p->pass, &n, colon + 1, strlen(colon + 1), 0)))
                rc = ANET_ERR_ARG;
        }
    }
    anet_free(u);
    if (rc) memset(p, 0, sizeof *p);
    return rc;
}

static int no_proxy_match(const char *list, const char *host) {
    size_t hl = strlen(host);
    while (list && *list) {
        const char *e;
        size_t n;
        while (*list == ' ' || *list == ',') list++;
        for (e = list; *e && *e != ',' && *e != ' '; e++) {}
        n = (size_t)(e - list);
        if (n == 1 && list[0] == '*') return 1;
        if (n && list[0] == '.') list++, n--;
        if (n && (hl == n || (hl > n && host[hl - n - 1] == '.')) && anet_ieqn(host + hl - n, list, n)) return 1;
        list = e;
    }
    return 0;
}

int anet_proxy_from_env(anet_proxy *p, const char *scheme, const char *host) {
    static const char *const https_v[] = {"https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY", 0};
    static const char *const http_v[] = {"http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY", 0};
    const char *const *v;
    const char *np;
    anet_addr a;
    if (!p || !scheme || !host) return ANET_ERR_ARG;
    memset(p, 0, sizeof *p);
    if (anet_ieq(host, "localhost") || (anet_addr_parse(&a, host, 0) == ANET_OK && anet_addr_is_loopback(&a))) return ANET_CLOSED;
    np = anet_os_getenv("no_proxy");
    if (!np) np = anet_os_getenv("NO_PROXY");
    if (np && no_proxy_match(np, host)) return ANET_CLOSED;
    v = !strcmp(scheme, "https") || !strcmp(scheme, "wss") ? https_v : http_v;
    for (; *v; v++) {
        const char *val = anet_os_getenv(*v);
        if (val && *val) return anet_proxy_parse(p, val);
    }
    return ANET_CLOSED;
}

static int host_ok(const char *h) {
    size_t n = strlen(h), i;
    if (!n || n > 255) return 0;
    for (i = 0; i < n; i++)
        if ((unsigned char)h[i] <= 0x20 || h[i] == 0x7f || h[i] == '/' || h[i] == '@') return 0;
    return 1;
}

static int read_exact(anet_sock *s, uint8_t *b, size_t n, uint64_t dl) {
    size_t off = 0;
    while (off < n) {
        size_t got;
        int ms = anet_left(dl), rc;
        if (!ms) return ANET_ERR_TIMEOUT;
        rc = anet_sock_read(s, b + off, n - off, &got, ms);
        if (rc == ANET_CLOSED) return ANET_ERR_PROXY;
        if (rc == ANET_WANT_READ) return ANET_ERR_TIMEOUT;
        if (rc) return rc;
        off += got;
    }
    return ANET_OK;
}

static int write_all(anet_sock *s, const void *d, size_t n, uint64_t dl) {
    size_t done;
    int ms = anet_left(dl), rc;
    if (!ms) return ANET_ERR_TIMEOUT;
    rc = anet_sock_write(s, d, n, &done, ms);
    return rc == ANET_WANT_WRITE ? ANET_ERR_TIMEOUT : rc;
}

static int http_connect(anet_sock *s, const anet_proxy *p, const char *host, uint16_t port, uint64_t dl) {
    anet_buf b;
    char hp[300], *head;
    size_t n = 0, hl = strlen(host);
    int rc, v6 = strchr(host, ':') != 0;
    anet_h1_head hd;
    anet_header hs[64];
    memset(&b, 0, sizeof b);
    if (hl + 10 > sizeof hp) return ANET_ERR_ARG;
    n = 0;
    if (v6) hp[n++] = '[';
    memcpy(hp + n, host, hl), n += hl;
    if (v6) hp[n++] = ']';
    hp[n++] = ':';
    n += anet_u64_text(hp + n, port);
    rc = anet_buf_str(&b, "CONNECT ");
    if (!rc) rc = anet_buf_put(&b, hp, n);
    if (!rc) rc = anet_buf_str(&b, " HTTP/1.1\r\nHost: ");
    if (!rc) rc = anet_buf_put(&b, hp, n);
    if (!rc) rc = anet_buf_str(&b, "\r\n");
    if (!rc && p->user[0]) rc = anet_h1_basic(&b, "Proxy-Authorization", p->user, p->pass);
    if (!rc) rc = anet_buf_str(&b, "\r\n");
    if (!rc) rc = write_all(s, b.p, b.n, dl);
    b.n = 0;
    while (!rc) { /* the response head, one byte at a time: the tunnel's first bytes stay in the socket */
        uint8_t c;
        size_t end;
        if (b.n >= 16384) {
            rc = ANET_ERR_PROXY;
            break;
        }
        if ((rc = read_exact(s, &c, 1, dl)) != 0) break;
        if ((rc = anet_buf_put(&b, &c, 1)) != 0) break;
        if (c == '\n' && anet_h1_head_end(b.p, b.n, &end) > 0) break;
    }
    if (!rc) {
        head = (char *)b.p;
        if (anet_h1_parse(&hd, head, b.n, 0, hs, 64) != ANET_OK) rc = ANET_ERR_PROXY;
        else if (hd.status < 200 || hd.status > 299) rc = ANET_ERR_PROXY;
    }
    anet_buf_free(&b);
    return rc;
}

static int socks5(anet_sock *s, const anet_proxy *p, const char *host, uint16_t port, uint64_t dl) {
    uint8_t m[600];
    size_t n = 0, ul = strlen(p->user), pl = strlen(p->pass), hl = strlen(host);
    anet_addr a;
    int rc, auth = ul > 0;
    if (ul > 255 || pl > 255) return ANET_ERR_ARG;
    m[0] = 5, m[1] = (uint8_t)(auth ? 2 : 1), m[2] = 0, m[3] = 2;
    if ((rc = write_all(s, m, auth ? 4 : 3, dl)) != 0 || (rc = read_exact(s, m, 2, dl)) != 0) return rc;
    if (m[0] != 5 || (m[1] != 0 && !(auth && m[1] == 2))) return ANET_ERR_PROXY;
    if (m[1] == 2) { /* RFC 1929 */
        m[0] = 1, m[1] = (uint8_t)ul;
        memcpy(m + 2, p->user, ul);
        m[2 + ul] = (uint8_t)pl;
        memcpy(m + 3 + ul, p->pass, pl);
        if ((rc = write_all(s, m, 3 + ul + pl, dl)) != 0 || (rc = read_exact(s, m, 2, dl)) != 0) return rc;
        if (m[0] != 1 || m[1] != 0) return ANET_ERR_PROXY;
    }
    m[0] = 5, m[1] = 1, m[2] = 0;
    n = 3;
    if (anet_addr_parse(&a, host, 0) != ANET_OK) {
        if (p->type == ANET_PROXY_SOCKS5) { /* socks5://: the name is resolved here */
            anet_addr list[8];
            size_t k;
            anet_dns_opts o;
            memset(&o, 0, sizeof o);
            o.timeout_ms = anet_left(dl);
            if (!o.timeout_ms || anet_dns_resolve(host, 0, list, 8, &k, &o) != ANET_OK) return ANET_ERR_DNS;
            for (a = list[0]; k--;) /* one address only: IPv4 when there is one (what SOCKS proxies serve best) */
                if (list[k].family == ANET_AF_INET) a = list[k];
        } else {
            a.family = 0;
        }
    }
    if (a.family == ANET_AF_INET) {
        m[n++] = 1;
        memcpy(m + n, a.ip, 4), n += 4;
    } else if (a.family == ANET_AF_INET6) {
        m[n++] = 4;
        memcpy(m + n, a.ip, 16), n += 16;
    } else {
        m[n++] = 3, m[n++] = (uint8_t)hl;
        memcpy(m + n, host, hl), n += hl;
    }
    m[n++] = (uint8_t)(port >> 8), m[n++] = (uint8_t)port;
    if ((rc = write_all(s, m, n, dl)) != 0 || (rc = read_exact(s, m, 4, dl)) != 0) return rc;
    if (m[0] != 5 || m[1] != 0 || m[2] != 0) return ANET_ERR_PROXY;
    switch (m[3]) { /* the bound address: read and dropped */
    case 1: return read_exact(s, m, 6, dl);
    case 4: return read_exact(s, m, 18, dl);
    case 3:
        if ((rc = read_exact(s, m, 1, dl)) != 0) return rc;
        return read_exact(s, m + 1, (size_t)m[0] + 2, dl);
    default: return ANET_ERR_PROXY;
    }
}

int anet_proxy_handshake(anet_sock *s, const anet_proxy *p, const char *host, uint16_t port, int timeout_ms) {
    uint64_t dl;
    if (!s || !p || !host || timeout_ms < 0) return ANET_ERR_ARG;
    if (!host_ok(host)) return ANET_ERR_ARG; /* CR, LF, NUL, spaces: never sent */
    if (!anet_field_value_ok(p->user) || !anet_field_value_ok(p->pass)) return ANET_ERR_ARG;
    dl = anet_deadline(timeout_ms);
    if (p->type == ANET_PROXY_HTTP) return http_connect(s, p, host, port, dl);
    if (p->type == ANET_PROXY_SOCKS5 || p->type == ANET_PROXY_SOCKS5H) return socks5(s, p, host, port, dl);
    return ANET_ERR_ARG;
}

int anet_proxy_connect(anet_sock **out, const anet_proxy *p, const char *host, uint16_t port, int timeout_ms) {
    anet_addr addrs[8];
    anet_dns_opts o;
    size_t n, i, w;
    uint64_t dl;
    int rc;
    if (!out || !p || !host || timeout_ms < 0) return ANET_ERR_ARG;
    *out = 0;
    if (!host_ok(host)) return ANET_ERR_ARG;
    dl = anet_deadline(timeout_ms);
    memset(&o, 0, sizeof o);
    o.timeout_ms = timeout_ms ? timeout_ms : 1;
    if ((rc = anet_dns_resolve(p->host, 0, addrs, 8, &n, &o)) != 0) return rc == ANET_ERR_TIMEOUT ? rc : ANET_ERR_PROXY;
    for (i = 0; i < n; i++) addrs[i].port = p->port;
    if ((rc = anet_tcp_connect_happy(out, addrs, n, anet_left(dl), &w)) != 0) return rc == ANET_ERR_TIMEOUT ? rc : ANET_ERR_PROXY;
    if ((rc = anet_proxy_handshake(*out, p, host, port, anet_left(dl))) != 0) {
        anet_sock_close(*out);
        *out = 0;
    }
    return rc;
}
