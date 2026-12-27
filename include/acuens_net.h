/*
 * acuens_net.h - acuens/net 1.1.0: networking in pure C99 with no third-party code. One static
 * library over the operating system's sockets, and acuens/tls for TLS 1.3 (X25519MLKEM768 first):
 *
 *   Layer 0   addresses, non-blocking TCP with deadlines and Happy Eyeballs (RFC 8305), UDP, one
 *             poller for every handle, local IPC (Unix domain sockets, Windows named pipes),
 *             an event loop for thousands of them (IOCP, io_uring, epoll, kqueue), HTTP CONNECT
 *             and SOCKS5 tunnels
 *   Layer 1   DNS: a Sans-I/O RFC 1035 codec and a resolver (hosts file, UDP, TCP on truncation)
 *   Layer 2   RFC 3986 URLs; streaming inflate (raw deflate, zlib, gzip) with an output limit
 *   Layer 3   TLS 1.3 through acuens/tls (absent when built with -DANET_NO_TLS)
 *   Layer 4   HTTP/1.1 and HTTP/2 (HPACK) client with a connection pool and a server; SSE; WebSocket
 *
 * Every function returns ANET_OK (0), a status (> 0) or an error (< 0); anet_strerror names them.
 * Nothing blocks without a deadline. Every input from the network has hard size and loop limits.
 * MIT License.
 */
#ifndef ACUENS_NET_H
#define ACUENS_NET_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define ANET_VERSION "1.1.0"
#define ANET_SCHEMA "acuens-net/1"

/* ------------------------------------------------------------------ status */

#define ANET_OK 0
#define ANET_WANT_READ 1  /* nothing to read yet (a zero timeout) */
#define ANET_WANT_WRITE 2 /* no room to write yet (a zero timeout) */
#define ANET_CLOSED 3     /* the peer closed the stream, or: no more items */
#define ANET_ERR_ARG (-1)         /* a bad argument */
#define ANET_ERR_NOMEM (-2)       /* an allocation failed */
#define ANET_ERR_TIMEOUT (-3)     /* the deadline passed */
#define ANET_ERR_CONNECT (-4)     /* refused, unreachable or reset */
#define ANET_ERR_DNS (-5)         /* no such name, no answer or a bad reply */
#define ANET_ERR_TLS (-6)         /* the TLS handshake or a record failed (certificate, alert, ...) */
#define ANET_ERR_PROTOCOL (-7)    /* a peer broke the protocol (DNS, SSE, framing) */
#define ANET_ERR_HTTP (-8)        /* a malformed or forbidden HTTP/1.1 message (smuggling guards) */
#define ANET_ERR_H2 (-9)          /* an HTTP/2 connection or stream error */
#define ANET_ERR_WS (-10)         /* a WebSocket protocol error (the close code says which) */
#define ANET_ERR_PROXY (-11)      /* the proxy refused or broke the tunnel */
#define ANET_ERR_LIMIT (-12)      /* a size, count or rate limit (decompression bombs too) */
#define ANET_ERR_REDIRECT (-13)   /* too many redirects or a bad Location */
#define ANET_ERR_DECOMPRESS (-14) /* corrupt deflate, zlib or gzip data, or a checksum mismatch */
#define ANET_ERR_IO (-15)         /* an operating system or file error */
#define ANET_ERR_UNSUPPORTED (-16)/* not built in (https:// without TLS) or not supported */
#define ANET_ERR_STATE (-17)      /* a call that does not fit the object's state */

const char *anet_strerror(int code);

/* ------------------------------------------------------------------ library */

int anet_init(void);     /* idempotent and counted; Windows: WSAStartup */
void anet_cleanup(void); /* one per anet_init */
/* every allocation of the library (and of acuens/tls); NULL functions restore malloc / free.
   Set it before anything else; it is global. */
void anet_set_allocator(void *(*alloc_fn)(void *ctx, size_t n), void (*free_fn)(void *ctx, void *p), void *ctx);
void *anet_alloc(size_t n);
void anet_free(void *p); /* memory the library handed out (anet_inflate_buf, ...) */
int anet_has_tls(void);  /* 1 with acuens/tls, 0 when built with -DANET_NO_TLS */
uint64_t anet_now_ms(void); /* a monotonic clock in milliseconds */
int anet_random(void *dst, size_t n); /* the OS CSPRNG */
/* known answers of every layer in memory (no socket): 0 when all pass; report "... all PASS" */
int anet_selftest(char *report, size_t cap);

/* ------------------------------------------------------------------ Layer 0: addresses */

#define ANET_AF_INET 4
#define ANET_AF_INET6 6

typedef struct anet_addr {
    int family;       /* ANET_AF_INET or ANET_AF_INET6, 0: none */
    uint8_t ip[16];   /* IPv4 in ip[0..3] */
    uint16_t port;
    uint32_t scope;   /* IPv6 zone index ("fe80::1%3") */
} anet_addr;

/* "192.0.2.1", "192.0.2.1:80", "2001:db8::1", "[2001:db8::1]:443", "[fe80::1%3]:80"; an IPv4-mapped
   IPv6 address (::ffff:192.0.2.1) becomes IPv4. No port: default_port. No heap. */
int anet_addr_parse(anet_addr *a, const char *s, uint16_t default_port);
/* RFC 5952 text; with_port: "192.0.2.1:80", "[2001:db8::1]:443". ANET_ERR_LIMIT when cap is short */
int anet_addr_format(const anet_addr *a, char *buf, size_t cap, int with_port);
int anet_addr_is_loopback(const anet_addr *a);

/* ------------------------------------------------------------------ Layer 0: sockets and IPC */

typedef struct anet_sock anet_sock; /* a TCP stream or listener, a UDP socket, a local IPC stream or listener */

/* Timeouts are milliseconds, 0 to 2^31-1: 0 never waits (ANET_WANT_READ / ANET_WANT_WRITE),
   anything else is a deadline. There is no infinite wait. TCP_NODELAY is on; listeners use
   SO_REUSEADDR (Windows: SO_EXCLUSIVEADDRUSE, its safe equivalent); no SIGPIPE ever. */
int anet_tcp_connect(anet_sock **out, const anet_addr *to, int timeout_ms);
/* RFC 8305: one attempt every 250 ms down the list (IPv6 and IPv4 interleaved, see
   anet_addr_sort), the first to connect wins, the others are closed; winner: its index */
int anet_tcp_connect_happy(anet_sock **out, const anet_addr *to, size_t n, int timeout_ms, size_t *winner);
/* a TCP socket that is not connected yet, for anet_loop_attach and then anet_loop_connect */
int anet_tcp_open(anet_sock **out, int family); /* ANET_AF_INET or ANET_AF_INET6 */
int anet_tcp_listen(anet_sock **out, const anet_addr *bind, int backlog); /* port 0: any free port */
int anet_tcp_accept(anet_sock *listener, anet_sock **out, anet_addr *peer, int timeout_ms);
/* ANET_OK with *n > 0, ANET_CLOSED at the end of the stream, ANET_WANT_READ, or an error */
int anet_tcp_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms);
/* everything, unless the deadline passes (ANET_ERR_TIMEOUT; *done says how much went) */
int anet_tcp_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms);
int anet_tcp_shutdown(anet_sock *s); /* no more writes (FIN) */
void anet_tcp_close(anet_sock *s);
int anet_sock_local(const anet_sock *s, anet_addr *a); /* the bound address (port 0 resolved) */
int anet_sock_peer(const anet_sock *s, anet_addr *a);
/* the stream functions for any stream handle (TCP or IPC) */
int anet_sock_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms);
int anet_sock_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms);
void anet_sock_close(anet_sock *s);

int anet_udp_open(anet_sock **out, int family); /* ANET_AF_INET or ANET_AF_INET6; unbound */
int anet_udp_bind(anet_sock *s, const anet_addr *a);
int anet_udp_send(anet_sock *s, const void *data, size_t n, const anet_addr *to);
int anet_udp_recv(anet_sock *s, void *buf, size_t cap, size_t *n, anet_addr *from, int timeout_ms);
void anet_udp_close(anet_sock *s);

#define ANET_POLL_IN 1
#define ANET_POLL_OUT 2
#define ANET_POLL_ERR 4
#define ANET_POLL_HUP 8

typedef struct anet_pollfd {
    anet_sock *sock;
    unsigned events, revents; /* ANET_POLL_IN, _OUT; revents adds _ERR, _HUP */
} anet_pollfd;

/* WSAPoll / poll over sockets of every kind and IPC handles: the number ready (0: timeout) */
int anet_poll(anet_pollfd *fds, size_t n, int timeout_ms);

/* POSIX: an AF_UNIX path; Windows: a named pipe, "\\.\pipe\NAME" or just "NAME". The listener
   refuses remote clients; on POSIX a stale socket file is replaced, any other file is not. */
int anet_ipc_listen(anet_sock **out, const char *name);
int anet_ipc_accept(anet_sock *listener, anet_sock **out, int timeout_ms);
int anet_ipc_connect(anet_sock **out, const char *name, int timeout_ms);
int anet_ipc_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms);
int anet_ipc_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms);
void anet_ipc_close(anet_sock *s);

/* ------------------------------------------------------------------ Layer 0: the event loop */

/* Operations are started and called back when they are done, the same way on every system: I/O
   completion ports on Windows; io_uring on Linux (5.11 or later), else epoll; kqueue on macOS. The cost
   of a turn grows with what happened in it, not with the number of handles.
   One thread runs a loop and makes every call on it, but for anet_loop_wake and anet_loop_stop,
   which any thread (and a signal handler) may call. Callbacks run in anet_loop_run and
   anet_loop_free only, never inside of another call, and may call everything here, on their own handle too. */
typedef struct anet_loop anet_loop;
typedef uint64_t anet_loop_handle; /* a handle, an operation, a timer: its generation above, its slot below; */
typedef uint64_t anet_loop_op;     /* 0 is none. An old one never means what uses the slot after it. */
typedef uint64_t anet_timer_id;

#define ANET_LOOP_AUTO 0     /* Windows: IOCP; Linux: io_uring, epoll where it is missing; macOS: kqueue */
#define ANET_LOOP_EPOLL 1    /* these exactly, else ANET_ERR_UNSUPPORTED */
#define ANET_LOOP_IO_URING 2
#define ANET_LOOP_IOCP 3
#define ANET_LOOP_KQUEUE 4

#define ANET_LOOP_DEF_MAX_HANDLES 131072u
#define ANET_LOOP_DEF_MAX_OPS 262144u
#define ANET_LOOP_DEF_MAX_TIMERS 131072u

typedef struct anet_loop_opts { /* all zero: the defaults */
    int backend;           /* ANET_LOOP_* */
    uint32_t max_handles;  /* at once; one more is ANET_ERR_LIMIT (0: ANET_LOOP_DEF_MAX_HANDLES) */
    uint32_t max_ops;      /* (0: ANET_LOOP_DEF_MAX_OPS) */
    uint32_t max_timers;   /* (0: ANET_LOOP_DEF_MAX_TIMERS) */
    uint32_t ring_entries; /* io_uring's submission queue (0: 256), up to a power of 2, 4096 at most */
} anet_loop_opts;

int anet_loop_new(anet_loop **out, const anet_loop_opts *o); /* o NULL: the defaults */
/* Closes every handle, waits until the system has given back every operation, calls back what was in
   flight (ANET_CLOSED) and the on_close callbacks due, then frees the loop; timers go silently. Nothing can be
   started from these callbacks (ANET_ERR_STATE). From a callback: the loop stops and goes when that turn ends. */
void anet_loop_free(anet_loop *l);
const char *anet_loop_backend(const anet_loop *l); /* "iocp", "io_uring", "epoll" or "kqueue" */

/* One turn: waits up to timeout_ms (0: not at all) for something to do, then calls back the timers due
   and the operations and closes that are done. Returns the number of callbacks (0: none in time, or
   woken); ANET_CLOSED once the loop is stopped, now and from then on; or an error (ANET_ERR_STATE inside a
   callback). ANET_CLOSED is 3: a turn of exactly three callbacks says 4, anet_loop_stats has the
   exact counts. So "while (anet_loop_run(l, 1000) >= 0)" needs a look at ANET_CLOSED too. */
int anet_loop_run(anet_loop *l, int timeout_ms);
int anet_loop_wake(anet_loop *l);  /* a waiting (or else the next) anet_loop_run returns */
void anet_loop_stop(anet_loop *l); /* for good, and wakes */

typedef struct anet_loop_stats {
    uint32_t handles, in_flight_ops, timers;    /* now; an operation until it is called back */
    uint64_t ticks, completions, timer_fires;   /* ever: turns, operations called back, timers fired */
} anet_loop_stats;
void anet_loop_stats_get(const anet_loop *l, anet_loop_stats *st);

typedef void (*anet_timer_cb)(anet_loop *l, anet_timer_id id, void *user);
/* Fires after delay_ms, never early (0: in the next turn), then every repeat_ms (0: once). Timers due at
   the same time fire in the order they were added; a repeating one at most once a turn, and beats it missed are
   skipped, not made up for. out may be NULL. */
int anet_timer_add(anet_loop *l, anet_timer_id *out, uint64_t delay_ms, uint64_t repeat_ms, anet_timer_cb cb, void *user);
int anet_timer_cancel(anet_loop *l, anet_timer_id id); /* ANET_OK, or ANET_CLOSED when it is gone already */

/* status: ANET_OK, ANET_CLOSED (cancelled, its handle closed, or the end of the stream) or an error; n: the bytes
   moved, also by an operation that then failed or was cancelled */
typedef void (*anet_io_cb)(anet_loop *l, anet_loop_op op, int status, size_t n, void *user);
/* client belongs to the callback: attach it (Windows: a pipe only to this loop) or close it; NULL unless ANET_OK */
typedef void (*anet_accept_cb)(anet_loop *l, anet_loop_op op, int status, anet_sock *client, const anet_addr *peer, void *user);
typedef void (*anet_connect_cb)(anet_loop *l, anet_loop_op op, int status, void *user);
/* ANET_ERR_LIMIT: the datagram was longer than the buffer; its first n bytes are there, the rest is lost */
typedef void (*anet_dgram_cb)(anet_loop *l, anet_loop_op op, int status, size_t n, const anet_addr *from, void *user);
typedef void (*anet_close_cb)(anet_loop *l, anet_loop_handle h, void *user);

/* A TCP stream or listener, a UDP socket, an IPC stream or listener joins the loop, which owns it from then
   on: the direct calls on it (read, write, accept, send, receive) answer ANET_ERR_STATE and
   anet_sock_close does nothing. ANET_ERR_STATE when it is in a loop already (a socket or a pipe joins one
   completion port in its life). On an error it stays the caller's. */
int anet_loop_attach(anet_loop *l, anet_sock *s, anet_loop_handle *out);
/* for anet_sock_local, anet_sock_peer and anet_tcp_shutdown; NULL when h is closed */
anet_sock *anet_loop_sock(const anet_loop *l, anet_loop_handle h);

/* Start an operation. ANET_OK: it will be called back exactly once, and buf or data must stay as they are until
   then (to is copied). An error: nothing was started: ANET_ERR_STATE for a handle that is closed, of
   another kind or not connected, ANET_ERR_LIMIT past max_ops, ANET_ERR_NOMEM. out may be NULL.
   Any number may be in flight. On a stream reads go one after another in order, and so do writes; reads
   and writes go at once. A read is done with its first bytes, a write when all n are taken. */
int anet_loop_accept(anet_loop *l, anet_loop_handle listener, anet_loop_op *out, anet_accept_cb cb, void *user);
/* once per socket, from anet_tcp_open; reading and writing start after its callback */
int anet_loop_connect(anet_loop *l, anet_loop_handle sock, const anet_addr *to, anet_loop_op *out, anet_connect_cb cb, void *user);
int anet_loop_read(anet_loop *l, anet_loop_handle h, void *buf, size_t cap, anet_loop_op *out, anet_io_cb cb, void *user);
int anet_loop_write(anet_loop *l, anet_loop_handle h, const void *data, size_t n, anet_loop_op *out, anet_io_cb cb, void *user);
int anet_loop_recvfrom(anet_loop *l, anet_loop_handle udp, void *buf, size_t cap, anet_loop_op *out, anet_dgram_cb cb, void *user);
int anet_loop_sendto(anet_loop *l, anet_loop_handle udp, const void *data, size_t n, const anet_addr *to, anet_loop_op *out, anet_io_cb cb, void *user);

/* ANET_OK: it is called back with ANET_CLOSED (still once, still with its n); ANET_CLOSED: it was already */
int anet_loop_cancel(anet_loop *l, anet_loop_op op);
/* Takes no new operations, cancels those in flight and, when the last is called back, closes the socket
   and calls on_close (may be NULL): from there on nothing refers to the handle, what belongs to it can be
   freed. ANET_CLOSED when h is closed or closing already (on_close is not called then). */
int anet_loop_close(anet_loop *l, anet_loop_handle h, anet_close_cb on_close, void *user);

/* ------------------------------------------------------------------ Layer 0: proxies */

#define ANET_PROXY_NONE 0
#define ANET_PROXY_HTTP 1    /* HTTP CONNECT (http:// URLs go through it as absolute-form requests) */
#define ANET_PROXY_SOCKS5 2  /* socks5://: names resolved here */
#define ANET_PROXY_SOCKS5H 3 /* socks5h://: names resolved by the proxy */

typedef struct anet_proxy {
    int type;
    char host[256];
    uint16_t port;
    char user[256], pass[256]; /* empty: no authentication (HTTP Basic, RFC 1929) */
} anet_proxy;

/* "http://[user:pass@]host[:port]", "socks5://...", "socks5h://..." (default port 1080, as curl) */
int anet_proxy_parse(anet_proxy *p, const char *url);
/* the proxy for a URL from HTTP_PROXY / HTTPS_PROXY / ALL_PROXY / NO_PROXY (and lower case):
   ANET_OK with p->type set, ANET_CLOSED when no proxy applies. Loopback hosts never use one. */
int anet_proxy_from_env(anet_proxy *p, const char *scheme, const char *host);
/* connect to the proxy and open a tunnel to host:port (CR, LF, NUL and spaces in host refused) */
int anet_proxy_connect(anet_sock **out, const anet_proxy *p, const char *host, uint16_t port, int timeout_ms);
/* the same over a stream already connected to the proxy */
int anet_proxy_handshake(anet_sock *s, const anet_proxy *p, const char *host, uint16_t port, int timeout_ms);

/* ------------------------------------------------------------------ Layer 1: DNS */

#define ANET_DNS_A 1
#define ANET_DNS_CNAME 5
#define ANET_DNS_PTR 12
#define ANET_DNS_TXT 16
#define ANET_DNS_AAAA 28
#define ANET_DNS_SRV 33

#define ANET_DNS_MAX_RR 64 /* records decoded per section at most */

typedef struct anet_dns_rr {
    char name[256];   /* owner name, dotted, no trailing dot ("" for the root) */
    uint16_t type, rclass;
    uint32_t ttl;
    uint8_t ip[16];   /* A: ip[0..3]; AAAA */
    char target[256]; /* CNAME, PTR, SRV */
    uint16_t priority, weight, port; /* SRV */
    char txt[1024];   /* TXT: the strings concatenated (txt_len bytes, NUL-terminated) */
    size_t txt_len;
    int txt_cut;      /* TXT longer than txt: cut */
} anet_dns_rr;

typedef struct anet_dns_msg {
    uint16_t id, flags; /* flags: QR, opcode, AA, TC, RD, RA, rcode as on the wire */
    int qr, tc, rcode;
    char qname[256];
    uint16_t qtype, qclass;
    size_t n_answer, n_authority, n_additional; /* counts in the header */
} anet_dns_msg;

/* a query (RD set) for name (dotted, an optional trailing dot): labels at most 63 bytes, the name 255 */
int anet_dns_encode_query(uint8_t *buf, size_t cap, size_t *len, uint16_t id, const char *name, uint16_t qtype);
/* a reply with these answer records (A, AAAA, CNAME, PTR, TXT, SRV), names compressed against the question */
int anet_dns_encode_reply(uint8_t *buf, size_t cap, size_t *len, uint16_t id, const char *qname, uint16_t qtype, int rcode, int tc,
                          const anet_dns_rr *rr, size_t n);
/* Any message: header, the one question, up to max answer records into rr (*n). Compression
   pointers only point backwards, 32 jumps at most; labels <= 63, names <= 255; every length checked. */
int anet_dns_decode(const uint8_t *msg, size_t len, anet_dns_msg *m, anet_dns_rr *rr, size_t max, size_t *n);
/* a reply to (id, qname, qtype): QR set, the id and the question echoed (else ANET_ERR_DNS) */
int anet_dns_decode_reply(const uint8_t *msg, size_t len, uint16_t id, const char *qname, uint16_t qtype, anet_dns_msg *m, anet_dns_rr *rr,
                          size_t max, size_t *n);

typedef struct anet_dns_opts {
    const anet_addr *servers; /* none: the system's (resolv.conf; Windows: the adapters, the registry) */
    size_t n_servers;
    int timeout_ms;          /* in all (0: 5000) */
    int attempts;            /* per server (0: 2), the wait doubling from 500 ms */
    int tcp;                 /* TCP only (RFC 7766); otherwise UDP, TCP when the reply is truncated */
    int no_hosts;            /* skip the hosts file */
    const char *hosts_path;  /* another hosts file */
} anet_dns_opts;

/* host to addresses: an IP literal, "localhost", the hosts file, then A and AAAA at once over UDP.
   family 0: both, IPv6 and IPv4 interleaved (RFC 8305); ANET_AF_INET / ANET_AF_INET6: one */
int anet_dns_resolve(const char *host, int family, anet_addr *out, size_t max, size_t *n, const anet_dns_opts *o);
/* one question of any type; *used: the server that answered, *via_tcp: 1 when TCP was used */
int anet_dns_query(const char *name, uint16_t qtype, const anet_dns_opts *o, anet_dns_msg *m, anet_dns_rr *rr, size_t max, size_t *n,
                   anet_addr *used, int *via_tcp);
int anet_dns_system_servers(anet_addr *out, size_t max, size_t *n);
/* IPv6 first, then alternate families (RFC 8305 section 4), stable otherwise */
void anet_addr_sort(anet_addr *a, size_t n);

/* ------------------------------------------------------------------ Layer 2: URLs */

typedef struct anet_url {
    char scheme[16];    /* lower case */
    char userinfo[256];
    char host[256];     /* reg-name lower case; IPv6 without brackets */
    int host_ipv6;
    uint16_t port;      /* the default of the scheme when absent (http, ws 80; https, wss 443) */
    int has_port, has_authority, has_query, has_fragment;
    char path[4096];
    char query[4096];   /* without "?" */
    char fragment[1024];/* without "#" */
} anet_url;

/* RFC 3986: CR, LF, NUL, spaces, other controls and bad percent escapes refused (ANET_ERR_ARG) */
int anet_url_parse(anet_url *u, const char *s);
/* RFC 3986 5.2 (with remove_dot_segments) of ref against base, as text and parsed */
int anet_url_resolve(char *out, size_t cap, const char *base, const char *ref);
int anet_url_format(const anet_url *u, char *buf, size_t cap, int with_fragment);
/* "/path?query" for a request line ("/" when empty) */
int anet_url_target(const anet_url *u, char *buf, size_t cap);
/* percent-encoding: everything but unreserved characters (and "/" with keep_slash) */
int anet_url_encode(char *out, size_t cap, const void *in, size_t n, int keep_slash);
/* %XX decoding (bad escapes refused); plus_space: "+" is a space; *len excludes the NUL */
int anet_url_decode(char *out, size_t cap, size_t *len, const char *in, size_t n, int plus_space);

/* ------------------------------------------------------------------ Layer 2: inflate */

#define ANET_INFLATE_RAW 0  /* RFC 1951 */
#define ANET_INFLATE_ZLIB 1 /* RFC 1950: Adler-32 checked */
#define ANET_INFLATE_GZIP 2 /* RFC 1952: CRC-32 and size checked, members one after another */
#define ANET_INFLATE_AUTO 3 /* gzip or zlib by the header, else raw ("Content-Encoding: deflate") */

typedef struct anet_inflate anet_inflate;

/* max_out: more output than this is ANET_ERR_LIMIT (0: no limit; set one for network data) */
int anet_inflate_new(anet_inflate **out, int format, uint64_t max_out);
/* consumes input and fills out: ANET_OK (more input or more room), ANET_CLOSED at the end of the
   stream (trailing bytes that are not another gzip member: ANET_ERR_DECOMPRESS) */
int anet_inflate_run(anet_inflate *z, const void *in, size_t n, size_t *used, void *out, size_t cap, size_t *made);
int anet_inflate_finish(anet_inflate *z); /* ANET_OK when the stream ended cleanly, else ANET_ERR_DECOMPRESS */
uint64_t anet_inflate_total(const anet_inflate *z);
void anet_inflate_free(anet_inflate *z);
/* one call: *out from anet_alloc (anet_free) */
int anet_inflate_buf(int format, const void *in, size_t n, uint64_t max_out, uint8_t **out, size_t *len);
uint32_t anet_crc32(uint32_t crc, const void *data, size_t n);
uint32_t anet_adler32(uint32_t adler, const void *data, size_t n);

/* ------------------------------------------------------------------ Layer 3: TLS options */

typedef struct anet_tls_opts {
    const char *ca_pem;   /* extra trust anchors: PEM (a bundle) or one DER certificate */
    size_t ca_len;
    int no_system_roots;  /* only ca_pem */
    int insecure;         /* no certificate check at all (tests only) */
    const char *server_name; /* the name for SNI and the certificate instead of the URL's host */
    int64_t now;          /* seconds since 1970 for certificate checks; 0: the clock */
} anet_tls_opts;

/* ------------------------------------------------------------------ Layer 4: headers */

typedef struct anet_header {
    const char *name, *value; /* NUL-terminated; names from the network are lower case */
} anet_header;

/* the first header of that name (ASCII case ignored), NULL when absent */
const char *anet_header_get(const anet_header *h, size_t n, const char *name);

/* ------------------------------------------------------------------ Layer 4: SSE */

typedef struct anet_sse_event {
    const char *type;  /* "message" by default */
    const char *data;  /* the data lines joined with "\n" */
    size_t data_len;
    const char *id;    /* the last event ID */
    int64_t retry_ms;  /* the reconnection time so far, -1: none */
} anet_sse_event;

typedef struct anet_sse_parser anet_sse_parser;
typedef int (*anet_sse_cb)(void *ctx, const anet_sse_event *ev);

/* WHATWG text/event-stream: CRLF, LF and CR; a leading BOM; ":" comments; one space after the
   colon dropped; id with NUL ignored; retry digits only. An event over max_event_bytes (0: 1 MiB)
   is ANET_ERR_LIMIT. */
int anet_sse_new(anet_sse_parser **out, size_t max_event_bytes, anet_sse_cb cb, void *ctx);
int anet_sse_feed(anet_sse_parser *p, const void *data, size_t n); /* a nonzero return of cb stops and is returned */
const char *anet_sse_last_id(const anet_sse_parser *p);
void anet_sse_free(anet_sse_parser *p);

/* ------------------------------------------------------------------ Layer 4: HPACK and HTTP/2 */

typedef struct anet_hpack anet_hpack;

int anet_hpack_new(anet_hpack **out, size_t table_size); /* 4096 in HTTP/2 */
void anet_hpack_free(anet_hpack *h);
/* literal fields are indexed (sensitive ones never: authorization, cookie, proxy-authorization) */
int anet_hpack_encode(anet_hpack *h, const anet_header *hs, size_t n, int huffman, uint8_t *out, size_t cap, size_t *len);
/* a whole header block into hs (pointing into store); ANET_ERR_H2 on a decoding error */
int anet_hpack_decode(anet_hpack *h, const uint8_t *in, size_t n, anet_header *hs, size_t max, size_t *count, char *store, size_t cap);
size_t anet_hpack_table_size(const anet_hpack *h); /* the dynamic table in octets (RFC 7541 4.1) */
/* encoder: announce a new size in the next block; decoder: the most a peer may set */
int anet_hpack_set_max(anet_hpack *h, size_t n);
int anet_huffman_encode(const void *in, size_t n, uint8_t *out, size_t cap, size_t *len);
/* strict: padding of at most 7 bits, all ones; EOS inside the string refused */
int anet_huffman_decode(const uint8_t *in, size_t n, char *out, size_t cap, size_t *len);

#define ANET_H2_HEADERS 1  /* a request, a response or trailers */
#define ANET_H2_DATA 2
#define ANET_H2_RESET 3    /* the peer reset the stream (error_code) */
#define ANET_H2_GOAWAY 4   /* last_stream, error_code */
#define ANET_H2_PING_ACK 5
#define ANET_H2_SETTINGS 6 /* the peer's settings arrived */
#define ANET_H2_CLOSED 7   /* the stream is done both ways */

typedef struct anet_h2_event {
    int type;
    uint32_t stream;
    int end_stream;
    const anet_header *headers; /* valid during the callback */
    size_t n_headers;
    const uint8_t *data;
    size_t len;
    uint32_t error_code, last_stream;
} anet_h2_event;

typedef struct anet_h2_settings { /* 0: the default */
    uint32_t header_table_size;      /* 4096 */
    uint32_t max_concurrent_streams; /* 100 */
    uint32_t initial_window_size;    /* 65535 */
    uint32_t max_frame_size;         /* 16384 */
    uint32_t max_header_list_size;   /* 65536 */
} anet_h2_settings;

typedef struct anet_h2 anet_h2;
typedef int (*anet_h2_cb)(void *ctx, const anet_h2_event *ev);

/* A Sans-I/O HTTP/2 connection (RFC 9113): bytes in with anet_h2_recv, bytes out from
   anet_h2_out / anet_h2_out_commit. Many streams at once with flow control both ways. Refused:
   bad pseudo-headers, upper-case names, connection-specific headers, WINDOW_UPDATE of 0, windows
   past 2^31-1, more than 32 CONTINUATION frames or 64 KiB in a header block, more than 200
   RST_STREAM in 10 seconds (Rapid Reset). Connection errors queue a GOAWAY and return ANET_ERR_H2. */
int anet_h2_new(anet_h2 **out, int server, const anet_h2_settings *s, anet_h2_cb cb, void *ctx);
void anet_h2_free(anet_h2 *h);
int anet_h2_recv(anet_h2 *h, const void *data, size_t n);
int anet_h2_out(anet_h2 *h, const uint8_t **p, size_t *n); /* fills from the stream queues as windows allow */
int anet_h2_out_commit(anet_h2 *h, size_t n);
/* client: :method, :scheme, :authority and :path first; *id the new stream */
int anet_h2_request(anet_h2 *h, const anet_header *hs, size_t n, int end_stream, uint32_t *id);
int anet_h2_response(anet_h2 *h, uint32_t id, const anet_header *hs, size_t n, int end_stream); /* :status first */
int anet_h2_trailers(anet_h2 *h, uint32_t id, const anet_header *hs, size_t n);
int anet_h2_data(anet_h2 *h, uint32_t id, const void *data, size_t n, int end_stream); /* copied and queued */
int anet_h2_reset(anet_h2 *h, uint32_t id, uint32_t code);
int anet_h2_ping(anet_h2 *h, const uint8_t opaque[8]);
int anet_h2_goaway(anet_h2 *h, uint32_t code);
size_t anet_h2_queued(const anet_h2 *h, uint32_t id); /* bytes of the stream not sent yet; id 0: of all streams, with the frames made already */
int anet_h2_can_open(const anet_h2 *h);               /* 1: a new stream may start */
size_t anet_h2_active(const anet_h2 *h);              /* open streams */
uint32_t anet_h2_goaway_code(const anet_h2 *h);       /* the error code of a GOAWAY sent or received */
const char *anet_h2_error(const anet_h2 *h);

/* ------------------------------------------------------------------ Layer 4: HTTP client */

typedef struct anet_resp {
    int status;
    int http_version;     /* 10, 11 or 20 */
    anet_header *headers; /* names lower case */
    size_t n_headers;
    uint8_t *body;        /* collected when anet_req.on_body and on_sse are NULL (NUL-terminated) */
    size_t body_len;
    char *url;            /* the last URL, after redirects */
    int redirects;        /* followed */
    int reused;           /* the connection came from the pool */
    int retried;          /* sent again on a new connection after the pooled one failed */
    uint64_t wire_bytes;  /* body bytes before decoding */
    char alpn[16];        /* "h2", "http/1.1" or "" */
    uint16_t tls_group, tls_cipher; /* 0 without TLS */
    void *mem_;           /* internal */
} anet_resp;

typedef struct anet_req {
    const char *method;   /* NULL: GET, or POST with a body */
    const char *url;      /* http:// https:// (TLS) */
    const anet_header *headers;
    size_t n_headers;
    const void *body;
    size_t body_len;
    /* or a streamed body: *n == 0 at the end; body_size -1 when unknown (chunked) */
    int (*body_read)(void *ctx, void *buf, size_t cap, size_t *n);
    int64_t body_size;
    int http_version;     /* 0: the client's (auto: h2 by ALPN, else HTTP/1.1); 1: HTTP/1.1; 2: HTTP/2
                             (h2 over TLS, prior-knowledge h2c over TCP) */
    int follow;           /* redirects to follow, 0..20 (301/302/303 turn POST into GET; 307/308 keep it) */
    int timeout_ms;       /* the whole request (0: 30000) */
    int raw;              /* no Accept-Encoding and no decoding */
    int (*on_head)(void *ctx, const anet_resp *r);           /* the head of the final response; nonzero aborts */
    int (*on_body)(void *ctx, const void *data, size_t n);   /* the decoded body as it comes */
    anet_sse_cb on_sse;   /* parse the body as text/event-stream */
    void *ctx;
} anet_req;

typedef struct anet_client_opts { /* all zero: the defaults */
    anet_tls_opts tls;
    anet_dns_opts dns;
    const anet_proxy *proxy;  /* an explicit proxy */
    int env_proxy;            /* or the proxy variables of the environment */
    const char *ipc_path;     /* every request over this local stream instead of TCP (HTTP/1.1) */
    int http_version;         /* the default of anet_req.http_version */
    size_t max_idle;          /* pooled connections (0: 8) */
    int idle_timeout_ms;      /* (0: 30000) */
    size_t max_header_bytes;  /* the head of a response (0: 65536) */
    size_t max_headers;       /* (0: 128) */
    uint64_t max_body;        /* decoded bytes (0: 256 MiB) */
    const char *user_agent;   /* (NULL: "acuens-net/1.1.0") */
} anet_client_opts;

typedef struct anet_client anet_client;

int anet_client_new(anet_client **out, const anet_client_opts *o);
void anet_client_free(anet_client *c);
/* one request (and its redirects). A pooled HTTP/1.1 connection that fails before the response
   starts is retried once on a new connection for idempotent methods. On an error resp is left
   empty (nothing to free); anet_client_error tells more. */
int anet_client_do(anet_client *c, const anet_req *req, anet_resp *resp);
/* n requests at once: as streams of one HTTP/2 connection when the origin speaks h2, otherwise
   one after another; returns the first error, each response has its own status */
int anet_client_do_many(anet_client *c, const anet_req *reqs, anet_resp *resps, size_t n, int *errors);
void anet_resp_free(anet_resp *r);
const char *anet_resp_header(const anet_resp *r, const char *name);
size_t anet_client_pooled(const anet_client *c);
const char *anet_client_error(const anet_client *c); /* details of the last failure */

/* ------------------------------------------------------------------ Layer 4: WebSocket */

#define ANET_WS_CONT 0
#define ANET_WS_TEXT 1
#define ANET_WS_BINARY 2
#define ANET_WS_CLOSE 8
#define ANET_WS_PING 9
#define ANET_WS_PONG 10

typedef struct anet_ws anet_ws;

typedef struct anet_ws_opts { /* all zero: the defaults */
    const anet_header *headers;
    size_t n_headers;
    const char *protocol;    /* Sec-WebSocket-Protocol */
    anet_tls_opts tls;
    anet_dns_opts dns;
    const anet_proxy *proxy;
    int timeout_ms;          /* the handshake (0: 30000) */
    size_t max_message;      /* (0: 16 MiB) */
} anet_ws_opts;

/* RFC 6455 client over ws:// or wss:// */
int anet_ws_connect(anet_ws **out, const char *url, const anet_ws_opts *o);
/* TEXT must be UTF-8; a message is sent whole (one frame, masked by a client) */
int anet_ws_send(anet_ws *w, int opcode, const void *data, size_t n);
/* the next message (TEXT or BINARY, fragments joined, UTF-8 checked); pings answered on the way;
   ANET_CLOSED once the close handshake is done. *data stays valid until the next call. */
int anet_ws_recv(anet_ws *w, int *opcode, const uint8_t **data, size_t *n, int timeout_ms);
int anet_ws_ping(anet_ws *w, const void *data, size_t n);
/* start the closing handshake (code 1000..4999 but 1004-1006, 1015; reason UTF-8, <= 123 bytes) */
int anet_ws_close(anet_ws *w, int code, const char *reason);
int anet_ws_close_code(const anet_ws *w); /* the peer's code, 1005 none, 1006 abnormal, 0 open */
void anet_ws_free(anet_ws *w);
/* base64(SHA-1(key + GUID)): 28 characters and a NUL */
int anet_ws_accept_key(const char *key, char out[29]);
/* one frame; mask NULL: unmasked (a server) */
int anet_ws_frame(uint8_t *out, size_t cap, size_t *len, int fin, int opcode, const uint8_t mask[4], const void *payload, size_t n);

/* ------------------------------------------------------------------ Layer 4: server */

typedef struct anet_server anet_server;
typedef struct anet_server_resp anet_server_resp; /* how a handler answers */

typedef struct anet_server_req {
    const char *method, *target; /* target as sent: "/a/b?x=1" */
    const char *path, *query;    /* split, not decoded ("" when absent) */
    const char *authority;       /* Host or :authority */
    int http_version;            /* 10, 11, 20 */
    const anet_header *headers;
    size_t n_headers;
    const uint8_t *body;
    size_t body_len;
    anet_addr peer;
    int tls;
    uint32_t stream;             /* HTTP/2 stream, 0 for HTTP/1.x */
} anet_server_req;

typedef int (*anet_handler)(void *ctx, const anet_server_req *req, anet_server_resp *w);
/* a message on an accepted WebSocket (TEXT or BINARY); answer with anet_ws_send */
typedef int (*anet_ws_handler)(void *ctx, anet_ws *ws, int opcode, const uint8_t *data, size_t n);

typedef struct anet_server_opts { /* all zero: the defaults */
    anet_addr bind;          /* family 0: 127.0.0.1:0 */
    const char *ipc_name;    /* listen on a local IPC endpoint instead of TCP */
    const char *cert_pem;    /* TLS 1.3 when set: the chain, leaf first */
    size_t cert_len;
    const char *key_pem;     /* Ed25519 or ECDSA P-256, PKCS #8 or SEC 1 */
    size_t key_len;
    int http2;               /* h2 by ALPN, h2c with prior knowledge */
    anet_handler handler;
    anet_ws_handler on_ws;
    void *ctx;
    size_t max_conns;        /* (0: 256) */
    size_t max_header_bytes; /* (0: 65536) */
    size_t max_headers;      /* (0: 128) */
    size_t max_body;         /* a request body (0: 16 MiB); HTTP/2 requests wait while this and 576 KiB of answers do */
    int idle_timeout_ms;     /* (0: 30000) */
    uint64_t max_requests;   /* stop after this many responses (0: never) */
} anet_server_opts;

int anet_server_new(anet_server **out, const anet_server_opts *o);
int anet_server_addr(const anet_server *s, anet_addr *a);
/* one turn of the event loop, waiting up to timeout_ms: ANET_OK, or ANET_CLOSED once stopped */
int anet_server_run(anet_server *s, int timeout_ms);
int anet_server_spawn(anet_server *s); /* anet_server_run in a thread of its own until stopped */
void anet_server_stop(anet_server *s); /* from any thread */
void anet_server_free(anet_server *s); /* stops and joins a spawned thread */
uint64_t anet_server_served(const anet_server *s);

/* inside a handler: one of these */
int anet_server_respond(anet_server_resp *w, int status, const anet_header *h, size_t n, const void *body, size_t len);
int anet_server_start(anet_server_resp *w, int status, const anet_header *h, size_t n); /* chunked / DATA frames */
int anet_server_write(anet_server_resp *w, const void *data, size_t n);
int anet_server_sse(anet_server_resp *w, const char *event, const char *data, const char *id); /* after start */
int anet_server_end(anet_server_resp *w);
/* a file below root for the request (GET, HEAD; one Range); "..", encoded separators, NUL and
   links out of root refused; index.html for a directory */
int anet_server_file(anet_server_resp *w, const char *root, const anet_server_req *req);
/* switch the HTTP/1.1 connection to a WebSocket (on_ws gets the messages) */
int anet_server_ws_accept(anet_server_resp *w, const anet_server_req *req);

#ifdef __cplusplus
}
#endif

#endif
