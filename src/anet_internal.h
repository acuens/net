/*
 * anet_internal.h - what the sources of acuens/net share and the public header does not show:
 * buffers and strings, the operating system layer (anet_os.c, anet_loop.c), the TLS bridge
 * (anet_tls.c, absent with -DANET_NO_TLS), blocking client streams (anet_conn.c), and the
 * Sans-I/O pieces of HTTP/1.1 and WebSocket. Every global symbol is anet_*.
 */
#ifndef ANET_INTERNAL_H
#define ANET_INTERNAL_H

#include "acuens_net.h"

#include <string.h>

#define ANET_MIN(a, b) ((a) < (b) ? (a) : (b))
#define ANET_MAX(a, b) ((a) > (b) ? (a) : (b))
#define ANET_UA "acuens-net/" ANET_VERSION

/* ------------------------------------------------------------------ memory, buffers, strings */

void *anet_zalloc(size_t n);
char *anet_strdup(const char *s);
char *anet_strndup(const char *s, size_t n);

typedef struct anet_buf {
    uint8_t *p;
    size_t n, cap;
} anet_buf;

int anet_buf_room(anet_buf *b, size_t more); /* cap >= n + more + 1 (a NUL always fits) */
int anet_buf_put(anet_buf *b, const void *d, size_t n);
int anet_buf_str(anet_buf *b, const char *s);
int anet_buf_u64(anet_buf *b, uint64_t v);
int anet_buf_hex(anet_buf *b, uint64_t v);
void anet_buf_drop(anet_buf *b, size_t n); /* n bytes off the front */
void anet_buf_free(anet_buf *b);

size_t anet_u64_text(char *out, uint64_t v); /* decimal, NUL-terminated; out holds 21 bytes */
int anet_digits(const char *s, size_t n, uint64_t max, uint64_t *v); /* 1..19 decimal digits only, <= max */
int anet_ieq(const char *a, const char *b);                          /* ASCII case-insensitive */
int anet_ieqn(const char *a, const char *b, size_t n);
int anet_copy(char *dst, size_t cap, const char *s, size_t n); /* ANET_ERR_LIMIT when it does not fit */
int anet_tchar(int c);                                         /* RFC 9110 token character */
int anet_field_value_ok(const char *v);                        /* no CR, LF, NUL or other control but HTAB */
int anet_token_ok(const char *s);
const char *anet_header_list_get(const anet_header *h, size_t n, const char *name);
/* "a, b; q=1" contains token tok (ASCII case ignored) */
int anet_list_has(const char *value, const char *tok);
size_t anet_utf8_len(const uint8_t *s, size_t n); /* one valid UTF-8 sequence: its length, else 0 */
int anet_utf8_ok(const uint8_t *s, size_t n);
size_t anet_b64_encode(char *out, const uint8_t *in, size_t n); /* NUL-terminated; out holds 4 * ceil(n / 3) + 1 */
int anet_b64_decode(uint8_t *out, size_t cap, size_t *len, const char *in, size_t n);
uint64_t anet_deadline(int timeout_ms);
int anet_left(uint64_t deadline); /* milliseconds until the deadline, 0 when past */

/* ------------------------------------------------------------------ the operating system (anet_os.c) */

int anet_os_net_init(void); /* WSAStartup once */
void anet_os_net_cleanup(void);
int anet_os_random(void *dst, size_t n);
uint64_t anet_os_now_ns(void);
void anet_sleep_ms(int ms);
const char *anet_os_getenv(const char *name);
/* a whole small file (hosts, resolv.conf, PEM), NUL-terminated, at most max bytes */
int anet_os_read_file(const char *path, size_t max, char **data, size_t *len);
int anet_os_hosts_path(char *buf, size_t cap);
int anet_os_dns_servers(anet_addr *out, size_t max, size_t *n);
void *anet_os_malloc(size_t n);
void anet_os_free(void *p);

/* a file under a root directory, links leading out of the root refused */
typedef struct anet_file anet_file;
#define ANET_FILE_REG 1
#define ANET_FILE_DIR 2
int anet_file_open(anet_file **out, const char *root, const char *rel, uint64_t *size, int *kind);
int anet_file_read(anet_file *f, uint64_t off, void *buf, size_t n, size_t *got);
void anet_file_close(anet_file *f);

typedef struct anet_thread anet_thread;
int anet_thread_start(anet_thread **out, void (*fn)(void *), void *arg);
void anet_thread_join(anet_thread *t);
typedef struct anet_mutex anet_mutex;
int anet_mutex_new(anet_mutex **out);
void anet_mutex_lock(anet_mutex *m);
void anet_mutex_unlock(anet_mutex *m);
void anet_mutex_free(anet_mutex *m);

#define ANET_SK_TCP 1
#define ANET_SK_LISTEN 2
#define ANET_SK_UDP 3
#define ANET_SK_IPC 4
#define ANET_SK_IPC_LISTEN 5
int anet_sock_kind(const anet_sock *s);
/* 1 when the stream has bytes or an end waiting (a pooled connection gone stale) */
int anet_sock_readable_now(anet_sock *s);
void anet_os_fd_room(unsigned n); /* POSIX: raise the soft limit of open descriptors to n where allowed */
extern int anet_loop_prefer;      /* tests: the backend ANET_LOOP_AUTO means instead of its own choice (0) */
const char *anet_server_backend(const anet_server *s); /* the event loop below a server: "iocp", "io_uring", "epoll", "kqueue" */

/* ------------------------------------------------------------------ TLS (anet_tls.c) */

#define ANET_ALPN_AUTO 0
#define ANET_ALPN_H1 1
#define ANET_ALPN_H2 2

typedef struct anet_tls anet_tls;
typedef struct anet_tls_ctx anet_tls_ctx;

#ifndef ANET_NO_TLS
int anet_tls_ctx_client(anet_tls_ctx **out, const anet_tls_opts *o, int alpn);
int anet_tls_ctx_server(anet_tls_ctx **out, const char *cert, size_t clen, const char *key, size_t klen, int h2);
void anet_tls_ctx_free(anet_tls_ctx *x);
int anet_tls_new(anet_tls **out, anet_tls_ctx *x, const char *host, int alpn); /* host: client SNI and name check */
void anet_tls_free(anet_tls *t);
int anet_tls_in_buf(anet_tls *t, uint8_t **p, size_t *cap);
int anet_tls_in_commit(anet_tls *t, size_t n);
int anet_tls_out_buf(anet_tls *t, const uint8_t **p, size_t *n);
int anet_tls_out_commit(anet_tls *t, size_t n);
int anet_tls_step(anet_tls *t); /* the handshake: ANET_OK done, ANET_WANT_READ, ANET_WANT_WRITE */
int anet_tls_read(anet_tls *t, void *buf, size_t cap, size_t *n);
int anet_tls_write(anet_tls *t, const void *d, size_t n, size_t *taken);
int anet_tls_close(anet_tls *t);
size_t anet_tls_pending(const anet_tls *t);
void anet_tls_info(const anet_tls *t, char *alpn, size_t cap, uint16_t *group, uint16_t *cipher);
const char *anet_tls_why(const anet_tls *t);
int anet_tls_random(void *dst, size_t n);
void anet_tls_allocator(void *(*a)(void *, size_t), void (*f)(void *, void *), void *ctx);
int anet_tls_selftest(char *why, size_t cap);
/* a fresh Ed25519 certificate for localhost and 127.0.0.1 (self-signed, 2020-2049) and its key, both PEM */
int anet_tls_ephemeral(char **cert, size_t *clen, char **key, size_t *klen);
#endif
const char *anet_tls_group_name(uint16_t g);
const char *anet_tls_cipher_name(uint16_t c);

/* ------------------------------------------------------------------ blocking client streams (anet_conn.c) */

typedef struct anet_conn {
    anet_sock *s;
    anet_tls *tls;
    uint8_t *rb; /* plaintext read ahead */
    size_t rpos, rlen, rcap;
    int eof;
    char alpn[16];
    uint16_t group, cipher;
    char why[160];
} anet_conn;

int anet_conn_init(anet_conn *c, anet_sock *s); /* takes the socket */
int anet_conn_tls(anet_conn *c, anet_tls_ctx *x, const char *host, int alpn, uint64_t deadline);
int anet_conn_fill(anet_conn *c, uint64_t deadline); /* more bytes into rb: ANET_OK, ANET_CLOSED, error */
int anet_conn_fill_ex(anet_conn *c, uint64_t deadline, int wait); /* wait 0: only what is there, else ANET_WANT_READ */
int anet_conn_read(anet_conn *c, void *buf, size_t cap, size_t *n, uint64_t deadline);
int anet_conn_write(anet_conn *c, const void *d, size_t n, uint64_t deadline);
int anet_conn_flush(anet_conn *c, uint64_t deadline); /* TLS records waiting */
/* the head of a message up to "\r\n\r\n" (at most max bytes) is at rb + rpos, *len long */
int anet_conn_head(anet_conn *c, size_t max, size_t *len, uint64_t deadline);
void anet_conn_close(anet_conn *c); /* close_notify when TLS, then the socket */
int anet_conn_stale(anet_conn *c);  /* a pooled HTTP/1.1 connection that got bytes or an end */
/* dial: proxy or not, Happy Eyeballs on the resolved addresses, or the IPC path */
int anet_dial(anet_sock **out, const char *host, uint16_t port, const anet_proxy *proxy, const anet_dns_opts *dns, const char *ipc,
              uint64_t deadline, char *why, size_t cap);
/* anet_dial, then TLS on top when x is given (tls_host: SNI and the name checked) */
int anet_conn_open(anet_conn *c, const char *host, uint16_t port, const anet_proxy *proxy, const anet_dns_opts *dns, const char *ipc, anet_tls_ctx *x,
                   const char *tls_host, int alpn, uint64_t deadline, char *why, size_t cap);
/* host[:port] (brackets around IPv6, no port when it is the scheme's): Host and :authority; buf holds 300 */
size_t anet_url_authority(const anet_url *u, char *buf);

/* ------------------------------------------------------------------ HTTP/1.1 (anet_http1.c) */

typedef struct anet_h1_head {
    int request;
    char *method, *target; /* requests */
    int status;            /* responses */
    char *reason;
    int version;           /* 10, 11 */
    anet_header *h;
    size_t n;
} anet_h1_head;

/* the head ends with "\r\n\r\n": 1 with *len (the head with its blank line), 0 not yet, < 0 malformed */
int anet_h1_head_end(const uint8_t *p, size_t n, size_t *len);
/* parse text (len bytes, modified in place, NUL-terminated by the parser) into hd */
int anet_h1_parse(anet_h1_head *hd, char *text, size_t len, int request, anet_header *hs, size_t max);

#define ANET_BODY_NONE 0
#define ANET_BODY_LENGTH 1
#define ANET_BODY_CHUNKED 2
#define ANET_BODY_CLOSE 3
/* how the body is framed; ANET_ERR_HTTP for Transfer-Encoding with Content-Length, conflicting
   lengths, codings other than chunked */
int anet_h1_framing(const anet_h1_head *hd, const char *req_method, int *kind, uint64_t *len);
/* every content-length field (lower-case names): 1 with *cl, 0 none, ANET_ERR_HTTP for an empty,
   non-numeric or differing value ("5, 5" is one length; "", ",5", "5," and "5,,5" are not) */
int anet_content_length(const anet_header *h, size_t n, uint64_t *cl);
int anet_h1_keep_alive(const anet_h1_head *hd);

typedef struct anet_chunked {
    int st;
    uint64_t left;
    size_t line, trailer;
    int digits;
} anet_chunked;
/* one step over in: *used bytes consumed, body bytes at *data (*dlen, may be 0): ANET_OK, ANET_CLOSED at the end */
int anet_chunked_step(anet_chunked *c, const uint8_t *in, size_t n, size_t *used, const uint8_t **data, size_t *dlen);
int anet_chunk_put(anet_buf *b, const void *d, size_t n); /* one chunk; n == 0: the last chunk */

/* user fields h are checked (no CR, LF, NUL, no framing fields); lib fields are the library's own */
int anet_h1_request_head(anet_buf *b, const char *method, const char *target, const char *host, const anet_header *h, size_t n,
                         const anet_header *lib, size_t nlib, int64_t body_len, const char *ua, int accept_gzip, const char *auth_user,
                         const char *auth_pass);
int anet_h1_basic(anet_buf *b, const char *name, const char *user, const char *pass); /* "name: Basic ...\r\n" */
int anet_h1_status_line(anet_buf *b, int version, int status);
const char *anet_http_reason(int status);
int anet_http_header_ok(const char *name, const char *value);
void anet_h2_set_ctx(anet_h2 *h, void *ctx); /* the callback's context from now on */
/* anet_h2_out for a caller that writes a piece at a time: no more DATA is framed once most bytes wait */
int anet_h2_out_most(anet_h2 *h, const uint8_t **p, size_t *n, size_t most);
int anet_h2_broken(const anet_h2 *h); /* past repair: what is queued goes out, nothing more is taken */

/* ------------------------------------------------------------------ WebSocket (anet_ws.c) */

typedef struct anet_ws_parser {
    int server;          /* frames from a client must be masked, from a server never */
    size_t max_message;
    int st;
    uint8_t hdr[14];
    size_t hlen, hneed;
    int fin, op, masked;
    uint8_t mask[4];
    uint64_t plen, pgot;
    int msg_op;          /* the data message being joined, 0: none */
    anet_buf msg;
    uint32_t u8st;       /* the UTF-8 check across fragments */
    uint8_t ctl[125];
    size_t ctl_len;
    int close_code;      /* the code to close with after ANET_ERR_WS */
} anet_ws_parser;

typedef struct anet_ws_msg {
    int op;              /* TEXT, BINARY, CLOSE, PING, PONG */
    const uint8_t *data;
    size_t len;
    int code;            /* CLOSE: the status code, 1005 when none */
} anet_ws_msg;

void anet_ws_parser_init(anet_ws_parser *p, int server, size_t max_message);
void anet_ws_parser_free(anet_ws_parser *p);
/* ANET_OK with *m when a message or a control frame is whole, ANET_WANT_READ, ANET_ERR_WS (close_code) */
int anet_ws_parse(anet_ws_parser *p, const uint8_t *in, size_t n, size_t *used, anet_ws_msg *m);
int anet_ws_close_ok(int code);
/* a server-side WebSocket on a server connection: frames go to sink */
int anet_ws_new_server(anet_ws **out, int (*sink)(void *ctx, const void *d, size_t n), void *ctx, size_t max_message);
int anet_ws_server_input(anet_ws *w, const uint8_t *in, size_t n, size_t *used, anet_ws_handler h, void *hctx);
int anet_ws_closed(const anet_ws *w); /* 1 when the closing handshake is done or failed */

#endif
