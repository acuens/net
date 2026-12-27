# acuens/net

Networking in pure C99 with no third-party code: an event loop (IOCP, io_uring, epoll, kqueue), DNS,
HTTP/1.1 and HTTP/2 (HPACK), SSE, WebSocket, a server, proxies and local IPC, over the operating
system's sockets, with TLS 1.3 from [acuens/tls](https://github.com/acuens/tls) (post-quantum
X25519MLKEM768 first). One static library, one header, one command-line program of about 265 KB with
TLS (about 170 KB without).

It replaces libcurl, WinHTTP, WinINet, nghttp2, zlib, c-ares and libuv for the Acuens tools: streaming LLM
APIs over HTTPS, HTTP/2 and SSE; Git hosting and registry APIs; WebSocket consoles; Docker-style
APIs over Unix sockets and named pipes; the DNS codec and non-blocking sockets of a user-mode NAT.

| Layer | What | Where |
|---|---|---|
| 0 | addresses (RFC 5952), non-blocking TCP with deadlines, Happy Eyeballs (RFC 8305), UDP, one poller (WSAPoll / poll) for sockets and IPC, Unix domain sockets and Windows named pipes, HTTP CONNECT and SOCKS5 (RFC 1928 / 1929) | `src/anet_os.c`, `src/anet_proxy.c` |
| 0 | the event loop: timers, TCP, UDP and IPC operations that are started and called back when done, on I/O completion ports, io_uring (epoll where it is missing) or kqueue | `src/anet_loop.c` |
| 1 | a Sans-I/O RFC 1035 codec (A, AAAA, CNAME, PTR, TXT, SRV), a resolver: IP literals, localhost, the hosts file, the system's servers, A + AAAA at once over UDP, TCP when truncated (RFC 7766) | `src/anet_dns.c` |
| 2 | RFC 3986 URLs and references; streaming inflate (raw, zlib, gzip, members in a row) with an output limit | `src/anet_url.c`, `src/anet_inflate.c` |
| 3 | TLS 1.3 through acuens/tls's zero-copy Sans-I/O buffers; SNI, ALPN, system roots plus your CA | `src/anet_tls.c` |
| 4 | HTTP/1.1 (RFC 9112) and HTTP/2 (RFC 9113, RFC 7541) client with a pool and a server; WHATWG SSE; RFC 6455 WebSocket | `src/anet_http1.c`, `src/anet_h2.c`, `src/anet_client.c`, `src/anet_server.c`, `src/anet_sse.c`, `src/anet_ws.c` |

Every input from the network has hard limits: DNS compression pointers only backwards and 32 jumps at
most; decompression stops at the caller's limit; Transfer-Encoding with Content-Length, conflicting
lengths, CR / LF / NUL in fields and obs-fold are refused; HTTP/2 pseudo-headers, upper-case names,
connection-specific fields, CONTINUATION floods (CVE-2024-27316) and Rapid Reset (CVE-2023-44487) are
caught; WebSocket masking direction, RSV bits, control frame sizes, close codes and UTF-8 across
fragments are enforced.

## Build

```sh
./build.sh                           # deps, build, build-plain, test, bench, audit
ACUENS_TLS_DIR=../acuens-tls ./build.sh build   # offline: a local acuens/tls, still checked file by file
./build.sh build-plain               # -DANET_NO_TLS: no TLS at all
```

`deps.lock` pins acuens/tls 1.0.0: its release tarball's SHA-256 and the SHA-256 of each of its 16
files. `build.sh` takes them from `ACUENS_TLS_DIR`, else from its checked cache in `build/_deps/`, else
from the locked URL (`curl --limit-rate 2M`), and verifies every file each time. Nothing of acuens/tls
is copied into this repository. `libacuens_net.a` holds only `anet_*.o`; `libacuens_tls.a` is built
next to it, so a program that links both gets each symbol once.

| Output | |
|---|---|
| `build/acuens-net` | the CLI with TLS 1.3 |
| `build/acuens-net-plain` | the CLI without TLS (`https://`, `wss://` answer "not supported") |
| `build/libacuens_net.a` + `build/libacuens_tls.a` | the library and acuens/tls |
| `build/libacuens_net_plain.a` | the library without TLS |

Windows: links KERNEL32, WS2_32 and BCRYPT only (crypt32.dll, iphlpapi.dll and advapi32.dll are
loaded from System32 when needed; the plain build has no BCRYPT). Linux: libc.so.6 only, PIE, full
RELRO, NX, glibc 2.34. macOS 12+: libSystem only.

## The command line

```sh
acuens-net dns example.com --type AAAA --json
acuens-net get https://example.com/ --http2 --json
acuens-net req POST https://api.example.com/v1 -H "Authorization: Bearer $T" --data-file body.json --sse
acuens-net ws wss://echo.example.com/ --send hello --json
acuens-net serve --bind 0.0.0.0:8443 --dir site --tls-cert chain.pem --tls-key key.pem --http2
acuens-net loopback --tls --http2 --ws --sse --gzip --streams 16 --json
acuens-net --selftest
```

With `--json` every command prints exactly one JSON object on stdout (`"schema": "acuens-net/1"`) and
nothing on stderr, errors included. Exit status: 0 success, 1 error, 2 bad arguments. See
`skills/acuens-net/SKILL.md` for every option and field, `docs/ARCHITECTURE.md` for the design.

## In C

```c
#include "acuens_net.h"   /* stddef.h and stdint.h only */

anet_client *c;
anet_client_opts o = {0};
anet_req q = {0};
anet_resp r;
anet_init();
anet_client_new(&c, &o);
q.url = "https://example.com/";
if (anet_client_do(c, &q, &r) == ANET_OK) {
    printf("%d %s, %zu bytes\n", r.status, r.alpn, r.body_len);
    anet_resp_free(&r);
}
anet_client_free(c);
anet_cleanup();
```

Many connections in one thread, the same code on every system:

```c
static char buf[4096];

static void on_read(anet_loop *l, anet_loop_op op, int status, size_t n, void *user) {
    anet_loop_handle h = *(anet_loop_handle *)user;
    if (status != ANET_OK) anet_loop_close(l, h, 0, 0);          /* the end of the stream, an error */
    else printf("%.*s", (int)n, buf), anet_loop_read(l, h, buf, sizeof buf, 0, on_read, user);
}

static void on_connect(anet_loop *l, anet_loop_op op, int status, void *user) {
    anet_loop_handle h = *(anet_loop_handle *)user;
    if (status == ANET_OK) anet_loop_read(l, h, buf, sizeof buf, 0, on_read, user);
    else anet_loop_close(l, h, 0, 0);
}

/* ... */
anet_loop_new(&l, 0);                                            /* iocp, io_uring, epoll or kqueue */
anet_tcp_open(&s, addr.family);
anet_loop_attach(l, s, &h);                                      /* the loop owns s from here on */
anet_loop_connect(l, h, &addr, 0, on_connect, &h);
while (anet_loop_run(l, 1000) != ANET_CLOSED) {}                 /* until anet_loop_stop(l) */
anet_loop_free(l);
```

Link `libacuens_net.a libacuens_tls.a` (Windows: `-lws2_32 -lbcrypt`) or `libacuens_net_plain.a`
(Windows: `-lws2_32`). Linux needs nothing else (glibc 2.34 has pthreads in libc).

## Tests

`./build.sh test` runs `test/test_net.c` (RFC vectors, negative cases, real sockets on 127.0.0.1, TLS
with a test PKI, allocation failures at every point, 5,000 mutations per parser) with and without TLS,
again under Clang's trapping UBSan and on Linux under ASan + UBSan + LSan, there once on io_uring and once
on epoll, the event loop also under TSan; `test/embed_test.c` on both
archives; `test/cli_test.py` (the CLI contract, GCC against Clang output byte for byte);
`test/interop_parity.py` (Python's http.server, http.client and ssl, a DNS server, RFC 6455 peers,
CONNECT and SOCKS5 proxies, and curl over HTTP/2 when it has it). `test/fuzz_entry.c` is the target for a
coverage-guided fuzzer: every parser and the event loop's timers. `./build.sh audit` checks sizes,
imports, hardening, symbols, sources, the limits in `test/invariants.json`, workflows, deps.lock and
privacy.

MIT License.
