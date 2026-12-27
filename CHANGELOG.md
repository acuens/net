# Changelog

All notable user-facing changes to this project are documented here.

## v1.1.0

Everything of 1.0.1 compiles and works as before; no function, type or default was changed.

- **An event loop** (`anet_loop_*`, `anet_timer_*`): one thread, any number of sockets, one model on
  every system. Operations on TCP, UDP, Unix sockets and named pipes are started and called back when
  they are done: I/O completion ports on Windows, io_uring on Linux (epoll where the kernel lacks or
  forbids it), kqueue on macOS. Timers, cancelling, closing with operations in flight, wake-ups from
  other threads and signal handlers, ids that never match what uses their slot later. No library
  behind it: no libuv, no liburing, no kernel header. `anet_tcp_open` makes a socket to connect in it.
- **The server runs on it**: idle connections cost next to nothing. With 2,000 of them 1.0.1 answered
  about 60 times fewer requests a second than with none on Windows, about 6 times fewer on Linux.
- **Fixed in the client** (all in 1.0.0 and 1.0.1):
  - a request body given by `body_read` over HTTP/2, which is what `https://` mostly speaks, hung until the
    timeout past 128 KiB, on a pooled connection from 64 KiB on. Please update when you use `body_read`;
  - an HTTP/2 upload answered before it was whole (a 413, say) stayed open on the pooled connection: the rest
    of it is called off now;
  - a TLS session ticket that arrived on an idle HTTP/2 connection cost 50 ms and the connection.
- **Fixed in the server** (all in 1.0.0 and 1.0.1):
  - a TLS client that disconnected without a close_notify was never let go: it kept its place in
    `max_conns` for good and one CPU core busy. Please update when you serve TLS;
  - a client that half-closed right after its request (as `nc -N` does) often got no answer;
  - on Windows, a client still sending a body over the limit was reset before it could read the 413;
  - a client that read a long response slowly was cut off by the idle timeout while it was reading;
  - an HTTP/2 client that opened no window and kept asking had up to 100 answers of any size made and kept
    for it: now its requests wait once more than `max_body` and 576 KiB of answers do;
  - a WebSocket whose message or answer found no memory was left open, half broken: it is closed;
  - with `max_requests` reached, idle HTTP/1.1 connections kept the server from ending until their idle
    timeout, and requests past the limit could still be answered, on HTTP/2 connections, too.
- `acuens-net serve --json` and `--bench` say which `loop_backend` they use; `--bench` measures timers,
  connections and throughput of the loop; `--selftest` covers it.
- `anet_tcp_listen` on Windows honours a backlog above 200.
- `test/invariants.json` lists every limit and the audit holds the sources to it; `test/fuzz_entry.c`
  is a target for coverage-guided fuzzers.
- The program grew by 12 to 20 KB (about 265 KB with TLS, 170 KB without).

## v1.0.1

- **Security fix in the HTTP/1.1 client**: the client decided whether to keep a connection by looking
  at the response's headers after the body had been read over them in the same buffer. Any HTTP/1.1
  server could answer with a body that made the client read past the end of a heap buffer (a crash),
  or make it miss `Connection: close` and reuse the connection. The decision is now made before the
  body is read. Everything that sends HTTP/1.1 requests with 1.0.0 is affected (`anet_client_do`,
  `acuens-net get` and `req`): please update. HTTP/2, WebSocket and the server are not affected.

## v1.0.0

- **Initial release**: networking in pure C99 with no third-party code: one static library, one
  header, one CLI of about 250 KB with TLS 1.3 (about 150 KB without, `-DANET_NO_TLS`), for Windows,
  Linux and macOS on x86-64 and ARM64.
- **HTTP/1.1 and HTTP/2 both ways**: a client with a connection pool, ALPN (`h2`, `http/1.1`) or
  prior-knowledge h2c, gzip and deflate decoded under a size limit, redirects with the RFC 9110
  method rules and credentials dropped across origins, SSE and many streams on one connection; a
  server for files (ranges, no escape from the root), chunked and SSE responses and WebSocket.
- **TLS 1.3 from acuens/tls 1.0.0**, pinned by `deps.lock` and checked file by file, never copied in:
  X25519MLKEM768 first, the system's roots plus your CA, server certificates in PEM.
- **DNS without getaddrinfo**: a Sans-I/O RFC 1035 codec and a resolver (hosts file, system servers,
  A and AAAA at once, TCP when truncated); Happy Eyeballs, UDP, one poller, local IPC (Unix sockets,
  named pipes), HTTP CONNECT and SOCKS5.
- **Hardened parsers**: request smuggling shapes, HPACK and HTTP/2 floods (CONTINUATION, Rapid Reset),
  DNS pointer loops, decompression bombs and bad WebSocket frames are refused; every parser fuzzed.
