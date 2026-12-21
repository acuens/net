# Changelog

All notable user-facing changes to this project are documented here.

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
