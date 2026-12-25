# Changelog

All notable user-facing changes to this project are documented here.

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
