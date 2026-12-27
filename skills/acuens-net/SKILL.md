---
name: acuens-net
description: Query DNS servers, make HTTP/1.1 and HTTP/2 requests (HTTPS with TLS 1.3, post-quantum X25519MLKEM768 first), read SSE streams, talk WebSocket, serve files over HTTP/HTTPS/h2, and test proxies and local IPC with acuens/net, pure C99 with no libcurl, OpenSSL, WinHTTP or zlib, from the command line or C. Use it to fetch a URL as JSON, stream an LLM API's server-sent events, POST a file, check that an origin speaks h2 or TLS 1.3, go through an HTTP CONNECT or SOCKS5 proxy, resolve A/AAAA/CNAME/TXT/SRV/PTR records against a chosen server, serve a directory with ranges, or embed a pooled HTTP/2 client, an HTTP server, a WebSocket peer, an event loop (IOCP, io_uring, epoll, kqueue) or a Sans-I/O DNS / HPACK / inflate codec in a C program.
---

# DNS, HTTP, SSE, WebSocket and a server with acuens/net

One program, `acuens-net`, built with `./build.sh build` (see `AGENTS.md`); `acuens-net-plain` is
the same without TLS. With `--json`, a command prints exactly one object on stdout and nothing on
stderr: `"schema": "acuens-net/1"`, `"version"`, `"command"` (`selftest` and `bench` for
`--selftest` and `--bench`), `"ok"`, and on failure `"error"` (the reason first). Exit status: 0
success, 1 a network, protocol, file or runtime error, 2 bad arguments. Never parse plain text.

```sh
acuens-net get https://example.com/ --json                    # h2 by ALPN when the server offers it
acuens-net get http://127.0.0.1:8080/ --http2 --json           # prior-knowledge h2c
acuens-net req POST https://api.example.com/v1/chat -H "Authorization: Bearer $KEY" \
    -H "Content-Type: application/json" --data-file req.json --sse --json
acuens-net get https://host/file.tar --out file.tar --follow 5 --json
acuens-net dns example.com --type AAAA --server 1.1.1.1 --json
acuens-net ws wss://host/socket --send '{"op":"ping"}' --json
acuens-net serve --bind 127.0.0.1:8080 --dir ./site --http2       # Ctrl+C stops it
acuens-net loopback --tls --http2 --ws --sse --gzip --json        # every layer on 127.0.0.1
acuens-net --selftest --json                                      # run this first when anything looks wrong
```

## Arguments

- `--json` works everywhere but `--help` / `--version`, anywhere on the line, also when the
  arguments are wrong (the error is that object). Twice is an error.
- A value never starts with `-`: `--ca --json` is a missing value (exit 2). After `--` everything is
  positional: `get --json -- -odd`.
- Each option at most once, except `-H`. Numbers are plain decimals in range: `--timeout` 1 to
  3600000 ms, `--follow` 0 to 20, `--streams` 1 to 64, `--bytes` 0 to 1073741824,
  `--max-requests` 1 to 1000000000. Options of another command, `--http1` with `--http2`, `--out` with
  `--sse`, `--data` with `--data-file` and `--tls-cert` without `--tls-key` are exit 2.
- URLs: `http`, `https` (get, req); `ws`, `wss` (ws). IPv6 hosts in brackets. Spaces and control
  characters are refused, not encoded: percent-encode them yourself.
- `-H "Name: value"`: a token name, no CR, LF or NUL in the value. `Content-Length`,
  `Transfer-Encoding`, `Connection`, `Upgrade` and `Keep-Alive` are the library's (exit 2); a `Host`
  replaces the URL's over HTTP/1.1 (HTTP/2 sends `:authority`); `User-Agent`, `Accept-Encoding` replace
  the defaults.
- `--proxy http://user:pass@host:port`, `socks5://...` (names resolved here) or `socks5h://...`
  (names sent to the proxy). Without it, `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` apply.
- `--ca file.pem` replaces the system roots; `--insecure` skips certificate checks (tests only).

## Fields

- `get`, `req`: `url`, `final_url`, `status`, `http_version` (`"1.1"` or `"2"`), `alpn` (`"h2"`,
  `"http/1.1"` or `""`), `tls_group` (`"x25519mlkem768"`, `"x25519"`, ... or null), `tls_cipher`,
  `redirects`, `headers` (`[name, value]` pairs, names lower case, in order), `wire_bytes` (before
  gzip / deflate decoding), `bytes`, then `body` (valid UTF-8) or `body_base64` (anything else).
  With `--out`: `out` and `bytes`, no body. With `--sse`: `events`, each `{type, data, id}`.
  Any HTTP status is exit 0: check `status`. Bodies are decoded (`Accept-Encoding: gzip, deflate`).
- `dns`: `host`, `type`, `server`, `transport` (`"udp"`, `"tcp"` after a truncated answer or with
  `--tcp`), `rcode`, `answers` (each `name`, `type`, `ttl`, `data`; SRV adds `priority`, `weight`,
  `port`, `target`). NXDOMAIN, SERVFAIL and REFUSED are exit 1 with the rcode in `error`; no records
  is exit 0 with `[]`. `dns` asks the servers directly, like dig: it does not read the hosts file
  (the client's resolver does: IP literals, `localhost`, hosts, then the servers).
- `ws`: `url`, `sent`, `received`, `received_type` (`"text"`, `"binary"`), `close_code`.
- `serve`: runs until Ctrl+C, SIGTERM or `--max-requests`, then prints `listening`, `tls`, `http2`,
  `served`, `loop_backend` (`"iocp"`, `"io_uring"`, `"epoll"` or `"kqueue"`). Routes: `/` a banner, `/echo` the request as JSON (`method`, `target`, `http_version`,
  `tls`, `headers`, `body_length`, `body_crc32`), `/bytes?n=N` N pattern bytes (N up to 16 MiB), `/sse?n=N` with
  `--sse-demo`, `/ws` with `--echo-ws`, files under `--dir` (Range, HEAD, index.html, no `..`).
- `loopback`: `transport`, `endpoint`, `tls_group`, `tls_cipher`, `http_version`, `alpn`, `streams`,
  `bytes_each`, `verified`, `gzip`, `wire_bytes`, `sse_events`, `ws_echo`, `transfer_ms`,
  `throughput_mb_s`. It needs nothing but the loopback interface.
- `--selftest`: `tls` and `report` (known answers for every layer). `--bench`: `inflate_mb_s`,
  `http1_requests_s`, `h2_requests_s`, `tls_handshakes_s`, and of the event loop `loop_backend`,
  `loop_timers_s`, `loop_connects_s`, `loop_mb_s`.

## What fails, and why

| `error` starts with | Meaning |
|---|---|
| anything, with exit 2 | `unknown option`, `missing value`, `bad value for`, `bad URL`: fix the command line |
| `name resolution failed` | no address for the host; for `dns`, the rcode follows (`NXDOMAIN`) |
| `cannot connect`, `timed out` | nothing listens, a firewall, or `--timeout` too short |
| `TLS failed` | handshake or certificate: wrong host, expired, unknown root (add `--ca`) |
| `malformed or forbidden HTTP message`, `HTTP/2 error` | the peer broke RFC 9112 / 9113 (smuggling shapes are refused on purpose) |
| `WebSocket protocol error` | a bad upgrade answer or frame (the close code is sent) |
| `too many redirects or a bad Location` | more than `--follow` |
| `limit exceeded` | a header, body (256 MiB) or decompressed size over its limit |
| `corrupt compressed data` | gzip / deflate that does not decode |
| `proxy failed` | the proxy refused (SOCKS reply, credentials) or could not reach the target; an HTTP proxy's 407 is a response |
| `not supported ... (built without TLS)` | `https` / `wss` with `acuens-net-plain` |
| `cannot open (not found): PATH` | a file argument; long paths are cut with `...` |

## In C

```c
#include "acuens_net.h"
anet_client *c; anet_client_opts o = {0}; anet_req q = {0}; anet_resp r;
anet_init();
if (anet_client_new(&c, &o) == ANET_OK) {
    q.url = "https://example.com/"; q.follow = 5; q.timeout_ms = 10000;
    if (anet_client_do(c, &q, &r) == ANET_OK) { /* r.status, r.body, r.body_len, r.alpn */ anet_resp_free(&r); }
    else fprintf(stderr, "%s\n", anet_client_error(c));
    anet_client_free(c);
}
anet_cleanup();
```

- Link `libacuens_net.a libacuens_tls.a` (Windows `-lws2_32 -lbcrypt`) or `libacuens_net_plain.a`
  (Windows `-lws2_32`). The header includes only `<stddef.h>` and `<stdint.h>`.
- Every call returns `ANET_OK` (0) or a negative `ANET_ERR_*`; `anet_strerror` names it. Status
  values `ANET_WANT_READ`, `ANET_WANT_WRITE`, `ANET_CLOSED` are positive.
- Streaming: `q.on_body` gets decoded bytes as they come; `q.on_sse` gets parsed events. Several
  requests at once: `anet_client_do_many` (streams of one HTTP/2 connection).
- Sans-I/O codecs need no socket: `anet_dns_encode_query` / `anet_dns_decode_reply`,
  `anet_hpack_*`, `anet_inflate_*`, `anet_sse_*`, `anet_url_*`, `anet_h2_*`.
- Server: `anet_server_new` with a handler, `anet_server_run` (or `_spawn` on a thread),
  `anet_server_respond` / `_start` + `_write` + `_end` / `_sse` / `_file` / `_ws_accept`.
- Many sockets in one thread: `anet_loop_new(&l, 0)`, then `anet_loop_attach` takes a socket over
  (`anet_tcp_listen`, `anet_tcp_open`, `anet_udp_open`, `anet_ipc_*`) and gives a handle. `anet_loop_accept`,
  `_connect`, `_read`, `_write`, `_recvfrom`, `_sendto` start an operation whose callback comes exactly
  once, out of `anet_loop_run`; its buffer must stay until then. `anet_timer_add` / `_cancel`,
  `anet_loop_cancel`, `anet_loop_close` (operations in flight are called back with `ANET_CLOSED`).
  `while (anet_loop_run(l, 1000) != ANET_CLOSED)` runs until `anet_loop_stop`; only it and
  `anet_loop_wake` may be called from other threads. An accept or a read is one shot: start the next
  one in the callback.
- `anet_set_allocator` before `anet_init` routes every allocation (acuens/tls's too).

## Limits worth knowing

Header block 64 KiB and 128 fields, body 256 MiB, decompressed output the same, HPACK table 4096
bytes (peers may ask less), CONTINUATION frames 32 per block, RST_STREAM 200 per 10 s window, DNS 32
compression jumps and 64 records, WebSocket messages 16 MiB, redirects 20; an event loop 131,072 handles,
262,144 operations and 131,072 timers (`anet_loop_opts`). `test/invariants.json` lists them all. Timeouts are deadlines for
the whole operation; nothing waits forever.
