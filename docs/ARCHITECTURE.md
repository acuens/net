# acuens/net: architecture

## Layers

| File | What it holds |
| --- | --- |
| `include/acuens_net.h` | the whole public API; `<stddef.h>` and `<stdint.h>` only, no socket or TLS type |
| `src/anet_internal.h` | what the sources share: buffers, string helpers, the OS layer, the TLS bridge, the blocking stream, HTTP/1.1 internals |
| `src/anet_util.c` | the allocator hook, status names, buffers, base64, UTF-8, deadlines, addresses (RFC 5952 text, RFC 8305 order) |
| `src/anet_os.c` | every system call: sockets, Happy Eyeballs, UDP, the poller, IPC, threads, files under a root, clocks, entropy, the hosts file, DNS servers |
| `src/anet_url.c` | RFC 3986 parse, resolve (5.2), format, percent-encoding; no heap |
| `src/anet_dns.c` | the Sans-I/O RFC 1035 codec and the resolver |
| `src/anet_inflate.c` | streaming inflate, zlib and gzip; CRC-32 and Adler-32 |
| `src/anet_tls.c` | the bridge to acuens/tls, the only file that includes `acuens_tls.h` (left out with `-DANET_NO_TLS`) |
| `src/anet_conn.c` | a blocking client stream with a deadline (TCP or IPC, TLS on top) and dialing (IPC, proxy, Happy Eyeballs) |
| `src/anet_proxy.c` | HTTP CONNECT, SOCKS5, the proxy variables of the environment |
| `src/anet_http1.c` | HTTP/1.1 heads, body framing, chunked coding, request heads; no I/O |
| `src/anet_h2.c` | HPACK and the HTTP/2 connection; no I/O |
| `src/anet_sse.c` | the event-stream parser |
| `src/anet_ws.c` | WebSocket frames, the handshake, a blocking client |
| `src/anet_client.c` | the HTTP client: pool, ALPN, redirects, decoding, SSE, many streams |
| `src/anet_server.c` | the event-driven server: HTTP/1.1, HTTP/2, TLS, files, SSE, WebSocket |
| `src/anet_self.c` | `anet_selftest`: known answers for every layer, in memory |
| `src/anet_cli.c` | the CLI; not in the library |

Dependencies point one way: `anet_os` and `anet_util` at the bottom, the Sans-I/O codecs (URL,
DNS, inflate, HTTP/1.1, HPACK / HTTP/2, SSE, WebSocket frames) above them with no I/O of their own,
then `anet_conn` (and `anet_tls`, `anet_proxy`) that move bytes, then the client and the server.

## acuens/tls as a dependency

`deps.lock` names acuens/tls 1.0.0 by tag, commit, release URL, the SHA-256 of the tarball and the
SHA-256 of each of the 16 files the build uses. `./build.sh deps` fills `build/_deps/acuens-tls-v1.0.0/`
from `ACUENS_TLS_DIR` (a checkout; every file still checked), else keeps a cache whose files all
match, else downloads the tarball (`curl --limit-rate 2M`), checks it, unpacks it into a temporary
directory and checks every file before moving it in place. `./build.sh update-deps vX.Y.Z` rewrites
the lock from a new release. Its objects go to `libacuens_tls.a`; `libacuens_net.a` holds only
`anet_*.o`, so linking both gives each symbol once, and an application that already links acuens/tls
links only `libacuens_net.a`.

Only `src/anet_tls.c` sees `atls_*`. The rest of the library uses `anet_tls_*` (new, handshake,
read, write, info, close) on an opaque type. The bridge drives acuens/tls's Sans-I/O connection
through its zero-copy buffers: socket bytes are read straight into `atls_cipher_in_buf` and committed;
`atls_cipher_out_buf` is written to the socket and committed as far as it went. With `-DANET_NO_TLS`
the bridge is not compiled, `anet_has_tls()` is 0 and `https://`, `wss://` and TLS servers answer
`ANET_ERR_UNSUPPORTED`; nothing else changes.

## Sockets, deadlines and the poller

Sockets are non-blocking from the start; every blocking-looking call takes a deadline in
milliseconds and waits in `anet_poll`: `WSAPoll` on Windows, `poll` elsewhere. Connecting waits with
`select` on Windows, which reports a refused connection in its exception set on every version (where
`WSAPoll` may not), and `poll` elsewhere; `SO_ERROR` gives the outcome. Named pipes are not sockets: `anet_poll` on Windows checks pipe handles
with `PeekNamedPipe` and overlapped results in short slices between `WSAPoll` calls, so one call waits
on both. No write raises SIGPIPE: `MSG_NOSIGNAL` on Linux, `SO_NOSIGPIPE` on macOS, nothing needed on
Windows. Listening sockets use `SO_EXCLUSIVEADDRUSE` on Windows and `SO_REUSEADDR` elsewhere.

Happy Eyeballs (RFC 8305): addresses sorted to alternate families, IPv6 first; a new attempt every
250 ms while earlier ones are still pending; the first to connect wins, the rest are closed.

## DNS

The codec encodes queries with a random id and decodes replies with every length checked against the
message: names of at most 255 bytes, labels of 63, compression pointers only to earlier offsets
(so no loop) and at most 32 of them per name, counts bounded, record data checked per type. The
resolver answers IP literals and `localhost` itself, then the hosts file, then asks the system's
servers (resolv.conf; on Windows `GetAdaptersAddresses` from iphlpapi.dll, the registry as a fallback):
A and AAAA at once over one UDP socket, waits doubling from 500 ms, answers accepted only from the
server asked, with our id and our question; a truncated answer is asked again over TCP (RFC 7766).

## HTTP

The client keeps a pool of idle connections keyed by scheme, host, port and proxy. Over TLS ALPN
chooses h2 or http/1.1; over plain TCP HTTP/1.1, or h2c with prior knowledge when asked. An HTTP/2
connection carries many requests at once (`anet_client_do_many`); flow control grants windows as
bodies are consumed. Bodies are decoded (gzip, deflate) as they arrive, counted against the body
limit after decoding, and given to `on_body` or collected. Redirects follow RFC 9110: 301/302/303 turn
POST into GET, 307/308 keep the method and body; credentials are dropped when the origin changes.

The server is one thread around `anet_poll`: accept, TLS handshakes, HTTP/1.1 parsing (pipelining,
chunked bodies, 100-continue) and HTTP/2 sessions all advance a little per event, and nothing blocks.
A handler answers at once, streams (chunked on HTTP/1.1, DATA frames on HTTP/2), sends SSE events,
serves a file (read as the socket drains; one byte range; the path resolved under the root and
checked again after symbolic links) or takes the connection over as a WebSocket.

## Inputs from the network

| Input | Refused |
| --- | --- |
| HTTP/1.1 | bare CR or LF, NUL, obs-fold, whitespace before the colon, non-token names, Transfer-Encoding with Content-Length, two different Content-Lengths, codings other than chunked, chunk sizes over 15 hex digits, heads over the limit |
| HPACK | integers over 28 bits, indexes outside the tables, table size updates above the limit or after a field, Huffman padding over 7 bits or not all ones, EOS inside a string |
| HTTP/2 | pseudo-headers out of order, missing or repeated, upper-case names, connection-specific fields, frames over the maximum size, windows past 2^31-1, more than 32 CONTINUATION frames or 64 KiB per block, more than 200 RST_STREAM per 10 s, more than 1 MiB of control frames waiting |
| DNS | forward pointers, more than 32 jumps, names over 255 bytes, counts beyond the message, replies with another id, question or source |
| inflate | over-subscribed codes, distances before the first byte, bad checksums or sizes, output over the caller's limit |
| WebSocket | unmasked client frames, masked server frames, RSV bits, unknown opcodes, fragmented or long control frames, non-minimal lengths, invalid UTF-8 across fragments, bad close codes, messages over the limit |
| SSE | events over the limit |
| URLs | control characters, spaces, bad ports, bad IPv6 literals |

## The command line

`anet_cli.c` describes every option once, in tables: name, kind (flag, string, number, header),
the commands that accept it and its upper bound. Parsing checks each argument against them before
any work starts, so every bad command line is exit 2 with one message. Output goes through one field
writer that prints either JSON or `key: value` lines, which keeps the two forms in step. On Windows
`wmain` takes the arguments as UTF-16 and converts them to UTF-8 (a lone surrogate becomes `?`);
output is UTF-8 with LF line ends.

## Size

The CLI with TLS is about 250 KB with GCC on Windows (the gate is 285,000 bytes), without TLS about
150 KB (165,000; 155,000 on Linux). The build uses `-O2` with the inlining, unrolling and alignment
that only add bytes turned off, link-time optimization in one partition, and `--gc-sections`;
tables such as the HTTP reasons, the error names and the MIME types are packed strings.
