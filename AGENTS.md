# AGENTS.md: working on acuens/net

acuens/net is networking in pure C99: an event loop, DNS, HTTP/1.1, HTTP/2, SSE, WebSocket, a server, proxies and
local IPC, with TLS 1.3 from acuens/tls. `libacuens_net.a`, `include/acuens_net.h`, the CLI
`acuens-net`. Using it rather than changing it? Read `skills/acuens-net/SKILL.md`.

## Hard rules

- **Pure C99, nothing added**: no third-party code or header, no `<math.h>`, no `-lm`, no OS HTTP or
  TLS library (WinHTTP, WinINet, SChannel, SSPI). The public header includes `<stddef.h>` and
  `<stdint.h>` only and shows no socket or TLS type. New includes go on `ALLOWED` in `test/audit.py`.
- **acuens/tls is a dependency, never a copy**: `deps.lock` pins 1.0.0 (the tarball and all 16 files by
  SHA-256); `build.sh` resolves it into `build/_deps/` from `ACUENS_TLS_DIR`, the checked cache or the
  locked URL. Only `src/anet_tls.c` includes `acuens_tls.h`. `-DANET_NO_TLS` must always build
  (`./build.sh build-plain`): the bridge is left out and `https://` answers `ANET_ERR_UNSUPPORTED`.
- **Every system call lives in `src/anet_os.c`** (sockets, poll, pipes, threads, files, clocks,
  entropy, the hosts file, DNS servers) **or `src/anet_loop.c`** (IOCP, io_uring by `syscall`, epoll,
  kqueue); `src/anet_os.h` is theirs alone. Documented interfaces only: no `\Device\Afd`, no `Nt*`.
  `LoadLibrary` only in `anet_os.c` (iphlpapi, advapi32, from System32). No other library source calls
  the C library directly; memory goes through `anet_alloc` / `anet_free`. `WCHAR`, never `wchar_t`.
  No SIGPIPE: `MSG_NOSIGNAL` (Linux), `SO_NOSIGPIPE` (macOS). No `_GNU_SOURCE`.
- **Archives**: `libacuens_net.a` holds `anet_*.o` only, every global symbol `anet_*`, no `main`;
  `libacuens_tls.a` is acuens/tls alone (`./build.sh audit binaries`).
- **Strict inputs**: every length checked before use, every loop bounded; limits stay (header bytes
  and counts, bodies, decompressed output, HPACK tables, CONTINUATION frames, RST_STREAM rate, DNS
  jumps, WebSocket messages). Refuse rather than guess: Transfer-Encoding with Content-Length, bare CR
  or LF, obs-fold, upper-case HTTP/2 names, unmasked client frames.
- **No infinite wait**: every blocking call has a deadline in milliseconds.
- **The event loop's promises**: an operation started is called back exactly once and never inside the
  call that started it; its slot and buffer are free only when the system has given it back; old ids
  never match. A change to `src/anet_loop.c` or `src/anet_server.c` is tested on both Linux backends.
- **Limits** are listed in `test/invariants.json`; the audit compares it with the sources. Change both.
- **Zero warnings**: `-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off`, GCC and Clang,
  `aarch64-w64-mingw32` and, on Linux, `arm64-apple-macos12.0` against stub headers
  (`./build.sh audit arm64`), with and without `-DANET_NO_TLS`.
- **Size gates**: the CLI at most 305,000 B (Windows GCC), 330,000 B (Windows Clang), 295,000 B (Linux
  GCC), 325,000 B (Linux Clang, macOS); without TLS 185,000 B (Windows GCC), 175,000 B (Linux GCC)
  and 195,000 B (Clang, macOS).
- **Vectors stay exact**: RFC 7541 appendix C, RFC 3986 5.4, RFC 6455 and the inflate vectors in
  `test/test_net.c` are known answers. Never edit an expected value to make a test pass.
- **CLI contract**: table-driven arguments in `anet_cli.c`; `--json` anywhere; exit 2 for any bad
  argument, 1 for runtime errors; one JSON object on stdout and nothing on stderr with `--json`; whole
  UTF-8 everywhere.
- **No private data** in files, commits or remotes (`./build.sh audit privacy`).

## Commands

```sh
./build.sh deps          # acuens/tls into build/_deps (ACUENS_TLS_DIR=../acuens-tls offline)
./build.sh build         # build/acuens-net, build/libacuens_net.a, build/libacuens_tls.a
./build.sh build-plain   # build/acuens-net-plain, build/libacuens_net_plain.a
./build.sh test          # test_net (+ plain, trapping UBSan; on Linux io_uring and epoll, ASan, TSan), embed_test x2, cli_test.py, interop_parity.py
build/test_net --loop    # the event loop only; --server: the server only (--backend epoll | io_uring)
./build.sh bench         # --bench
./build.sh audit         # binaries, source, workflows, deps, privacy, arm64
```

Environment: `ACUENS_TLS_DIR`, `CC`, `AR`, `PYTHON`, `CURL`, `FUZZ` (mutations per parser, default
5000), `SANITIZE=0`, `AUDIT_IDENTITY=0`.
