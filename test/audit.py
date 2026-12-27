#!/usr/bin/env python3
"""audit.py - the hard gates of acuens/net, Python standard library only.

    audit.py --binaries build --os windows|linux|macos --cli-max N --plain-max N [--glibc-max 2.34]
    audit.py --source .            layout, includes, system calls only in anet_os.c and anet_loop.c, no libm, no third-party
                                   code, no copy of acuens/tls, ASCII and LF
    audit.py --workflows .github/workflows
    audit.py --privacy . [--any-author]
    audit.py --deps .              deps.lock pins acuens/tls 1.0.0 exactly; the cache matches it
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

FAILS = []


def check(ok, msg):
    if not ok:
        FAILS.append(msg)
        print("FAIL " + msg)
    return ok


def read(path):
    with open(path, "rb") as f:
        return f.read()


def run(*cmd):
    p = subprocess.run(list(cmd), capture_output=True)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def tool(*names):
    for n in names:
        for d in os.environ.get("PATH", "").split(os.pathsep):
            for ext in ("", ".exe"):
                if os.path.isfile(os.path.join(d, n + ext)):
                    return n
    return None


def tracked(root):
    rc, out, _ = run("git", "-C", root, "ls-files", "-z")
    if rc == 0 and out:
        return [f for f in out.split("\0") if f]
    files = []
    for d, dirs, fs in os.walk(root):
        dirs[:] = [x for x in dirs if x not in (".git", "build", ".venv", "__pycache__")]
        files += [os.path.relpath(os.path.join(d, f), root).replace("\\", "/") for f in fs]
    return files


def code_only(text):
    """C source without comments and string literals"""
    out, i, n = [], 0, len(text)
    while i < n:
        if text.startswith("/*", i):
            j = text.find("*/", i + 2)
            i = n if j < 0 else j + 2
            out.append(" ")
        elif text.startswith("//", i):
            j = text.find("\n", i)
            i = n if j < 0 else j
        elif text[i] in "\"'":
            q, j = text[i], i + 1
            while j < n and text[j] != q:
                j += 2 if text[j] == "\\" else 1
            out.append(q + q)
            i = j + 1
        else:
            out.append(text[i])
            i += 1
    return "".join(out)


# ---------------------------------------------------------------- binaries

UCRT = re.compile(r"(?i)api-ms-win-crt-[a-z0-9-]+\.dll")
BANNED_DLL = re.compile(r"(?i)^(winhttp|wininet|schannel|secur32|sspicli|crypt32|iphlpapi|advapi32|ncrypt|user32|shell32|ole32|libgcc|libwinpthread|"
                        r"libssl|libcrypto|libcurl|zlib|nghttp2|libcares)")


def archive_symbols(lib, prefix):
    nm = tool("nm", "llvm-nm")
    rc, out, _ = run(nm, "-g", "--defined-only", lib)
    out = out.replace(chr(13), "")
    syms = re.findall(r"^[0-9a-fA-F]+ [TDRBCS] (\S+)$", out, re.M)
    ar = tool("ar", "llvm-ar")
    rc, members, _ = run(ar, "t", lib)
    check(rc == 0, "binaries: ar t %s failed" % lib)
    return syms, ar_members(members)


def ar_members(listing):
    """the object names of an `ar t` listing: no blank lines, no Darwin symbol table (__.SYMDEF, __.SYMDEF SORTED, __.SYMDEF_64)"""
    return [m.strip() for m in listing.replace(chr(13), "").splitlines() if m.strip() and not m.strip().startswith("__.SYMDEF")]


def audit_binaries(d, osname, cli_max, plain_max, glibc_max):
    exe = "" if osname != "windows" else ".exe"
    notes = []
    check(ar_members("__.SYMDEF SORTED\r\nanet_url.o\n\n__.SYMDEF_64\n__.SYMDEF\natls_aead.o\n") == ["anet_url.o", "atls_aead.o"],
          "binaries: an ar listing from macOS (cctools) is not read as its objects")
    for name, limit, plain in (("acuens-net", cli_max, False), ("acuens-net-plain", plain_max, True)):
        path = os.path.join(d, name + exe)
        if not check(os.path.isfile(path), "binaries: %s missing" % path):
            continue
        size = os.path.getsize(path)
        check(size <= limit, "binaries: %s is %d bytes, limit %d" % (name, size, limit))
        note = "%s %d B (limit %d, %d to spare)" % (name, size, limit, limit - size)
        if osname == "windows":
            od = tool("objdump", "llvm-objdump")
            rc, pe, _ = run(od, "-p", path)
            dlls = re.findall(r"DLL Name: (\S+)", pe)
            allowed = {"kernel32.dll", "ws2_32.dll"} | (set() if plain else {"bcrypt.dll"})
            bad = [x for x in dlls if x.lower() not in allowed and not UCRT.fullmatch(x)]
            check(dlls and not bad, "binaries: %s imports %s (allowed: %s and the UCRT)" % (name, bad, ", ".join(sorted(allowed))))
            check(not any(BANNED_DLL.search(x) for x in dlls), "binaries: %s imports an HTTP, TLS, SSPI, CRYPT32, IPHLPAPI or ADVAPI32 DLL" % name)
            check(not plain or not any(x.lower() in ("bcrypt.dll", "crypt32.dll") for x in dlls), "binaries: the plain build imports BCRYPT or CRYPT32")
            check(any(x.lower() == "ws2_32.dll" for x in dlls), "binaries: %s does not import WS2_32" % name)
            for flag in ("DYNAMIC_BASE", "HIGH_ENTROPY_VA", "NX_COMPAT"):
                check(flag in pe, "binaries: %s lacks %s" % (name, flag))
            ucrt = len([x for x in dlls if UCRT.fullmatch(x)])
            note += ", imports %s + %d UCRT sets, DYNAMIC_BASE HIGH_ENTROPY_VA NX_COMPAT" % (" + ".join(sorted(x for x in dlls if not UCRT.fullmatch(x))), ucrt)
        elif osname == "linux":
            re_ = tool("readelf", "llvm-readelf")
            _, dyn, _ = run(re_, "-dW", path)
            _, seg, _ = run(re_, "-lW", path)
            _, syms, _ = run(re_, "--dyn-syms", "-W", path)
            needed = re.findall(r"\(NEEDED\).*\[(.*)\]", dyn)
            check(needed == ["libc.so.6"], "binaries: %s NEEDED %s (allowed: libc.so.6)" % (name, needed))
            check("PIE" in dyn, "binaries: %s is not a PIE" % name)
            check("GNU_RELRO" in seg and ("BIND_NOW" in dyn or "NOW" in dyn), "binaries: %s has no full RELRO" % name)
            stack = [ln for ln in seg.splitlines() if "GNU_STACK" in ln]
            check(stack and "RWE" not in stack[0], "binaries: %s has an executable stack" % name)
            check(not re.search(r" (dlopen|getaddrinfo|gethostbyname|SSL_\w+|curl_\w+)(@|\s|$)", syms), "binaries: %s imports dlopen, getaddrinfo or a TLS / HTTP library" % name)
            vers = sorted({tuple(int(x) for x in v.split(".")) for v in re.findall(r"GLIBC_([0-9.]+)", syms)})
            newest = ".".join(str(x) for x in vers[-1]) if vers else "none"
            check(not vers or vers[-1] <= tuple(int(x) for x in glibc_max.split(".")), "binaries: %s needs GLIBC_%s" % (name, newest))
            note += ", NEEDED libc.so.6 only, PIE, full RELRO, NX stack, newest GLIBC_%s" % newest
        elif osname == "macos":
            rc, libs, _ = run("otool", "-L", path)
            deps = [ln.strip().split()[0] for ln in libs.splitlines()[1:] if ln.strip()]
            check(deps and all(x.startswith("/usr/lib/libSystem.B.dylib") for x in deps), "binaries: %s links %s (allowed: libSystem)" % (name, deps))
            note += ", links %s only" % ", ".join(deps)
        rc, out, _ = run(path, "--selftest")
        check(rc == 0 and "all PASS" in out, "binaries: %s --selftest failed:\n%s" % (name, out))
        notes.append(note + ", --selftest PASS")
    for lib, plain in (("libacuens_net.a", False), ("libacuens_net_plain.a", True)):
        path = os.path.join(d, lib)
        if not check(os.path.isfile(path), "binaries: %s missing" % path):
            continue
        syms, members = archive_symbols(path, "anet_")
        bad = [s for s in syms if not re.match(r"_?anet_", s)]
        check(syms and not bad, "binaries: %s defines symbols outside anet_: %s" % (lib, bad[:10]))
        check(not any(re.fullmatch(r"_?w?main", s) for s in syms), "binaries: %s defines main" % lib)
        check(members and all(re.fullmatch(r"anet_[a-z0-9]+\.o", m) for m in members), "binaries: %s holds objects other than anet_*.o: %s" % (lib, members))
        check("anet_cli.o" not in members, "binaries: %s holds the CLI" % lib)
        check(not plain or "anet_tls.o" not in members, "binaries: %s holds the TLS bridge" % lib)
        check(plain or "anet_tls.o" in members, "binaries: %s lacks the TLS bridge" % lib)
        notes.append("%s: %d objects, all anet_*.o; %d global symbols, all anet_, no main" % (lib, len(members), len(syms)))
    path = os.path.join(d, "libacuens_tls.a")
    if check(os.path.isfile(path), "binaries: libacuens_tls.a missing"):
        syms, members = archive_symbols(path, "atls_")
        check(syms and all(re.match(r"_?atls_", s) for s in syms) and all(m.startswith("atls_") for m in members), "binaries: libacuens_tls.a is not acuens/tls alone")
        notes.append("libacuens_tls.a: %d objects of acuens/tls" % len(members))
    if not FAILS:
        print("audit binaries (%s): %s" % (osname, "; ".join(notes)))


# ---------------------------------------------------------------- source

LIB = ["util", "os", "loop", "url", "dns", "inflate", "conn", "proxy", "http1", "h2", "sse", "ws", "client", "server", "self", "tls"]
LAYOUT = ["LICENSE", "README.md", "README_CN.md", "CHANGELOG.md", "AGENTS.md", "deps.lock", "build.sh", ".gitignore", ".gitattributes",
          ".github/workflows/ci.yml", ".github/workflows/release.yml", "docs/ARCHITECTURE.md", "skills/acuens-net/SKILL.md", "include/acuens_net.h",
          "src/anet_internal.h", "src/anet_os.h", "src/anet_cli.c", "test/test_net.c", "test/embed_test.c", "test/fuzz_entry.c", "test/invariants.json",
          "test/cli_test.py", "test/interop_parity.py", "test/audit.py"] + ["src/anet_%s.c" % x for x in LIB]
ALLOWED = {
    "include/acuens_net.h": {"stddef.h", "stdint.h"},
    "src/anet_internal.h": {"acuens_net.h", "string.h"},
    "src/anet_os.h": {"anet_internal.h", "winsock2.h", "ws2tcpip.h", "windows.h", "errno.h", "fcntl.h", "netinet/in.h", "sys/socket.h",
                      "sys/types.h", "unistd.h"},
    "src/anet_os.c": {"anet_os.h", "stdlib.h", "iphlpapi.h", "netinet/tcp.h", "poll.h", "pthread.h", "sys/resource.h", "sys/stat.h", "sys/un.h",
                      "time.h", "sys/random.h"},
    "src/anet_loop.c": {"anet_os.h", "mswsock.h", "sys/epoll.h", "sys/eventfd.h", "sys/mman.h", "sys/event.h", "time.h"},
    "src/anet_tls.c": {"anet_internal.h", "acuens_tls.h"},
    "src/anet_cli.c": {"anet_internal.h", "errno.h", "signal.h", "stdarg.h", "stdio.h", "stdlib.h", "fcntl.h", "io.h", "windows.h"},
    "test/test_net.c": {"anet_internal.h", "acuens_tls.h", "stdio.h", "stdlib.h", "direct.h", "sys/stat.h"},
    "test/fuzz_entry.c": {"../src/anet_internal.h", "stdlib.h"},
    "test/embed_test.c": {"acuens_net.h", "stdio.h", "stdlib.h", "string.h"},
}
LIBM = re.compile(r"#\s*include\s*<(?:math|tgmath|complex|fenv)\.h>")
CALLS = re.compile(r"(?<![\w.>])(?:sqrtf?|sinf?|cosf?|tanf?|expf?|exp2f?|logf?|log2f?|log10f?|powf?|floorf?|ceilf?|fabsf?|roundf?|lrintf?|fmodf?)\s*\(")
THIRD = re.compile(r"#\s*include\s*[<\"](?:winhttp\.h|wininet\.h|schannel\.h|security\.h|sspi\.h|curl/|openssl/|mbedtls/|wolfssl/|gnutls/|nghttp2/|zlib\.h|ares\.h|"
                   r"sodium|liburing|linux/io_uring\.h|uv\.h|wepoll|event2?/|ev\.h)", re.I)
UNDOCUMENTED = re.compile(r"Device\\\\*Afd|\bNt[A-Z]\w+\s*\(|\bRtl[A-Z]\w+\s*\(|\bntdll|IOCTL_AFD")
SYSCALLS = re.compile(r"(?<![\w.>])(?:socket|connect|bind|listen|accept|recv|recvfrom|send|sendto|getsockopt|setsockopt|shutdown|closesocket|WSAPoll|"
                      r"WSAStartup|select|poll|ioctlsocket|fcntl|getaddrinfo|gethostbyname|CreateNamedPipeW|ConnectNamedPipe|CreateFileW|ReadFile|"
                      r"WriteFile|CreateThread|pthread_create|realpath|open|pread|dlopen|recvmsg|sendmsg|epoll_\w+|eventfd|syscall|mmap|munmap|"
                      r"kqueue|kevent|getsockname|getpeername|CreateIoCompletionPort|GetQueuedCompletionStatus\w*|PostQueuedCompletionStatus|"
                      r"CancelIo\w*|WSA(?:Recv|Send|Ioctl)\w*|(?:WSA)?GetOverlappedResult|CloseHandle)\s*\(")
SYS_FILES = ("src/anet_os.c", "src/anet_loop.c")
LOADLIB = re.compile(r"(?<![\w.>])(?:LoadLibrary\w*|GetProcAddress)\s*\(")
CLIB = re.compile(r"(?<![\w.>])(?:f?printf|fopen|malloc|calloc|realloc|free|time|getenv)\s*\(")


def banned_words():
    """the names of private code and of this machine's user: never in the repository"""
    return [("fro" + "st"), ("iz" + "an")]


USER = re.compile(r"(?i)\b" + "de" + "an" + r"\b")


def audit_invariants(root, header):
    """test/invariants.json says what the sources say: every limit, by the file it stands in"""
    raw = read(os.path.join(root, "test/invariants.json")).decode()
    inv = json.loads(raw)
    n = 2
    check(inv["schema"] == "acuens-invariants/1" and inv["library"] == "acuens-net" and '#define ANET_VERSION "%s"' % inv["version"] in header,
          "source: test/invariants.json is of another library or version")
    check(raw.count("\n") <= 80, "source: test/invariants.json has more than 80 lines")
    said = {k: v for k, v in inv.items() if k.startswith("ANET_")}
    for where, limits in [("include/acuens_net.h", said)] + [(k, v) for k, v in inv.items() if "." in k]:
        text = read(os.path.join(root, where)).decode()
        for name, value in limits.items():
            n += 1
            m = re.search(r"^%s=(\S+)$" % name if where == "build.sh" else r"^#define %s \(?(0x[0-9a-fA-F]+|\d+)u?(?: << (\d+)\))?" % name, text, re.M)
            got = None if not m else float(m.group(1)) if where == "build.sh" else int(m.group(1), 0) << int(m.group(2) or 0)
            check(got == value, "source: %s of %s is %s, test/invariants.json says %s" % (name, where, got, value))
    for name, value in inv["defaults"].items():
        n += 1
        check(re.search(r"\b%s\b[^\n]*(?:\n[^\n]*)?\(0: %s\)" % (name, value), header), "source: acuens_net.h does not say that %s is %s by default" % (name, value))
    return n


def audit_source(root):
    files = tracked(root)
    n = 0
    for f in LAYOUT:
        n += 1
        check(f in files or os.path.isfile(os.path.join(root, f)), "source: %s missing" % f)
    check(not [f for f in files if re.search(r"(^|/)atls_[a-z0-9_]+\.[ch]$|acuens_tls\.h$|third_party/|_deps/", f)],
          "source: a copy of acuens/tls (or a vendored dependency) is tracked")
    for f in files:
        b = read(os.path.join(root, f))
        n += 1
        low = b.lower()
        for wd in banned_words():
            check(wd.encode() not in low, "source: %s mentions private code (%s...)" % (f, wd[:2]))
        check(not USER.search(b.decode("utf-8", "replace")), "source: %s holds this machine's user name" % f)
        if not re.search(r"\.(c|h|py|sh|md|yml|txt|lock)$|^LICENSE$|^\.git", f):
            continue
        check(b"\r\n" not in b, "source: %s has CRLF line endings" % f)
        if f.startswith(("src/", "include/", ".github/")) or f in ("build.sh", "test/audit.py", "deps.lock"):
            check(all(c < 128 for c in b), "source: %s has non-ASCII bytes" % f)
        else:
            try:
                b.decode("utf-8")
            except UnicodeDecodeError:
                check(False, "source: %s is not UTF-8" % f)
    for f in [x for x in files if x.endswith((".c", ".h"))]:
        text = read(os.path.join(root, f)).decode("utf-8")
        code = code_only(text)
        inc = re.findall(r"^\s*#\s*include\s*[<\"]([^>\"]+)[>\"]", text, re.M)
        allow = ALLOWED.get(f, {"anet_internal.h"})
        n += 9
        check(not [i for i in inc if i not in allow], "source: %s includes %s" % (f, [i for i in inc if i not in allow]))
        check(not LIBM.search(text) and not CALLS.search(code), "source: %s uses libm" % f)
        check(not THIRD.search(text), "source: %s includes a third-party or OS HTTP / TLS library" % f)
        lib = f.startswith("src/") and f != "src/anet_cli.c"
        check(not lib or f in SYS_FILES or not SYSCALLS.search(code), "source: %s makes a system call (only anet_os.c and anet_loop.c may): %s" % (
            f, SYSCALLS.search(code).group(0) if SYSCALLS.search(code) else ""))
        check(f == "src/anet_os.c" or not LOADLIB.search(code), "source: %s loads a library (only anet_os.c may)" % f)
        check(not lib or f == "src/anet_os.c" or not CLIB.search(code), "source: %s calls the C library directly (only anet_os.c and the CLI may)" % f)
        check(not UNDOCUMENTED.search(text), "source: %s uses an undocumented interface of the system" % f)
        check("wchar_t" not in code or not f.startswith("src/"), "source: %s: WCHAR, not wchar_t (-Wc++-compat)" % f)
        check("_GNU_SOURCE" not in text and "__int128" not in code, "source: %s defines _GNU_SOURCE or uses __int128" % f)
    h = read(os.path.join(root, "include/acuens_net.h")).decode()
    check('#define ANET_VERSION "1.1.0"' in h and '#define ANET_SCHEMA "acuens-net/1"' in h and 'extern "C"' in h, "source: version, schema, extern C")
    check("winsock" not in h.lower() and "sys/socket" not in h and "acuens_tls" not in h, "source: the public header leaks an OS or TLS header")
    for fn in ("anet_init", "anet_cleanup", "anet_set_allocator", "anet_has_tls", "anet_now_ms", "anet_selftest", "anet_strerror", "anet_addr_parse",
               "anet_addr_format", "anet_tcp_connect", "anet_tcp_connect_happy", "anet_tcp_listen", "anet_tcp_accept", "anet_tcp_read", "anet_tcp_write",
               "anet_tcp_close", "anet_udp_open", "anet_udp_bind", "anet_udp_send", "anet_udp_recv", "anet_udp_close", "anet_poll", "anet_ipc_listen",
               "anet_ipc_accept", "anet_ipc_connect", "anet_ipc_read", "anet_ipc_write", "anet_ipc_close", "anet_proxy_parse", "anet_proxy_connect",
               "anet_dns_encode_query", "anet_dns_decode_reply", "anet_dns_resolve", "anet_url_parse", "anet_url_resolve", "anet_url_encode",
               "anet_url_decode", "anet_inflate_new", "anet_inflate_run", "anet_inflate_free", "anet_client_new", "anet_client_do",
               "anet_client_do_many", "anet_h2_new", "anet_h2_recv", "anet_h2_request", "anet_hpack_encode", "anet_hpack_decode", "anet_sse_new",
               "anet_sse_feed", "anet_ws_connect", "anet_ws_send", "anet_ws_recv", "anet_server_new", "anet_server_run", "anet_server_respond",
               "anet_server_file", "anet_server_ws_accept", "anet_tcp_open", "anet_loop_new", "anet_loop_free", "anet_loop_backend", "anet_loop_run",
               "anet_loop_wake", "anet_loop_stop", "anet_loop_stats_get", "anet_timer_add", "anet_timer_cancel", "anet_loop_attach", "anet_loop_sock",
               "anet_loop_accept", "anet_loop_connect", "anet_loop_read", "anet_loop_write", "anet_loop_recvfrom", "anet_loop_sendto",
               "anet_loop_cancel", "anet_loop_close"):
        n += 1
        check(re.search(r"\b%s\(" % fn, h), "source: acuens_net.h lacks %s" % fn)
    n += audit_invariants(root, h)
    sh = read(os.path.join(root, "build.sh")).decode()
    for pat, what in ((r"declare -A", "associative arrays"), (r"\$\{\w+,,\}|\$\{\w+\^\^\}", "case conversion"), (r"\bmapfile\b|\breadarray\b", "mapfile"),
                      (r"\|&|&>>", "|& or &>>"), (r"(?<![\w-])-lm\b", "-lm"), (r"/home/|(?<![A-Za-z])[A-Za-z]:[\\/]", "a machine path"), (r"\bcoproc\b", "coproc")):
        n += 1
        check(not re.search(pat, sh), "source: build.sh uses %s (Bash 3.2 / hygiene)" % what)
    check(sh.startswith("#!/usr/bin/env bash") and "set -euo pipefail" in sh, "source: build.sh header")
    check("-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off" in sh and "-march=native" not in sh, "source: build.sh warning flags")
    check("-fsanitize=undefined,float-cast-overflow -fsanitize-trap=all" in sh and "aarch64-w64-mingw32" in sh and "-DANET_NO_TLS" in sh,
          "source: build.sh trapping UBSan, ARM64 and the plain build")
    check("ACUENS_TLS_DIR" in sh and "--limit-rate 2M" in sh and "tarball_sha256" in sh and "update-deps" in sh and "build-plain" in sh,
          "source: build.sh resolves acuens/tls (ACUENS_TLS_DIR, the cache, the locked URL) and builds without TLS")
    rc, out, _ = run("git", "-C", root, "ls-files", "-s", "--", "build.sh", "*.py")
    if rc == 0 and out.strip():
        for line in out.splitlines():
            mode, path = line.split()[0], line.split("\t", 1)[1]
            n += 1
            first = read(os.path.join(root, path))[:2]
            check(mode == "100755" or first != b"#!", "source: %s starts with #! but is mode %s in git" % (path, mode))
    skill = read(os.path.join(root, "skills/acuens-net/SKILL.md")).decode()
    check(90 <= skill.count("\n") <= 140, "source: SKILL.md has %d lines (about 100 to 130)" % skill.count("\n"))
    if not FAILS:
        print("audit source: layout of %d files; no copy of acuens/tls tracked; headers on the allow-list (the public header: stddef.h and "
              "stdint.h, no OS or TLS header); every system call in anet_os.c and anet_loop.c, documented ones only; LoadLibrary only in "
              "anet_os.c; no C library call in the library outside of it; every limit as in test/invariants.json; acuens_tls.h only in anet_tls.c; no math.h, libm call, -lm, _GNU_SOURCE, __int128, third-party, HTTP or "
              "TLS library; no private name or user name; the public API complete; Bash 3.2-safe build.sh, scripts executable in git; ASCII "
              "sources, UTF-8 docs and tests, LF everywhere (%d checks)" % (len(LAYOUT), n))


# ---------------------------------------------------------------- workflows

PINS = {"actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1", "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
        "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
        "actions/attest-build-provenance": "4d101475d8b20a2381f78447822ac1eab6504dd8"}


def yaml_lines_ok(text, name):
    ok = True
    block = None
    for i, line in enumerate(text.split("\n"), 1):
        if "\t" in line:
            ok = check(False, "workflows: %s:%d has a tab" % (name, i))
        s = line.strip()
        ind = len(line) - len(line.lstrip(" "))
        if block is not None:
            if s and ind <= block:
                block = None
            else:
                continue
        if not s or s.startswith("#"):
            continue
        if ind % 2:
            ok = check(False, "workflows: %s:%d odd indentation" % (name, i))
        m = re.match(r"^(?:- )?([A-Za-z0-9_.-]+|'[^']*'|\"[^\"]*\"):(?:\s+(.*))?$", s)
        if m and m.group(2):
            v = re.sub(r"\s+#.*$", "", m.group(2))
            if v in ("|", ">", "|-", ">-"):
                block = ind
            elif not (v[0] in "'\"[{" or re.match(r"^\$\{\{.*\}\}$", v)) and ": " in v:
                ok = check(False, "workflows: %s:%d an unquoted value with ': '" % (name, i))
    return ok


def audit_workflows(d):
    ci = read(os.path.join(d, "ci.yml")).decode()
    rel = read(os.path.join(d, "release.yml")).decode()
    for name, t in (("ci.yml", ci), ("release.yml", rel)):
        yaml_lines_ok(t, name)
        check(re.search(r"^on:\n  workflow_dispatch:", t, re.M) and not re.search(r"^\s+(push|pull_request|schedule):", t, re.M),
              "workflows: %s must start by hand only" % name)
        for use in re.findall(r"uses: (\S+)", t):
            act, _, ref = use.partition("@")
            check(act in PINS and ref == PINS[act], "workflows: %s uses %s not pinned to the agreed commit" % (name, use))
        check("ubuntu-24.04" in t and "macos-26" in t and "windows-latest" in t, "workflows: %s runners" % name)
        # macOS runs only when asked for, in a job of its own that cannot fail the run
        job = re.search(r"^  macos:\n((?:    .*\n|\n)+)", t, re.M)
        job = job.group(1) if job else ""
        check(re.search(r"^      macos:\n(?:        (?!default:).*\n)*        default: false\n", t, re.M), "workflows: %s: the input macos must default to false" % name)
        check(all("\n    %s\n" % ln in "\n" + job for ln in ("if: ${{ inputs.macos }}", "runs-on: macos-26", "continue-on-error: true")),
              "workflows: %s: the job macos must be optional and never block" % name)
        check(len(re.findall(r"^[^#\n]*macos-\d", t, re.M)) == 1, "workflows: %s: a macOS runner outside the job macos" % name)
        check(len(re.findall(r"^    continue-on-error:", t, re.M)) == 1, "workflows: %s: only the job macos may fail without failing the run" % name)
        check("retention-days: 1" in t and "persist-credentials: false" in t, "workflows: %s artifact retention / credentials" % name)
        check(not re.search(r"(?i)pwsh|powershell|\.ps1\b", t), "workflows: %s uses PowerShell (bash only)" % name)
    check("all_platforms" in ci and "CC: clang" in ci and "build-plain" in ci and "AUDIT_IDENTITY: 0" in ci, "workflows: ci (Clang, the plain build, all_platforms)")
    for needle in ("Extract release highlights", "### What's changed", "### Highlights", "**Full Changelog**", "release-changelog", "path: notes",
                   "SHA256SUMS.txt", "acuens-release.json", "attest-build-provenance", "dry_run", "ANET_VERSION", "git archive", "gh release create",
                   "acuens-net-plain"):
        check(needle in rel, "workflows: release.yml lacks %r" % needle)
    for line in ("needs: [tag, build, macos]", "if: ${{ !cancelled() && needs.tag.result == 'success' && needs.build.result == 'success' }}",
                 "if: ${{ !inputs.dry_run && !github.event.repository.private }}", "subject-path: dist/acuens-net-*", "permissions: {}"):
        check(re.search(r"^ *%s$" % re.escape(line), rel, re.M), "workflows: release.yml lacks the line %r" % line)
    try:
        import yaml  # noqa: F401
        for t in (ci, rel):
            yaml.safe_load(t)
        parsed = "PyYAML parses both"
    except ImportError:
        parsed = "PyYAML not installed: line checks only"
    if not FAILS:
        print("audit workflows: ci.yml and release.yml start by hand only, the four actions pinned to the agreed commits, ubuntu-24.04 and "
              "windows-latest, macos-26 only on request and never blocking, bash only (no PowerShell), artifacts kept 1 day; release notes standard (CHANGELOG section, git log fallback, Full Changelog), "
              "SHA256SUMS.txt, acuens-release.json, SLSA attestation; %s" % parsed)


# ---------------------------------------------------------------- privacy

PRIV = [("a Windows user directory", re.compile(rb"(?i)\b[a-z]:[/\\]+(?:users|home)[/\\]+[a-z0-9._-]+")),
        ("an MSYS drive path to a user directory", re.compile(rb"(?i)/[a-z]/(?:users|home)/[a-z0-9._-]+")),
        ("a Unix home directory", re.compile(rb"/(?:home|Users)/[a-z][a-z0-9._-]+/")),
        ("a GitHub token", re.compile(rb"github_pat_[A-Za-z0-9_]{20,}|\bgh[pousr]_[A-Za-z0-9]{30,}")),
        ("a private key", re.compile(rb"-----BEGIN [A-Z ]*PRIV" + rb"ATE KEY-----")),
        ("an API key", re.compile(rb"\bsk-[A-Za-z0-9]{32,}|\bAKIA[0-9A-Z]{16}\b"))]
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
EMAIL_OK = re.compile(rb"[0-9]+\+[a-z0-9-]+@users\.noreply\.github\.com|noreply@github\.com")
IDENTITY = "Acuens <367625276+acuens@users.noreply.github.com>"


def leaks(data):
    out = [what for what, rx in PRIV if rx.search(data)]
    out += ["an e-mail address %s" % m.group(0).decode("utf-8", "replace") for m in EMAIL.finditer(data) if not EMAIL_OK.fullmatch(m.group(0))]
    low = data.lower()
    out += ["the name of private code" for wd in banned_words() if wd.encode() in low]
    if USER.search(data.decode("utf-8", "replace")):
        out.append("this machine's user name")
    return out


OFFICIAL = re.compile(r"https://github\.com/acuens/net(?:\.git)?/?")
CLEAN_URL = re.compile(r"(https://|ssh://git@|git@)[A-Za-z0-9.-]+(?::[0-9]+)?[:/][A-Za-z0-9._~/-]*")


def remote_problem(url, any_author):
    if OFFICIAL.fullmatch(url):
        return None
    if not any_author:
        return "only https://github.com/acuens/net before the first push (AUDIT_IDENTITY=0 for other clones)"
    m = CLEAN_URL.fullmatch(url)
    if not m:
        return "not a plain https:// or git@ URL (credentials, a query, a local path?)"
    found = leaks(url[len(m.group(1)):].encode("utf-8"))
    return found[0] if found else None


def audit_privacy(root, any_author):
    nfiles = nobj = 0
    remotes, tags = [], []
    for f in tracked(root):
        p = os.path.join(root, f)
        if os.path.isfile(p):
            nfiles += 1
            for what in leaks(read(p)):
                check(False, "privacy: %s in %s" % (what, f))
    rc, out, _ = run("git", "-C", root, "cat-file", "--batch-all-objects", "--batch-check")
    if rc == 0:
        for line in out.splitlines():
            sha = line.split()[0]
            rc2, body, _ = run("git", "-C", root, "cat-file", "-p", sha)
            nobj += 1
            for what in leaks(body.encode("utf-8", "replace")):
                check(False, "privacy: %s in git object %s" % (what, sha))
        rc, who, _ = run("git", "-C", root, "log", "--all", "--format=%an <%ae>%n%cn <%ce>")
        if not any_author:
            for w in set(who.split("\n")) - {""}:
                check(w == IDENTITY, "privacy: commit identity %s (want %s)" % (w, IDENTITY))
        rc, tags, _ = run("git", "-C", root, "tag")
        tags = tags.split()
        for t in tags:
            check(any_author or re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", t), "privacy: tag %s is not a release (vMAJOR.MINOR.PATCH)" % t)
        rc, rem, _ = run("git", "-C", root, "remote", "-v")
        for name, url in sorted({tuple(ln.split()[:2]) for ln in rem.splitlines() if len(ln.split()) >= 2}):
            why = remote_problem(url, any_author)
            remotes.append(name if why else "%s %s" % (name, url))
            check(why is None, "privacy: remote %s: %s" % (name, why))
    if not FAILS:
        print("audit privacy: %d tracked files and %d git objects without personal paths, user names, tokens, keys, e-mail addresses other "
              "than GitHub noreply or the names of private code; %s; remotes: %s" % (nfiles, nobj, "any author accepted" if any_author else
                                                                                   "every commit by %s, %d release tags and no other" % (IDENTITY, len(tags)),
                                                                                   ", ".join(remotes) or "none"))


# ---------------------------------------------------------------- deps.lock

LOCK = {"repo": "acuens/tls", "version": "1.0.0", "tag": "v1.0.0", "commit": "4703543c60e9045826b4ae5fce5a4a6f2448952c",
        "url": "https://github.com/acuens/tls/releases/download/v1.0.0/acuens-tls-v1.0.0-source.tar.gz",
        "tarball_sha256": "b91c75587d39bf8906a73fc1c637522b3c346f37b605447c00f094498ad5c073"}
FILES = ["LICENSE", "include/acuens_tls.h", "src/atls_internal.h"] + ["src/atls_%s.c" % x for x in (
    "aead", "c25519", "der", "ec", "mlkem", "os", "rsa", "self", "sha2", "sha3", "tls", "util", "x509")]


def audit_deps(root):
    text = read(os.path.join(root, "deps.lock")).decode()
    kv, files = {}, {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        parts = line.split()
        if parts[0] == "file":
            check(len(parts) == 3 and re.fullmatch(r"[0-9a-f]{64}", parts[1]), "deps: a bad file line: %s" % line)
            files[parts[2]] = parts[1]
        else:
            kv[parts[0]] = " ".join(parts[1:])
    for k, v in LOCK.items():
        check(kv.get(k) == v, "deps: %s is %r, want %r" % (k, kv.get(k), v))
    check(sorted(files) == sorted(FILES), "deps: the locked files %s" % sorted(set(files) ^ set(FILES)))
    cache = os.path.join(root, "build", "_deps", "acuens-tls-v1.0.0")
    ok = 0
    if os.path.isdir(cache):
        for f, sha in files.items():
            p = os.path.join(cache, f)
            if check(os.path.isfile(p), "deps: %s missing from the cache" % f):
                ok += check(hashlib.sha256(read(p)).hexdigest() == sha, "deps: %s in the cache does not match deps.lock" % f)
    if not FAILS:
        print("audit deps: deps.lock pins acuens/tls %s (%s, commit %s, tarball SHA-256 %s...) and its %d files; the cache %s" % (
            kv["version"], kv["tag"], kv["commit"][:12], kv["tarball_sha256"][:16], len(files),
            "matches every one" if ok == len(files) else "is not there (./build.sh deps)"))


def main(argv):
    a = argv[1:]
    if not a:
        print(__doc__)
        return 2
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    i = 0
    any_author = "--any-author" in a
    while i < len(a):
        if a[i] == "--binaries":
            audit_binaries(a[i + 1], a[a.index("--os") + 1], int(a[a.index("--cli-max") + 1]), int(a[a.index("--plain-max") + 1]),
                           a[a.index("--glibc-max") + 1] if "--glibc-max" in a else "2.34")
            i += 2
        elif a[i] == "--source":
            audit_source(a[i + 1])
            i += 2
        elif a[i] == "--workflows":
            audit_workflows(a[i + 1])
            i += 2
        elif a[i] == "--privacy":
            audit_privacy(a[i + 1], any_author)
            i += 2
        elif a[i] == "--deps":
            audit_deps(a[i + 1])
            i += 2
        else:
            i += 1
    if FAILS:
        print("audit: %d failures" % len(FAILS))
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
