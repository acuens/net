#!/usr/bin/env bash
# Builds, tests, benchmarks and audits acuens/net. Linux, macOS, Windows (MSYS2 or Git Bash with
# MinGW-w64). Runs under Bash 3.2 (macOS /bin/bash) to 5.x.
#
#   ./build.sh                  deps, build, build-plain, test, bench, audit
#   ./build.sh deps             acuens/tls into build/_deps/acuens-tls-v1.0.0/, every file checked against deps.lock:
#                               from ACUENS_TLS_DIR, else the checked cache, else the locked release URL
#   ./build.sh update-deps TAG  lock another release of acuens/tls (its tarball and acuens-release.json)
#   ./build.sh build            build/acuens-net (TLS 1.3), build/libacuens_net.a (anet_*.o only), build/libacuens_tls.a
#   ./build.sh build-plain      -DANET_NO_TLS: build/acuens-net-plain and build/libacuens_net_plain.a, no TLS at all
#   ./build.sh test             test_net (vectors, negative cases, loopback servers, TLS, allocation failures, fuzzing)
#                               full and plain, again under Clang's trapping UBSan and on Linux ASan + UBSan, there with
#                               the event loop on io_uring and on epoll, and TSan for the loop; embed_test
#                               on both archives; --selftest; test/cli_test.py (GCC against Clang output where both
#                               exist); test/interop_parity.py (Python's http.server, ssl, DNS, WebSocket and proxy
#                               peers; curl --http2 when present)
#   ./build.sh bench            the CLI's --bench
#   ./build.sh audit [PART]     hard gates; PART: binaries, source, workflows, privacy, deps, arm64 or all (default)
#
# Environment (all optional):
#   ACUENS_TLS_DIR  a checkout or unpacked release of acuens/tls (offline); its files must match deps.lock
#   CC          C compiler. Default: cc (gcc on Windows)
#   AR          archiver. Default: ar (llvm-ar where there is no ar)
#   PYTHON      Python 3.8+. Default: .venv's python, then python3, then python
#   CURL        the curl for deps and the HTTP/2 interop checks. Default: curl on PATH
#   SANITIZE=0  skip the sanitizer builds of test_net
#   FUZZ        mutations per parser in test_net. Default: 5000
#   AUDIT_IDENTITY=0  audit privacy without checking commit authors
set -euo pipefail
cd "$(dirname "$0")"

# the CLI's size in bytes, at most: with TLS (Windows GCC / Clang, Linux GCC / Clang, macOS), without
MAX_WIN_GCC=305000
MAX_WIN_CLANG=330000
MAX_LINUX_GCC=295000
MAX_LINUX_CLANG=325000
MAX_MACOS=325000
MAX_WIN_PLAIN_GCC=185000
MAX_LINUX_PLAIN_GCC=175000
MAX_PLAIN_CLANG=195000
MACOS_MIN=12.0
GLIBC_MAX=2.34
WARN=(-std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -ffp-contract=off -Iinclude -Isrc)
NET_SRC=(src/anet_util.c src/anet_os.c src/anet_loop.c src/anet_url.c src/anet_dns.c src/anet_inflate.c src/anet_conn.c src/anet_proxy.c src/anet_http1.c
    src/anet_h2.c src/anet_sse.c src/anet_ws.c src/anet_client.c src/anet_server.c src/anet_self.c)
DEP=build/_deps/acuens-tls-v1.0.0
SAN=(-O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,float-cast-overflow -fno-sanitize-recover=all)
TRAP=(-O1 -g -fsanitize=undefined,float-cast-overflow -fsanitize-trap=all)

die() { echo "build.sh: $*" >&2; exit 1; }

case "$(uname -s)" in
    MINGW* | MSYS* | CYGWIN*) OS=windows EXE=.exe ;;
    Darwin) OS=macos EXE='' ;;
    Linux) OS=linux EXE='' ;;
    *) die "unsupported system $(uname -s)" ;;
esac
CLI=build/acuens-net$EXE
PLAIN=build/acuens-net-plain$EXE
LIB=build/libacuens_net.a
LIB_PLAIN=build/libacuens_net_plain.a
LIB_TLS=build/libacuens_tls.a

find_python() {
    local c
    for c in "${PYTHON:-}" .venv/bin/python .venv/Scripts/python.exe python3 python; do
        [ -n "$c" ] || continue
        if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(sys.version_info < (3, 8))' >/dev/null 2>&1; then
            echo "$c"
            return 0
        fi
    done
    return 1
}

compiler() {
    local cc=${CC:-cc}
    if [ "$OS" = windows ]; then
        cc=${CC:-gcc}
        "$cc" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu' ||
            die "on Windows, CC must be a MinGW-w64 gcc or clang (got $("$cc" -dumpmachine 2>&1))"
    fi
    echo "$cc"
}

is_host_cc() {
    command -v "$1" >/dev/null 2>&1 || return 1
    [ "$OS" != windows ] || "$1" -dumpmachine 2>/dev/null | grep -Eq 'mingw|windows-gnu'
}

is_clang() {
    local defs
    defs=$("$1" -dM -E -x c - </dev/null 2>/dev/null || true)
    case $defs in *__clang__*) return 0 ;; *) return 1 ;; esac
}

# ------------------------------------------------------------------ deps.lock

lock_get() { sed -n "s/^$1 //p" deps.lock | head -n 1; }

sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1 | tr -d '\\*'
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | cut -d' ' -f1
    else die "no sha256sum or shasum"; fi
}

lock_files() { sed -n 's/^file [0-9a-f]\{64\} //p' deps.lock; }

# every locked file under dir has its locked SHA-256: 0, else 1 (the first difference on stderr)
verify_tree() {
    local dir=$1 kind sha path got n=0
    while read -r kind sha path; do
        [ "$kind" = file ] || continue
        if [ ! -f "$dir/$path" ]; then echo "deps: $path missing" >&2; return 1; fi
        got=$(sha256_of "$dir/$path")
        if [ "$got" != "$sha" ]; then echo "deps: $path has SHA-256 $got, deps.lock says $sha" >&2; return 1; fi
        n=$((n + 1))
    done <deps.lock
    [ "$n" -gt 0 ] || { echo "deps: deps.lock lists no file" >&2; return 1; }
}

copy_tree() {
    local from=$1 path
    rm -rf "$DEP"
    mkdir -p "$DEP"
    for path in $(lock_files); do
        mkdir -p "$DEP/$(dirname "$path")"
        cp "$from/$path" "$DEP/$path"
    done
}

download() { # url file
    local curl=${CURL:-curl}
    command -v "$curl" >/dev/null 2>&1 || die "deps: no curl to fetch $1 (set ACUENS_TLS_DIR to a local acuens/tls)"
    "$curl" --proto '=https' -fsSL --retry 3 --limit-rate 2M -o "$2" "$1"
}

deps() {
    local n ver url want got tmp
    n=$(lock_files | wc -l | tr -d ' ')
    ver=$(lock_get version)
    [ -n "$ver" ] && [ "$(lock_get repo)" = acuens/tls ] || die "deps.lock: no acuens/tls version"
    if [ -n "${ACUENS_TLS_DIR:-}" ]; then
        verify_tree "$ACUENS_TLS_DIR" || die "deps: ACUENS_TLS_DIR is not acuens/tls $ver as deps.lock pins it"
        copy_tree "$ACUENS_TLS_DIR"
        verify_tree "$DEP" || die "deps: the copy in $DEP does not verify"
        echo "deps: acuens/tls $ver from ACUENS_TLS_DIR, $n files verified against deps.lock, cached in $DEP"
        return 0
    fi
    if [ -d "$DEP" ] && verify_tree "$DEP" 2>/dev/null; then
        echo "deps: acuens/tls $ver from the cache $DEP, $n files verified against deps.lock"
        return 0
    fi
    url=$(lock_get url)
    want=$(lock_get tarball_sha256)
    tmp=build/_deps/fetch
    rm -rf "$tmp"
    mkdir -p "$tmp"
    download "$url" "$tmp/src.tar.gz" || die "deps: cannot fetch $url (set ACUENS_TLS_DIR to a local acuens/tls)"
    got=$(sha256_of "$tmp/src.tar.gz")
    [ "$got" = "$want" ] || die "deps: the tarball has SHA-256 $got, deps.lock says $want"
    tar -xzf "$tmp/src.tar.gz" -C "$tmp"
    verify_tree "$tmp/acuens-tls-$(lock_get tag)" || die "deps: the tarball's files do not match deps.lock"
    copy_tree "$tmp/acuens-tls-$(lock_get tag)"
    rm -rf "$tmp"
    verify_tree "$DEP" || die "deps: the copy in $DEP does not verify"
    echo "deps: acuens/tls $ver fetched from $url (tarball SHA-256 checked), $n files verified against deps.lock"
}

update_deps() {
    local tag=${1:-} py base tmp sha commit path
    [[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "update-deps: give a tag, vMAJOR.MINOR.PATCH"
    py=$(find_python) || die "update-deps: needs Python 3.8+"
    base="https://github.com/acuens/tls/releases/download/$tag"
    tmp=build/_deps/update
    rm -rf "$tmp"
    mkdir -p "$tmp"
    download "$base/acuens-tls-$tag-source.tar.gz" "$tmp/src.tar.gz" || die "update-deps: cannot fetch the $tag tarball"
    download "$base/acuens-release.json" "$tmp/release.json" || die "update-deps: cannot fetch acuens-release.json of $tag"
    sha=$(sha256_of "$tmp/src.tar.gz")
    commit=$("$py" -I -c 'import json,sys; m=json.load(open(sys.argv[1])); a=[x for x in m["artifacts"] if x["kind"]=="source"]
assert m["tag"]==sys.argv[2] and a and a[0]["sha256"]==sys.argv[3], "the release does not list this tarball"
print(m["commit"])' "$tmp/release.json" "$tag" "$sha") || die "update-deps: acuens-release.json does not vouch for the tarball"
    tar -xzf "$tmp/src.tar.gz" -C "$tmp"
    {
        sed -n '1,2p' deps.lock
        echo "repo acuens/tls"
        echo "version ${tag#v}"
        echo "tag $tag"
        echo "commit $commit"
        echo "url $base/acuens-tls-$tag-source.tar.gz"
        echo "tarball_sha256 $sha"
        for path in $(lock_files); do
            [ -f "$tmp/acuens-tls-$tag/$path" ] || die "update-deps: $tag has no $path"
            echo "file $(sha256_of "$tmp/acuens-tls-$tag/$path") $path"
        done
    } >"$tmp/deps.lock"
    mv "$tmp/deps.lock" deps.lock
    rm -rf "$tmp" "$DEP"
    sed -i.bak "s/acuens-tls-v[0-9.]*$/acuens-tls-$tag/" build.sh 2>/dev/null && rm -f build.sh.bak
    echo "update-deps: deps.lock now pins acuens/tls $tag ($commit); run ./build.sh deps"
}

tls_src() { lock_files | grep '^src/atls_.*\.c$' | sed "s|^|$DEP/|"; }

# ------------------------------------------------------------------ flags

# code generation for size: no unrolling, no jump tables, no vectorizing; GCC keeps small and
# called-once functions out of line, packs code (alignment 1), copies no loop headers, makes no
# clones or partial inlines, and calls memcpy / memset instead of expanding them (x86)
size_flags() {
    if is_clang "$1"; then
        echo -fno-unroll-loops -fno-jump-tables -fno-inline-functions -fno-vectorize -fno-slp-vectorize
    else
        echo -fno-unroll-loops -fno-jump-tables -fno-inline-small-functions -fno-inline-functions-called-once \
            -falign-functions=1 -falign-jumps=1 -falign-loops=1 -falign-labels=1 -fno-tree-vectorize -fno-tree-ch \
            -fno-tree-switch-conversion -fno-ipa-cp-clone -fno-partial-inlining
        case $("$1" -dumpmachine 2>/dev/null) in x86_64* | i?86*) echo -mstringop-strategy=libcall ;; esac
    fi
}

# the plain build has no cryptography: GCC may also skip jump threading and partial redundancy
# elimination there, code-size trades that cost an I/O-bound network layer nothing measurable
plain_flags() {
    if ! is_clang "$1"; then echo -fno-tree-dominator-opts -fno-tree-pre; fi
}

target_flags() {
    case $OS in
        linux) echo -fPIE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 ;;
        macos) echo "-mmacosx-version-min=$MACOS_MIN" -fstack-protector-strong ;;
        windows) ;;
    esac
}

# the system libraries: WS2_32 for sockets; BCRYPT for acuens/tls's entropy (not in the plain build)
sys_libs() {
    case $OS in
        windows) if [ "${1:-}" = plain ]; then echo -lws2_32; else echo -lws2_32 -lbcrypt; fi ;;
        *) ;;
    esac
}

link_flags() {
    local cc=$1 f
    case $OS in
        linux)
            f="-pie -fno-asynchronous-unwind-tables -fno-unwind-tables -ffunction-sections -fdata-sections -Wl,--gc-sections"
            f="$f -Wl,-z,relro -Wl,-z,now -Wl,-z,noexecstack -s"
            if ! is_clang "$cc"; then f="$f -flto -flto-partition=one -fipa-pta"; fi
            echo "$f" ;;
        macos) echo "-flto -fno-asynchronous-unwind-tables -fno-unwind-tables -Wl,-dead_strip" ;;
        windows)
            f="-static -s -Wl,--gc-sections -Wl,--dynamicbase -Wl,--nxcompat -Wl,--high-entropy-va -flto -municode"
            f="$f -fno-asynchronous-unwind-tables -fno-unwind-tables"
            if is_clang "$cc"; then
                f="$f -fuse-ld=lld -Wl,-Xlink=-merge:.eh_frame=.rdata -Wl,-Xlink=-merge:.pdata=.rdata -Wl,-Xlink=-merge:.tls=.rdata"
            else
                f="$f -flto-partition=one -fipa-pta"
            fi
            echo "$f" ;;
    esac
}

cli_max() {
    case $OS in
        windows) if is_clang "$1"; then echo $MAX_WIN_CLANG; else echo $MAX_WIN_GCC; fi ;;
        linux) if is_clang "$1"; then echo $MAX_LINUX_CLANG; else echo $MAX_LINUX_GCC; fi ;;
        macos) echo $MAX_MACOS ;;
    esac
}

plain_max() {
    if [ "$OS" = macos ] || is_clang "$1"; then echo $MAX_PLAIN_CLANG
    elif [ "$OS" = windows ]; then echo $MAX_WIN_PLAIN_GCC; else echo $MAX_LINUX_PLAIN_GCC; fi
}

archiver() {
    local ar=${AR:-ar}
    command -v "$ar" >/dev/null 2>&1 || ar=llvm-ar
    command -v "$ar" >/dev/null 2>&1 || die "no archiver (set AR)"
    echo "$ar"
}

# ------------------------------------------------------------------ build

finish_exe() {
    if [ "$OS" = macos ]; then
        strip "$1"
        codesign --force --sign - "$1"
    fi
}

build_cli() {
    local cc flags=()
    cc=$(compiler)
    mkdir -p build
    # shellcheck disable=SC2207
    flags=("${WARN[@]}" "-I$DEP/include" $(size_flags "$cc") $(target_flags "$cc") $(link_flags "$cc"))
    # shellcheck disable=SC2046
    "$cc" "${flags[@]}" -o "$CLI" "${NET_SRC[@]}" src/anet_tls.c src/anet_cli.c $(tls_src) $(sys_libs)
    finish_exe "$CLI"
    echo "cli: $CLI $(wc -c <"$CLI" | tr -d ' ') bytes ($("$CLI" --version), TLS 1.3 by acuens/tls $(lock_get version))"
}

build_plain_cli() {
    local cc flags=()
    cc=$(compiler)
    mkdir -p build
    # shellcheck disable=SC2207
    flags=("${WARN[@]}" -DANET_NO_TLS $(size_flags "$cc") $(plain_flags "$cc") $(target_flags "$cc") $(link_flags "$cc"))
    # shellcheck disable=SC2046
    "$cc" "${flags[@]}" -o "$PLAIN" "${NET_SRC[@]}" src/anet_cli.c $(sys_libs plain)
    finish_exe "$PLAIN"
    echo "cli: $PLAIN $(wc -c <"$PLAIN" | tr -d ' ') bytes ($("$PLAIN" --version), no TLS)"
}

# an archive from sources: lib dir extra-flags sources...
archive() {
    local lib=$1 dir=$2 extra=$3 cc ar src obj objs=()
    shift 3
    cc=$(compiler)
    ar=$(archiver)
    rm -rf "$dir"
    mkdir -p "$dir"
    for src in "$@"; do
        obj=$dir/$(basename "${src%.c}").o
        # shellcheck disable=SC2046,SC2086
        "$cc" "${WARN[@]}" "-I$DEP/include" $extra $(size_flags "$cc") $(target_flags "$cc") -ffunction-sections -fdata-sections -c -o "$obj" "$src"
        objs+=("$obj")
    done
    rm -f "$lib"
    "$ar" rcs "$lib" "${objs[@]}"
    echo "lib: $lib $(wc -c <"$lib" | tr -d ' ') bytes, ${#objs[@]} objects"
}

build_lib() {
    # shellcheck disable=SC2046
    archive "$LIB" build/obj/net "" "${NET_SRC[@]}" src/anet_tls.c
    # shellcheck disable=SC2046
    archive "$LIB_TLS" build/obj/tls "" $(tls_src)
}

build_plain_lib() { archive "$LIB_PLAIN" build/obj/plain -DANET_NO_TLS "${NET_SRC[@]}"; }

build() {
    deps
    build_cli
    build_lib
}

build_plain() {
    deps >/dev/null
    build_plain_cli
    build_plain_lib
}

# ------------------------------------------------------------------ tests

# test_net: cc out plain(0/1) extra flags...
build_test() {
    local cc=$1 out=$2 plain=$3 extra=()
    shift 3
    if [ $# -gt 0 ]; then extra=("$@"); fi
    # shellcheck disable=SC2207
    extra+=($(target_flags "$cc"))
    if [ "$plain" = 1 ]; then
        # shellcheck disable=SC2046
        "$cc" "${WARN[@]}" -DANET_NO_TLS ${extra[@]+"${extra[@]}"} -o "$out" test/test_net.c "${NET_SRC[@]}" $(sys_libs plain)
    else
        # shellcheck disable=SC2046
        "$cc" "${WARN[@]}" "-I$DEP/include" ${extra[@]+"${extra[@]}"} -o "$out" test/test_net.c "${NET_SRC[@]}" src/anet_tls.c $(tls_src) $(sys_libs)
    fi
}

sanitizer_works() {
    local cc=$1
    shift
    echo 'int main(void){return 0;}' >build/san_probe.c
    # shellcheck disable=SC2086
    "$cc" "$@" -o "build/san_probe$EXE" build/san_probe.c >/dev/null 2>&1 && ${FIXED:-} "./build/san_probe$EXE" 2>/dev/null
}

other_compiler() {
    local cc
    cc=$(compiler)
    if is_clang "$cc"; then
        local c
        for c in gcc cc; do if is_host_cc "$c" && ! is_clang "$c"; then echo "$c"; return 0; fi; done
    else
        if is_host_cc clang && is_clang clang; then echo clang; return 0; fi
    fi
    return 1
}

host_clang() {
    local c
    for c in "${CC:-}" clang; do
        if [ -n "$c" ] && is_host_cc "$c" && is_clang "$c"; then echo "$c"; return 0; fi
    done
    return 1
}

# a test program run quietly: its last line, or on failure its FAIL lines and the log's path
run_quiet() {
    local log=$1 label=$2
    shift 2
    if "$@" > "$log" 2>&1; then
        echo "$label$(tail -n 1 "$log")"
    else
        grep -E '^FAIL|failures|Sanitizer|runtime error' "$log" | sed "s|^|$label|" || true
        die "test: $1 failed (the whole output: $log)"
    fi
}

run_tests() {
    local py cc fuzz=${FUZZ:-5000} alt="" occ clang curl=""
    py=$(find_python) || die "test: needs Python 3.8+ (set PYTHON)"
    cc=$(compiler)
    deps
    mkdir -p build
    build_test "$cc" "build/test_net$EXE" 0 $(size_flags "$cc")
    if [ "$OS" = linux ]; then # everything on both event loops; a kernel without io_uring has the second one only
        if ./build/test_net --probe io_uring; then ./build/test_net --backend io_uring --fuzz "$fuzz" --work build/test-work
        else echo "test_net: this kernel does not let io_uring be used, epoll alone"; fi
        run_quiet build/test_net_epoll.log "epoll: " ./build/test_net --backend epoll --fuzz "$fuzz" --work build/test-work-epoll
    else
        "./build/test_net$EXE" --fuzz "$fuzz" --work build/test-work
    fi
    build_test "$cc" "build/test_net_plain$EXE" 1 $(size_flags "$cc")
    run_quiet build/test_net_plain.log "" "./build/test_net_plain$EXE" --fuzz "$fuzz" --work build/test-work-plain
    if [ "${SANITIZE:-1}" != 0 ]; then
        if clang=$(host_clang) && sanitizer_works "$clang" "${TRAP[@]}"; then
            build_test "$clang" "build/test_net_ubsan$EXE" 0 "${TRAP[@]}"
            run_quiet build/test_net_ubsan.log "UBSan (trap): " "./build/test_net_ubsan$EXE" --fuzz "$fuzz" --work build/test-work-ubsan
        else
            echo "test_net UBSan (trap): skipped (no clang for this host that builds -fsanitize-trap=all; on Windows a MinGW-w64 clang)"
        fi
        if [ "$OS" = linux ]; then
            sanitizer_works "$cc" -fsanitize=address,undefined,float-cast-overflow ||
                die "test: the compiler cannot build with -fsanitize=address,undefined,float-cast-overflow (SANITIZE=0 to skip)"
            build_test "$cc" build/test_net_asan 0 "${SAN[@]}"
            ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 run_quiet build/test_net_asan.log "ASan + UBSan + LSan: " \
                ./build/test_net_asan --fuzz "$fuzz" --work build/test-work-asan
            ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 run_quiet build/test_net_asan_epoll.log "ASan, the event loop on epoll: " \
                ./build/test_net_asan --loop --backend epoll --work build/test-work-asan
            # TSan cannot start at some of the addresses a kernel with much randomization picks
            local FIXED=""
            if setarch "$(uname -m)" -R true 2>/dev/null; then FIXED="setarch $(uname -m) -R"; fi
            if sanitizer_works "$cc" -fsanitize=thread; then
                build_test "$cc" build/test_net_tsan 1 -O1 -g -fsanitize=thread
                # shellcheck disable=SC2086
                run_quiet build/test_net_tsan.log "TSan, the event loop: " $FIXED ./build/test_net_tsan --loop --work build/test-work-tsan
                # shellcheck disable=SC2086
                run_quiet build/test_net_tsan_epoll.log "TSan, the event loop on epoll: " $FIXED ./build/test_net_tsan --loop --backend epoll \
                    --work build/test-work-tsan
            else
                echo "test_net TSan: this compiler has none"
            fi
        fi
    fi
    "$cc" "${WARN[@]}" -DANET_NO_TLS -c -o build/fuzz_entry.o test/fuzz_entry.c
    build_lib
    build_plain_lib
    # embedding: the public header and the archives alone (no -Isrc)
    # shellcheck disable=SC2046
    "$cc" -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -o "build/embed_test$EXE" test/embed_test.c "$LIB" "$LIB_TLS" $(sys_libs)
    # shellcheck disable=SC2046
    "$cc" -std=c99 -O2 -Wall -Wextra -Wpedantic -Werror -Iinclude -o "build/embed_test_plain$EXE" test/embed_test.c "$LIB_PLAIN" $(sys_libs plain)
    "./build/embed_test$EXE"
    "./build/embed_test_plain$EXE"
    build_cli
    build_plain_cli
    "$CLI" --selftest | tail -n 1
    "$PLAIN" --selftest | tail -n 1
    if occ=$(other_compiler); then
        # shellcheck disable=SC2046
        "$occ" "${WARN[@]}" "-I$DEP/include" $(target_flags "$occ") $([ "$OS" = windows ] && echo -municode) \
            -o "build/acuens-net-alt$EXE" "${NET_SRC[@]}" src/anet_tls.c src/anet_cli.c $(tls_src) $(sys_libs) && alt="--cli2 build/acuens-net-alt$EXE"
    else
        echo "acuens-net-alt: skipped (no other compiler for this host; on Windows a MinGW-w64 one)"
    fi
    "./build/test_net$EXE" --write-pki build/pki >/dev/null
    # shellcheck disable=SC2086
    "$py" -I test/cli_test.py --cli "$CLI" --plain "$PLAIN" --work build/cli --pki build/pki $alt \
        --embed "build/embed_test$EXE" --embed "build/embed_test_plain$EXE"
    if [ -n "${CURL:-}" ]; then curl=$CURL; elif command -v curl >/dev/null 2>&1; then curl=curl; fi
    "$py" -I test/interop_parity.py --cli "$CLI" --plain "$PLAIN" --pki build/pki --work build/interop --json build/interop-rows.json \
        ${curl:+--curl "$curl"}
}

# ------------------------------------------------------------------ audit

# macOS without its SDK: every source compiled for it against the headers of this Linux system and a
# sys/event.h as macOS has it (EV_SET is a statement there); on macOS the build itself is the check
macos_check() {
    local c=$1 h=build/macos-headers f p n=0 flags=()
    [ "$OS" = linux ] || return 0
    mkdir -p "$h/sys" "$h/bits" "$h/gnu"
    : >"$h/gnu/stubs-32.h"
    cat >"$h/sys/event.h" <<'EOF'
#include <stdint.h>
#include <sys/types.h>
struct timespec;
struct kevent { uintptr_t ident; int16_t filter; uint16_t flags; uint32_t fflags; intptr_t data; void *udata; };
#define EV_SET(k, a, b, c, d, e, f) do { struct kevent *kev_ = (k); kev_->ident = (a); kev_->filter = (b); kev_->flags = (c); \
    kev_->fflags = (d); kev_->data = (e); kev_->udata = (f); } while (0)
int kqueue(void);
int kevent(int kq, const struct kevent *changes, int n, struct kevent *events, int max, const struct timespec *timeout);
#define EVFILT_READ (-1)
#define EVFILT_WRITE (-2)
#define EVFILT_USER (-10)
#define EV_ADD 0x0001
#define EV_DELETE 0x0002
#define EV_ENABLE 0x0004
#define EV_CLEAR 0x0020
#define NOTE_TRIGGER 0x01000000
EOF
    for f in FLOAT128 DISTINCT_FLOAT128 FLOAT64X FLOAT64X_LONG_DOUBLE FLOAT16 FLOAT32 FLOAT64 FLOAT32X FLOAT128X DISTINCT_FLOAT16 \
        DISTINCT_FLOAT32 DISTINCT_FLOAT64 DISTINCT_FLOAT32X DISTINCT_FLOAT64X DISTINCT_FLOAT128X FLOATN_NOT_TYPEDEF; do
        echo "#define __HAVE_$f 0"
    done >"$h/bits/floatn.h"
    flags=(--target=arm64-apple-macos12.0 -Wno-macro-redefined -U__nonnull "-D__$(uname -m)__" -D_DEFAULT_SOURCE -D_XOPEN_SOURCE=700
        -isystem "$h" -isystem "/usr/include/$(uname -m)-linux-gnu" -isystem /usr/include)
    if ! printf '#include <stdlib.h>\n#include <string.h>\n#include <sys/socket.h>\n#include <sys/event.h>\n#include <pthread.h>\n#include <time.h>\n' |
        "$c" "${flags[@]}" -std=c99 -x c -fsyntax-only - >/dev/null 2>&1; then
        echo "audit arm64: arm64-apple-macos12.0 not checked (the headers of this system do not serve for it)"
        return 0
    fi
    for p in "-I$DEP/include" -DANET_NO_TLS; do
        for f in "${NET_SRC[@]}" src/anet_tls.c; do
            [ "$p$f" != "-DANET_NO_TLSsrc/anet_tls.c" ] || continue
            "$c" "${flags[@]}" "${WARN[@]}" "$p" -c -o build/macos-headers/probe.o "$f"
            n=$((n + 1))
        done
    done
    echo "audit arm64: the library sources compile for arm64-apple-macos12.0, too (kqueue; $n objects, with and without TLS)"
}

arm64_check() {
    local c d inc="" sys=()
    for c in clang "${CC:-}"; do
        [ -n "$c" ] && command -v "$c" >/dev/null 2>&1 && is_clang "$c" || continue
        # winsock2.h, not stdlib.h: on Linux /usr/include has a stdlib.h too (glibc's), never a winsock2.h;
        # the MinGW directories come before $d/../include for the same reason
        if ! echo '#include <winsock2.h>' | "$c" --target=aarch64-w64-mingw32 -x c -fsyntax-only - >/dev/null 2>&1; then
            d=$(dirname "$(command -v "$c")")
            for inc in "$d/../aarch64-w64-mingw32/include" "$d/../x86_64-w64-mingw32/include" "$d/../include" \
                /usr/aarch64-w64-mingw32/include /usr/x86_64-w64-mingw32/include /usr/share/mingw-w64/include; do
                [ -f "$inc/winsock2.h" ] && break
            done
            [ -f "$inc/winsock2.h" ] || { echo "audit arm64: skipped (no MinGW headers for clang)"; return 0; }
            if command -v cygpath >/dev/null 2>&1; then inc=$(cygpath -m "$inc"); fi
            sys=(-isystem "$inc")
        fi
        # shellcheck disable=SC2046
        "$c" --target=aarch64-w64-mingw32 ${sys[@]+"${sys[@]}"} "${WARN[@]}" "-I$DEP/include" -fsyntax-only "${NET_SRC[@]}" src/anet_tls.c src/anet_cli.c \
            test/embed_test.c test/test_net.c test/fuzz_entry.c
        "$c" --target=aarch64-w64-mingw32 ${sys[@]+"${sys[@]}"} "${WARN[@]}" -DANET_NO_TLS -fsyntax-only "${NET_SRC[@]}" src/anet_cli.c test/test_net.c
        echo "audit arm64: ${#NET_SRC[@]} library sources, the TLS bridge, the CLI and the tests (with and without TLS) compile for" \
            "aarch64-w64-mingw32 with -Werror"
        macos_check "$c"
        return 0
    done
    echo "audit arm64: skipped (no clang)"
}

audit() {
    local py cc
    py=$(find_python) || die "audit: needs Python 3.8+"
    cc=$(compiler)
    case ${1:-all} in
        binaries)
            [ -x "$CLI" ] || build
            [ -x "$PLAIN" ] || build_plain
            [ -f "$LIB" ] && [ -f "$LIB_TLS" ] || build_lib
            [ -f "$LIB_PLAIN" ] || build_plain_lib
            "$py" -I test/audit.py --binaries build --os "$OS" --cli-max "$(cli_max "$cc")" --plain-max "$(plain_max "$cc")" --glibc-max "$GLIBC_MAX" ;;
        source) "$py" -I test/audit.py --source . ;;
        workflows) "$py" -I test/audit.py --workflows .github/workflows ;;
        privacy)
            if [ "${AUDIT_IDENTITY:-1}" = 0 ]; then "$py" -I test/audit.py --privacy . --any-author
            else "$py" -I test/audit.py --privacy .; fi ;;
        deps) deps >/dev/null && "$py" -I test/audit.py --deps . ;;
        arm64) deps >/dev/null && arm64_check ;;
        all)
            audit binaries
            "$py" -I test/audit.py --source . --workflows .github/workflows
            audit deps
            audit privacy
            audit arm64
            echo "audit: all gates PASS" ;;
        *) die "audit: unknown part $1 (binaries, source, workflows, privacy, deps, arm64, all)" ;;
    esac
}

case ${1:-all} in
    deps) deps ;;
    update-deps) update_deps "${2:-}" ;;
    build) build ;;
    build-plain) build_plain ;;
    test) run_tests ;;
    bench) [ -x "$CLI" ] || build; "$CLI" --bench ;;
    audit) audit "${2:-all}" ;;
    all) build; build_plain; run_tests; "$CLI" --bench; audit all ;;
    *) die "unknown command $1 (deps, update-deps, build, build-plain, test, bench, audit)" ;;
esac
