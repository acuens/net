#!/usr/bin/env python3
"""cli_test.py - the contract of the acuens-net command line, Python standard library only.

    cli_test.py --cli build/acuens-net --work build/cli [--plain build/acuens-net-plain] [--pki DIR]
                [--cli2 build/acuens-net-alt] [--embed build/embed_test]...

Every command with and without --json: one RFC 8259 object on stdout and nothing on stderr with
--json, errors included; exit 0 success, 1 runtime errors, 2 bad arguments (unknown command or
option, an option twice, --json twice, a missing value, a value starting with "-", numbers that are
not whole decimals in range, options of another command, options that exclude each other, extra or
missing arguments, bad URLs, types, addresses, proxies and headers); "--" before positionals; whole
UTF-8 output (Chinese paths, long paths cut with "...", never U+FFFD). Real runs against local
peers: a DNS server (UDP and TCP), Python's http.server, the CLI's own serve (TLS with --pki),
WebSocket echo, loopback in every mode, --selftest, --bench; the plain build without TLS; the
embedding programs; with --cli2 (the other compiler's build) deterministic outputs byte for byte.
"""
import argparse
import http.server
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.request

N = 0
FAILS = []
CLI = CLI2 = None


def check(ok, msg):
    global N
    N += 1
    if not ok:
        FAILS.append(msg)
        print("FAIL " + msg)


def run(args, cli=None, timeout=120, env=None):
    p = subprocess.run([cli or CLI] + args, capture_output=True, timeout=timeout, env=env)
    return p.returncode, p.stdout, p.stderr


def utf8_ok(b, what):
    try:
        s = b.decode("utf-8")
    except UnicodeDecodeError:
        check(False, "%s: output is not UTF-8" % what)
        return ""
    check("\ufffd" not in s, "%s: U+FFFD in the output" % what)
    return s


def jrun(args, want_rc, what, command=None, cli=None, timeout=120):
    """--json in args: exactly one object on one line, nothing on stderr"""
    rc, out, err = run(args, cli, timeout)
    s = utf8_ok(out, what)
    check(rc == want_rc, "%s: exit %d, want %d (%s)" % (what, rc, want_rc, s[:300]))
    check(err == b"", "%s: stderr not empty: %r" % (what, err[:200]))
    try:
        j = json.loads(s)
    except ValueError:
        check(False, "%s: not one JSON object: %r" % (what, s[:200]))
        return {}
    check(isinstance(j, dict) and s.endswith("}\n") and s.count("\n") == 1, "%s: one object on one line" % what)
    check(j.get("schema") == "acuens-net/1" and j.get("version") == "1.1.0", "%s: schema and version" % what)
    if command is not None:
        check(j.get("command") == command, "%s: command %r, want %r" % (what, j.get("command"), command))
    check(j.get("ok") is (want_rc == 0), "%s: ok %r with exit %d" % (what, j.get("ok"), rc))
    if want_rc:
        check(isinstance(j.get("error"), str) and j["error"], "%s: error text" % what)
    return j


def bad(args, what, command):
    """exit 2: one JSON error with --json; usage and the error on stderr, nothing on stdout, without"""
    j = jrun(args + ["--json"], 2, what + " (--json)", command)
    rc, out, err = run(args)
    check(rc == 2 and out == b"" and b"usage:" in err and b"acuens-net: " in err, "%s: plain error exit %d %r" % (what, rc, err[-160:]))
    utf8_ok(err, what)
    return j


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def wait_port(port, t=10.0):
    end = time.time() + t
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), 0.5).close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


# ---------------------------------------------------------------- a DNS server (UDP and TCP)

def dns_name(b, off):
    labels = []
    while b[off]:
        n = b[off]
        labels.append(b[off + 1:off + 1 + n].decode())
        off += 1 + n
    return ".".join(labels), off + 1


def dns_reply(q, tcp):
    qid, = struct.unpack(">H", q[:2])
    name, off = dns_name(q, 12)
    qtype, = struct.unpack(">H", q[off:off + 2])
    question = q[12:off + 4]
    recs, rcode, tc = [], 0, 0

    def rr(rtype, rdata):
        recs.append(b"\xc0\x0c" + struct.pack(">HHIH", rtype, 1, 300, len(rdata)) + rdata)

    def enc(n):
        return b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"
    if name == "a.test" and qtype == 1:
        rr(1, bytes([192, 0, 2, 1]))
    elif name == "a.test" and qtype == 28:
        rr(28, bytes.fromhex("20010db8000000000000000000000001"))
    elif name == "txt.test" and qtype == 16:
        rr(16, b"\x0bv=spf1 -all\x06\xe4\xb8\xad\xe6\x96\x87")
    elif name == "_sip._tcp.srv.test" and qtype == 33:
        rr(33, struct.pack(">HHH", 10, 60, 5060) + enc("sip.test"))
    elif name == "www.test" and qtype == 5:
        rr(5, enc("a.test"))
    elif name == "1.2.0.192.in-addr.arpa" and qtype == 12:
        rr(12, enc("a.test"))
    elif name == "big.test" and qtype == 1:
        if tcp:
            for i in range(30):
                rr(1, bytes([198, 51, 100, i + 1]))
        else:
            tc = 1
    elif name.endswith(".test"):
        rcode = 3 if name != "empty.test" else 0
    else:
        rcode = 5
    flags = 0x8180 | rcode | (0x200 if tc else 0)
    return struct.pack(">HHHHHH", qid, flags, 1, len(recs), 0, 0) + question + b"".join(recs)


def udp_and_tcp(backlog):
    """a UDP socket and a TCP listener with one port number: the TCP one may still be in TIME_WAIT, then another"""
    for left in range(50, -1, -1):
        u, t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM), socket.socket()
        try:
            u.bind(("127.0.0.1", 0))
            t.bind(("127.0.0.1", u.getsockname()[1]))
            t.listen(backlog)
            return u, t
        except OSError:
            u.close()
            t.close()
            if not left:
                raise


class DNS:
    def __init__(self):
        self.udp, self.tcp = udp_and_tcp(8)
        self.port = self.udp.getsockname()[1]
        self.tcp_queries = 0
        threading.Thread(target=self.serve_udp, daemon=True).start()
        threading.Thread(target=self.serve_tcp, daemon=True).start()

    def serve_udp(self):
        while True:
            try:
                q, a = self.udp.recvfrom(2048)
                self.udp.sendto(dns_reply(q, False), a)
            except OSError:
                return

    def serve_tcp(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            with c:
                n, = struct.unpack(">H", c.recv(2))
                q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r = dns_reply(q, True)
                self.tcp_queries += 1
                c.sendall(struct.pack(">H", len(r)) + r)


# ---------------------------------------------------------------- an HTTP server (Python)

class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="text/plain", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/hello":
            self.reply(200, "hello \u4e2d\u6587\n".encode())
        elif self.path == "/redirect":
            self.reply(302, b"", extra=[("Location", "/hello")])
        elif self.path == "/loop":
            self.reply(302, b"", extra=[("Location", "/loop")])
        elif self.path == "/headers":
            self.reply(200, json.dumps({k.lower(): v for k, v in self.headers.items()}).encode(), "application/json")
        elif self.path == "/binary":
            self.reply(200, bytes(range(256)), "application/octet-stream")
        elif self.path == "/sse":
            body = b"event: one\ndata: first\n\nid: 7\ndata: second\ndata: line\n\n"
            self.reply(200, body, "text/event-stream")
        else:
            self.reply(404, b"no")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n)
        self.reply(200, json.dumps({"method": "POST", "length": len(data), "text": data.decode("utf-8", "replace")}).encode(), "application/json")

    do_PUT = do_POST


def main():
    global CLI, CLI2
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--plain")
    ap.add_argument("--cli2")
    ap.add_argument("--work", required=True)
    ap.add_argument("--pki")
    ap.add_argument("--embed", action="append", default=[])
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    CLI = os.path.abspath(a.cli)
    CLI2 = os.path.abspath(a.cli2) if a.cli2 else None
    PLAIN = os.path.abspath(a.plain) if a.plain else None
    w = os.path.abspath(a.work)
    if os.path.isdir(w):
        shutil.rmtree(w)
    os.makedirs(w)
    tls = b'"tls":true' in run(["--selftest", "--json"])[1]

    # --version, --help: plain text, also after --json
    for args in (["--version"], ["--json", "--version"], ["-V"], ["--version", "--json"]):
        rc, out, err = run(args)
        check(rc == 0 and out == b"acuens-net 1.1.0\n" and err == b"", "version %s" % args)
    for args in (["--help"], ["--json", "--help"], ["-h"], ["--help", "--json"]):
        rc, out, err = run(args)
        check(rc == 0 and out.startswith(b"acuens-net 1.1.0") and b"usage:" in out and err == b"", "help %s" % args)
    for args in (["--version", "extra"], ["--help", "extra"], ["--help", "--version"], ["--version", "--version"], ["-h", "-V"],
                 ["--help", "--unknown"], ["--version", "dns", "x"]):
        bad(args, "meta %s" % " ".join(args), "")
    for args in (["--json", "--json", "--help"], ["--version", "--json", "--json"]):
        jrun(args, 2, "meta %s" % " ".join(args), "")

    # bad arguments: exit 2
    u = "http://127.0.0.1:9/"
    bad([], "no command", "")
    bad(["frobnicate"], "unknown command", "")
    bad(["--frob", "get", u], "an option before the command", "get")
    bad(["dns"], "dns without a host", "dns")
    bad(["dns", "a", "b"], "dns with two hosts", "dns")
    bad(["dns", "a.test", "--type", "MX"], "an unknown type", "dns")
    bad(["dns", "a.test", "--server", "not-an-ip"], "a server that is not an address", "dns")
    bad(["dns", "a.test", "--server", "1.2.3.4:99999"], "a server port out of range", "dns")
    bad(["dns", "a.test", "--tcp", "--tcp"], "--tcp twice", "dns")
    bad(["dns", "a.test", "--http2"], "an option of another command", "dns")
    bad(["get"], "get without a URL", "get")
    bad(["get", "ftp://h/x"], "get ftp://", "get")
    bad(["get", "ws://h/x"], "get ws://", "get")
    bad(["get", "http://h/a b"], "a space in a URL", "get")
    bad(["get", "http://a@b@c/"], "two @ in a URL", "get")
    bad(["get", u, "--http1", "--http2"], "--http1 and --http2", "get")
    bad(["get", u, "--out", "x", "--sse"], "--out and --sse", "get")
    bad(["get", u, "--follow", "21"], "--follow over 20", "get")
    bad(["get", u, "--timeout", "0"], "--timeout 0", "get")
    for v in ("1e3", "-5", "+5", "0x10", "inf", "", "99999999999999999999", " 5", "5 "):
        bad(["get", u, "--timeout", v], "--timeout %r" % v, "get")
    bad(["get", u, "--timeout"], "--timeout without a value", "get")
    j = jrun(["get", u, "--timeout", "--json"], 2, "--timeout does not swallow --json", "get")
    check(j.get("error", "").startswith("missing value"), "missing value: %r" % j.get("error"))
    bad(["get", u, "--ca", "-x.pem"], "a value starting with -", "get")
    bad(["get", u, "-H", "NoColon"], "-H without a colon", "get")
    bad(["get", u, "-H", "Bad Name: v"], "-H with a space in the name", "get")
    bad(["get", u, "-H", "X: a\rb"], "-H with CR", "get")
    for h in ("Content-Length: 5", "transfer-encoding: chunked", "Connection: close", "Upgrade: h2c", "Keep-Alive: 5"):
        bad(["get", u, "-H", h], "-H %s (framing is the library's)" % h.split(":")[0], "get")
    bad(["get", u, "--proxy", "ftp://p:1"], "a proxy scheme", "get")
    bad(["get", u, "--data", "x"], "--data on get", "get")
    bad(["req", "GET"], "req without a URL", "req")
    bad(["req", "G(T", u], "a bad method", "req")
    bad(["req", "POST", u, "--data", "a", "--data-file", "b"], "--data and --data-file", "req")
    bad(["ws", "http://h/"], "ws http://", "ws")
    bad(["ws", "ws://h/", "--follow", "1"], "ws --follow", "ws")
    bad(["serve", "--bind", "nowhere"], "a bad --bind", "serve")
    bad(["serve", "--tls-cert", "c.pem"], "--tls-cert without --tls-key", "serve")
    bad(["serve", "extra"], "serve with an argument", "serve")
    bad(["serve", "--max-requests", "0"], "--max-requests 0", "serve")
    bad(["loopback", "--streams", "65"], "--streams over 64", "loopback")
    bad(["loopback", "--bytes", "1073741825"], "--bytes over 1 GiB", "loopback")
    bad(["loopback", "--tls", "--tls"], "--tls twice", "loopback")
    bad(["--selftest", "x"], "--selftest with an argument", "selftest")
    bad(["--bench", "--tls"], "--bench with an option", "bench")
    j = jrun(["--json", "dns", "--json", "a.test"], 2, "--json twice", "dns")
    check("twice" in j.get("error", ""), "--json twice says so")
    j = jrun(["get", u, "--bogus", "--json"], 2, "unknown option", "get")
    check(j.get("error", "").startswith("unknown option"), "unknown option: the reason first")
    j = jrun(["get", "http://h/" + "\u4e2d" * 300, "--http1", "--http2", "--json"], 2, "a long Chinese URL in an error", "get")
    j = jrun(["get", "--json", "--", "-odd"], 2, "-- before a positional", "get")
    check("-odd" in j.get("error", ""), "after --, -odd is the URL: %r" % j.get("error"))

    # dns
    d = DNS()
    srv = "127.0.0.1:%d" % d.port
    j = jrun(["dns", "a.test", "--server", srv, "--json"], 0, "dns A", "dns")
    check(j.get("answers") == [{"name": "a.test", "type": "A", "ttl": 300, "data": "192.0.2.1"}] and j.get("transport") == "udp" and
          j.get("rcode") == "NOERROR", "dns A answers %r" % j.get("answers"))
    j = jrun(["dns", "--json", "a.test", "--type", "aaaa", "--server", srv], 0, "dns AAAA", "dns")
    check(j.get("answers", [{}])[0].get("data") == "2001:db8::1", "dns AAAA")
    j = jrun(["dns", "txt.test", "--type", "TXT", "--server", srv, "--json"], 0, "dns TXT", "dns")
    check(j.get("answers", [{}])[0].get("data") == "v=spf1 -all\u4e2d\u6587", "dns TXT %r" % j.get("answers"))
    j = jrun(["dns", "_sip._tcp.srv.test", "--type", "SRV", "--server", srv, "--json"], 0, "dns SRV", "dns")
    s0 = j.get("answers", [{}])[0]
    check(s0.get("port") == 5060 and s0.get("target") == "sip.test" and s0.get("priority") == 10, "dns SRV %r" % s0)
    j = jrun(["dns", "www.test", "--type", "CNAME", "--server", srv, "--json"], 0, "dns CNAME", "dns")
    check(j.get("answers", [{}])[0].get("data") == "a.test", "dns CNAME")
    j = jrun(["dns", "1.2.0.192.in-addr.arpa", "--type", "PTR", "--server", srv, "--json"], 0, "dns PTR", "dns")
    j = jrun(["dns", "big.test", "--server", srv, "--json"], 0, "dns truncated", "dns")
    check(len(j.get("answers", [])) == 30 and j.get("transport") == "tcp" and d.tcp_queries >= 1, "TC=1 to TCP: %r" % j.get("transport"))
    j = jrun(["dns", "a.test", "--tcp", "--server", srv, "--json"], 0, "dns --tcp", "dns")
    check(j.get("transport") == "tcp", "--tcp over TCP")
    j = jrun(["dns", "nx.test", "--server", srv, "--json"], 1, "dns NXDOMAIN", "dns")
    check("NXDOMAIN" in j.get("error", ""), "NXDOMAIN said: %r" % j.get("error"))
    j = jrun(["dns", "empty.test", "--server", srv, "--json"], 0, "dns no records", "dns")
    check(j.get("answers") == [], "no records: an empty list")
    j = jrun(["dns", "a.test", "--server", "127.0.0.1:%d" % free_port(), "--timeout", "700", "--json"], 1, "dns with no server there", "dns")
    rc, out, err = run(["dns", "a.test", "--server", srv])
    check(rc == 0 and b"192.0.2.1" in out and b"answers: 1" in out and err == b"", "dns plain: %r" % out[:200])

    # get, req against Python's http.server
    httpd = socketserver.ThreadingTCPServer(("127.0.0.1", 0), H)
    httpd.daemon_threads = True
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % httpd.server_address[1]
    j = jrun(["get", base + "/hello", "--json"], 0, "get", "get")
    check(j.get("status") == 200 and j.get("body") == "hello \u4e2d\u6587\n" and j.get("http_version") == "1.1" and j.get("tls_group") is None and
          ["content-length", "13"] in j.get("headers", []), "get fields %r" % {k: j.get(k) for k in ("status", "body", "http_version")})
    rc, out, err = run(["get", base + "/hello"])
    check(rc == 0 and out == "hello \u4e2d\u6587\n".encode() and err == b"", "get plain: the body on stdout")
    rc, out, err = run(["get", base + "/binary"])
    check(rc == 0 and out == bytes(range(256)), "get plain: binary body untouched")
    j = jrun(["get", base + "/binary", "--json"], 0, "get binary --json", "get")
    check("body_base64" in j and "body" not in j, "binary body as base64")
    j = jrun(["get", base + "/redirect", "--follow", "2", "--json"], 0, "get --follow", "get")
    check(j.get("redirects") == 1 and j.get("final_url", "").endswith("/hello") and j.get("status") == 200, "redirect followed")
    j = jrun(["get", base + "/redirect", "--json"], 0, "get no follow", "get")
    check(j.get("status") == 302, "redirect not followed by default")
    j = jrun(["get", base + "/loop", "--follow", "3", "--json"], 1, "a redirect loop", "get")
    check("redirect" in j.get("error", ""), "redirect loop: %r" % j.get("error"))
    j = jrun(["get", base + "/headers", "-H", "X-Custom: \u4e2d\u6587 value", "-H", "X-Two: 2", "--json"], 0, "get -H", "get")
    sent = json.loads(j.get("body", "{}"))
    check(sent.get("x-custom", "").encode("latin-1", "replace") == "\u4e2d\u6587 value".encode() and sent.get("x-two") == "2" and
          sent.get("user-agent") == "acuens-net/1.1.0" and "gzip" in sent.get("accept-encoding", ""), "headers sent %r" % sent)
    j = jrun(["req", "POST", base + "/echo", "--data", "\u4e2d\u6587 data", "--json"], 0, "req POST --data", "req")
    check(json.loads(j.get("body", "{}")).get("length") == len("\u4e2d\u6587 data".encode()), "POST length")
    datafile = os.path.join(w, "\u6570\u636e \u6587\u4ef6.bin")
    with open(datafile, "wb") as f:
        f.write(os.urandom(70000))
    j = jrun(["req", "PUT", base + "/echo", "--data-file", datafile, "--json"], 0, "req PUT --data-file", "req")
    check(json.loads(j.get("body", "{}")).get("length") == 70000, "PUT 70000 bytes from a Chinese path")
    out_path = os.path.join(w, "\u4e0b\u8f7d.bin")
    j = jrun(["get", base + "/binary", "--out", out_path, "--json"], 0, "get --out", "get")
    check(j.get("out") == out_path and j.get("bytes") == 256 and open(out_path, "rb").read() == bytes(range(256)), "--out file")
    j = jrun(["get", base + "/sse", "--sse", "--json"], 0, "get --sse", "get")
    check(j.get("events") == [{"type": "one", "data": "first", "id": ""}, {"type": "message", "data": "second\nline", "id": "7"}], "SSE %r" % j.get("events"))
    rc, out, err = run(["get", base + "/sse", "--sse"])
    check(rc == 0 and out.startswith(b"event: one\ndata: first\nid: \n\nevent: message\ndata: second\nline\nid: 7\n\n"), "--sse plain %r" % out[:120])
    j = jrun(["req", "POST", base + "/echo", "--data-file", "missing-\u4e2d\u6587.bin", "--json"], 1, "a missing data file", "req")
    check(j.get("error", "").startswith("cannot open (not found): missing-\u4e2d\u6587.bin"), "missing file: %r" % j.get("error"))
    longp = "\u4e2d" * 400 + ".bin"
    j = jrun(["req", "POST", base + "/echo", "--data-file", longp, "--json"], 1, "a long missing path", "req")
    e = j.get("error", "")
    check(e.endswith("...") and len(e.encode()) < 450, "long path cut at a character with ...")
    if os.name == "nt":
        j = jrun(["req", "POST", base + "/echo", "--data-file", "lone-\ud800-x.bin", "--json"], 1, "a lone surrogate", "req")
        check(j.get("error", "").endswith("lone-?-x.bin"), "a lone surrogate shown as ?: %r" % j.get("error"))
    j = jrun(["get", "http://127.0.0.1:%d/" % free_port(), "--timeout", "3000", "--json"], 1, "get with nobody listening", "get")
    j = jrun(["get", base + "/hello", "--http2", "--timeout", "3000", "--json"], 1, "h2c to a server without HTTP/2", "get")

    # serve: HTTP/1.1, h2c, TLS, files, WebSocket echo, SSE demo, --max-requests
    root = os.path.join(w, "www")
    os.makedirs(os.path.join(root, "sub"))
    with open(os.path.join(root, "index.html"), "w") as f:
        f.write("<h1>index</h1>")
    with open(os.path.join(root, "sub", "\u6587.txt"), "wb") as f:
        f.write(b"0123456789")
    port = free_port()
    sp = subprocess.Popen([CLI, "serve", "--bind", "127.0.0.1:%d" % port, "--dir", root, "--http2", "--echo-ws", "--sse-demo"], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE)
    check(wait_port(port), "serve listens")
    sbase = "http://127.0.0.1:%d" % port
    j = jrun(["get", sbase + "/", "--json"], 0, "serve index", "get")
    check(j.get("body") == "<h1>index</h1>" and ["content-type", "text/html; charset=utf-8"] in j.get("headers", []), "index.html served")
    j = jrun(["get", sbase + "/sub/%E6%96%87.txt", "-H", "Range: bytes=2-5", "--json"], 0, "serve a range", "get")
    check(j.get("status") == 206 and j.get("body") == "2345", "range 206: %r" % j.get("body"))
    j = jrun(["get", sbase + "/../secret", "--json"], 0, "serve ..", "get")
    check(j.get("status") in (403, 404), "no escape from the root: %r" % j.get("status"))
    j = jrun(["get", sbase + "/sse", "--sse", "--http2", "--json"], 0, "serve SSE over h2c", "get")
    check(len(j.get("events", [])) == 5 and j.get("http_version") == "2" and j["events"][4]["data"] == "tick 5 of 5", "SSE demo %r" % j.get("events", [])[:1])
    j = jrun(["req", "POST", sbase + "/echo", "--data", "abc", "-H", "X-T: 1", "--json"], 0, "serve /echo", "req")
    echo = json.loads(j.get("body", "{}"))
    check(echo.get("method") == "POST" and echo.get("body_length") == 3 and ["x-t", "1"] in echo.get("headers", []), "echo %r" % echo)
    bpath = os.path.join(w, "bytes.bin")
    for nb, want in ((1000, 1000), (16 << 20, 16 << 20), ((16 << 20) + 1, 0), (1 << 30, 0)):  # serve: /bytes up to 16 MiB, past it nothing
        j = jrun(["get", sbase + "/bytes?n=%d" % nb, "--out", bpath, "--json"], 0, "serve /bytes?n=%d" % nb, "get")
        check(j.get("status") == 200 and j.get("bytes") == want and os.path.getsize(bpath) == want, "serve /bytes?n=%d: %r bytes" % (nb, j.get("bytes")))
    j = jrun(["ws", "ws://127.0.0.1:%d/ws" % port, "--send", "\u4f60\u597d", "--json"], 0, "ws echo", "ws")
    check(j.get("received") == "\u4f60\u597d" and j.get("received_type") == "text" and j.get("close_code") == 1000, "ws %r" % j)
    rc, out, err = run(["ws", "ws://127.0.0.1:%d/ws" % port, "--send", "plain"])
    check(rc == 0 and out.startswith(b"url: ws://") and b"received: plain\n" in out, "ws plain %r" % out[:200])
    j = jrun(["ws", "ws://127.0.0.1:%d/nope" % port, "--json"], 1, "ws to a path without an upgrade", "ws")
    for v in (["--http1"], ["--http2"], []):
        j = jrun(["get", sbase + "/sub/%E6%96%87.txt"] + v + ["--json"], 0, "serve %s" % v, "get")
        check(j.get("body") == "0123456789" and j.get("http_version") == ("2" if v == ["--http2"] else "1.1"), "serve version %s" % v)
    sp.terminate()
    sp.wait(10)
    port = free_port()
    sp = subprocess.Popen([CLI, "serve", "--bind", "127.0.0.1:%d" % port, "--max-requests", "2", "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    check(wait_port(port), "serve --max-requests listens")
    for _ in range(2):
        urllib.request.urlopen("http://127.0.0.1:%d/" % port, timeout=10).read()
    out, err = sp.communicate(timeout=30)
    s = utf8_ok(out, "serve --json")
    try:
        js = json.loads(s)
    except ValueError:
        js = {}
    backends = {"win32": ("iocp",), "darwin": ("kqueue",)}.get(sys.platform, ("io_uring", "epoll"))
    check(js.get("loop_backend") in backends, "serve --json: loop_backend %r" % js.get("loop_backend"))
    check(sp.returncode == 0 and err == b"" and js.get("served") == 2 and js.get("ok") is True and s.count("\n") == 1, "serve --max-requests 2: %r" % s)
    j = jrun(["serve", "--bind", "127.0.0.1:%d" % httpd.server_address[1], "--json"], 1, "serve on a port in use", "serve")
    if a.pki and tls:
        p = lambda n: os.path.join(os.path.abspath(a.pki), n)
        port = free_port()
        sp = subprocess.Popen([CLI, "serve", "--bind", "127.0.0.1:%d" % port, "--tls-cert", p("leaf.pem"), "--tls-key", p("leaf.key"), "--http2",
                               "--echo-ws"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        check(wait_port(port), "serve TLS listens")
        for v, alpn in (([], "h2"), (["--http1"], "http/1.1")):
            j = jrun(["get", "https://localhost:%d/" % port, "--ca", p("root.pem")] + v + ["--json"], 0, "https %s" % v, "get")
            check(j.get("tls_group") == "x25519mlkem768" and j.get("alpn") == alpn and j.get("body") == "acuens-net 1.1.0\n", "https %s %r" % (v, j.get("alpn")))
        j = jrun(["get", "https://localhost:%d/" % port, "--ca", p("other.pem"), "--json"], 1, "https with another root", "get")
        check("TLS" in j.get("error", ""), "untrusted: %r" % j.get("error"))
        j = jrun(["get", "https://localhost:%d/" % port, "--insecure", "--json"], 0, "https --insecure", "get")
        j = jrun(["ws", "wss://localhost:%d/ws" % port, "--ca", p("root.pem"), "--send", "secure", "--json"], 0, "wss echo", "ws")
        check(j.get("received") == "secure", "wss echo")
        j = jrun(["get", "https://localhost:%d/" % port, "--ca", os.path.join(w, "nope.pem"), "--json"], 1, "a missing CA file", "get")
        sp.terminate()
        sp.wait(10)
        j = jrun(["serve", "--tls-cert", p("root.pem"), "--tls-key", p("root.pem"), "--bind", "127.0.0.1:%d" % free_port(), "--json"], 1,
                 "serve with a bad key", "serve")

    # loopback, self-test, bench
    modes = [[], ["--http2"], ["--ws", "--sse", "--gzip"], ["--ipc"], ["--http2", "--streams", "16", "--bytes", "100000", "--gzip"]]
    if tls:
        modes += [["--tls"], ["--tls", "--http2", "--ws", "--sse", "--gzip", "--streams", "8", "--bytes", "200000"], ["--tls", "--ipc"]]
    for m in modes:
        j = jrun(["loopback"] + m + ["--json"], 0, "loopback %s" % m, "loopback", timeout=300)
        check(j.get("verified") is True and j.get("streams") == (16 if "16" in m else 8 if "--http2" in m and "8" not in m else 8 if "8" in m else 1),
              "loopback %s streams %r" % (m, j.get("streams")))
        check(j.get("http_version") == ("2" if "--http2" in m else "1.1"), "loopback %s version" % m)
        check((j.get("tls_group") == "x25519mlkem768") == ("--tls" in m), "loopback %s TLS" % m)
        check(("--sse" not in m or j.get("sse_events") == 5) and ("--ws" not in m or j.get("ws_echo") is True), "loopback %s SSE/WS" % m)
        check("--gzip" not in m or j.get("wire_bytes", 1 << 40) < j.get("bytes_each", 0) * j.get("streams", 0) / 4, "loopback %s gzip on the wire" % m)
        check(j.get("transport") == ("ipc" if "--ipc" in m else "tcp"), "loopback %s transport" % m)
    rc, out, err = run(["loopback"])
    check(rc == 0 and b"verified: true" in out and err == b"", "loopback plain")
    j = jrun(["--selftest", "--json"], 0, "selftest", "selftest")
    check("all PASS" in j.get("report", "") and j.get("tls") is tls, "selftest report")
    check(re.search(r"event loop \((?:%s)\): \d+ checks PASS" % "|".join(backends), j.get("report", "")), "selftest: the event loop %r" % j.get("report"))
    rc, out, err = run(["--selftest"])
    check(rc == 0 and b"all PASS" in out and err == b"", "selftest plain")
    j = jrun(["--json", "--bench"], 0, "bench", "bench", timeout=600)
    check(all(isinstance(j.get(k), (int, float)) and j[k] > 0 for k in ("inflate_mb_s", "http1_requests_s", "h2_requests_s", "loop_timers_s",
                                                                                    "loop_connects_s", "loop_mb_s")) and j.get("loop_backend") in backends and
          (not tls or j.get("tls_handshakes_s", 0) > 0), "bench numbers %r" % j)

    # the build without TLS
    if PLAIN:
        rc, out, err = run(["--version"], cli=PLAIN)
        check(rc == 0 and out == b"acuens-net 1.1.0\n", "plain --version")
        j = jrun(["--selftest", "--json"], 0, "plain selftest", "selftest", cli=PLAIN)
        check(j.get("tls") is False and "all PASS" in j.get("report", ""), "plain selftest")
        j = jrun(["get", base + "/hello", "--json"], 0, "plain get", "get", cli=PLAIN)
        check(j.get("body") == "hello \u4e2d\u6587\n", "plain get body")
        j = jrun(["get", "https://localhost:1/", "--json"], 1, "plain https", "get", cli=PLAIN)
        check("without TLS" in j.get("error", ""), "plain https says why: %r" % j.get("error"))
        j = jrun(["ws", "wss://localhost:1/", "--json"], 1, "plain wss", "ws", cli=PLAIN)
        j = jrun(["loopback", "--tls", "--json"], 1, "plain loopback --tls", "loopback", cli=PLAIN)
        j = jrun(["loopback", "--http2", "--ws", "--sse", "--gzip", "--json"], 0, "plain loopback", "loopback", cli=PLAIN, timeout=300)
        j = jrun(["dns", "a.test", "--server", srv, "--json"], 0, "plain dns", "dns", cli=PLAIN)

    # the embedding programs
    for e in a.embed:
        rc, out, err = run([], cli=os.path.abspath(e))
        check(rc == 0 and b"all PASS" in out, "embed %s: %r" % (os.path.basename(e), out[-200:]))

    # determinism: the other compiler's program, byte for byte
    same = 0
    if CLI2:
        port = free_port()
        sp = subprocess.Popen([CLI, "serve", "--bind", "127.0.0.1:%d" % port, "--dir", root, "--http2", "--echo-ws"], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE)
        wait_port(port)
        sbase = "http://127.0.0.1:%d" % port
        for args in (["--selftest", "--json"], ["dns", "a.test", "--server", srv, "--json"], ["dns", "txt.test", "--type", "TXT", "--server", srv, "--json"],
                     ["dns", "nx.test", "--server", srv, "--json"], ["get", sbase + "/sub/%E6%96%87.txt", "--json"],
                     ["get", sbase + "/", "--http2", "--json"], ["req", "POST", sbase + "/echo", "--data", "x", "--json"],
                     ["ws", "ws://127.0.0.1:%d/ws" % port, "--send", "same", "--json"], ["get", u, "--http1", "--http2", "--json"], ["get", "--json"],
                     ["loopback", "--streams", "99", "--json"]):
            r1, r2 = run(args), run(args, cli=CLI2)
            check(r1 == r2, "GCC and Clang outputs differ for %s:\n%r\n%r" % (args, r1, r2))
            same += r1 == r2
        sp.terminate()
        sp.wait(10)
    httpd.shutdown()
    if FAILS:
        print("cli_test: %d checks, %d failed" % (N, len(FAILS)))
        return 1
    print("cli_test: %d checks passed: every command and option, strict JSON (one object, nothing on stderr), exit codes 0/1/2, --, whole "
          "UTF-8 (Chinese and long paths, no U+FFFD), dns against a local server (UDP, TC=1 to TCP), get/req against http.server, serve "
          "(files, ranges, h2c, SSE, WebSocket%s, --max-requests), loopback in %d modes, --selftest, --bench%s%s%s" % (
              N, ", TLS" if a.pki and tls else "", len(modes), ", the plain build" if PLAIN else "",
              ", %d embedding programs" % len(a.embed) if a.embed else "", ", %d outputs identical from the other compiler" % same if CLI2 else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
