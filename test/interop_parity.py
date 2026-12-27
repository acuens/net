#!/usr/bin/env python3
"""interop_parity.py - acuens-net against other implementations, all on 127.0.0.1, Python standard library
(and curl when it is there).

    interop_parity.py --cli build/acuens-net --pki build/pki --work build/interop [--plain build/acuens-net-plain]
                      [--curl curl] [--json rows.json]

  1. the acuens-net client against Python's http.server, plain and over ssl (TLS 1.3 only): chunked,
     gzip, deflate, redirects, custom headers, POST bodies, SSE
  2. the acuens-net server (HTTP/1.1, HTTPS, --http2) against Python's http.client and ssl, and against
     curl --http2 / --http2-prior-knowledge with several streams on one connection when curl has HTTP/2
  3. acuens-net dns against a Python DNS server: A, AAAA, CNAME, TXT, SRV, and TC=1 to TCP
  4. WebSocket both ways against a Python RFC 6455 peer: text, binary, fragments, ping / pong, close
  5. HTTP CONNECT and SOCKS5 proxies written in Python, with credentials
Each row: the peer, the case, ok, details. Exit 1 when a row failed.
"""
import argparse
import base64
import gzip
import hashlib
import http.client
import http.server
import json
import os
import shutil
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import threading
import time
import zlib

ROWS = []
CLI = None


def row(peer, case, ok, detail=""):
    ROWS.append({"peer": peer, "case": case, "ok": bool(ok), "detail": str(detail)[:300]})
    if not ok:
        print("FAIL %s / %s: %s" % (peer, case, str(detail)[:300]))


def cli(args, timeout=120, exe=None):
    p = subprocess.run([exe or CLI] + args + ["--json"], capture_output=True, timeout=timeout)
    try:
        return p.returncode, json.loads(p.stdout.decode("utf-8"))
    except ValueError:
        return p.returncode, {"raw": p.stdout[:300], "stderr": p.stderr[:300]}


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


TEXT = ("acuens-net interop " * 300).encode()


# ---------------------------------------------------------------- 1. Python as the server

class Py(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def send(self, code, body, extra=(), ctype="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        if not any(k.lower() == "transfer-encoding" for k, v in extra):
            self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if p == "/text":
            self.send(200, TEXT)
        elif p == "/chunked":
            self.send_response(200)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for i in range(0, len(TEXT), 1000):
                c = TEXT[i:i + 1000]
                self.wfile.write(b"%x;ext=1\r\n%s\r\n" % (len(c), c))
            self.wfile.write(b"0\r\nX-Trailer: done\r\n\r\n")
        elif p == "/gzip":
            self.send(200, gzip.compress(TEXT), [("Content-Encoding", "gzip")])
        elif p == "/deflate":
            self.send(200, zlib.compress(TEXT), [("Content-Encoding", "deflate")])
        elif p == "/redirect":
            self.send(301, b"", [("Location", "/text")])
        elif p == "/headers":
            self.send(200, json.dumps({k.lower(): v for k, v in self.headers.items()}).encode(), ctype="application/json")
        elif p == "/sse":
            self.send(200, b"retry: 1000\r\nevent: a\r\ndata: 1\r\n\r\ndata: 2\rdata: 3\r\r", ctype="text/event-stream")
        else:
            self.send(404, b"no")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n)
        self.send(200, hashlib.sha256(body).hexdigest().encode())


def py_server(context=None):
    s = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Py)
    s.daemon_threads = True
    if context:
        s.socket = context.wrap_socket(s.socket, server_side=True)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s


def client_vs_python(pki, tls_built):
    servers = [("python http.server", py_server(), "http", [])]
    if tls_built:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.load_cert_chain(os.path.join(pki, "leaf.pem"), os.path.join(pki, "leaf.key"))
        servers.append(("python http.server + ssl (TLS 1.3)", py_server(ctx), "https", ["--ca", os.path.join(pki, "root.pem")]))
    for peer, s, scheme, extra in servers:
        base = "%s://localhost:%d" % (scheme, s.server_address[1])
        rc, j = cli(["get", base + "/text"] + extra)
        row(peer, "GET", rc == 0 and j.get("body", "").encode() == TEXT, j.get("error", ""))
        if scheme == "https":
            row(peer, "TLS 1.3 group and cipher", j.get("tls_group") in ("x25519mlkem768", "x25519") and j.get("tls_cipher", "").startswith("TLS_"),
                "%s %s" % (j.get("tls_group"), j.get("tls_cipher")))
        rc, j = cli(["get", base + "/chunked"] + extra)
        row(peer, "chunked with extensions and trailers", rc == 0 and j.get("body", "").encode() == TEXT, j.get("error", ""))
        for enc in ("gzip", "deflate"):
            rc, j = cli(["get", base + "/" + enc] + extra)
            row(peer, "Content-Encoding: " + enc, rc == 0 and j.get("body", "").encode() == TEXT and j.get("wire_bytes", 1 << 30) < len(TEXT),
                "%s %s" % (j.get("error", ""), j.get("wire_bytes")))
        rc, j = cli(["get", base + "/redirect", "--follow", "3"] + extra)
        row(peer, "301 followed", rc == 0 and j.get("redirects") == 1 and j.get("body", "").encode() == TEXT, j.get("error", ""))
        rc, j = cli(["get", base + "/headers", "-H", "X-Interop: yes", "-H", "Authorization: Bearer t"] + extra)
        h = json.loads(j.get("body", "{}")) if rc == 0 else {}
        row(peer, "custom headers", h.get("x-interop") == "yes" and h.get("authorization") == "Bearer t" and h.get("host", "").startswith("localhost"), h)
        data = os.urandom(200000)
        f = os.path.join(WORK, "post.bin")
        with open(f, "wb") as fh:
            fh.write(data)
        rc, j = cli(["req", "POST", base + "/post", "--data-file", f] + extra)
        row(peer, "POST 200000 bytes", rc == 0 and j.get("body") == hashlib.sha256(data).hexdigest(), j.get("error", ""))
        rc, j = cli(["get", base + "/sse", "--sse"] + extra)
        ev = j.get("events", [])
        row(peer, "SSE (CRLF and CR line ends)", rc == 0 and [e["data"] for e in ev] == ["1", "2\n3"] and ev[0]["type"] == "a", ev)
        s.shutdown()


# ---------------------------------------------------------------- 2. Python and curl as clients

def server_vs_clients(pki, tls_built, curl):
    root = os.path.join(WORK, "www")
    os.makedirs(root, exist_ok=True)
    blob = os.urandom(300000)
    with open(os.path.join(root, "blob.bin"), "wb") as f:
        f.write(blob)
    with open(os.path.join(root, "index.html"), "w") as f:
        f.write("<p>acuens-net</p>")
    plain = free_port()
    sp = [subprocess.Popen([CLI, "serve", "--bind", "127.0.0.1:%d" % plain, "--dir", root, "--http2"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)]
    secure = None
    if tls_built:
        secure = free_port()
        sp.append(subprocess.Popen([CLI, "serve", "--bind", "127.0.0.1:%d" % secure, "--dir", root, "--http2", "--tls-cert", os.path.join(pki, "leaf.pem"),
                                    "--tls-key", os.path.join(pki, "leaf.key")], stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    wait_port(plain)
    if secure:
        wait_port(secure)
    peer = "python http.client"
    c = http.client.HTTPConnection("127.0.0.1", plain, timeout=10)
    c.request("GET", "/blob.bin")
    r = c.getresponse()
    body = r.read()
    row(peer, "GET a file (keep-alive 1)", r.status == 200 and body == blob, r.status)
    c.request("GET", "/blob.bin", headers={"Range": "bytes=1000-1999"})
    r = c.getresponse()
    body = r.read()
    row(peer, "Range on the same connection", r.status == 206 and body == blob[1000:2000] and r.getheader("Content-Range") == "bytes 1000-1999/300000", r.status)
    c.request("HEAD", "/blob.bin")
    r = c.getresponse()
    row(peer, "HEAD", r.status == 200 and r.read() == b"" and r.getheader("Content-Length") == "300000", r.status)
    c.request("POST", "/echo", body=b"x" * 5000, headers={"X-Mine": "1"})
    r = c.getresponse()
    e = json.loads(r.read())
    row(peer, "POST /echo", e.get("body_length") == 5000 and ["x-mine", "1"] in e.get("headers", []), e)
    c.close()
    if secure:
        peer = "python ssl (TLS 1.3, X509 strict)"
        ctx = ssl.create_default_context(cafile=os.path.join(pki, "root.pem"))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.set_alpn_protocols(["http/1.1"])
        c = http.client.HTTPSConnection("localhost", secure, context=ctx, timeout=10)
        c.request("GET", "/blob.bin")
        r = c.getresponse()
        body = r.read()
        row(peer, "HTTPS GET a file", r.status == 200 and body == blob, r.status)
        row(peer, "TLS version and ALPN", c.sock.version() == "TLSv1.3" and c.sock.selected_alpn_protocol() == "http/1.1",
            "%s %s %s" % (c.sock.version(), c.sock.cipher(), c.sock.selected_alpn_protocol()))
        c.close()
        bad = ssl.create_default_context(cafile=os.path.join(pki, "other.pem"))
        try:
            socket.create_connection(("127.0.0.1", secure), 5).close()
            with socket.create_connection(("127.0.0.1", secure), 5) as s:
                bad.wrap_socket(s, server_hostname="localhost").close()
            row(peer, "an untrusted root refused by Python", False, "handshake succeeded")
        except ssl.SSLError as e:
            row(peer, "an untrusted root refused by Python", True, e)
    if curl:
        feat = subprocess.run([curl, "-V"], capture_output=True).stdout.decode("utf-8", "replace")
        if "HTTP2" in feat:
            peer = "curl " + feat.split()[1]
            # --parallel without --parallel-immediate: curl waits for the first connection and multiplexes;
            # -w reports each transfer's new connections, which must add up to one
            wfmt = ["-w", "%{num_connects} %{http_version}\\n"]

            def one_connection(out, n):
                st = out.stdout.decode("ascii", "replace").split()
                return out.returncode == 0 and len(st) == 2 * n and sum(int(x) for x in st[0::2]) == 1 and set(st[1::2]) == {"2"}, st

            urls = ["http://127.0.0.1:%d/blob.bin" % plain] * 6
            out = subprocess.run([curl, "-s", "--http2-prior-knowledge", "--parallel"] + wfmt + sum([[u, "-o", os.path.join(WORK, "c%d.bin" % i)] for i, u in enumerate(urls)], []),
                                 capture_output=True, timeout=60)
            ok, st = one_connection(out, 6)
            whole = all(open(os.path.join(WORK, "c%d.bin" % i), "rb").read() == blob for i in range(6))
            row(peer, "--http2-prior-knowledge, 6 streams on one connection", ok and whole, "rc %d, connects and versions %s" % (out.returncode, st))
            out = subprocess.run([curl, "-s", "--http2-prior-knowledge", "-H", "Range: bytes=5-9", "http://127.0.0.1:%d/blob.bin" % plain], capture_output=True, timeout=30)
            row(peer, "h2c Range", out.stdout == blob[5:10], len(out.stdout))
            if secure:
                ca = os.path.join(pki, "root.pem")
                out = subprocess.run([curl, "-s", "-v", "--http2", "--cacert", ca, "--parallel"] + wfmt +
                                     sum([["https://localhost:%d/blob.bin" % secure, "-o", os.path.join(WORK, "t%d.bin" % i)] for i in range(4)], []),
                                     capture_output=True, timeout=60)
                err = out.stderr.decode("utf-8", "replace")
                ok, st = one_connection(out, 4)
                whole = all(open(os.path.join(WORK, "t%d.bin" % i), "rb").read() == blob for i in range(4))
                row(peer, "--http2 over TLS 1.3 (ALPN h2), 4 streams on one connection", ok and whole and "ALPN: server accepted h2" in err and "TLSv1.3" in err,
                    "rc %d, connects and versions %s" % (out.returncode, st))
                out = subprocess.run([curl, "-s", "--http1.1", "--cacert", ca, "https://localhost:%d/" % secure], capture_output=True, timeout=30)
                row(peer, "--http1.1 over TLS 1.3", out.stdout == b"<p>acuens-net</p>", out.stdout[:60])
                out = subprocess.run([curl, "-s", "--http2", "--cacert", os.path.join(pki, "other.pem"), "https://localhost:%d/" % secure], capture_output=True, timeout=30)
                row(peer, "an untrusted root refused by curl", out.returncode != 0, out.returncode)
            # -T, not --data-binary @file: a Cygwin curl started from Windows reads "@..." arguments as response files
            out = subprocess.run([curl, "-s", "-X", "POST", "-T", os.path.join(root, "blob.bin").replace("\\", "/"), "--http2-prior-knowledge",
                                  "http://127.0.0.1:%d/echo" % plain], capture_output=True, timeout=30)
            try:
                e = json.loads(out.stdout)
            except ValueError:
                e = {}
            row(peer, "h2c POST 300000 bytes", e.get("body_length") == 300000 and e.get("body_crc32") == "%08x" % (zlib.crc32(blob) & 0xffffffff),
                e or out.stderr[-200:])
        else:
            row("curl", "HTTP/2", True, "skipped: this curl has no HTTP/2")
    for p in sp:
        p.terminate()
        p.wait(10)


# ---------------------------------------------------------------- 3. DNS

def dns_answer(q, tcp):
    qid, = struct.unpack(">H", q[:2])
    off, labels = 12, []
    while q[off]:
        labels.append(q[off + 1:off + 1 + q[off]].decode())
        off += 1 + q[off]
    name, qtype = ".".join(labels), struct.unpack(">H", q[off + 1:off + 3])[0]
    question, recs, tc = q[12:off + 5], [], 0
    enc = lambda n: b"".join(bytes([len(x)]) + x.encode() for x in n.split(".")) + b"\0"
    add = lambda t, d: recs.append(b"\xc0\x0c" + struct.pack(">HHIH", t, 1, 60, len(d)) + d)
    table = {("v4.test", 1): [(1, bytes([203, 0, 113, 9]))], ("v6.test", 28): [(28, bytes.fromhex("20010db80000000000000000000000ff"))],
             ("alias.test", 5): [(5, enc("v4.test"))], ("t.test", 16): [(16, b"\x05hello\x05world")],
             ("_x._tcp.s.test", 33): [(33, struct.pack(">HHH", 1, 2, 443) + enc("v4.test"))]}
    if name == "many.test" and qtype == 1:
        if tcp:
            for i in range(28):
                add(1, bytes([10, 0, 0, i + 1]))
        else:
            tc = 1
    for t, d in table.get((name, qtype), []):
        add(t, d)
    return struct.pack(">HHHHHH", qid, 0x8180 | (0x200 if tc else 0), 1, len(recs), 0, 0) + question + b"".join(recs)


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


def dns_tests():
    u, t = udp_and_tcp(4)
    port = u.getsockname()[1]

    def udp():
        while True:
            try:
                q, a = u.recvfrom(2048)
                u.sendto(dns_answer(q, False), a)
            except OSError:
                return

    def tcp():
        while True:
            try:
                c, _ = t.accept()
            except OSError:
                return
            with c:
                n, = struct.unpack(">H", c.recv(2))
                q = b""
                while len(q) < n:
                    q += c.recv(n - len(q))
                r = dns_answer(q, True)
                c.sendall(struct.pack(">H", len(r)) + r)
    threading.Thread(target=udp, daemon=True).start()
    threading.Thread(target=tcp, daemon=True).start()
    srv = "127.0.0.1:%d" % port
    peer = "python DNS server (UDP + TCP)"
    for name, qtype, want in (("v4.test", "A", "203.0.113.9"), ("v6.test", "AAAA", "2001:db8::ff"), ("alias.test", "CNAME", "v4.test"),
                              ("t.test", "TXT", "helloworld"), ("_x._tcp.s.test", "SRV", "1 2 443 v4.test")):
        rc, j = cli(["dns", name, "--type", qtype, "--server", srv])
        row(peer, qtype, rc == 0 and j.get("answers", [{}])[0].get("data") == want, j.get("answers", j))
    rc, j = cli(["dns", "many.test", "--server", srv])
    row(peer, "TC=1, then TCP (RFC 7766)", rc == 0 and j.get("transport") == "tcp" and len(j.get("answers", [])) == 28, j.get("transport"))
    u.close()
    t.close()


# ---------------------------------------------------------------- 4. WebSocket

GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ws_frame(op, data, fin=True, mask=True):
    b0 = (0x80 if fin else 0) | op
    n = len(data)
    head = bytes([b0, (0x80 if mask else 0) | (n if n < 126 else 126 if n < 65536 else 127)])
    if 126 <= n < 65536:
        head += struct.pack(">H", n)
    elif n >= 65536:
        head += struct.pack(">Q", n)
    if not mask:
        return head + data
    k = os.urandom(4)
    return head + k + bytes(b ^ k[i % 4] for i, b in enumerate(data))


def ws_read(s):
    def exact(n):
        b = b""
        while len(b) < n:
            c = s.recv(n - len(b))
            if not c:
                raise EOFError
            b += c
        return b
    b0, b1 = exact(2)
    n = b1 & 0x7f
    if n == 126:
        n, = struct.unpack(">H", exact(2))
    elif n == 127:
        n, = struct.unpack(">Q", exact(8))
    k = exact(4) if b1 & 0x80 else None
    d = exact(n)
    if k:
        d = bytes(b ^ k[i % 4] for i, b in enumerate(d))
    return b0 & 0x80, b0 & 0x0f, bool(b1 & 0x80), d


def ws_python_server():
    """a minimal RFC 6455 server: echoes messages (joined), answers pings, completes the close"""
    ls = socket.socket()
    ls.bind(("127.0.0.1", 0))
    ls.listen(4)

    def serve():
        while True:
            try:
                c, _ = ls.accept()
            except OSError:
                return
            with c:
                req = b""
                while b"\r\n\r\n" not in req:
                    req += c.recv(4096)
                key = [l.split(b":", 1)[1].strip() for l in req.split(b"\r\n") if l.lower().startswith(b"sec-websocket-key:")][0]
                acc = base64.b64encode(hashlib.sha1(key + GUID.encode()).digest())
                c.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + acc + b"\r\n\r\n")
                msg, mop = b"", 0
                try:
                    while True:
                        fin, op, masked, d = ws_read(c)
                        if not masked:
                            c.sendall(ws_frame(8, struct.pack(">H", 1002), mask=False))
                            break
                        if op == 9:
                            c.sendall(ws_frame(10, d, mask=False))
                            continue
                        if op == 8:
                            c.sendall(ws_frame(8, d[:2], mask=False))
                            break
                        if op in (1, 2):
                            mop, msg = op, d
                        else:
                            msg += d
                        if fin:
                            # echo in two fragments with a ping between, to exercise the client
                            half = len(msg) // 2
                            c.sendall(ws_frame(mop, msg[:half], fin=False, mask=False) + ws_frame(9, b"hi", mask=False) +
                                      ws_frame(0, msg[half:], mask=False))
                except (EOFError, OSError):
                    pass
    threading.Thread(target=serve, daemon=True).start()
    return ls


def ws_tests(pki, tls_built):
    ls = ws_python_server()
    port = ls.getsockname()[1]
    peer = "python RFC 6455 server"
    for text in ("hello", "\u4e2d\u6587 " * 50, "x" * 20000):  # the command line holds at most 32767 characters (Windows)
        rc, j = cli(["ws", "ws://127.0.0.1:%d/" % port, "--send", text])
        row(peer, "client text %d bytes (fragments, a ping between)" % len(text.encode()), rc == 0 and j.get("received") == text and j.get("close_code") == 1000,
            j.get("error", j.get("close_code")))
    ls.close()
    # a Python client against acuens-net serve --echo-ws
    for secure in ([False, True] if tls_built else [False]):
        port = free_port()
        args = [CLI, "serve", "--bind", "127.0.0.1:%d" % port, "--echo-ws"]
        if secure:
            args += ["--tls-cert", os.path.join(pki, "leaf.pem"), "--tls-key", os.path.join(pki, "leaf.key")]
        sp = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        wait_port(port)
        peer = "python RFC 6455 client%s" % (" over ssl" if secure else "")
        s = socket.create_connection(("127.0.0.1", port), 10)
        if secure:
            ctx = ssl.create_default_context(cafile=os.path.join(pki, "root.pem"))
            s = ctx.wrap_socket(s, server_hostname="localhost")
        key = base64.b64encode(os.urandom(16))
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                  b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        row(peer, "handshake", b" 101 " in head and base64.b64encode(hashlib.sha1(key + GUID.encode()).digest()) in head, head[:80])
        s.sendall(ws_frame(1, "\u4f60\u597d".encode()))
        r = ws_read(s)
        row(peer, "text echo", r[1] == 1 and r[3] == "\u4f60\u597d".encode() and not r[2], r[:2])
        s.sendall(ws_frame(2, bytes(range(256)) * 400))
        r = ws_read(s)
        row(peer, "binary echo of 102400 bytes", r[1] == 2 and r[3] == bytes(range(256)) * 400, len(r[3]))
        s.sendall(ws_frame(1, b"frag", fin=False) + ws_frame(9, b"ping!") + ws_frame(0, b"mented"))
        r1, r2 = ws_read(s), ws_read(s)
        row(peer, "fragments with a ping between: pong, then the message", r1[1] == 10 and r1[3] == b"ping!" and r2[3] == b"fragmented", (r1[1], r2[3]))
        s.sendall(ws_frame(1, b"\xc3\x28"))
        r = ws_read(s)
        row(peer, "invalid UTF-8 closed with 1007", r[1] == 8 and r[3][:2] == struct.pack(">H", 1007), r[3][:2])
        s.close()
        s = socket.create_connection(("127.0.0.1", port), 10)
        if secure:
            s = ctx.wrap_socket(s, server_hostname="localhost")
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                  b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        s.sendall(ws_frame(1, b"unmasked", mask=False))
        r = ws_read(s)
        row(peer, "an unmasked frame closed with 1002", r[1] == 8 and r[3][:2] == struct.pack(">H", 1002), r[3][:2])
        s.close()
        s = socket.create_connection(("127.0.0.1", port), 10)
        if secure:
            s = ctx.wrap_socket(s, server_hostname="localhost")
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: " + key +
                  b"\r\nSec-WebSocket-Version: 13\r\n\r\n")
        head = b""
        while b"\r\n\r\n" not in head:
            head += s.recv(1)
        s.sendall(ws_frame(8, struct.pack(">H", 1000) + b"bye"))
        r = ws_read(s)
        row(peer, "close handshake 1000", r[1] == 8 and r[3][:2] == struct.pack(">H", 1000), r[3][:2])
        s.close()
        sp.terminate()
        sp.wait(10)


# ---------------------------------------------------------------- 5. proxies

def relay(a, b):
    def pump(x, y):
        try:
            while True:
                d = x.recv(65536)
                if not d:
                    break
                y.sendall(d)
        except OSError:
            pass
        for s in (x, y):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join(5)


SEEN = []  # what the proxies did, recorded before they answer: ("CONNECT" | "absolute-form" | "socks atyp N")


def connect_proxy(ls):
    while True:
        try:
            c, _ = ls.accept()
        except OSError:
            return
        head = b""
        while b"\r\n\r\n" not in head:
            d = c.recv(1)
            if not d:
                break
            head += d
        line = head.split(b"\r\n")[0].split()
        if b"Proxy-Authorization: Basic " + base64.b64encode(b"user:pa ss") not in head:
            c.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
            c.close()
            continue
        if line[0] == b"CONNECT":
            host, port = line[1].rsplit(b":", 1)
            t = socket.create_connection(("127.0.0.1" if host == b"localhost" else host.decode().strip("[]"), int(port)))
            SEEN.append("CONNECT")
            c.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:  # absolute form: http://host:port/path
            rest = line[1][len(b"http://"):]
            hostport, path = rest.split(b"/", 1)
            host, port = hostport.rsplit(b":", 1)
            t = socket.create_connection(("127.0.0.1" if host == b"localhost" else host.decode(), int(port)))
            SEEN.append("absolute-form")
            t.sendall(head.replace(line[1], b"/" + path, 1))
        threading.Thread(target=relay, args=(c, t), daemon=True).start()


def socks_proxy(ls):
    def exact(c, n):
        b = b""
        while len(b) < n:
            d = c.recv(n - len(b))
            if not d:
                raise EOFError
            b += d
        return b
    while True:
        try:
            c, _ = ls.accept()
        except OSError:
            return
        try:
            v, n = exact(c, 2)
            methods = exact(c, n)
            if 2 not in methods:
                c.sendall(b"\x05\xff")
                c.close()
                continue
            c.sendall(b"\x05\x02")
            _, ul = exact(c, 2)
            user = exact(c, ul)
            pw = exact(c, exact(c, 1)[0])
            ok = user == b"user" and pw == b"pa ss"
            c.sendall(b"\x01" + (b"\x00" if ok else b"\x01"))
            if not ok:
                c.close()
                continue
            _, cmd, _, atyp = exact(c, 4)
            if atyp == 1:
                host = socket.inet_ntoa(exact(c, 4))
            elif atyp == 3:
                host = exact(c, exact(c, 1)[0]).decode()
                host = "127.0.0.1" if host == "localhost" else host
            else:
                host = socket.inet_ntop(socket.AF_INET6, exact(c, 16))
            port, = struct.unpack(">H", exact(c, 2))
            t = socket.create_connection((host, port))
            SEEN.append("socks atyp %d" % atyp)
            c.sendall(b"\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00")
            threading.Thread(target=relay, args=(c, t), daemon=True).start()
        except (EOFError, OSError):
            c.close()


def proxy_tests(pki, tls_built):
    s = py_server()
    targets = [("http", s.server_address[1], [])]
    if tls_built:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(os.path.join(pki, "leaf.pem"), os.path.join(pki, "leaf.key"))
        s2 = py_server(ctx)
        targets.append(("https", s2.server_address[1], ["--ca", os.path.join(pki, "root.pem")]))
    for kind, fn in (("HTTP CONNECT", connect_proxy), ("SOCKS5", socks_proxy)):
        ls = socket.socket()
        ls.bind(("127.0.0.1", 0))
        ls.listen(8)
        threading.Thread(target=fn, args=(ls,), daemon=True).start()
        pport = ls.getsockname()[1]
        schemes = ["http"] if kind == "HTTP CONNECT" else ["socks5", "socks5h"]
        for ps in schemes:
            for scheme, port, extra in targets:
                purl = "%s://user:pa%%20ss@127.0.0.1:%d" % (ps, pport)
                del SEEN[:]
                rc, j = cli(["get", "%s://localhost:%d/text" % (scheme, port), "--proxy", purl] + extra)
                # the proxy must have carried it: a tunnel for https, absolute-form for http; socks5 sends an
                # address resolved here (ATYP 1 or 4), socks5h the name itself (ATYP 3)
                want = (["CONNECT"] if scheme == "https" else ["absolute-form"]) if ps == "http" else \
                    (["socks atyp 3"] if ps == "socks5h" else ["socks atyp 1", "socks atyp 4"])
                row("python %s proxy" % kind, "%s through %s (%s)" % (scheme, ps, " or ".join(want)),
                    rc == 0 and j.get("body", "").encode() == TEXT and len(SEEN) == 1 and SEEN[0] in want, "%s %s" % (j.get("error", ""), SEEN))
        rc, j = cli(["get", "http://localhost:%d/text" % s.server_address[1], "--proxy", "%s://user:wrong@127.0.0.1:%d" % (schemes[0], pport)])
        if kind == "HTTP CONNECT":  # a forward proxy answers 407 itself: a response, as curl shows it
            row("python %s proxy" % kind, "wrong credentials: 407 from the proxy", rc == 0 and j.get("status") == 407, j.get("status"))
        else:
            row("python %s proxy" % kind, "wrong credentials refused", rc == 1, j.get("error", ""))
        ls.close()
    s.shutdown()


def main():
    global CLI, WORK
    ap = argparse.ArgumentParser()
    ap.add_argument("--cli", required=True)
    ap.add_argument("--plain")
    ap.add_argument("--pki", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--curl")
    ap.add_argument("--json")
    a = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="backslashreplace")
    CLI = os.path.abspath(a.cli)
    WORK = os.path.abspath(a.work)
    if os.path.isdir(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    pki = os.path.abspath(a.pki)
    tls_built = '"tls":true' in subprocess.run([CLI, "--selftest", "--json"], capture_output=True).stdout.decode()
    curl = a.curl and shutil.which(a.curl)
    client_vs_python(pki, tls_built)
    server_vs_clients(pki, tls_built, curl)
    dns_tests()
    ws_tests(pki, tls_built)
    proxy_tests(pki, tls_built)
    if a.plain:  # the build without TLS against the same plain peers
        global ROWS
        keep, CLI = CLI, os.path.abspath(a.plain)
        rc, j = cli(["get", "http://127.0.0.1:%d/text" % py_server().server_address[1]])
        row("python http.server", "the plain build (-DANET_NO_TLS)", rc == 0 and j.get("body", "").encode() == TEXT, j.get("error", ""))
        CLI = keep
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(ROWS, f, indent=1, ensure_ascii=False)
    bad = [r for r in ROWS if not r["ok"]]
    peers = sorted({r["peer"] for r in ROWS})
    if bad:
        print("interop_parity: %d rows, %d failed" % (len(ROWS), len(bad)))
        return 1
    print("interop_parity: %d rows, all PASS, against %d peers on 127.0.0.1: %s" % (len(ROWS), len(peers), "; ".join(peers)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
