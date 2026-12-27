# acuens/net

纯 C99、零第三方代码的网络底座：事件循环（IOCP、io_uring、epoll、kqueue）、DNS、HTTP/1.1 与 HTTP/2
（HPACK）、SSE、WebSocket、服务端、代理与本地 IPC，直接建立在操作系统 Socket 之上；TLS 1.3 来自
[acuens/tls](https://github.com/acuens/tls)（默认后量子 X25519MLKEM768）。一个静态库、一个头文件、一个
命令行程序（含 TLS 约 265 KB，不含约 170 KB）。

它在 Acuens 工具链中替代 libcurl、WinHTTP、WinINet、nghttp2、zlib、c-ares 与 libuv：HTTPS + HTTP/2 + SSE 的
流式大模型 API、代码托管与镜像仓库 API、WebSocket 控制台、经 Unix 域套接字与命名管道访问的 Docker 风格
API，以及用户态 NAT 所需的 DNS 编解码器与非阻塞 Socket。

| 层 | 内容 | 位置 |
|---|---|---|
| 0 | 地址（RFC 5952）、带截止时间的非阻塞 TCP、Happy Eyeballs（RFC 8305）、UDP、统一轮询（WSAPoll / poll，Socket 与 IPC 句柄同时监控）、Unix 域套接字与 Windows 命名管道、HTTP CONNECT 与 SOCKS5（RFC 1928 / 1929） | `src/anet_os.c`、`src/anet_proxy.c` |
| 0 | 事件循环：定时器，以及“发起后完成即回调”的 TCP、UDP、IPC 操作；Windows 用 I/O 完成端口，Linux 用 io_uring（缺失时自动改用 epoll），macOS 用 kqueue | `src/anet_loop.c` |
| 1 | Sans-I/O 的 RFC 1035 编解码（A、AAAA、CNAME、PTR、TXT、SRV）与解析器：IP 字面量、localhost、hosts 文件、系统 DNS 服务器、UDP 并发 A + AAAA、截断时升级 TCP（RFC 7766） | `src/anet_dns.c` |
| 2 | RFC 3986 URL 与相对引用归并；带输出上限的流式 Inflate（raw、zlib、gzip 多成员） | `src/anet_url.c`、`src/anet_inflate.c` |
| 3 | 经 acuens/tls 零拷贝 Sans-I/O 缓冲区驱动的 TLS 1.3；SNI、ALPN、系统根证书加自定义 CA | `src/anet_tls.c` |
| 4 | HTTP/1.1（RFC 9112）与 HTTP/2（RFC 9113、RFC 7541）客户端（含连接池）与服务端；WHATWG SSE；RFC 6455 WebSocket | `src/anet_http1.c`、`src/anet_h2.c`、`src/anet_client.c`、`src/anet_server.c`、`src/anet_sse.c`、`src/anet_ws.c` |

所有来自网络的输入都有硬上限：DNS 压缩指针只许向后、最多 32 跳；解压在调用方给定的上限处立即停止；
同时出现 Transfer-Encoding 与 Content-Length、冲突的长度、字段中的 CR / LF / NUL 以及 obs-fold 一律拒收；
HTTP/2 伪头部、大写字段名、逐跳字段、CONTINUATION 洪泛（CVE-2024-27316）与 Rapid Reset
（CVE-2023-44487）均被拦截；WebSocket 强制掩码方向、RSV 位、控制帧长度、关闭码与跨分片 UTF-8 校验。

## 构建

```sh
./build.sh                           # 依赖、全量构建、明文构建、测试、基准、审计
ACUENS_TLS_DIR=../acuens-tls ./build.sh build   # 离线：使用本地 acuens/tls，仍逐个文件校验
./build.sh build-plain               # -DANET_NO_TLS：完全不含 TLS
```

`deps.lock` 锁定 acuens/tls 1.0.0：发布源码包的 SHA-256 以及其中 16 个文件各自的 SHA-256。`build.sh`
依次从 `ACUENS_TLS_DIR`、`build/_deps/` 中已校验的缓存、锁定 URL（`curl --limit-rate 2M`）取得这些文件，
每次都逐一校验。仓库中不含任何 acuens/tls 源码。`libacuens_net.a` 只打包 `anet_*.o`，`libacuens_tls.a`
单独产出，同时链接两者时每个符号只出现一次。

| 产物 | |
|---|---|
| `build/acuens-net` | 含 TLS 1.3 的命令行程序 |
| `build/acuens-net-plain` | 不含 TLS 的命令行程序（`https://`、`wss://` 返回“不支持”） |
| `build/libacuens_net.a` + `build/libacuens_tls.a` | 库与 acuens/tls |
| `build/libacuens_net_plain.a` | 不含 TLS 的库 |

Windows 仅链接 KERNEL32、WS2_32 与 BCRYPT（crypt32.dll、iphlpapi.dll、advapi32.dll 在需要时从 System32
动态加载；明文版不含 BCRYPT）。Linux 仅依赖 libc.so.6，PIE、完整 RELRO、NX，glibc 2.34。macOS 12+ 仅依赖
libSystem。

## 命令行

```sh
acuens-net dns example.com --type AAAA --json
acuens-net get https://example.com/ --http2 --json
acuens-net req POST https://api.example.com/v1 -H "Authorization: Bearer $T" --data-file body.json --sse
acuens-net ws wss://echo.example.com/ --send hello --json
acuens-net serve --bind 0.0.0.0:8443 --dir site --tls-cert chain.pem --tls-key key.pem --http2
acuens-net loopback --tls --http2 --ws --sse --gzip --streams 16 --json
acuens-net --selftest
```

带 `--json` 时，每个命令在 stdout 输出且仅输出一个 JSON 对象（`"schema": "acuens-net/1"`），stderr 为空，
出错时也一样。退出码：0 成功，1 运行错误，2 参数错误。全部选项与字段见 `skills/acuens-net/SKILL.md`，
设计说明见 `docs/ARCHITECTURE.md`。

## C 接口

```c
#include "acuens_net.h"   /* 只包含 stddef.h 与 stdint.h */

anet_client *c;
anet_client_opts o = {0};
anet_req q = {0};
anet_resp r;
anet_init();
anet_client_new(&c, &o);
q.url = "https://example.com/";
if (anet_client_do(c, &q, &r) == ANET_OK) {
    printf("%d %s, %zu bytes\n", r.status, r.alpn, r.body_len);
    anet_resp_free(&r);
}
anet_client_free(c);
anet_cleanup();
```

单线程管理大量连接，各系统代码完全相同：

```c
static char buf[4096];

static void on_read(anet_loop *l, anet_loop_op op, int status, size_t n, void *user) {
    anet_loop_handle h = *(anet_loop_handle *)user;
    if (status != ANET_OK) anet_loop_close(l, h, 0, 0);          /* 流结束或出错 */
    else printf("%.*s", (int)n, buf), anet_loop_read(l, h, buf, sizeof buf, 0, on_read, user);
}

static void on_connect(anet_loop *l, anet_loop_op op, int status, void *user) {
    anet_loop_handle h = *(anet_loop_handle *)user;
    if (status == ANET_OK) anet_loop_read(l, h, buf, sizeof buf, 0, on_read, user);
    else anet_loop_close(l, h, 0, 0);
}

/* …… */
anet_loop_new(&l, 0);                                            /* iocp、io_uring、epoll 或 kqueue */
anet_tcp_open(&s, addr.family);
anet_loop_attach(l, s, &h);                                      /* 此后 s 归事件循环所有 */
anet_loop_connect(l, h, &addr, 0, on_connect, &h);
while (anet_loop_run(l, 1000) != ANET_CLOSED) {}                 /* 直到 anet_loop_stop(l) */
anet_loop_free(l);
```

链接 `libacuens_net.a libacuens_tls.a`（Windows 另加 `-lws2_32 -lbcrypt`），或 `libacuens_net_plain.a`
（Windows 另加 `-lws2_32`）。Linux 无需其它库（glibc 2.34 起 pthread 并入 libc）。

## 测试

`./build.sh test` 运行 `test/test_net.c`（RFC 向量、负例、127.0.0.1 上的真实 Socket、测试 PKI 下的 TLS、
逐点注入分配失败、每个解析器 5,000 次变异），分别覆盖含 TLS 与不含 TLS，并在 Clang 陷阱模式 UBSan 下、
以及 Linux 的 ASan + UBSan + LSan 下再跑一遍；Linux 上 io_uring 与 epoll 各跑一遍，事件循环另在 TSan 下运行；`test/embed_test.c` 分别链接两种静态库；`test/cli_test.py`
（CLI 契约，GCC 与 Clang 输出逐字节比对）；`test/interop_parity.py`（Python 的 http.server、http.client 与
ssl，DNS 服务端，RFC 6455 对端，CONNECT 与 SOCKS5 代理，以及具备 HTTP/2 能力时的 curl）。
`test/fuzz_entry.c` 是覆盖引导模糊测试的入口，覆盖全部解析器与事件循环的定时器。`./build.sh audit`
检查体积、导入表、加固、符号、源码、`test/invariants.json` 中的各项上限、工作流、deps.lock 与隐私。

MIT 许可。
