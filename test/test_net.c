/*
 * test_net.c - the tests of acuens/net: RFC vectors and negative cases for every layer (addresses,
 * RFC 3986 URLs, the RFC 1035 codec, RFC 1950-1952 inflate, RFC 7541 HPACK appendix C, RFC 9113
 * sessions with their attack guards, RFC 9112 messages and smuggling guards, WHATWG SSE, RFC 6455
 * frames), then real sockets on 127.0.0.1: TCP deadlines, Happy Eyeballs, UDP, local IPC, a fake
 * DNS server (UDP, TCP on truncation, spoofed ids, CNAME, NXDOMAIN, hosts file), the client and
 * server over HTTP/1.1, HTTP/2, SSE and WebSocket, HTTP CONNECT and SOCKS5 proxies, TLS 1.3 with a
 * test PKI (and wrong names, expired and untrusted certificates refused); allocation failures
 * injected at every point; mutation fuzzing of every parser; a leak count over everything.
 *
 *   test_net [--fuzz N] [--work DIR] [--quick] [--backend epoll|io_uring|iocp|kqueue] [--loop]
 *       --backend: every event loop is this one, the servers' too; --loop: the event loop's tests only
 *   test_net --probe io_uring     0 when this system has it
 *   test_net --write-pki DIR      root.pem, leaf.pem, leaf.key, expired.pem, other.pem (TLS builds)
 */
#include "anet_internal.h"

#ifndef ANET_NO_TLS
#include "acuens_tls.h"
#endif

#include <stdio.h>
#include <stdlib.h>

#if defined(_WIN32)
#include <direct.h>
#define MKDIR(p) _mkdir(p)
#else
#include <sys/stat.h>
#define MKDIR(p) mkdir((p), 0700)
#endif

static int checks, fails;
#define CHECK(c, ...)                                                                                                                      \
    do {                                                                                                                                   \
        checks++;                                                                                                                          \
        if (!(c)) {                                                                                                                        \
            fails++;                                                                                                                       \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                                                                                    \
            printf(__VA_ARGS__);                                                                                                           \
            printf("\n");                                                                                                                  \
        }                                                                                                                                  \
    } while (0)

/* inflate vectors from Python's zlib and gzip (levels 9, 0, 6 + 1, 6, 1, 9) and the bytes they hold */
static const char GZ_DYN[] =
    "1f8b08000000000002ff75545b6e83400cfcf7297c84be1fc7a10db44809ad9a449172faaef1786def062904307ece8c77f83c8fcb9197f1c45fd7f9"
    "f7ba9f3fcaf3f7799a0ec382dbbc4cfbe134dedd3f3c3e3dbfbcbebd0f6b10beeec6f52bb3c4ca053b953c8814eb655e763f178d647d1133a2e1c81e"
    "a32e66278fe090d45bb2a29d452b92deac57f74232991f01c7d3df381cdcc3ea11e75e4b48f9096872b93fbc348d15cca1ee4c5d9c1b74641f9ca40e"
    "192209a6800e18d479652c808df4c542ab5f79a8493bd0da26506c43089edabf6cf0e066a9db28284186fe6c4ed0984967a7025144c4a90f78a4268a"
    "43844d8914b96a03c9b7920fab31993724a65b1968459436262c89132797609240884b930bfbe4fab54e96a6bf057aec754373900c43dfd69a61d189"
    "045cb575b36a04e3207c58d141dba8a2803e5ab33aafea0d5a688748eb22cf69310d721c481edc9193c6ec3640b3e97f7b78c57f0cd4ac1bdc631274"
    "19ce464a8d1b09503a0562aa82c556058161c4c61c5eb42f93b55b623340123c04102931ac2f6d6d8c1cf5d97284c32ac15037391ef42b97adbef8d6"
    "71934567c92a3449f7ecb3fe03dc1c707508070000";
static const char GZ_STORED[] =
    "1f8b08000000000004ff01bc0243fdb85697c02a3958de56f633d5b082cb19cdd7dd1bf32e2ddf0801351a8e498ba4d7cacb47b70cec7e3d6d6d4778"
    "e32144aeef3a75c806d5c3568cfe97fb79a6cd10e4b451ead2bd27202301cd331e87b01e277d09bf8169ce28e84a96fe88077f3e90b00ceca8fd850c"
    "59e553c6eb16f19d0a4b27103e62b2ad864b7aae8a19a1493673c7f384a511d4f8d933c0bb5b498095dd49ec8a3ae11900e97012a891e7bab4c7ad31"
    "9d22fb9fe95b2611352bf9ef256f4f8f5cdb7a0183d65012afe4cf2781c1d906f896fa762c809d6cc0a1a22dbf222a7835df1845238c5942f3c7ebf8"
    "251410e8b7f83166c6dda91ccb012e20c22fd46c3d863b5d83b6e66542201f7b35e17da890833f1866c24db18797f9cfc6fa740febc4fc6838fb0b56"
    "a8d909b02531f533da071482f63c13be7a033f7c1ebdde640e4e15db4c04252400a8be23cb27fd146049ff4831b2b8b94d89a433e636fbfb7ffdbb00"
    "5b200437e4cf6704843821bedf0f89db9d5aa78226051d8eedf46ebdadd9c8ee68bb12ae633a1f7ed4fc25aa9e0a88ca975c215b870f8d2095d75781"
    "73b83455851701cc7d160354183abd43a4c89fac3e07dccea8f04040ad9c5135a08e452fc9d32276194c21456c0d547c871830c0cfa1970adbf64dd0"
    "a3b4f055dc8a1dcec1bcbeb1667b342b2e520e9ffdb4b78a4100981121affaa64ab3524956266f4325b7196d6a32467b0576e36d05e4ca73d677ce7b"
    "7eec4edf50ea1a29e9a3e1e9fe5d9ff0e374dc492613fa03cc8ebdd33f36e94c407ec05e127ee1eee39d90f7720ba6c0ea0259fb5648f8dcda1db5cb"
    "4ae401f79eb08733513769b93bf3439a010b01ddca1c933601dddbbf2a2faddc532b374761df2ca055af862c437ed4b7d8c83233b1b882828a477a1e"
    "cfcc0aadb9e02f52a44ec8d23f37cea4aabcdd9cc06f5b96af53e44cc933e887062dbb98c9825c6b0a5f0d50775688b94ff1ab59208e733e1ee639bc"
    "020000";
static const char GZ_TWO[] =
    "1f8b08000000000000ff7552490e83300cbce7157942f7e53969316d2470ab625489d75726933a80384481f18cc74bc2bd27ee3c93f8c710df43136f"
    "4cf2ecebba0d8c2b72dd04a1cd76b73f1c4fe7cb358c22442b1aa3deab560f70c724502afa8d5cbdbe49e9d38fc25083a875e0335132ee4ce18ba456"
    "52365d20c9d1a52bd76a2c24d3fe21e8e443a13546f6737e5a2b9330890e4d8ff1c14a69b2e1546ae4a25e500c482d5be34e7d5c9e482cc7544c071b"
    "4cfd6a5b1836d233891b794cf24fba18dabc0898ad3c044b6d91953d18acbeb317341919eacb7d628d93a5ff00712cdc5abc0200001f8b0800000000"
    "0004ffb354c8cc4bcb492c49cd4b2d494905b3b8b8b814f2524b0c0c8d8c4d4ccdcc2d2ca12a324ad3d27213f312934b53f38af3524bca33f352f2cb"
    "21645e6a495e6a09575e6a497149516a622e8a5aa87e2e05a8a802d42228174a410c82900a55399949109310ce80580c550d52006542b480044038bd"
    "2ab300a2136a0b441aa2192a04d50875575e6a0944164242bc826e2d820fb200622684849a8950001156805279a925201d30a741ede4823a01a12b2f"
    "b504a4062100710d543d940285314205175414ea02880684342414a0ee4017862806d9c8859052403021aee702391d660d880db50a623448370843cc"
    "42d20c12847a10620ec2dcbcd412a8ab116210d32024421ea2139984a850003b0aa11b6a1c441242425d09720694c905a521f2502d5cd0940e36102a"
    "064fc120df423c96975a02f50c484c01968a411c88eba0b20a081188351012a2860b1a0f203550b770418c875a0ce140b4801421f315201c0889f039"
    "c464902f11a10631006603172c778314814c458a6c886948b1863018ea242805330c1e34107ba1c20a101b41240018721df84c040000";
static const char ZL_TEXT[] =
    "789c7554496ec3300cbceb157a42f7e5396e43a70612b5681404c8eb0b8a4391949a836387e23a33d4f279a672ca856ade5fb79feb61fb2854bfceeb"
    "7a5c0a5e5b590f4ba5bbfb87c7a7e797d7b7f7a505e17447ed34678ee507f654a82292ad97adecbe2f1299e50f9b110d47ee039fe2a2f66411d925b5"
    "96b4e864918a495edaab792119cf8f8053fda5e5681e5a2fe5d86ba15aa83268fc983fbc248d168ca1e6ecfa858b1964641b3c719da48804981c3a60"
    "50e6e5b10036d217aaa9f915aa3de904dad8048add1082a5b6931b3c9899eb0e0a0a90a13f9d133446d2f5b05045544a89279bf80d4d14aa1e362192"
    "e52a0d04df4e3eacca64dc109fae31308a286c8c5b12238e1fc62480e0972616b6c9e5b44f16a6ff0f74dfeb0dcd41328ca45e0afc562c269180abb1"
    "6e540d63ec840f2b3a181b1514d0c76816e7a65ea7857188b02efc1d165321c78564c1133961cc6903249bfc8e9797ffc540c3bac1dd274197ee6e4c"
    "a17125014a6f090d61f1615b170486615b56159b0e54d6fb6ef1cd0049f0e040c47d1a9673ac8d91bd3e478e70590518fa26fb8bbe7139eacbb13641"
    "1ae565cb1d748f1b874ffe0052968c30";
static const char RAW_FIXED[] =
    "cb48cdc9c957c020751412934b53f38a75f3524b1401";
static const char GZ_FLAGS[] =
    "1f8b081e0000000000ff0400616200006e616d652e747874006120636f6d6d656e740076a6658fdd0e83300885effb143cc2743fbac76193ce26ca96"
    "5963e2d34f8486255e34b487f31d283e67e2099832bcd6f45987f4d8eefd1ce3886c25711c30d3a9aacf97ebad69efb843d6ed68ef02082bc7f4b0e5"
    "1829ea92b87b2f4a823e4436da8ce08c5a8a1e9c80bf505fa90c3d283a316829bbbacbc2e4ff064cf94b38baa3cc0bf00314fdd91e2c010000";
static const char TEXT_HEX[] =
    "616375656e73206e657420677a69707a6c69626e6574687566666d616e687566666d616e696e666c61746530313233343536373839616375656e7368"
    "7566666d616e6465666c61746520207a6c69627a6c6962687566666d616e0a6e6574696e666c6174657a6c696277696e646f77616375656e73207769"
    "6e646f777a6c69626465666c617465696e666c617465206e6574696e666c61746577696e646f77696e666c617465200a77696e646f777a6c69622069"
    "6e666c6174657a6c696230313233343536373839687566666d616e0a30313233343536373839687566666d616e616375656e730a616375656e736465"
    "666c6174652030313233343536373839696e666c6174656e657420687566666d616e73747265616d3031323334353637383920696e666c6174650a20"
    "6465666c617465696e666c6174656e65746e6574677a6970677a6970303132333435363738396465666c61746573747265616d6465666c6174652064"
    "65666c617465696e666c617465303132333435363738390a303132333435363738396465666c6174653031323334353637383977696e646f7777696e"
    "646f777a6c69620a677a69700a696e666c61746520696e666c61746577696e646f7777696e646f777a6c6962207a6c69626e6574616375656e736e65"
    "74202077696e646f776465666c6174656e65740a7a6c6962206e65747a6c69620a677a697030313233343536373839687566666d616e303132333435"
    "3637383977696e646f77696e666c617465696e666c61746530313233343536373839616375656e736465666c6174656e657430313233343536373839"
    "30313233343536373839687566666d616e616375656e7330313233343536373839677a6970687566666d616e6465666c6174652073747265616d6465"
    "666c6174656e65747a6c696220696e666c617465616375656e730a7a6c69623031323334353637383920696e666c6174656e65746465666c6174650a"
    "0a0a206e657430313233343536373839696e666c617465687566666d616e616375656e736e657477696e646f7777696e646f776e65746e65740a6e65"
    "7473747265616d687566666d616e616375656e73696e666c6174650a20687566666d616e206465666c617465687566666d616e687566666d616e7769"
    "6e646f7777696e646f77207a6c696273747265616d30313233343536373839616375656e73687566666d616e7a6c6962687566666d616e77696e646f"
    "777a6c69627a6c6962677a697073747265616d6465666c61746577696e646f77616375656e736465666c617465687566666d616e696e666c6174656e"
    "6574616375656e73616375656e736e65746e657430313233343536373839616375656e7330313233343536373839677a697077696e646f7777696e64"
    "6f776465666c6174653031323334353637383977696e646f772077696e646f77206e6574677a69707a6c6962677a6970696e666c6174650a68756666"
    "6d616e303132333435363738396e65747a6c696230313233343536373839616375656e73696e666c617465696e666c6174656e65740a303132333435"
    "363738390a696e666c6174656465666c617465616375656e733031323334353637383973747265616d2077696e646f77303132333435363738397374"
    "7265616d616375656e737a6c69620a30313233343536373839203031323334353637383977696e646f770a677a69700a696e666c617465677a697064"
    "65666c61746573747265616d7a6c69627a6c6962616375656e7320303132333435363738397a6c6962687566666d616e77696e646f77303132333435"
    "363738396e6574696e666c6174653031323334353637383973747265616d73747265616d6e6574696e666c61746577696e646f7777696e646f777769"
    "6e646f7773747265616d200a677a697030313233343536373839696e666c61746573747265616d73747265616d6465666c6174657a6c69626465666c"
    "6174650a6465666c61746573747265616d696e666c6174650a0a0a0a206e65740a677a6970696e666c6174656e657473747265616d677a6970616375"
    "656e736e6574687566666d616e677a69702020687566666d616e677a697077696e646f77687566666d616e20677a697077696e646f7773747265616d"
    "73747265616d77696e646f770a2077696e646f77677a69706465666c6174650a616375656e73696e666c617465616375656e7373747265616d677a69"
    "70616375656e7373747265616d20616375656e73616375656e733031323334353637383977696e646f777a6c69626e6574696e666c61746573747265"
    "616d6465666c6174650a0a20696e666c6174657a6c6962677a69700a30313233343536373839616375656e7320303132333435363738393031323334"
    "3536373839696e666c617465696e666c6174656465666c6174650a6e657473747265616d77696e646f776465666c6174652073747265616d73747265";
static const char PLAIN_HEX[] =
    "b85697c02a3958de56f633d5b082cb19cdd7dd1bf32e2ddf0801351a8e498ba4d7cacb47b70cec7e3d6d6d4778e32144aeef3a75c806d5c3568cfe97"
    "fb79a6cd10e4b451ead2bd27202301cd331e87b01e277d09bf8169ce28e84a96fe88077f3e90b00ceca8fd850c59e553c6eb16f19d0a4b27103e62b2"
    "ad864b7aae8a19a1493673c7f384a511d4f8d933c0bb5b498095dd49ec8a3ae11900e97012a891e7bab4c7ad319d22fb9fe95b2611352bf9ef256f4f"
    "8f5cdb7a0183d65012afe4cf2781c1d906f896fa762c809d6cc0a1a22dbf222a7835df1845238c5942f3c7ebf8251410e8b7f83166c6dda91ccb012e"
    "20c22fd46c3d863b5d83b6e66542201f7b35e17da890833f1866c24db18797f9cfc6fa740febc4fc6838fb0b56a8d909b02531f533da071482f63c13"
    "be7a033f7c1ebdde640e4e15db4c04252400a8be23cb27fd146049ff4831b2b8b94d89a433e636fbfb7ffdbb005b200437e4cf6704843821bedf0f89"
    "db9d5aa78226051d8eedf46ebdadd9c8ee68bb12ae633a1f7ed4fc25aa9e0a88ca975c215b870f8d2095d7578173b83455851701cc7d160354183abd"
    "43a4c89fac3e07dccea8f04040ad9c5135a08e452fc9d32276194c21456c0d547c871830c0cfa1970adbf64dd0a3b4f055dc8a1dcec1bcbeb1667b34"
    "2b2e520e9ffdb4b78a4100981121affaa64ab3524956266f4325b7196d6a32467b0576e36d05e4ca73d677ce7b7eec4edf50ea1a29e9a3e1e9fe5d9f"
    "f0e374dc492613fa03cc8ebdd33f36e94c407ec05e127ee1eee39d90f7720ba6c0ea0259fb5648f8dcda1db5cb4ae401f79eb08733513769b93bf343"
    "9a010b01ddca1c933601dddbbf2a2faddc532b374761df2ca055af862c437ed4b7d8c83233b1b882828a477a1ecfcc0aadb9e02f52a44ec8d23f37ce"
    "a4aabcdd9cc06f5b96af53e44cc933e887062dbb98c9825c6b0a5f0d50775688b94ff1ab59208e73";

/* ------------------------------------------------------------------ a counting allocator, shared by threads */

static anet_mutex *mu;
static long n_alloc, n_free, calls, fail_at = -1, injected, seq;
static size_t now_bytes, peak;

/* every live block on a list: its size and its sequence number, for reports of leaks */
typedef struct blk {
    struct blk *prev, *next;
    size_t size;
    long seq;
} blk;
static blk head_blk = {&head_blk, &head_blk, 0, 0};

static void *t_alloc(void *ctx, size_t n) {
    blk *h = 0;
    int fail;
    (void)ctx;
    anet_mutex_lock(mu);
    fail = fail_at >= 0 && calls++ == fail_at;
    if (fail) injected++;
    anet_mutex_unlock(mu);
    if (fail || !(h = (blk *)malloc(n + sizeof(blk) + 16))) return NULL;
    anet_mutex_lock(mu);
    h->size = n, h->seq = ++seq;
    if ((now_bytes += n) > peak) peak = now_bytes;
    h->next = head_blk.next, h->prev = &head_blk;
    head_blk.next->prev = h, head_blk.next = h;
    n_alloc++;
    anet_mutex_unlock(mu);
    return (uint8_t *)h + sizeof(blk) + 16;
}

static void t_free(void *ctx, void *p) {
    blk *h = (blk *)(void *)((uint8_t *)p - sizeof(blk) - 16);
    (void)ctx;
    anet_mutex_lock(mu);
    h->prev->next = h->next, h->next->prev = h->prev;
    now_bytes -= h->size;
    n_free++;
    anet_mutex_unlock(mu);
    free(h);
}

static void show_live(long after) {
    blk *b;
    int k = 0;
    anet_mutex_lock(mu);
    for (b = head_blk.next; b != &head_blk && k < 12; b = b->next)
        if (b->seq > after) printf("  live block #%ld of %lu bytes\n", b->seq, (unsigned long)b->size), k++;
    anet_mutex_unlock(mu);
}

static void inject(long k) {
    anet_mutex_lock(mu);
    fail_at = k, calls = 0;
    anet_mutex_unlock(mu);
}

static long live(void) {
    long v;
    anet_mutex_lock(mu);
    v = n_alloc - n_free;
    anet_mutex_unlock(mu);
    return v;
}

/* ------------------------------------------------------------------ helpers */

static size_t unhex(const char *h, uint8_t *out) {
    size_t n = 0;
    while (h[0] && h[1]) {
        int a = h[0] <= '9' ? h[0] - '0' : (h[0] | 32) - 'a' + 10, b = h[1] <= '9' ? h[1] - '0' : (h[1] | 32) - 'a' + 10;
        out[n++] = (uint8_t)(a << 4 | b);
        h += 2;
    }
    return n;
}

static uint32_t rng = 0x2545f491u;
static uint32_t rnd(void) {
    rng ^= rng << 13, rng ^= rng >> 17, rng ^= rng << 5;
    return rng;
}

static uint8_t big[1 << 20], big2[1 << 20], big3[1 << 20];
static char work[512];

static void path_of(char *out, size_t cap, const char *name) { snprintf(out, cap, "%s/%s", work, name); }

static int put_file(const char *path, const void *d, size_t n) {
    FILE *f = fopen(path, "wb");
    if (!f) return -1;
    if (n) fwrite(d, 1, n, f);
    return fclose(f);
}

static uint8_t pat(size_t i, unsigned seed) { return (uint8_t)(i * 31 + seed * 7 + (i >> 9)); }

/* ------------------------------------------------------------------ addresses */

static void test_addr(void) {
    static const char *const good[][2] = {{"192.0.2.1", "192.0.2.1"},
                                          {"0.0.0.0", "0.0.0.0"},
                                          {"255.255.255.255:65535", "255.255.255.255:65535"},
                                          {"::", "::"},
                                          {"::1", "::1"},
                                          {"[::1]:443", "[::1]:443"},
                                          {"2001:DB8:0:0:8:800:200C:417A", "2001:db8::8:800:200c:417a"},
                                          {"ff01:0:0:0:0:0:0:101", "ff01::101"},
                                          {"2001:db8:0:0:0:0:2:1", "2001:db8::2:1"},
                                          {"2001:db8:0:1:1:1:1:1", "2001:db8:0:1:1:1:1:1"},
                                          {"2001:0:0:1:0:0:0:1", "2001:0:0:1::1"},
                                          {"2001:db8:0:0:1:0:0:1", "2001:db8::1:0:0:1"},
                                          {"::ffff:192.0.2.128", "192.0.2.128"},
                                          {"[::ffff:10.0.0.1]:8080", "10.0.0.1:8080"},
                                          {"64:ff9b::192.0.2.33", "64:ff9b::c000:221"},
                                          {"[fe80::1%3]:80", "[fe80::1%3]:80"},
                                          {"1:2:3:4:5:6:7:8", "1:2:3:4:5:6:7:8"},
                                          {"1::", "1::"},
                                          {"::2:3:4:5:6:7:8", "0:2:3:4:5:6:7:8"}};
    static const char *const bad[] = {"1.2.3", "1.2.3.4.5", "256.1.1.1", "01.2.3.4", "1.2.3.4:", "1.2.3.4:99999", "1.2.3.4:080", ":::",
                                      "1:2:3:4:5:6:7:8:9", "1::2::3", "[::1", "[::1]x", "::1:", "12345::", "g::1", "", "fe80::1%x",
                                      "[1.2.3.4]", "1.2.3.4 ", " 1.2.3.4", "1:2:3:4:5:6:7::8:9", "::1.2.3"};
    anet_addr a, list[5];
    char t[80];
    size_t i;
    for (i = 0; i < sizeof good / sizeof *good; i++) {
        int rc = anet_addr_parse(&a, good[i][0], 0);
        CHECK(rc == ANET_OK, "addr parse %s: %d", good[i][0], rc);
        if (rc) continue;
        anet_addr_format(&a, t, sizeof t, a.port != 0);
        CHECK(!strcmp(t, good[i][1]), "addr %s formats as %s, want %s", good[i][0], t, good[i][1]);
    }
    for (i = 0; i < sizeof bad / sizeof *bad; i++) CHECK(anet_addr_parse(&a, bad[i], 0) != ANET_OK, "addr %s accepted", bad[i]);
    CHECK(anet_addr_parse(&a, "10.0.0.1", 53) == ANET_OK && a.port == 53, "default port");
    CHECK(anet_addr_format(&a, t, 5, 1) == ANET_ERR_LIMIT, "format into a short buffer");
    anet_addr_parse(&list[0], "10.0.0.1", 0), anet_addr_parse(&list[1], "10.0.0.2", 0), anet_addr_parse(&list[2], "2001:db8::1", 0);
    anet_addr_parse(&list[3], "2001:db8::2", 0), anet_addr_parse(&list[4], "10.0.0.3", 0);
    anet_addr_sort(list, 5);
    CHECK(list[0].family == 6 && list[1].family == 4 && list[2].family == 6 && list[3].family == 4 && list[4].family == 4 && list[1].ip[3] == 1 &&
              list[2].ip[15] == 2 && list[4].ip[3] == 3,
          "RFC 8305 interleaving");
    CHECK(anet_addr_parse(&a, "127.9.9.9", 0) == ANET_OK && anet_addr_is_loopback(&a), "loopback v4");
}

/* ------------------------------------------------------------------ URLs */

static void test_url(void) {
    static const char *const v[][2] = {
        /* RFC 3986 5.4.1 */
        {"g:h", "g:h"},
        {"g", "http://a/b/c/g"},
        {"./g", "http://a/b/c/g"},
        {"g/", "http://a/b/c/g/"},
        {"/g", "http://a/g"},
        {"//g", "http://g"},
        {"?y", "http://a/b/c/d;p?y"},
        {"g?y", "http://a/b/c/g?y"},
        {"#s", "http://a/b/c/d;p?q#s"},
        {"g#s", "http://a/b/c/g#s"},
        {"g?y#s", "http://a/b/c/g?y#s"},
        {";x", "http://a/b/c/;x"},
        {"g;x", "http://a/b/c/g;x"},
        {"g;x?y#s", "http://a/b/c/g;x?y#s"},
        {"", "http://a/b/c/d;p?q"},
        {".", "http://a/b/c/"},
        {"./", "http://a/b/c/"},
        {"..", "http://a/b/"},
        {"../", "http://a/b/"},
        {"../g", "http://a/b/g"},
        {"../..", "http://a/"},
        {"../../", "http://a/"},
        {"../../g", "http://a/g"},
        /* RFC 3986 5.4.2 */
        {"../../../g", "http://a/g"},
        {"../../../../g", "http://a/g"},
        {"/./g", "http://a/g"},
        {"/../g", "http://a/g"},
        {"g.", "http://a/b/c/g."},
        {".g", "http://a/b/c/.g"},
        {"g..", "http://a/b/c/g.."},
        {"..g", "http://a/b/c/..g"},
        {"./../g", "http://a/b/g"},
        {"./g/.", "http://a/b/c/g/"},
        {"g/./h", "http://a/b/c/g/h"},
        {"g/../h", "http://a/b/c/h"},
        {"g;x=1/./y", "http://a/b/c/g;x=1/y"},
        {"g;x=1/../y", "http://a/b/c/y"},
        {"g?y/./x", "http://a/b/c/g?y/./x"},
        {"g?y/../x", "http://a/b/c/g?y/../x"},
        {"g#s/./x", "http://a/b/c/g#s/./x"},
        {"g#s/../x", "http://a/b/c/g#s/../x"},
        {"http:g", "http:g"}};
    static const char *const bad[] = {"http://a b/", "http://host/\x01", "http://host/\r\nX: y", "http://host/%zz", "http://host/%4", "http://ho^st/",
                                      "http://a@b@c/", "http://[::1/", "http://[1.2.3.4]/", "http://host:99999/", "http://host:12a/", "noscheme",
                                      "://x", "1http://x", "http://h/\x7f", "http://h/a\tb", "http://[fe80::1%251]/",
                                      "http://:8080/a", "ws://:9000/", "https://:8443/", "wss://:1/", "http:///a"};
    char out[600];
    anet_url *u = (anet_url *)malloc(sizeof *u);
    size_t i, n;
    if (!u) return;
    for (i = 0; i < sizeof v / sizeof *v; i++) {
        int rc = anet_url_resolve(out, sizeof out, "http://a/b/c/d;p?q", v[i][0]);
        CHECK(rc == ANET_OK && !strcmp(out, v[i][1]), "resolve %s: %s, want %s", v[i][0], out, v[i][1]);
    }
    CHECK(anet_url_resolve(out, sizeof out, "http://h", "x") == ANET_OK && !strcmp(out, "http://h/x"), "merge with an empty base path: %s", out);
    CHECK(anet_url_resolve(out, 8, "http://a/b/c/d;p?q", "g") == ANET_ERR_LIMIT, "resolve into a short buffer");
    CHECK(anet_url_resolve(out, sizeof out, "/relative", "g") == ANET_ERR_ARG, "a base without scheme");
    CHECK(anet_url_parse(u, "https://[2001:db8::7]:8443/a/b?x=1&y=2#frag") == ANET_OK && u->host_ipv6 && !strcmp(u->host, "2001:db8::7") && u->port == 8443 &&
              !strcmp(u->path, "/a/b") && !strcmp(u->query, "x=1&y=2") && !strcmp(u->fragment, "frag"),
          "parse IPv6 URL");
    CHECK(anet_url_parse(u, "http://example.com") == ANET_OK && u->port == 80 && !u->has_port && !u->path[0] && anet_url_target(u, out, sizeof out) == ANET_OK &&
              !strcmp(out, "/"),
          "defaults");
    CHECK(anet_url_parse(u, "wss://h") == ANET_OK && u->port == 443 && anet_url_parse(u, "ws://h/p") == ANET_OK && u->port == 80, "ws ports");
    CHECK(anet_url_parse(u, "HTTP://Example.COM:/x") == ANET_OK && !strcmp(u->scheme, "http") && !strcmp(u->host, "example.com") && u->port == 80 &&
              !strcmp(u->path, "/x"),
          "case and empty port");
    CHECK(anet_url_parse(u, "http://user:pa%20ss@host/") == ANET_OK && !strcmp(u->userinfo, "user:pa%20ss"), "userinfo");
    CHECK(anet_url_parse(u, "http://host/\xe4\xb8\xad?q=\xe6\x96\x87") == ANET_OK && !strcmp(u->path, "/%E4%B8%AD") && !strcmp(u->query, "q=%E6%96%87"),
          "UTF-8 percent-encoded: %s", u->path);
    CHECK(anet_url_parse(u, "http://h:8080/p?q#f") == ANET_OK && anet_url_format(u, out, sizeof out, 1) == ANET_OK && !strcmp(out, "http://h:8080/p?q#f"),
          "format round trip: %s", out);
    for (i = 0; i < sizeof bad / sizeof *bad; i++) CHECK(anet_url_parse(u, bad[i]) != ANET_OK, "URL accepted: %s", bad[i]);
    CHECK(anet_url_resolve(out, sizeof out, "http://a/", "b\r\nc") != ANET_OK, "CR LF in a Location");
    CHECK(anet_url_encode(out, sizeof out, "a b/c?\xff", 7, 1) == ANET_OK && !strcmp(out, "a%20b/c%3F%FF"), "encode: %s", out);
    CHECK(anet_url_encode(out, sizeof out, "a/b", 3, 0) == ANET_OK && !strcmp(out, "a%2Fb"), "encode a slash");
    CHECK(anet_url_decode(out, sizeof out, &n, "%41%42+c%7e", 11, 1) == ANET_OK && !strcmp(out, "AB c~") && n == 5, "decode");
    CHECK(anet_url_decode(out, sizeof out, &n, "a%00b", 5, 0) == ANET_ERR_ARG, "an encoded NUL");
    CHECK(anet_url_decode(out, sizeof out, &n, "a%4", 3, 0) == ANET_ERR_ARG && anet_url_decode(out, sizeof out, &n, "%zz", 3, 0) == ANET_ERR_ARG, "bad escapes");
    CHECK(anet_url_decode(out, 3, &n, "abcd", 4, 0) == ANET_ERR_LIMIT, "decode limit");
    free(u);
}

/* ------------------------------------------------------------------ DNS codec */

static anet_dns_rr mk_rr(const char *name, uint16_t type, const char *data) {
    anet_dns_rr r;
    anet_addr a;
    memset(&r, 0, sizeof r);
    snprintf(r.name, sizeof r.name, "%s", name);
    r.type = type, r.ttl = 60;
    if (type == ANET_DNS_A || type == ANET_DNS_AAAA) {
        anet_addr_parse(&a, data, 0);
        memcpy(r.ip, a.ip, 16);
    } else if (type == ANET_DNS_TXT) {
        r.txt_len = strlen(data);
        memcpy(r.txt, data, r.txt_len);
    } else if (type == ANET_DNS_SRV) {
        r.priority = 10, r.weight = 60, r.port = 5060;
        snprintf(r.target, sizeof r.target, "%s", data);
    } else {
        snprintf(r.target, sizeof r.target, "%s", data);
    }
    return r;
}

static void test_dns_codec(void) {
    static uint8_t b[4096];
    static anet_dns_rr rr[8], in[6];
    char longtxt[600], name[300];
    anet_dns_msg m;
    size_t n, k, i;
    uint8_t want[64];
    /* the query */
    CHECK(anet_dns_encode_query(b, sizeof b, &n, 0xbeef, "Example.COM.", ANET_DNS_AAAA) == ANET_OK && n == 29 &&
              !memcmp(b, "\xbe\xef\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07" "Example\x03" "COM\x00\x00\x1c\x00\x01", 29),
          "query bytes");
    memset(name, 'a', 63), name[63] = 0;
    CHECK(anet_dns_encode_query(b, sizeof b, &n, 1, name, 1) == ANET_OK, "a 63-byte label");
    memset(name, 'a', 64), name[64] = 0;
    CHECK(anet_dns_encode_query(b, sizeof b, &n, 1, name, 1) == ANET_ERR_ARG, "a 64-byte label refused");
    for (i = 0; i < 128; i++) name[2 * i] = 'a', name[2 * i + 1] = '.';
    name[255] = 0;
    CHECK(anet_dns_encode_query(b, sizeof b, &n, 1, name, 1) == ANET_ERR_ARG, "a name over 255 bytes refused");
    CHECK(anet_dns_encode_query(b, sizeof b, &n, 1, "a..b", 1) == ANET_ERR_ARG && anet_dns_encode_query(b, sizeof b, &n, 1, "a b", 1) == ANET_ERR_ARG,
          "empty labels and spaces refused");
    /* a reply with every type, round trip */
    memset(longtxt, 'x', 520), longtxt[520] = 0;
    in[0] = mk_rr("svc.test", ANET_DNS_CNAME, "a.test"), in[1] = mk_rr("a.test", ANET_DNS_A, "192.0.2.7"), in[2] = mk_rr("a.test", ANET_DNS_AAAA, "2001:db8::7");
    in[3] = mk_rr("svc.test", ANET_DNS_TXT, longtxt), in[4] = mk_rr("svc.test", ANET_DNS_SRV, "sip.test"), in[5] = mk_rr("svc.test", ANET_DNS_PTR, "svc.test");
    CHECK(anet_dns_encode_reply(b, sizeof b, &n, 7, "svc.test", ANET_DNS_CNAME, 0, 0, in, 6) == ANET_OK, "encode a reply");
    CHECK(anet_dns_decode_reply(b, n, 7, "SVC.test", ANET_DNS_CNAME, &m, rr, 8, &k) == ANET_OK && k == 6 && m.n_answer == 6, "decode the reply (%u)", (unsigned)k);
    CHECK(!strcmp(rr[0].target, "a.test") && rr[1].ip[3] == 7 && rr[2].ip[15] == 7 && rr[3].txt_len == 520 && rr[4].port == 5060 && rr[4].priority == 10 &&
              !strcmp(rr[4].target, "sip.test") && !strcmp(rr[5].target, "svc.test") && rr[1].ttl == 60,
          "the records");
    CHECK(anet_dns_decode_reply(b, n, 8, "svc.test", ANET_DNS_CNAME, &m, rr, 8, &k) == ANET_ERR_DNS, "another id");
    CHECK(anet_dns_decode_reply(b, n, 7, "other.test", ANET_DNS_CNAME, &m, rr, 8, &k) == ANET_ERR_DNS, "another name");
    CHECK(anet_dns_decode_reply(b, n, 7, "svc.test", ANET_DNS_A, &m, rr, 8, &k) == ANET_ERR_DNS, "another type");
    b[2] &= 0x7f; /* QR off: a query, not a reply */
    CHECK(anet_dns_decode_reply(b, n, 7, "svc.test", ANET_DNS_CNAME, &m, rr, 8, &k) == ANET_ERR_DNS, "QR off");
    b[2] |= 0x80;
    for (i = 0; i < n; i++) /* every truncation fails cleanly */
        CHECK(anet_dns_decode(b, i, &m, rr, 8, &k) != ANET_OK || i >= n, "truncated at %u accepted", (unsigned)i);
    /* compression: hand made, a pointer into the question and one to a suffix */
    n = unhex("0001818000010002000000000377777707657861" "6d706c6503636f6d0000010001c00c000100010000003c00045db8d822" "0161c010000100010000003c00040a000001",
              b);
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_OK && k == 2 && !strcmp(rr[0].name, "www.example.com") && !strcmp(rr[1].name, "a.example.com") &&
              rr[1].ip[0] == 10,
          "compressed names: %s %s", rr[0].name, rr[1].name);
    /* loops and lies */
    n = unhex("123481800001000000000000c00c00010001", b); /* the question points at itself */
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_ERR_DNS, "a self pointer");
    n = unhex("12348180000100000000000001610000010001c00c", b);
    b[12] = 0xc0, b[13] = 0x0e; /* a forward pointer */
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_ERR_DNS, "a forward pointer");
    n = unhex("12348180000100000000000040" "61" "00010001", b); /* label type 0x40 */
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_ERR_DNS, "a reserved label type");
    n = unhex("1234818000010063000000000161000001000" "1", b); /* 99 answers, none there */
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_ERR_DNS, "counts past the end");
    n = unhex("123481800001000100000000016100000100" "01c00c00010001000000010010c0000001", b); /* rdlength past the end */
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_ERR_DNS, "rdlength past the end");
    n = unhex("123481800001000100000000016100000100" "01c00c0001000100000001000500000000ff", b); /* an A record of 5 bytes */
    CHECK(anet_dns_decode(b, n, &m, rr, 8, &k) == ANET_ERR_DNS, "an A record of 5 bytes");
    /* a pointer chain longer than 32 jumps, each strictly backwards */
    memset(b, 0, sizeof b);
    memcpy(b, "\x12\x34\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00", 12);
    b[12] = 1, b[13] = 'a', b[14] = 0;
    for (i = 0; i < 40; i++) b[15 + 2 * i] = 0xc0, b[16 + 2 * i] = (uint8_t)(i ? 15 + 2 * (i - 1) : 12);
    n = 15 + 80;
    b[n - 2] = 0xc0, b[n - 1] = (uint8_t)(15 + 2 * 38);
    /* the question name is the last pointer: 40 jumps back to "a" */
    memmove(b + 12, b + 12, 0);
    {
        uint8_t m2[200];
        size_t q = 0;
        memcpy(m2, b, 12), q = 12;
        m2[4] = 0, m2[5] = 1, m2[6] = 0, m2[7] = 1;
        memcpy(m2 + q, "\x01" "a\x00\x00\x01\x00\x01", 7), q += 7; /* the question "a" at 12 */
        for (i = 0; i < 40; i++) m2[q] = 0xc0, m2[q + 1] = (uint8_t)(i ? q - 2 : 12), q += 2;
        /* the answer's name: the last pointer of the chain */
        m2[q] = 0xc0, m2[q + 1] = (uint8_t)(q - 2), q += 2;
        memcpy(m2 + q, "\x00\x01\x00\x01\x00\x00\x00\x01\x00\x04\x01\x02\x03\x04", 14), q += 14;
        CHECK(anet_dns_decode(m2, q, &m, rr, 8, &k) == ANET_ERR_DNS, "41 jumps refused");
    }
    unhex("0001", want);
    (void)want;
}

/* ------------------------------------------------------------------ inflate */

static int inflate_stream(int fmt, const uint8_t *in, size_t n, size_t step, size_t room, uint8_t *out, size_t cap, size_t *len) {
    anet_inflate *z;
    size_t off = 0, o = 0;
    int rc = anet_inflate_new(&z, fmt, 0);
    if (rc) return rc;
    for (;;) {
        size_t used, made, give = n - off < step ? n - off : step, r = cap - o < room ? cap - o : room;
        rc = anet_inflate_run(z, in + off, give, &used, out + o, r, &made);
        off += used, o += made;
        if (rc < 0) break;
        if (off == n && !made && !used) {
            rc = anet_inflate_finish(z);
            break;
        }
    }
    anet_inflate_free(z);
    *len = o;
    return rc;
}

static void test_inflate(void) {
    static uint8_t in[8192], text[4096], plain[1024];
    static const struct {
        const char *hex;
        int fmt;
        int what; /* 0 text, 1 plain, 2 text[0..300), 3 hello */
    } v[] = {{GZ_DYN, ANET_INFLATE_GZIP, 0}, {GZ_STORED, ANET_INFLATE_GZIP, 1}, {GZ_TWO, ANET_INFLATE_GZIP, 0}, {ZL_TEXT, ANET_INFLATE_ZLIB, 0},
             {RAW_FIXED, ANET_INFLATE_RAW, 3},  {GZ_FLAGS, ANET_INFLATE_GZIP, 2}, {GZ_DYN, ANET_INFLATE_AUTO, 0}, {ZL_TEXT, ANET_INFLATE_AUTO, 0},
             {RAW_FIXED, ANET_INFLATE_AUTO, 3}};
    static const char hello[] = "hello hello hello hello, acuens-net!";
    size_t tl = unhex(TEXT_HEX, text), pl = unhex(PLAIN_HEX, plain), i, n, len;
    uint8_t *out;
    int rc;
    for (i = 0; i < sizeof v / sizeof *v; i++) {
        const uint8_t *want = v[i].what == 1 ? plain : v[i].what == 3 ? (const uint8_t *)hello : text;
        size_t wl = v[i].what == 0 ? tl : v[i].what == 1 ? pl : v[i].what == 2 ? 300 : sizeof hello - 1;
        n = unhex(v[i].hex, in);
        rc = anet_inflate_buf(v[i].fmt, in, n, 1 << 20, &out, &len);
        CHECK(rc == ANET_OK && len == wl && !memcmp(out, want, wl), "inflate vector %u: rc %d, %u bytes", (unsigned)i, rc, (unsigned)len);
        anet_free(out);
        rc = inflate_stream(v[i].fmt, in, n, 1, 1, big, sizeof big, &len); /* a byte in, a byte out */
        CHECK(rc == ANET_OK && len == wl && !memcmp(big, want, wl), "inflate vector %u byte by byte: rc %d", (unsigned)i, rc);
        rc = inflate_stream(v[i].fmt, in, n, 7, 13, big, sizeof big, &len);
        CHECK(rc == ANET_OK && len == wl && !memcmp(big, want, wl), "inflate vector %u by 7 / 13: rc %d", (unsigned)i, rc);
    }
    /* checksums and lengths */
    n = unhex(GZ_DYN, in);
    in[n - 5] ^= 0x40;
    CHECK(anet_inflate_buf(ANET_INFLATE_GZIP, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS, "a bad CRC-32");
    n = unhex(GZ_DYN, in);
    in[n - 2] ^= 1;
    CHECK(anet_inflate_buf(ANET_INFLATE_GZIP, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS, "a bad ISIZE");
    n = unhex(ZL_TEXT, in);
    in[n - 1] ^= 1;
    CHECK(anet_inflate_buf(ANET_INFLATE_ZLIB, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS, "a bad Adler-32");
    n = unhex(ZL_TEXT, in);
    in[1] ^= 1;
    CHECK(anet_inflate_buf(ANET_INFLATE_ZLIB, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS, "a bad zlib header check");
    n = unhex(GZ_FLAGS, in);
    for (i = 0; i < n; i++) { /* every cut */
        rc = anet_inflate_buf(ANET_INFLATE_GZIP, in, i, 1 << 20, &out, &len);
        CHECK(rc == ANET_ERR_DECOMPRESS, "gzip cut at %u: %d", (unsigned)i, rc);
        if (rc == ANET_OK) anet_free(out);
    }
    n = unhex(ZL_TEXT, in);
    in[n++] = 0;
    CHECK(anet_inflate_buf(ANET_INFLATE_ZLIB, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS, "a byte after the zlib stream");
    n = unhex(GZ_DYN, in);
    in[n++] = 'x';
    CHECK(anet_inflate_buf(ANET_INFLATE_GZIP, in, n, 1 << 20, &out, &len) == ANET_ERR_DECOMPRESS, "junk after a gzip member");
    /* the limit (a bomb), a reserved block type, a distance before the start, an over-subscribed code */
    n = unhex(GZ_DYN, in);
    CHECK(anet_inflate_buf(ANET_INFLATE_GZIP, in, n, 1000, &out, &len) == ANET_ERR_LIMIT, "max_out");
    CHECK(anet_inflate_buf(ANET_INFLATE_GZIP, in, n, tl, &out, &len) == ANET_OK && len == tl, "max_out exactly");
    anet_free(out);
    memset(in, 0, 200);
    in[0] = 0x07; /* final, type 3 */
    CHECK(anet_inflate_buf(ANET_INFLATE_RAW, in, 4, 0, &out, &len) == ANET_ERR_DECOMPRESS, "block type 3");
    /* fixed: literal 'a' (01100001 + 0x30 = 10010001), then length 3 distance 2 */
    {
        uint32_t bb = 0;
        int bc = 0;
        size_t o = 0;
#define PB(v, nb)                                                                                                                          \
    do {                                                                                                                                   \
        bb |= (uint32_t)(v) << bc, bc += (nb);                                                                                             \
        while (bc >= 8) in[o++] = (uint8_t)bb, bb >>= 8, bc -= 8;                                                                          \
    } while (0)
        PB(3, 3);    /* final, fixed */
        PB(0x89, 8); /* 'a' = 0x91 reversed */
        PB(0x20, 7); /* length 3: symbol 257 = 0000001, reversed 1000000 */
        PB(0x08, 5); /* distance 2: code 1 = 00001, reversed 10000 */
        PB(0, 7);
        if (bc) in[o++] = (uint8_t)bb;
#undef PB
        CHECK(anet_inflate_buf(ANET_INFLATE_RAW, in, o, 0, &out, &len) == ANET_ERR_DECOMPRESS, "a distance before the first byte");
    }
    in[0] = 0x05, in[1] = 0xe0, in[2] = 0xff, in[3] = 0xff, in[4] = 0xff, in[5] = 0xff; /* dynamic: 19 code-length codes of length 7 */
    CHECK(anet_inflate_buf(ANET_INFLATE_RAW, in, 16, 0, &out, &len) == ANET_ERR_DECOMPRESS, "an over-subscribed code");
    in[0] = 0x01, in[1] = 0x05, in[2] = 0x00, in[3] = 0x00, in[4] = 0x00; /* stored: LEN 5, NLEN not its complement */
    CHECK(anet_inflate_buf(ANET_INFLATE_RAW, in, 10, 0, &out, &len) == ANET_ERR_DECOMPRESS, "stored LEN / NLEN");
    CHECK(anet_crc32(0, "123456789", 9) == 0xcbf43926u && anet_adler32(1, "Wikipedia", 9) == 0x11e60398u, "check values");
}

/* ------------------------------------------------------------------ HPACK */

typedef struct hv {
    const char *hex;
    size_t n;
    anet_header h[8];
    size_t table;
} hv;

static void hpack_seq(const char *what, const hv *v, size_t nv, size_t table, int huff) {
    anet_hpack *e = 0, *d = 0;
    static uint8_t blk[512], want[512];
    static char store[4096];
    anet_header got[16];
    size_t i, j, len, wl, c;
    anet_hpack_new(&e, table), anet_hpack_new(&d, table);
    for (i = 0; i < nv; i++) {
        int rc = anet_hpack_encode(e, v[i].h, v[i].n, huff, blk, sizeof blk, &len);
        wl = unhex(v[i].hex, want);
        CHECK(rc == ANET_OK && len == wl && !memcmp(blk, want, wl), "%s.%u encode", what, (unsigned)i + 1);
        rc = anet_hpack_decode(d, want, wl, got, 16, &c, store, sizeof store);
        CHECK(rc == ANET_OK && c == v[i].n, "%s.%u decode %d", what, (unsigned)i + 1, rc);
        for (j = 0; !rc && j < c && j < v[i].n; j++)
            CHECK(!strcmp(got[j].name, v[i].h[j].name) && !strcmp(got[j].value, v[i].h[j].value), "%s.%u field %u", what, (unsigned)i + 1, (unsigned)j);
        CHECK(anet_hpack_table_size(e) == v[i].table && anet_hpack_table_size(d) == v[i].table, "%s.%u table %u / %u, want %u", what, (unsigned)i + 1,
              (unsigned)anet_hpack_table_size(e), (unsigned)anet_hpack_table_size(d), (unsigned)v[i].table);
    }
    anet_hpack_free(e), anet_hpack_free(d);
}

static int hdec(const char *hex, size_t table) {
    static uint8_t b[256];
    static char store[1024];
    anet_header h[8];
    size_t c, n = unhex(hex, b);
    anet_hpack *d = 0;
    int rc;
    anet_hpack_new(&d, table);
    rc = anet_hpack_decode(d, b, n, h, 8, &c, store, sizeof store);
    anet_hpack_free(d);
    return rc;
}

static void test_hpack(void) {
#define R1 {":method", "GET"}, {":scheme", "http"}, {":path", "/"}, {":authority", "www.example.com"}
#define R3 {":method", "GET"}, {":scheme", "https"}, {":path", "/index.html"}, {":authority", "www.example.com"}, {"custom-key", "custom-value"}
#define S1 {":status", "302"}, {"cache-control", "private"}, {"date", "Mon, 21 Oct 2013 20:13:21 GMT"}, {"location", "https://www.example.com"}
#define S2 {":status", "307"}, {"cache-control", "private"}, {"date", "Mon, 21 Oct 2013 20:13:21 GMT"}, {"location", "https://www.example.com"}
#define S3                                                                                                                                 \
    {":status", "200"}, {"cache-control", "private"}, {"date", "Mon, 21 Oct 2013 20:13:22 GMT"}, {"location", "https://www.example.com"},  \
        {"content-encoding", "gzip"}, {"set-cookie", "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1"}
    static const hv c3[3] = {{"828684410f7777772e6578616d706c652e636f6d", 4, {R1}, 57},
                             {"828684be58086e6f2d6361636865", 5, {R1, {"cache-control", "no-cache"}}, 110},
                             {"828785bf400a637573746f6d2d6b65790c637573746f6d2d76616c7565", 5, {R3}, 164}};
    static const hv c4[3] = {{"828684418cf1e3c2e5f23a6ba0ab90f4ff", 4, {R1}, 57},
                             {"828684be5886a8eb10649cbf", 5, {R1, {"cache-control", "no-cache"}}, 110},
                             {"828785bf408825a849e95ba97d7f8925a849e95bb8e8b4bf", 5, {R3}, 164}};
    static const hv c5[3] = {{"4803333032580770726976617465611d4d6f6e2c203231204f637420323031332032303a31333a323120474d546e1768747470733a2f2f7777772e6578616d"
                              "706c652e636f6d",
                              4,
                              {S1},
                              222},
                             {"4803333037c1c0bf", 4, {S2}, 222},
                             {"88c1611d4d6f6e2c203231204f637420323031332032303a31333a323220474d54c05a04677a69707738666f6f3d4153444a4b48514b425a584f515745"
                              "4f50495541585157454f49553b206d61782d6167653d333630303b2076657273696f6e3d31",
                              6,
                              {S3},
                              215}};
    static const hv c6[3] = {{"488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3", 4, {S1}, 222},
                             {"4883640effc1c0bf", 4, {S2}, 222},
                             {"88c16196d07abe941054d444a8200595040b8166e084a62d1bffc05a839bd9ab77ad94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270"
                              "fb5291f9587316065c003ed4ee5b1063d5007",
                              6,
                              {S3},
                              215}};
    static const hv c21[1] = {{"400a637573746f6d2d6b65790d637573746f6d2d686561646572", 1, {{"custom-key", "custom-header"}}, 55}};
    static const hv c24[1] = {{"82", 1, {{":method", "GET"}}, 0}};
    anet_hpack *e = 0, *d = 0;
    uint8_t blk[64];
    char store[256], s[64];
    anet_header h[4];
    size_t len, c;
    hpack_seq("C.2.1", c21, 1, 4096, 0);
    hpack_seq("C.2.4", c24, 1, 4096, 0);
    hpack_seq("C.3", c3, 3, 4096, 0);
    hpack_seq("C.4", c4, 3, 4096, 1);
    hpack_seq("C.5", c5, 3, 256, 0);
    hpack_seq("C.6", c6, 3, 256, 1);
    /* C.2.2, C.2.3: representations the encoder does not choose, decoded */
    CHECK(hdec("040c2f73616d706c652f70617468", 4096) == ANET_OK, "C.2.2");
    CHECK(hdec("100870617373776f726406736563726574", 4096) == ANET_OK, "C.2.3");
    /* C.1: integers (5-bit prefix through a size update; 7-bit through an index) */
    anet_hpack_new(&e, 4096), anet_hpack_new(&d, 4096);
    anet_hpack_set_max(e, 10);
    CHECK(anet_hpack_encode(e, h, 0, 0, blk, sizeof blk, &len) == ANET_OK && len == 1 && blk[0] == 0x2a, "C.1.1: 10 in 5 bits");
    anet_hpack_set_max(e, 1337);
    CHECK(anet_hpack_encode(e, h, 0, 0, blk, sizeof blk, &len) == ANET_OK && len == 3 && blk[0] == 0x3f && blk[1] == 0x9a && blk[2] == 0x0a,
          "C.1.2: 1337 in 5 bits");
    CHECK(anet_hpack_decode(d, (const uint8_t *)"\xaa", 1, h, 4, &c, store, sizeof store) == ANET_OK && c == 1 && !strcmp(h[0].name, "if-range"), "C.1.3: 42");
    /* never indexed: authorization */
    h[0].name = "authorization", h[0].value = "secret";
    CHECK(anet_hpack_encode(e, h, 1, 0, blk, sizeof blk, &len) == ANET_OK && (blk[0] & 0xf0) == 0x10 && anet_hpack_table_size(e) == 0,
          "authorization never indexed");
    anet_hpack_free(e), anet_hpack_free(d);
    /* strict Huffman and decoder limits */
    CHECK(anet_huffman_decode((const uint8_t *)"\x1f\xff", 2, s, sizeof s, &len) == ANET_ERR_H2, "padding over 7 bits");
    CHECK(anet_huffman_decode((const uint8_t *)"\x1e", 1, s, sizeof s, &len) == ANET_ERR_H2, "padding with a zero bit");
    CHECK(anet_huffman_decode((const uint8_t *)"\xff\xff\xff\xff", 4, s, sizeof s, &len) == ANET_ERR_H2, "EOS in the string");
    CHECK(anet_huffman_decode((const uint8_t *)"\x1f", 1, s, sizeof s, &len) == ANET_OK && len == 1 && s[0] == 'a', "'a' with 3 bits of padding");
    CHECK(anet_huffman_encode("www.example.com", 15, blk, 4, &len) == ANET_ERR_LIMIT, "Huffman encode limit");
    CHECK(hdec("3fe11f", 4096) == ANET_OK && hdec("3fe21f", 4096) != ANET_OK, "a size update of 4096 taken, 4097 refused");
    CHECK(hdec("823f", 4096) != ANET_OK, "a size update after a field");
    CHECK(hdec("80", 4096) != ANET_OK, "index 0");
    CHECK(hdec("be", 4096) != ANET_OK, "index past the table");
    CHECK(hdec("ffffffffffff7f", 4096) != ANET_OK, "an integer overflow");
    CHECK(hdec("400a637573746f6d2d6b6579ff", 4096) != ANET_OK, "a string past the block");
    CHECK(hdec("400178017900", 4096) == ANET_ERR_H2, "a NUL in a value is malformed");
}

/* ------------------------------------------------------------------ HTTP/2 sessions in memory */

typedef struct hpeer {
    anet_h2 *h;
    struct hpeer *other;
    int server, heads, ends, resets, goaways, pings, settings, closed;
    uint32_t last_code, reset_ids[64];
    size_t got[64];
    uint32_t sum[64];
    int body_len; /* the server answers each request with this many bytes */
    int trailers;
    size_t hn_count; /* the field names of the last HEADERS (the first 4) */
    char hn[4][16];
} hpeer;

static int hp_cb(void *ctx, const anet_h2_event *ev) {
    hpeer *p = (hpeer *)ctx;
    uint32_t id = ev->stream;
    size_t i;
    switch (ev->type) {
    case ANET_H2_HEADERS:
    case ANET_H2_DATA:
        if (ev->type == ANET_H2_HEADERS)
            for (p->heads++, p->hn_count = 0; p->hn_count < ev->n_headers && p->hn_count < 4; p->hn_count++)
                snprintf(p->hn[p->hn_count], sizeof p->hn[0], "%s", ev->headers[p->hn_count].name);
        if (p->server && ev->end_stream && p->body_len >= 0) { /* the request is whole: the answer */
            static const anet_header resp[2] = {{":status", "200"}, {"content-type", "application/octet-stream"}};
            static const anet_header tr[1] = {{"x-checksum", "ok"}};
            uint8_t *b = big3;
            for (i = 0; i < (size_t)p->body_len; i++) b[i] = pat(i, id);
            anet_h2_response(p->h, id, resp, 2, 0);
            if (p->trailers) anet_h2_data(p->h, id, b, (size_t)p->body_len, 0), anet_h2_trailers(p->h, id, tr, 1);
            else anet_h2_data(p->h, id, b, (size_t)p->body_len, 1);
            break;
        }
        if (p->server || ev->type == ANET_H2_HEADERS) {
            if (!p->server && ev->end_stream) p->ends++;
            break;
        }
        if (id / 2 < 64) {
            for (i = 0; i < ev->len; i++) p->sum[id / 2] += (uint32_t)(ev->data[i] == pat(p->got[id / 2] + i, id));
            p->got[id / 2] += ev->len;
        }
        if (ev->end_stream) p->ends++;
        break;
    case ANET_H2_RESET:
        if (p->resets < 64) p->reset_ids[p->resets] = id;
        p->resets++, p->last_code = ev->error_code;
        break;
    case ANET_H2_GOAWAY: p->goaways++, p->last_code = ev->error_code; break;
    case ANET_H2_PING_ACK: p->pings++; break;
    case ANET_H2_SETTINGS: p->settings++; break;
    case ANET_H2_CLOSED: p->closed++; break;
    default: break;
    }
    return 0;
}

/* everything each side has to say, until both are quiet: rounds, or -1 when one fails */
static int hp_pump(hpeer *a, hpeer *b, size_t chunk) {
    int rounds = 0;
    for (;;) {
        int moved = 0, k;
        for (k = 0; k < 2; k++) {
            hpeer *from = k ? b : a, *to = k ? a : b;
            const uint8_t *p;
            size_t n;
            if (anet_h2_out(from->h, &p, &n) != ANET_OK) return -1;
            if (!n) continue;
            if (n > chunk) n = chunk;
            if (anet_h2_recv(to->h, p, n) != ANET_OK) return -1;
            anet_h2_out_commit(from->h, n);
            moved = 1;
        }
        if (!moved) return rounds;
        if (++rounds > 200000) return -1;
    }
}

static void hp_pair(hpeer *c, hpeer *s, const anet_h2_settings *cs, const anet_h2_settings *ss) {
    memset(c, 0, sizeof *c), memset(s, 0, sizeof *s);
    s->server = 1;
    anet_h2_new(&c->h, 0, cs, hp_cb, c);
    anet_h2_new(&s->h, 1, ss, hp_cb, s);
    c->other = s, s->other = c;
}

static void hp_free(hpeer *c, hpeer *s) { anet_h2_free(c->h), anet_h2_free(s->h); }

static void req_headers(anet_header *h, const char *path) {
    h[0].name = ":method", h[0].value = "GET", h[1].name = ":scheme", h[1].value = "https";
    h[2].name = ":authority", h[2].value = "a.test", h[3].name = ":path", h[3].value = path;
}

/* a raw client: the preface, SETTINGS, and frames of our making */
static anet_buf raw;
static anet_hpack *renc;

static void raw_frame(int type, int flags, uint32_t id, const void *p, size_t n) {
    uint8_t h[9];
    h[0] = (uint8_t)(n >> 16), h[1] = (uint8_t)(n >> 8), h[2] = (uint8_t)n, h[3] = (uint8_t)type, h[4] = (uint8_t)flags;
    h[5] = (uint8_t)(id >> 24), h[6] = (uint8_t)(id >> 16), h[7] = (uint8_t)(id >> 8), h[8] = (uint8_t)id;
    anet_buf_put(&raw, h, 9);
    if (n) anet_buf_put(&raw, p, n);
}

static void raw_start(void) {
    raw.n = 0;
    anet_hpack_free(renc), renc = 0;
    anet_hpack_new(&renc, 4096);
    anet_buf_put(&raw, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24);
    raw_frame(4, 0, 0, 0, 0);
}

static void raw_headers(uint32_t id, int flags, const anet_header *h, size_t n) {
    uint8_t b[1024];
    size_t len;
    anet_hpack_encode(renc, h, n, 0, b, sizeof b, &len);
    raw_frame(1, flags, id, b, len);
}

/* a server session fed raw: its recv status and what it reported */
static int raw_run(hpeer *s) {
    int rc;
    memset(s, 0, sizeof *s);
    s->server = 1;
    anet_h2_new(&s->h, 1, 0, hp_cb, s);
    rc = anet_h2_recv(s->h, raw.p, raw.n);
    return rc;
}

/* DATA that waits in a session: never taken for a flood, the streams in turn, dropped with its stream */
static void test_h2_queues(void) {
    static const anet_header ok[1] = {{":status", "200"}};
    hpeer c, s;
    anet_header h[4];
    anet_h2_settings st;
    const uint8_t *p;
    uint32_t ids[20];
    size_t n, i, q, least;
    int k, rc = 0;
    memset(&st, 0, sizeof st);
    st.initial_window_size = 4u << 20;
    hp_pair(&c, &s, &st, 0);
    s.body_len = -1; /* answered here */
    req_headers(h, "/");
    for (i = 0; i < 20; i++) anet_h2_request(c.h, h, 4, 0, &ids[i]);
    hp_pump(&c, &s, 1 << 20);
    for (i = 0; i < 20; i++) rc |= anet_h2_response(s.h, ids[i], ok, 1, 0) | anet_h2_data(s.h, ids[i], big, 200000, 1);
    n = anet_h2_queued(s.h, 0);
    CHECK(!rc && n > 20 * 200000 && n < 20 * 200000 + 2000, "4 MB queued on 20 streams: %u", (unsigned)n);
    /* a piece at a time: a little is framed, and every stream moves on */
    for (k = 0; k < 10; k++) {
        CHECK(anet_h2_out_most(s.h, &p, &n, 65536) == ANET_OK && n >= 65536 && n < 65536 + 16384 + 9, "a piece: %u bytes", (unsigned)n);
        anet_h2_recv(c.h, p, n), anet_h2_out_commit(s.h, n);
    }
    for (least = 200000, i = 0; i < 20; i++) least = ANET_MIN(least, c.got[ids[i] / 2]);
    CHECK(least >= 16384, "the slowest of 20 streams has %u bytes after 640 KB", (unsigned)least);
    q = anet_h2_queued(s.h, 0);
    anet_h2_reset(c.h, ids[3], 8), anet_h2_out(c.h, &p, &n), anet_h2_recv(s.h, p, n);
    CHECK(s.resets == 1 && anet_h2_queued(s.h, 0) + 100000 < q, "a reset drops what waited: %u, then %u bytes", (unsigned)q, (unsigned)anet_h2_queued(s.h, 0));
    hp_free(&c, &s);
    /* all of it at once, as anet_h2_out always did; committed in part, and then what a peer says is no flood */
    for (k = 0; k < 2; k++) {
        hp_pair(&c, &s, &st, 0);
        s.body_len = -1;
        anet_h2_request(c.h, h, 4, 1, &ids[0]);
        hp_pump(&c, &s, 1 << 20);
        anet_h2_response(s.h, ids[0], ok, 1, 0);
        for (i = 0; i < 3; i++) anet_h2_data(s.h, ids[0], big, sizeof big, i == 2);
        rc = anet_h2_out(s.h, &p, &n);
        CHECK(rc == ANET_OK && n > 3 * sizeof big, "3 MiB framed at once: %u", (unsigned)n);
        anet_h2_out_commit(s.h, 131072);
        raw.n = 0;
        raw_frame(4, 1, 0, 0, 0);
        for (i = 0; i < (k ? 70000u : 100u); i++) raw_frame(6, 0, 0, "12345678", 8);
        rc = anet_h2_recv(s.h, raw.p, raw.n);
        CHECK(k ? rc == ANET_ERR_H2 && anet_h2_goaway_code(s.h) == 11 : rc == ANET_OK, "%u PINGs behind 3 MiB of DATA: %d, GOAWAY %u", k ? 70000u : 100u, rc,
              anet_h2_goaway_code(s.h));
        q = anet_h2_queued(s.h, 0);
        CHECK(q < 3 * sizeof big + 1400000, "and %u bytes queued", (unsigned)q);
        hp_free(&c, &s);
    }
}

static void test_h2(void) {
    hpeer c, s;
    anet_header h[8], bad[8];
    anet_h2_settings small;
    uint32_t ids[32], id;
    size_t i, done;
    int rounds, rc, stalled = 0;
    uint8_t w[8];
    /* 32 streams at once, 70000 bytes each: flow control from the default windows of 65535 */
    hp_pair(&c, &s, 0, 0);
    s.body_len = 70000;
    for (i = 0; i < 32; i++) {
        req_headers(h, "/s");
        rc = anet_h2_request(c.h, h, 4, 1, &ids[i]);
        CHECK(rc == ANET_OK && ids[i] == 1 + 2 * i, "request %u: %d", (unsigned)i, rc);
    }
    for (rounds = 0; rounds < 100000; rounds++) { /* hand over a little at a time, watching for a stall */
        const uint8_t *p;
        size_t n, k;
        int moved = 0;
        for (k = 0; k < 2; k++) {
            hpeer *from = k ? &s : &c, *to = k ? &c : &s;
            anet_h2_out(from->h, &p, &n);
            if (!n) continue;
            anet_h2_recv(to->h, p, n);
            anet_h2_out_commit(from->h, n);
            moved = 1;
            if (k && !stalled)
                for (i = 0; i < 32; i++)
                    if (anet_h2_queued(s.h, ids[i]) > 0) stalled = 1; /* data waits for a WINDOW_UPDATE */
        }
        if (!moved) break;
    }
    for (i = 0, done = 0; i < 32; i++) done += c.got[ids[i] / 2] == 70000 && c.sum[ids[i] / 2] == 70000;
    CHECK(done == 32 && c.ends == 32, "32 streams of 70000 bytes: %u whole, %d ended", (unsigned)done, c.ends);
    CHECK(stalled, "the server waited for WINDOW_UPDATE (flow control)");
    CHECK(anet_h2_active(c.h) == 0 && anet_h2_active(s.h) == 0, "all streams closed: %u / %u", (unsigned)anet_h2_active(c.h), (unsigned)anet_h2_active(s.h));
    /* PING, RST_STREAM, trailers, GOAWAY */
    memcpy(w, "acuens!!", 8);
    anet_h2_ping(c.h, w);
    hp_pump(&c, &s, 1 << 20);
    CHECK(c.pings == 1, "PING acknowledged");
    s.body_len = 10, s.trailers = 1;
    req_headers(h, "/t");
    anet_h2_request(c.h, h, 4, 1, &id);
    hp_pump(&c, &s, 1 << 20);
    CHECK(c.got[id / 2] == 10 && c.heads >= 34, "a response with trailers");
    req_headers(h, "/r");
    anet_h2_request(c.h, h, 4, 0, &id); /* the request stays open */
    hp_pump(&c, &s, 1 << 20);
    anet_h2_reset(c.h, id, 8);
    hp_pump(&c, &s, 1 << 20);
    CHECK(s.resets == 1 && s.reset_ids[0] == id && s.last_code == 8, "RST_STREAM reached the server");
    anet_h2_goaway(s.h, 0);
    hp_pump(&c, &s, 1 << 20);
    CHECK(c.goaways == 1 && !anet_h2_can_open(c.h) && anet_h2_request(c.h, h, 4, 1, &id) == ANET_ERR_STATE, "GOAWAY stops new streams");
    hp_free(&c, &s);
    /* a request body larger than the server's window, through a small frame size */
    memset(&small, 0, sizeof small);
    small.initial_window_size = 1000;
    hp_pair(&c, &s, 0, &small);
    s.body_len = 1;
    h[0].name = ":method", h[0].value = "POST", h[1].name = ":scheme", h[1].value = "http", h[2].name = ":authority", h[2].value = "a", h[3].name = ":path",
    h[3].value = "/u";
    anet_h2_request(c.h, h, 4, 0, &id);
    anet_h2_data(c.h, id, big, 300000, 1);
    hp_pump(&c, &s, 777);
    CHECK(c.ends == 1 && anet_h2_queued(c.h, id) == 0, "a 300000-byte upload through a 1000-byte window");
    hp_free(&c, &s);
    /* headers the client may not send */
    hp_pair(&c, &s, 0, 0);
    req_headers(bad, "/");
    bad[4].name = "X-Upper", bad[4].value = "1";
    CHECK(anet_h2_request(c.h, bad, 5, 1, &id) == ANET_ERR_ARG, "upper case refused on the way out");
    bad[4].name = "connection", bad[4].value = "close";
    CHECK(anet_h2_request(c.h, bad, 5, 1, &id) == ANET_ERR_ARG, "connection refused on the way out");
    CHECK(anet_h2_request(c.h, bad, 3, 1, &id) == ANET_ERR_ARG, "no :path refused on the way out");
    hp_free(&c, &s);
    /* the same arriving at a server: stream errors */
    {
        static const char *const what[] = {"upper case", "no :path", "pseudo after regular", "connection", "te: gzip", "two :method", ":status in a request"};
        int k;
        for (k = 0; k < 7; k++) {
            size_t n = 4;
            req_headers(bad, "/");
            if (k == 0) bad[n].name = "X-Upper", bad[n++].value = "1";
            if (k == 1) n = 3;
            if (k == 2) bad[0].name = "accept", bad[0].value = "*/*", bad[n].name = ":method", bad[n++].value = "GET";
            if (k == 3) bad[n].name = "connection", bad[n++].value = "keep-alive";
            if (k == 4) bad[n].name = "te", bad[n++].value = "gzip";
            if (k == 5) bad[n].name = ":method", bad[n++].value = "PUT";
            if (k == 6) bad[n].name = ":status", bad[n++].value = "200";
            raw_start();
            raw_headers(1, 5, bad, n);
            rc = raw_run(&s);
            CHECK(rc == ANET_OK && s.heads == 0 && anet_h2_active(s.h) == 0, "%s: a stream error, rc %d heads %d", what[k], rc, s.heads);
            anet_h2_free(s.h);
        }
    }
    /* RFC 9113 8.1.1: content-length well formed, and the DATA add up to it (HEAD, 204 and 304 have no body) */
    {
        static const struct {
            const char *method, *status, *cl1, *cl2;
            int data; /* DATA bytes after the HEADERS; -1: END_STREAM on the HEADERS, no DATA */
            int whole;
        } rs[] = {{"GET", "200", "4", 0, 4, 1},    {"GET", "200", 0, 0, 4, 1},      {"GET", "200", "abc", 0, 4, 0},  {"GET", "200", "", 0, 4, 0},
                  {"GET", "200", "4", "5", 4, 0},  {"GET", "200", "4", "4", 4, 1},  {"GET", "200", "10", 0, 4, 0},   {"GET", "200", "2", 0, 4, 0},
                  {"GET", "200", "10", 0, -1, 0},  {"HEAD", "200", "10", 0, -1, 1}, {"GET", "204", "10", 0, -1, 1},  {"GET", "304", "10", 0, -1, 1},
                  {"HEAD", "200", "x", 0, -1, 0},  {"HEAD", "200", "10", 0, 4, 0},  {"GET", "204", 0, 0, 4, 0},      {"GET", "304", "10", 0, 4, 0},
                  {"HEAD", "200", "10", 0, 0, 1},  {"GET", "204", 0, 0, 0, 1},      {"GET", "304", "4", 0, 0, 1}};
        size_t k, nh;
        for (k = 0; k < sizeof rs / sizeof *rs; k++) { /* a client answered with frames of our making */
            anet_header rh[3];
            memset(&c, 0, sizeof c);
            anet_h2_new(&c.h, 0, 0, hp_cb, &c);
            req_headers(h, "/");
            h[0].value = rs[k].method;
            anet_h2_request(c.h, h, 4, 1, &id);
            raw.n = 0;
            anet_hpack_free(renc), renc = 0;
            anet_hpack_new(&renc, 4096);
            raw_frame(4, 0, 0, 0, 0);
            nh = 0;
            rh[nh].name = ":status", rh[nh++].value = rs[k].status;
            if (rs[k].cl1) rh[nh].name = "content-length", rh[nh++].value = rs[k].cl1;
            if (rs[k].cl2) rh[nh].name = "content-length", rh[nh++].value = rs[k].cl2;
            raw_headers(id, rs[k].data >= 0 ? 4 : 5, rh, nh);
            if (rs[k].data >= 0) raw_frame(0, 1, id, big, (size_t)rs[k].data);
            rc = anet_h2_recv(c.h, raw.p, raw.n);
            CHECK(rc == ANET_OK && (rs[k].whole ? c.ends == 1 && !c.resets : !c.ends && c.resets == 1 && c.last_code == 1),
                  "%s answered %s, content-length %s%s%s, DATA %d: %s (rc %d, ends %d, resets %d)", rs[k].method, rs[k].status,
                  rs[k].cl1 ? rs[k].cl1 : "none", rs[k].cl2 ? " and " : "", rs[k].cl2 ? rs[k].cl2 : "", rs[k].data,
                  rs[k].whole ? "whole" : "a stream error", rc, c.ends, c.resets);
            anet_h2_free(c.h);
        }
    }
    {
        static const struct {
            const char *cl;
            size_t data;
            int end_on_headers, ok;
        } qs[] = {{"3", 3, 0, 1}, {"abc", 0, 1, 0}, {"5", 3, 0, 0}, {"3", 5, 0, 0}, {"5", 0, 1, 0}, {"0", 0, 1, 1}, {"3, 3", 3, 0, 1}, {"3,", 3, 0, 0}};
        size_t k;
        for (k = 0; k < sizeof qs / sizeof *qs; k++) { /* a server fed requests of our making */
            raw_start();
            req_headers(h, "/u");
            h[0].value = "POST", h[4].name = "content-length", h[4].value = qs[k].cl;
            raw_headers(1, qs[k].end_on_headers ? 5 : 4, h, 5);
            if (!qs[k].end_on_headers) raw_frame(0, 1, 1, big, qs[k].data);
            rc = raw_run(&s);
            CHECK(rc == ANET_OK && (qs[k].ok ? !s.resets && s.heads == 1 : s.resets == 1 && anet_h2_active(s.h) == 0), /* taken: delivered, answer queued */
                  "a request with content-length %s and %u DATA bytes: %s (rc %d, resets %d)", qs[k].cl, (unsigned)qs[k].data, qs[k].ok ? "taken" : "refused",
                  rc, s.resets);
            anet_h2_free(s.h);
        }
    }
    { /* RFC 9110 6.5.1: no content-length in trailers, sent or received */
        static const anet_header cl_tr[1] = {{"content-length", "0"}}, ok_tr[1] = {{"x-checksum", "ok"}};
        int k;
        hp_pair(&c, &s, 0, 0);
        req_headers(h, "/t");
        h[0].value = "POST";
        CHECK(anet_h2_request(c.h, h, 4, 0, &id) == ANET_OK && anet_h2_trailers(c.h, id, cl_tr, 1) == ANET_ERR_ARG &&
                  anet_h2_trailers(c.h, id, ok_tr, 1) == ANET_OK,
              "content-length refused in trailers on the way out");
        hp_free(&c, &s);
        for (k = 0; k < 2; k++) {
            raw_start();
            req_headers(h, "/t");
            h[0].value = "POST";
            raw_headers(1, 4, h, 4);
            raw_headers(1, 5, k ? cl_tr : ok_tr, 1);
            rc = raw_run(&s);
            CHECK(rc == ANET_OK && (k ? s.resets == 1 && s.heads == 1 : !s.resets && s.heads == 2), "trailers %s: %s (resets %d, heads %d)",
                  k ? "with content-length" : "of a checksum", k ? "a stream error" : "taken", s.resets, s.heads);
            anet_h2_free(s.h);
        }
    }
    { /* a session past repair (a connection error): no response, no trailers on a stream still open */
        static const anet_header resp[1] = {{":status", "200"}}, tr[1] = {{"x-a", "1"}};
        raw_start();
        req_headers(h, "/e");
        raw_headers(1, 4, h, 4);
        raw_frame(8, 0, 0, "\x00\x00\x00\x00", 4); /* WINDOW_UPDATE of 0 */
        rc = raw_run(&s);
        CHECK(rc == ANET_ERR_H2 && s.heads == 1 && anet_h2_response(s.h, 1, resp, 1, 0) == ANET_ERR_H2 && anet_h2_trailers(s.h, 1, tr, 1) == ANET_ERR_H2,
              "after a connection error: anet_h2_response and anet_h2_trailers say ANET_ERR_H2 (rc %d)", rc);
        anet_h2_free(s.h);
    }
    /* connection errors: rapid reset, CONTINUATION flood, windows, frames */
    raw_start();
    for (i = 0; i < 250; i++) {
        uint8_t cancel[4] = {0, 0, 0, 8};
        req_headers(h, "/");
        raw_headers((uint32_t)(1 + 2 * i), 5, h, 4);
        raw_frame(3, 0, (uint32_t)(1 + 2 * i), cancel, 4);
    }
    rc = raw_run(&s);
    CHECK(rc == ANET_ERR_H2 && anet_h2_goaway_code(s.h) == 11, "Rapid Reset: %d, GOAWAY %u", rc, anet_h2_goaway_code(s.h));
    anet_h2_free(s.h);
    raw_start();
    req_headers(h, "/");
    raw_headers(1, 1, h, 4); /* no END_HEADERS */
    for (i = 0; i < 40; i++) raw_frame(9, 0, 1, "", 0);
    rc = raw_run(&s);
    CHECK(rc == ANET_ERR_H2 && anet_h2_goaway_code(s.h) == 11, "CONTINUATION flood: %d, GOAWAY %u", rc, anet_h2_goaway_code(s.h));
    anet_h2_free(s.h);
    {
        static const struct {
            int type, flags;
            uint32_t id;
            const char *payload;
            size_t n;
            uint32_t code;
            const char *what;
        } cases[] = {{8, 0, 0, "\x00\x00\x00\x00", 4, 1, "WINDOW_UPDATE of 0"},
                     {8, 0, 0, "\x7f\xff\xff\xff", 4, 3, "a window past 2^31-1"},
                     {0, 1, 5, "abc", 3, 1, "DATA on an idle stream"},
                     {0, 0, 1, 0, 20000, 6, "a frame over SETTINGS_MAX_FRAME_SIZE"},
                     {1, 4, 0, "", 0, 1, "HEADERS on stream 0"},
                     {4, 0, 0, "\x00\x04\x80\x00\x00\x00", 6, 3, "SETTINGS_INITIAL_WINDOW_SIZE of 2^31"},
                     {4, 0, 0, "\x00\x05\x00\x00\x00\x01", 6, 1, "SETTINGS_MAX_FRAME_SIZE of 1"},
                     {4, 0, 0, "\x00\x04\x00", 3, 6, "SETTINGS of 3 bytes"},
                     {4, 1, 0, "\x00\x00\x00\x00\x00\x00", 6, 6, "SETTINGS ACK with a payload"},
                     {6, 0, 0, "\x01\x02", 2, 6, "PING of 2 bytes"},
                     {6, 0, 3, "12345678", 8, 1, "PING on a stream"},
                     {3, 0, 7, "\x00\x00\x00\x08", 4, 1, "RST_STREAM on an idle stream"},
                     {7, 0, 1, "\x00\x00\x00\x00\x00\x00\x00\x00", 8, 1, "GOAWAY on a stream"},
                     {5, 4, 1, "\x00\x00\x00\x02", 4, 1, "PUSH_PROMISE from a client"},
                     {9, 4, 1, "", 0, 1, "CONTINUATION without HEADERS"}};
        size_t k;
        for (k = 0; k < sizeof cases / sizeof *cases; k++) {
            raw_start();
            raw_frame(cases[k].type, cases[k].flags, cases[k].id, cases[k].payload ? cases[k].payload : (const char *)big, cases[k].n);
            rc = raw_run(&s);
            CHECK(rc == ANET_ERR_H2 && anet_h2_goaway_code(s.h) == cases[k].code, "%s: rc %d, GOAWAY %u, want %u", cases[k].what, rc, anet_h2_goaway_code(s.h),
                  cases[k].code);
            anet_h2_free(s.h);
        }
    }
    test_h2_queues();
    raw.n = 0;
    anet_buf_put(&raw, "GET / HTTP/1.1\r\n\r\n", 18);
    CHECK(raw_run(&s) == ANET_ERR_H2, "not the preface");
    anet_h2_free(s.h);
    raw.n = 0;
    anet_buf_put(&raw, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 24);
    raw_frame(6, 0, 0, "12345678", 8);
    CHECK(raw_run(&s) == ANET_ERR_H2 && anet_h2_goaway_code(s.h) == 1, "PING before SETTINGS");
    anet_h2_free(s.h);
    raw_start(); /* stream ids going down */
    req_headers(h, "/");
    raw_headers(3, 5, h, 4);
    raw_headers(1, 5, h, 4);
    CHECK(raw_run(&s) == ANET_ERR_H2 && anet_h2_goaway_code(s.h) == 1, "a smaller stream id");
    anet_h2_free(s.h);
    raw_start(); /* 101 open streams: the last refused */
    for (i = 0; i < 101; i++) req_headers(h, "/"), raw_headers((uint32_t)(1 + 2 * i), 4, h, 4);
    CHECK(raw_run(&s) == ANET_OK && s.resets == 0 && anet_h2_active(s.h) == 100, "100 streams at most: %u", (unsigned)anet_h2_active(s.h));
    anet_h2_free(s.h);
    /* PUSH_PROMISE to a client */
    memset(&c, 0, sizeof c);
    anet_h2_new(&c.h, 0, 0, hp_cb, &c);
    raw.n = 0;
    raw_frame(4, 0, 0, 0, 0);
    raw_frame(5, 4, 1, "\x00\x00\x00\x02", 4);
    CHECK(anet_h2_recv(c.h, raw.p, raw.n) == ANET_ERR_H2 && anet_h2_goaway_code(c.h) == 1, "PUSH_PROMISE refused by a client");
    anet_h2_free(c.h);
    anet_buf_free(&raw);
    anet_hpack_free(renc), renc = 0;
}

/* ------------------------------------------------------------------ HTTP/1.1 messages */

static int parse_head(const char *text, int request, anet_h1_head *hd, anet_header *hs, size_t max, char *buf) {
    size_t n = strlen(text), len;
    int r;
    memcpy(buf, text, n + 1);
    r = anet_h1_head_end((const uint8_t *)buf, n, &len);
    if (r <= 0) return r < 0 ? ANET_ERR_HTTP : ANET_ERR_STATE;
    return anet_h1_parse(hd, buf, len, request, hs, max);
}

static int framing(const char *text, int request, const char *method, int *kind, uint64_t *len) {
    static char buf[2048];
    anet_header hs[16];
    anet_h1_head hd;
    int rc = parse_head(text, request, &hd, hs, 16, buf);
    return rc ? rc : anet_h1_framing(&hd, method, kind, len);
}

static int chunked(const char *in, char *out, size_t cap, size_t *len, size_t step) {
    anet_chunked c;
    size_t n = strlen(in), off = 0, o = 0;
    int rc = ANET_OK;
    memset(&c, 0, sizeof c);
    while (off < n) {
        const uint8_t *d;
        size_t used, dl, give = n - off < step ? n - off : step;
        rc = anet_chunked_step(&c, (const uint8_t *)in + off, give, &used, &d, &dl);
        if (rc < 0) return rc;
        if (dl && o + dl < cap) memcpy(out + o, d, dl), o += dl;
        off += used;
        if (rc == ANET_CLOSED) break;
    }
    out[o] = 0;
    *len = o;
    return off == n && rc == ANET_CLOSED ? ANET_OK : rc == ANET_CLOSED ? ANET_ERR_STATE : ANET_ERR_HTTP;
}

static void test_http1(void) {
    static char buf[2048];
    anet_header hs[16];
    anet_h1_head hd;
    anet_buf b;
    int kind;
    uint64_t len;
    char out[256];
    size_t n, step;
    static const char *const bad_heads[] = {"GET / HTTP/1.1\nHost: a\n\n", "GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n", "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
                                            "GET / HTTP/1.1\r\nHo st: a\r\n\r\n", "GET / HTTP/1.1\r\nHost: a\rb\r\n\r\n", "GET / HTTP/2.0\r\n\r\n",
                                            "GET  / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1 x\r\n\r\n", "G(T / HTTP/1.1\r\n\r\n", "GET / HTTP/1.1\r\n: v\r\n\r\n",
                                            "GET / HTTP/1.1\r\nX: \x01\r\n\r\n"};
    size_t i;
    CHECK(parse_head("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Two:  spaced value \t\r\n\r\n", 0, &hd, hs, 16, buf) == ANET_OK && hd.status == 200 &&
              hd.n == 2 && !strcmp(hs[0].name, "content-type") && !strcmp(hs[1].value, "spaced value") && hd.version == 11,
          "a response head");
    CHECK(parse_head("HTTP/1.0 404\r\n\r\n", 0, &hd, hs, 16, buf) == ANET_OK && hd.status == 404 && hd.version == 10 && !hd.reason[0], "no reason phrase");
    CHECK(parse_head("POST /a?b=1 HTTP/1.1\r\nHost: x\r\n\r\n", 1, &hd, hs, 16, buf) == ANET_OK && !strcmp(hd.method, "POST") && !strcmp(hd.target, "/a?b=1"),
          "a request head");
    for (i = 0; i < sizeof bad_heads / sizeof *bad_heads; i++) CHECK(parse_head(bad_heads[i], 1, &hd, hs, 16, buf) != ANET_OK, "bad head %u accepted", (unsigned)i);
    CHECK(parse_head("GET / HTTP/1.1\r\nHost: a\r\nX: \0y\r\n\r\n", 1, &hd, hs, 16, buf) != ANET_OK || hd.n < 2, "NUL");
    CHECK(parse_head("GET / HTTP/1.1\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n", 1, &hd, hs, 2, buf) == ANET_ERR_LIMIT, "header count limit");
    /* framing: smuggling shapes refused */
    CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP, "CL + TE");
    CHECK(framing("POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n", 1, 0, &kind, &len) == ANET_ERR_HTTP, "TE + CL in a request");
    CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP, "conflicting CL");
    CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: 5, 6\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP, "a conflicting CL list");
    CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n", 0, "GET", &kind, &len) == ANET_OK && kind == ANET_BODY_LENGTH && len == 5,
          "identical CL");
    CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP && framing("HTTP/1.1 200 OK\r\nContent-Length: +5\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP,
          "signed CL");
    CHECK(framing("HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP, "codings other than chunked");
    CHECK(framing("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP, "TE twice");
    CHECK(framing("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP, "TE in HTTP/1.0");
    CHECK(framing("HTTP/1.1 200 OK\r\nTransfer-Encoding: Chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_OK && kind == ANET_BODY_CHUNKED, "chunked");
    CHECK(framing("HTTP/1.1 200 OK\r\n\r\n", 0, "GET", &kind, &len) == ANET_OK && kind == ANET_BODY_CLOSE, "read to the close");
    CHECK(framing("HTTP/1.1 204 No Content\r\nContent-Length: 9\r\n\r\n", 0, "GET", &kind, &len) == ANET_OK && kind == ANET_BODY_NONE, "204");
    CHECK(framing("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP &&
              framing("HTTP/1.1 304 Not Modified\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_ERR_HTTP &&
              framing("HTTP/1.1 200 OK\r\nContent-Length: 9\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "HEAD", &kind, &len) == ANET_ERR_HTTP &&
              framing("HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "HEAD", &kind, &len) == ANET_ERR_HTTP,
          "CL + TE, TE twice, TE in HTTP/1.0: refused on 204, 304 and HEAD answers too");
    CHECK(framing("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\n\r\n", 0, "GET", &kind, &len) == ANET_OK && kind == ANET_BODY_NONE,
          "a 204 naming chunked alone: no body");
    CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n", 0, "HEAD", &kind, &len) == ANET_OK && kind == ANET_BODY_NONE, "HEAD");
    CHECK(framing("GET / HTTP/1.1\r\nHost: a\r\n\r\n", 1, 0, &kind, &len) == ANET_OK && kind == ANET_BODY_NONE, "a request without a body");
    { /* a Content-Length element is never empty; an empty one still counts, so chunked never wins past it */
        static const char *const bad_cl[] = {"", "   ", " ,5", " 5,", " 5,,5", " 5, ,5", " ,"};
        char t[160];
        size_t k;
        for (k = 0; k < sizeof bad_cl / sizeof *bad_cl; k++) {
            snprintf(t, sizeof t, "HTTP/1.1 200 OK\r\nContent-Length:%s\r\n\r\n", bad_cl[k]);
            CHECK(framing(t, 0, "GET", &kind, &len) == ANET_ERR_HTTP, "Content-Length [%s] refused", bad_cl[k]);
            snprintf(t, sizeof t, "POST / HTTP/1.1\r\nContent-Length:%s\r\nTransfer-Encoding: chunked\r\n\r\n", bad_cl[k]);
            CHECK(framing(t, 1, 0, &kind, &len) == ANET_ERR_HTTP, "Content-Length [%s] with chunked refused", bad_cl[k]);
        }
        CHECK(framing("HTTP/1.1 200 OK\r\nContent-Length: 5 , 5\r\n\r\n", 0, "GET", &kind, &len) == ANET_OK && kind == ANET_BODY_LENGTH && len == 5,
              "a list of one length, with spaces");
    }
    /* chunked: any split */
    for (step = 1; step <= 64; step *= 4) {
        CHECK(chunked("5;ext=1;b=\"q\"\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-Trailer: 1\r\n\r\n", out, sizeof out, &n, step) == ANET_OK && n == 15 &&
                  !strcmp(out, "hello0123456789"),
              "chunked with extensions and trailers (step %u)", (unsigned)step);
    }
    CHECK(chunked("5\r\nhelloXX\r\n0\r\n\r\n", out, sizeof out, &n, 64) == ANET_ERR_HTTP, "missing CRLF after the data");
    CHECK(chunked("5\nhello\r\n0\r\n\r\n", out, sizeof out, &n, 64) == ANET_ERR_HTTP, "a bare LF");
    CHECK(chunked("g\r\n", out, sizeof out, &n, 64) == ANET_ERR_HTTP, "a size that is not hex");
    CHECK(chunked("10000000000000000\r\n", out, sizeof out, &n, 64) != ANET_OK, "a size of 17 hex digits");
    CHECK(chunked("-5\r\nhello\r\n0\r\n\r\n", out, sizeof out, &n, 64) == ANET_ERR_HTTP, "a negative size");
    memset(&b, 0, sizeof b);
    anet_chunk_put(&b, "abc", 3);
    anet_chunk_put(&b, 0, 0);
    CHECK(b.n == 13 && !memcmp(b.p, "3\r\nabc\r\n0\r\n\r\n", 13), "chunk encoding");
    b.n = 0;
    {
        anet_header h[2];
        h[0].name = "X-Injected", h[0].value = "a\r\nEvil: 1";
        CHECK(anet_h1_request_head(&b, "GET", "/", "h", h, 1, 0, 0, -2, 0, 0, 0, 0) == ANET_ERR_ARG, "CR LF in a header value refused");
        h[0].name = "Bad Name", h[0].value = "x";
        CHECK(anet_h1_request_head(&b, "GET", "/", "h", h, 1, 0, 0, -2, 0, 0, 0, 0) == ANET_ERR_ARG, "a space in a name refused");
        h[0].name = "Content-Length", h[0].value = "5";
        CHECK(anet_h1_request_head(&b, "GET", "/", "h", h, 1, 0, 0, -2, 0, 0, 0, 0) == ANET_ERR_ARG, "framing fields from the caller refused");
        CHECK(anet_h1_request_head(&b, "GET", "/a b", "h", 0, 0, 0, 0, -2, 0, 0, 0, 0) == ANET_ERR_ARG, "a space in the target refused");
        CHECK(anet_h1_request_head(&b, "GET", "/", "h\r\nX: y", 0, 0, 0, 0, -2, 0, 0, 0, 0) == ANET_ERR_ARG, "CR LF in Host refused");
        h[0].name = "X-Ok", h[0].value = "v";
        CHECK(anet_h1_request_head(&b, "PUT", "/p", "h:8080", h, 1, 0, 0, 3, "ua", 1, "u", "p") == ANET_OK &&
                  !strcmp((char *)b.p, "PUT /p HTTP/1.1\r\nHost: h:8080\r\nX-Ok: v\r\nUser-Agent: ua\r\nAccept-Encoding: gzip, deflate\r\n"
                                       "Proxy-Authorization: Basic dTpw\r\nContent-Length: 3\r\n\r\n"),
              "a request head: %s", (char *)b.p);
    }
    anet_buf_free(&b);
}

/* ------------------------------------------------------------------ SSE */

typedef struct sse_log {
    int n;
    char type[8][32], data[8][64], id[8][16];
    int64_t retry[8];
} sse_log;

static int sse_cb(void *ctx, const anet_sse_event *ev) {
    sse_log *l = (sse_log *)ctx;
    if (l->n < 8) {
        snprintf(l->type[l->n], 32, "%s", ev->type);
        snprintf(l->data[l->n], 64, "%.*s", (int)ev->data_len, ev->data);
        snprintf(l->id[l->n], 16, "%s", ev->id);
        l->retry[l->n] = ev->retry_ms;
    }
    l->n++;
    return 0;
}

static int sse_run(const char *in, size_t n, size_t step, sse_log *l, size_t max) {
    anet_sse_parser *p = 0;
    size_t off;
    int rc = anet_sse_new(&p, max, sse_cb, l);
    memset(l, 0, sizeof *l);
    for (off = 0; !rc && off < n; off += step) rc = anet_sse_feed(p, in + off, n - off < step ? n - off : step);
    anet_sse_free(p);
    return rc;
}

static void test_sse(void) {
    static const char s1[] = "\xEF\xBB\xBF" "data: first\r\ndata:second\r\n\r\n: a comment\nevent: tick\nid: 42\ndata:  two spaces\n\nretry: 3000\nretry: 1x\ndata\n\n"
                             "id: a\x00" "b\ndata: nul id ignored\r\r" "data: no end";
    static const char s2[] = "id: 9\n\nevent: e\n\ndata: x\n\n";
    sse_log l;
    size_t step;
    for (step = 1; step < sizeof s1; step = step * 3 + 1) {
        int rc = sse_run(s1, sizeof s1 - 1, step, &l, 0);
        CHECK(rc == ANET_OK && l.n == 4, "SSE step %u: %d events", (unsigned)step, l.n);
        if (l.n < 4) continue;
        CHECK(!strcmp(l.data[0], "first\nsecond") && !strcmp(l.type[0], "message") && !strcmp(l.id[0], ""), "data lines joined, BOM dropped: %s", l.data[0]);
        CHECK(!strcmp(l.type[1], "tick") && !strcmp(l.id[1], "42") && !strcmp(l.data[1], " two spaces"), "event, id, one space dropped: [%s]", l.data[1]);
        CHECK(!strcmp(l.data[2], "") && l.retry[2] == 3000 && !strcmp(l.type[2], "message"), "a field with no colon; retry digits only: %lld",
              (long long)l.retry[2]);
        CHECK(!strcmp(l.id[3], "42") && !strcmp(l.data[3], "nul id ignored"), "an id with NUL ignored; CR line ends: %s", l.id[3]);
    }
    CHECK(sse_run(s2, sizeof s2 - 1, 5, &l, 0) == ANET_OK && l.n == 1 && !strcmp(l.id[0], "9") && !strcmp(l.type[0], "message"),
          "no data: nothing dispatched, the id kept, the type reset");
    {
        static char longev[3000];
        memcpy(longev, "data: ", 6);
        memset(longev + 6, 'x', 2000);
        memcpy(longev + 2006, "\n\n", 3);
        CHECK(sse_run(longev, 2008, 100, &l, 1000) == ANET_ERR_LIMIT, "an event over max_event_bytes");
        CHECK(sse_run(longev, 2008, 100, &l, 4096) == ANET_OK && l.n == 1, "an event under the limit");
    }
    CHECK(sse_run("\xEF\xBB\xBF\xEF\xBB\xBF" "data: x\n\n", 15, 1, &l, 0) == ANET_OK && l.n == 0,
          "only the first BOM is dropped (the second belongs to the field name: no data field)");
}

/* ------------------------------------------------------------------ WebSocket frames */

static size_t frame_of(uint8_t *out, int fin, int op, int masked, const void *p, size_t n) {
    static const uint8_t mask[4] = {0x11, 0x22, 0x33, 0x44};
    size_t len;
    anet_ws_frame(out, 1 << 20, &len, fin, op, masked ? mask : 0, p, n);
    return len;
}

/* parse all of in: the last status; m: the last message */
static int ws_run(int server, const uint8_t *in, size_t n, size_t max, anet_ws_msg *last, int *count, int *code) {
    static uint8_t keep[1 << 17]; /* the last message outlives the parser */
    anet_ws_parser p;
    size_t off = 0;
    int rc = ANET_WANT_READ;
    anet_ws_parser_init(&p, server, max);
    *count = 0;
    while (off < n) {
        size_t used;
        anet_ws_msg m;
        rc = anet_ws_parse(&p, in + off, n - off, &used, &m);
        off += used;
        if (rc == ANET_OK) {
            (*count)++;
            if (m.op != ANET_WS_PING) {
                *last = m;
                if (m.len <= sizeof keep) memcpy(keep, m.data, m.len), last->data = keep;
            }
            continue;
        }
        if (rc < 0 || !used) break;
    }
    *code = p.close_code;
    anet_ws_parser_free(&p);
    return rc;
}

static void test_ws(void) {
    static uint8_t f[1 << 17];
    anet_ws_msg m;
    size_t n = 0;
    int count, code, rc;
    /* fragments with a ping between, from a client */
    n = frame_of(f, 0, ANET_WS_TEXT, 1, "Hel", 3);
    n += frame_of(f + n, 1, ANET_WS_PING, 1, "p", 1);
    n += frame_of(f + n, 0, ANET_WS_CONT, 1, "lo \xe4\xb8", 5);
    n += frame_of(f + n, 1, ANET_WS_CONT, 1, "\xad", 1);
    rc = ws_run(1, f, n, 0, &m, &count, &code);
    CHECK(rc == ANET_OK && count == 2 && m.op == ANET_WS_TEXT && m.len == 9 && !memcmp(m.data, "Hello \xe4\xb8\xad", 9), "fragments with a ping between");
    n = frame_of(f, 1, ANET_WS_BINARY, 0, "\x00\xff\x80", 3);
    CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_BINARY && m.len == 3, "binary from a server");
    n = frame_of(f, 1, ANET_WS_BINARY, 0, big, 70000);
    CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && m.len == 70000 && !memcmp(m.data, big, 70000), "a 64-bit length frame");
    n = frame_of(f, 1, ANET_WS_CLOSE, 1, "\x03\xe8" "bye", 5);
    CHECK(ws_run(1, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_CLOSE && m.code == 1000 && m.len == 3, "close 1000");
    n = frame_of(f, 1, ANET_WS_CLOSE, 1, "", 0);
    CHECK(ws_run(1, f, n, 0, &m, &count, &code) == ANET_OK && m.code == 1005, "close without a code");
    { /* RFC 6455 1.3 and 5.7: the examples, byte for byte */
        char acc[29];
        CHECK(anet_ws_accept_key("dGhlIHNhbXBsZSBub25jZQ==", acc) == ANET_OK && !strcmp(acc, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="), "RFC 6455 1.3: the accept key");
        n = unhex("810548656c6c6f", f);
        CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_TEXT && m.len == 5 && !memcmp(m.data, "Hello", 5), "RFC 6455 5.7: unmasked text");
        n = unhex("818537fa213d7f9f4d5158", f);
        CHECK(ws_run(1, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_TEXT && m.len == 5 && !memcmp(m.data, "Hello", 5), "RFC 6455 5.7: masked text");
        n = unhex("010348656c" "80026c6f", f);
        CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && count == 1 && m.op == ANET_WS_TEXT && m.len == 5 && !memcmp(m.data, "Hello", 5),
              "RFC 6455 5.7: a fragmented text message");
        n = unhex("890548656c6c6f", f);
        CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && count == 1, "RFC 6455 5.7: an unmasked Ping");
        n = unhex("8a8537fa213d7f9f4d5158", f);
        CHECK(ws_run(1, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_PONG && m.len == 5 && !memcmp(m.data, "Hello", 5), "RFC 6455 5.7: a masked Pong");
        n = unhex("827e0100", f);
        memset(f + n, 0x5a, 256), n += 256;
        CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_BINARY && m.len == 256 && m.data[255] == 0x5a, "RFC 6455 5.7: 256 bytes, 16-bit length");
        n = unhex("827f0000000000010000", f);
        memset(f + n, 0xa5, 65536), n += 65536;
        CHECK(ws_run(0, f, n, 0, &m, &count, &code) == ANET_OK && m.op == ANET_WS_BINARY && m.len == 65536 && m.data[65535] == 0xa5,
              "RFC 6455 5.7: 64 KiB, 64-bit length");
    }
    /* refused */
    {
        static const struct {
            const char *hex;
            int server, code;
            const char *what;
        } bad[] = {{"810548656c6c6f", 1, 1002, "unmasked from a client"},
                   {"81851122334459475f285e", 0, 1002, "masked from a server"},
                   {"c100", 0, 1002, "RSV1"},
                   {"a100", 0, 1002, "RSV2"},
                   {"8300", 0, 1002, "reserved opcode 3"},
                   {"8b00", 0, 1002, "reserved opcode 11"},
                   {"8000", 0, 1002, "a continuation with no message"},
                   {"0100" "0100", 0, 1002, "a new message inside one"},
                   {"0900", 0, 1002, "a fragmented PING"},
                   {"897e007e", 0, 1002, "a PING of 126 bytes"},
                   {"887e0002", 0, 1002, "a non-minimal length"},
                   {"827f0000000000000005", 0, 1002, "a non-minimal 64-bit length"},
                   {"827f8000000000000000", 0, 1002, "a length with the top bit set"},
                   {"880203ed", 0, 1002, "close code 1005 on the wire"},
                   {"880203e7", 0, 1002, "close code 999"},
                   {"880213ec", 0, 1002, "close code 5100"},
                   {"880103", 0, 1002, "a close of one byte"},
                   {"880403e8c328", 0, 1007, "a close reason that is not UTF-8"},
                   {"8102c328", 0, 1007, "invalid UTF-8"},
                   {"0102e4b8" "8001" "28", 0, 1007, "invalid UTF-8 across fragments"},
                   {"8102e4b8", 0, 1007, "UTF-8 cut at the end of a message"},
                   {"8103eda080", 0, 1007, "a surrogate"},
                   {"8102c080", 0, 1007, "an overlong encoding"}};
        size_t k;
        for (k = 0; k < sizeof bad / sizeof *bad; k++) {
            n = unhex(bad[k].hex, f);
            rc = ws_run(bad[k].server, f, n, 0, &m, &count, &code);
            CHECK(rc == ANET_ERR_WS && code == bad[k].code, "%s: rc %d code %d", bad[k].what, rc, code);
        }
    }
    n = frame_of(f, 1, ANET_WS_BINARY, 0, big, 2000);
    CHECK(ws_run(0, f, n, 1000, &m, &count, &code) == ANET_ERR_WS && code == 1009, "a message over the limit");
    n = frame_of(f, 0, ANET_WS_BINARY, 0, big, 600);
    n += frame_of(f + n, 1, ANET_WS_CONT, 0, big, 600);
    CHECK(ws_run(0, f, n, 1000, &m, &count, &code) == ANET_ERR_WS && code == 1009, "fragments over the limit");
    CHECK(anet_ws_frame(f, sizeof f, &n, 0, ANET_WS_PING, 0, "x", 1) == ANET_ERR_ARG && anet_ws_frame(f, sizeof f, &n, 1, ANET_WS_PING, 0, big, 126) == ANET_ERR_ARG,
          "control frames are whole and short");
}

/* ------------------------------------------------------------------ the test PKI (TLS builds) */

#ifndef ANET_NO_TLS
typedef struct pki {
    char root[4096], leaf[4096], key[1024], expired[4096], other[4096];
} pki;

static pki P;

typedef struct der {
    uint8_t b[2048];
    size_t n;
} der;

static void dput(der *d, const void *p, size_t n) {
    memcpy(d->b + d->n, p, n);
    d->n += n;
}

/* wrap d->b[at..n) in a tag and a DER length */
static void dwrap(der *d, size_t at, uint8_t tag) {
    size_t len = d->n - at, h = len < 128 ? 2 : len < 256 ? 3 : 4;
    memmove(d->b + at + h, d->b + at, len);
    d->b[at] = tag;
    if (h == 2) d->b[at + 1] = (uint8_t)len;
    else if (h == 3) d->b[at + 1] = 0x81, d->b[at + 2] = (uint8_t)len;
    else d->b[at + 1] = 0x82, d->b[at + 2] = (uint8_t)(len >> 8), d->b[at + 3] = (uint8_t)len;
    d->n += h;
}

static void dname(der *d, const char *cn) {
    size_t a = d->n, b, c, l = strlen(cn);
    b = d->n, c = d->n;
    (void)b;
    dput(d, "\x06\x03\x55\x04\x03", 5);
    dput(d, "\x0c", 1), d->b[d->n++] = (uint8_t)l, dput(d, cn, l);
    dwrap(d, c, 0x30);
    dwrap(d, a, 0x31);
    dwrap(d, a, 0x30);
}

static void dint(der *d, const uint8_t *v, size_t n) { /* a positive INTEGER, minimal */
    size_t at = d->n;
    while (n > 1 && !v[0]) v++, n--;
    if (v[0] & 0x80) d->b[d->n++] = 0;
    dput(d, v, n);
    dwrap(d, at, 0x02);
}

static size_t pem_of(char *out, const char *label, const uint8_t *der_, size_t n) {
    size_t o = 0, i;
    char b64[4096];
    size_t bl = anet_b64_encode(b64, der_, n);
    o += (size_t)sprintf(out + o, "-----BEGIN %s-----\n", label);
    for (i = 0; i < bl; i += 64) o += (size_t)sprintf(out + o, "%.*s\n", (int)(bl - i < 64 ? bl - i : 64), b64 + i);
    o += (size_t)sprintf(out + o, "-----END %s-----\n", label);
    return o;
}

/* a certificate: subject cn signed by issuer (priv); ca: a CA; host: SANs for a leaf */
static size_t mkcert(uint8_t *out, const char *cn, const char *issuer, const uint8_t pub[65], const uint8_t ipriv[32], const uint8_t ipub[65], int ca,
                     const char *not_after, uint8_t serial) {
    static const uint8_t alg[12] = {0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02};
    der t, c;
    uint8_t h[32], sig[64], ski[32], aki[32], s[1] = {0};
    size_t at, ext;
    memset(&t, 0, sizeof t), memset(&c, 0, sizeof c);
    atls_sha256(pub, 65, ski);
    atls_sha256(ipub, 65, aki);
    dput(&t, "\xa0\x03\x02\x01\x02", 5);
    s[0] = serial;
    dint(&t, s, 1);
    dput(&t, alg, 12);
    dname(&t, issuer);
    at = t.n;
    dput(&t, "\x17\x0d" "200101000000Z", 15);
    if (strlen(not_after) == 13) dput(&t, "\x17\x0d", 2), dput(&t, not_after, 13); /* UTCTime (years before 2050) */
    else dput(&t, "\x18\x0f", 2), dput(&t, not_after, 15);                        /* GeneralizedTime */
    dwrap(&t, at, 0x30);
    dname(&t, cn);
    dput(&t, "\x30\x59\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07\x03\x42\x00", 26);
    dput(&t, pub, 65);
    ext = t.n;
    if (ca) {
        dput(&t, "\x30\x0f\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x05\x30\x03\x01\x01\xff", 17); /* basicConstraints critical CA:TRUE */
        dput(&t, "\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x01\x06", 16);     /* keyUsage critical keyCertSign, cRLSign */
    } else {
        dput(&t, "\x30\x0c\x06\x03\x55\x1d\x13\x01\x01\xff\x04\x02\x30\x00", 14);             /* basicConstraints critical, not a CA */
        dput(&t, "\x30\x0e\x06\x03\x55\x1d\x0f\x01\x01\xff\x04\x04\x03\x02\x07\x80", 16);     /* keyUsage critical digitalSignature */
        dput(&t, "\x30\x13\x06\x03\x55\x1d\x25\x04\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x01", 21); /* serverAuth */
        dput(&t, "\x30\x1a\x06\x03\x55\x1d\x11\x04\x13\x30\x11\x82\x09" "localhost" "\x87\x04\x7f\x00\x00\x01", 28);
        dput(&t, "\x30\x1f\x06\x03\x55\x1d\x23\x04\x18\x30\x16\x80\x14", 13), dput(&t, aki, 20); /* authorityKeyIdentifier */
    }
    dput(&t, "\x30\x1d\x06\x03\x55\x1d\x0e\x04\x16\x04\x14", 11), dput(&t, ski, 20); /* subjectKeyIdentifier */
    dwrap(&t, ext, 0x30);
    dwrap(&t, ext, 0xa3);
    dwrap(&t, 0, 0x30);
    atls_sha256(t.b, t.n, h);
    atls_ecdsa_sign(ATLS_P256, sig, h, 32, ipriv);
    dput(&c, t.b, t.n);
    dput(&c, alg, 12);
    at = c.n;
    c.b[c.n++] = 0;
    {
        size_t q = c.n;
        dint(&c, sig, 32);
        dint(&c, sig + 32, 32);
        dwrap(&c, q, 0x30);
    }
    dwrap(&c, at, 0x03);
    dwrap(&c, 0, 0x30);
    memcpy(out, c.b, c.n);
    return c.n;
}

static void pki_make(void) {
    uint8_t rpriv[32], rpub[65], lpriv[32], lpub[65], opriv[32], opub[65], d[2048];
    der k;
    size_t n;
    atls_p256_keygen(rpriv, rpub), atls_p256_keygen(lpriv, lpub), atls_p256_keygen(opriv, opub);
    n = mkcert(d, "acuens-net Test Root", "acuens-net Test Root", rpub, rpriv, rpub, 1, "491231235959Z", 1);
    pem_of(P.root, "CERTIFICATE", d, n);
    n = mkcert(d, "localhost", "acuens-net Test Root", lpub, rpriv, rpub, 0, "491231235959Z", 2);
    pem_of(P.leaf, "CERTIFICATE", d, n);
    n = mkcert(d, "localhost", "acuens-net Test Root", lpub, rpriv, rpub, 0, "210101000000Z", 3);
    pem_of(P.expired, "CERTIFICATE", d, n);
    n = mkcert(d, "Other Root", "Other Root", opub, opriv, opub, 1, "491231235959Z", 4);
    pem_of(P.other, "CERTIFICATE", d, n);
    /* PKCS #8: P-256 with its public key */
    memset(&k, 0, sizeof k);
    dput(&k, "\x02\x01\x00\x30\x13\x06\x07\x2a\x86\x48\xce\x3d\x02\x01\x06\x08\x2a\x86\x48\xce\x3d\x03\x01\x07", 24);
    n = k.n;
    dput(&k, "\x02\x01\x01\x04\x20", 5), dput(&k, lpriv, 32);
    {
        size_t q = k.n;
        k.b[k.n++] = 0;
        dput(&k, lpub, 65);
        dwrap(&k, q, 0x03);
        dwrap(&k, q, 0xa1);
    }
    dwrap(&k, n, 0x30);
    dwrap(&k, n, 0x04);
    dwrap(&k, 0, 0x30);
    pem_of(P.key, "PRIV" "ATE KEY", k.b, k.n);
    atls_wipe(rpriv, 32), atls_wipe(lpriv, 32), atls_wipe(opriv, 32), atls_wipe(k.b, sizeof k.b);
}

static int write_pki(const char *dir) {
    static const char *const names[5] = {"root.pem", "leaf.pem", "leaf.key", "expired.pem", "other.pem"};
    const char *const data[5] = {P.root, P.leaf, P.key, P.expired, P.other};
    int i;
    char path[600];
    pki_make();
    MKDIR(dir);
    for (i = 0; i < 5; i++) {
        snprintf(path, sizeof path, "%s/%s", dir, names[i]);
        if (put_file(path, data[i], strlen(data[i]))) return 1;
    }
    {
        char chain[8192];
        snprintf(chain, sizeof chain, "%s%s", P.leaf, P.root);
        snprintf(path, sizeof path, "%s/chain.pem", dir);
        if (put_file(path, chain, strlen(chain))) return 1;
    }
    return 0;
}
#endif

/* ------------------------------------------------------------------ servers in threads */

typedef struct hstate {
    char auth[64], cookie[64], keep[64], method[16];
    size_t body_len;
    uint32_t body_crc;
    int hits;
} hstate;

static hstate HS;
static uint8_t gzbody[1024];
static size_t gzlen;

static int ws_echo(void *ctx, anet_ws *ws, int op, const uint8_t *d, size_t n) {
    (void)ctx;
    return anet_ws_send(ws, op, d, n);
}

static void copy_hdr(char *dst, size_t cap, const anet_server_req *rq, const char *name) {
    const char *v = anet_header_get(rq->headers, rq->n_headers, name);
    snprintf(dst, cap, "%s", v ? v : "");
}

static int handler(void *ctx, const anet_server_req *rq, anet_server_resp *w) {
    static const anet_header text[1] = {{"Content-Type", "text/plain"}};
    static const anet_header gz[2] = {{"Content-Type", "text/plain"}, {"Content-Encoding", "gzip"}};
    static const anet_header sse[1] = {{"Content-Type", "text/event-stream"}};
    char loc[300], tmp[64];
    (void)ctx;
    HS.hits++;
    if (!strcmp(rq->path, "/hello")) return anet_server_respond(w, 200, text, 1, "hello world", 11);
    if (!strcmp(rq->path, "/target")) return anet_server_respond(w, 200, text, 1, rq->target, strlen(rq->target));
    if (!strcmp(rq->path, "/chunked")) {
        int rc = anet_server_start(w, 200, text, 1);
        if (!rc) rc = anet_server_write(w, "part1-", 6);
        if (!rc) rc = anet_server_write(w, "part2-", 6);
        if (!rc) rc = anet_server_write(w, big, 100000);
        return rc ? rc : anet_server_end(w);
    }
    if (!strcmp(rq->path, "/gzip")) return anet_server_respond(w, 200, gz, 2, gzbody, gzlen);
    if (!strcmp(rq->path, "/bomb")) return anet_server_respond(w, 200, gz, 2, big2, 4000);
    if (!strcmp(rq->path, "/big")) return anet_server_respond(w, 200, text, 1, big, sizeof big);
    if (!strcmp(rq->path, "/huge")) {
        int rc = anet_server_start(w, 200, text, 1), i;
        for (i = 0; !rc && i < 3; i++) rc = anet_server_write(w, big, sizeof big);
        return rc ? rc : anet_server_end(w);
    }
    if (!strcmp(rq->path, "/echo")) {
        copy_hdr(HS.auth, sizeof HS.auth, rq, "authorization");
        copy_hdr(HS.cookie, sizeof HS.cookie, rq, "cookie");
        copy_hdr(HS.keep, sizeof HS.keep, rq, "x-keep");
        snprintf(HS.method, sizeof HS.method, "%s", rq->method);
        HS.body_len = rq->body_len, HS.body_crc = anet_crc32(0, rq->body, rq->body_len);
        snprintf(tmp, sizeof tmp, "%s %lu", rq->method, (unsigned long)rq->body_len);
        return anet_server_respond(w, 200, text, 1, tmp, strlen(tmp));
    }
    if (!strcmp(rq->path, "/redirect")) { /* /redirect?CODE:URL */
        anet_header h[2];
        int code = atoi(rq->query);
        const char *to = strchr(rq->query, ':');
        snprintf(loc, sizeof loc, "%s", to ? to + 1 : "/echo");
        h[0] = text[0], h[1].name = "Location", h[1].value = loc;
        return anet_server_respond(w, code, h, 2, "moved", 5);
    }
    if (!strcmp(rq->path, "/sse")) {
        int rc = anet_server_start(w, 200, sse, 1), i;
        for (i = 1; !rc && i <= 3; i++) {
            char id[16], data[48]; /* room for any int: GCC may not bound i under ASan */
            snprintf(id, sizeof id, "%d", i), snprintf(data, sizeof data, "line %d\nmore %d", i, i);
            rc = anet_server_sse(w, i == 2 ? "special" : 0, data, id);
        }
        return rc ? rc : anet_server_end(w);
    }
    if (!strcmp(rq->path, "/ws")) return anet_server_ws_accept(w, rq), 0;
    if (!strncmp(rq->path, "/files/", 7) || !strcmp(rq->path, "/files")) return anet_server_file(w, work, rq);
    return anet_server_respond(w, 404, text, 1, "nope", 4);
}

static anet_server *start_server(int h2, const char *cert, const char *key, const char *ipc) {
    anet_server_opts o;
    anet_server *s = 0;
    memset(&o, 0, sizeof o);
    o.handler = handler, o.on_ws = ws_echo, o.http2 = h2, o.ipc_name = ipc;
    if (cert) o.cert_pem = cert, o.cert_len = strlen(cert), o.key_pem = key, o.key_len = strlen(key);
    if (anet_server_new(&s, &o) != ANET_OK) return 0;
    if (anet_server_spawn(s) != ANET_OK) {
        anet_server_free(s);
        return 0;
    }
    return s;
}

static uint16_t port_of(anet_server *s) {
    anet_addr a;
    anet_server_addr(s, &a);
    return a.port;
}

/* a scripted HTTP server: answers requests with responses in turn; a NULL response closes the connection */
typedef struct script {
    anet_sock *l;
    const char *resp[8];
    int n, stop;
    anet_thread *t;
} script;

static void script_main(void *p) {
    script *s = (script *)p;
    int k = 0;
    while (!s->stop && k < s->n) {
        anet_sock *c = 0;
        if (anet_tcp_accept(s->l, &c, 0, 200) != ANET_OK) continue;
        while (k < s->n) {
            char buf[4096];
            size_t got = 0, n, end;
            int rc = ANET_OK;
            while (rc == ANET_OK && anet_h1_head_end((uint8_t *)buf, got, &end) <= 0 && got < sizeof buf) rc = anet_tcp_read(c, buf + got, sizeof buf - got, &n, 3000), got += rc ? 0 : n;
            if (rc) break;
            if (!s->resp[k]) {
                k++;
                break; /* close without an answer */
            }
            anet_tcp_write(c, s->resp[k], strlen(s->resp[k]), &n, 3000);
            k++;
        }
        anet_tcp_close(c);
    }
}

static uint16_t script_start(script *s) {
    anet_addr a;
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    anet_tcp_listen(&s->l, &a, 8);
    anet_sock_local(s->l, &a);
    anet_thread_start(&s->t, script_main, s);
    return a.port;
}

static void script_stop(script *s) {
    s->stop = 1;
    anet_thread_join(s->t);
    anet_tcp_close(s->l);
}

/* ------------------------------------------------------------------ a fake DNS server */

typedef struct dnsd {
    anet_sock *udp, *tcp;
    anet_addr addr;
    int stop, queries, tcp_queries;
    anet_thread *t;
} dnsd;

static size_t dns_answer(dnsd *d, const uint8_t *q, size_t qn, uint8_t *out, size_t cap, int over_tcp, int *spoof) {
    anet_dns_msg m;
    static anet_dns_rr rr[48];
    size_t n = 0, len = 0, k;
    int rcode = 0, tc = 0;
    (void)d;
    *spoof = 0;
    if (anet_dns_decode(q, qn, &m, rr, 0, &k) != ANET_OK) return 0;
    if (!strcmp(m.qname, "a.test")) {
        if (m.qtype == ANET_DNS_A) rr[n++] = mk_rr("a.test", ANET_DNS_A, "192.0.2.1");
        if (m.qtype == ANET_DNS_AAAA) rr[n++] = mk_rr("a.test", ANET_DNS_AAAA, "2001:db8::1");
    } else if (!strcmp(m.qname, "cname.test")) {
        rr[n++] = mk_rr("cname.test", ANET_DNS_CNAME, "a.test");
        if (m.qtype == ANET_DNS_A) rr[n++] = mk_rr("a.test", ANET_DNS_A, "192.0.2.1");
    } else if (!strcmp(m.qname, "chain.test")) { /* only the CNAME: the resolver asks again */
        rr[n++] = mk_rr("chain.test", ANET_DNS_CNAME, "a.test");
    } else if (!strcmp(m.qname, "big.test")) {
        if (!over_tcp) tc = 1;
        else
            for (k = 0; k < 30 && m.qtype == ANET_DNS_A; k++) {
                char ip[32];
                snprintf(ip, sizeof ip, "198.51.100.%u", (unsigned)k + 1);
                rr[n++] = mk_rr("big.test", ANET_DNS_A, ip);
            }
    } else if (!strcmp(m.qname, "spoof.test")) {
        *spoof = !over_tcp;
        if (m.qtype == ANET_DNS_A) rr[n++] = mk_rr("spoof.test", ANET_DNS_A, "192.0.2.99");
    } else if (!strcmp(m.qname, "txt.test")) {
        rr[n++] = mk_rr("txt.test", ANET_DNS_TXT, "v=spf1 -all");
    } else if (!strcmp(m.qname, "_sip._tcp.srv.test")) {
        rr[n++] = mk_rr("_sip._tcp.srv.test", ANET_DNS_SRV, "sip.test");
    } else if (!strcmp(m.qname, "1.2.0.192.in-addr.arpa")) {
        rr[n++] = mk_rr("1.2.0.192.in-addr.arpa", ANET_DNS_PTR, "a.test");
    } else if (!strcmp(m.qname, "fail.test")) {
        rcode = 2;
    } else if (!strcmp(m.qname, "slow.test")) {
        return 0; /* never answered */
    } else {
        rcode = 3;
    }
    if (anet_dns_encode_reply(out, cap, &len, m.id, m.qname, m.qtype, rcode, tc, rr, n) != ANET_OK) return 0;
    return len;
}

static void dnsd_main(void *p) {
    dnsd *d = (dnsd *)p;
    static uint8_t q[1024], r[8192];
    while (!d->stop) {
        anet_pollfd f[2];
        f[0].sock = d->udp, f[0].events = ANET_POLL_IN, f[1].sock = d->tcp, f[1].events = ANET_POLL_IN;
        if (anet_poll(f, 2, 50) <= 0) continue;
        if (f[0].revents & ANET_POLL_IN) {
            size_t n, len;
            anet_addr from;
            int spoof;
            if (anet_udp_recv(d->udp, q, sizeof q, &n, &from, 0) == ANET_OK && (len = dns_answer(d, q, n, r, sizeof r, 0, &spoof)) != 0) {
                d->queries++;
                if (spoof) { /* first a reply with another id: it must be ignored */
                    r[0] ^= 0x5a;
                    r[len - 1] = 66;
                    anet_udp_send(d->udp, r, len, &from);
                    r[0] ^= 0x5a;
                    r[len - 1] = 99;
                }
                anet_udp_send(d->udp, r, len, &from);
            }
        }
        if (f[1].revents & ANET_POLL_IN) {
            anet_sock *c = 0;
            if (anet_tcp_accept(d->tcp, &c, 0, 0) == ANET_OK) {
                size_t n = 0, got, len, need = 2;
                int spoof;
                while (n < need && anet_tcp_read(c, q + n, need - n, &got, 2000) == ANET_OK) {
                    n += got;
                    if (n == 2 && need == 2) need = 2 + ((size_t)q[0] << 8 | q[1]);
                }
                if (n == need && (len = dns_answer(d, q + 2, n - 2, r + 2, sizeof r - 2, 1, &spoof)) != 0) {
                    r[0] = (uint8_t)(len >> 8), r[1] = (uint8_t)len;
                    d->tcp_queries++; /* before the answer, which the resolver may check at once */
                    anet_tcp_write(c, r, len + 2, &got, 2000);
                }
                anet_tcp_close(c);
            }
        }
    }
}

static int dnsd_start(dnsd *d) {
    anet_addr a;
    int tries;
    memset(d, 0, sizeof *d);
    for (tries = 0; tries < 20; tries++) {
        anet_addr_parse(&a, "127.0.0.1:0", 0);
        if (anet_udp_open(&d->udp, ANET_AF_INET) || anet_udp_bind(d->udp, &a)) break;
        anet_sock_local(d->udp, &d->addr);
        if (anet_tcp_listen(&d->tcp, &d->addr, 16) == ANET_OK) break;
        anet_udp_close(d->udp), d->udp = 0;
    }
    if (d->tcp && anet_thread_start(&d->t, dnsd_main, d) == ANET_OK) return 0;
    anet_udp_close(d->udp), anet_tcp_close(d->tcp); /* also when an allocation failed on the way */
    d->udp = d->tcp = 0;
    return -1;
}

static void dnsd_stop(dnsd *d) {
    d->stop = 1;
    anet_thread_join(d->t);
    anet_udp_close(d->udp), anet_tcp_close(d->tcp);
}

/* ------------------------------------------------------------------ proxies */

typedef struct proxyd {
    anet_sock *l;
    int socks, stop, tunnels, need_auth;
    anet_thread *t;
} proxyd;

static void relay(anet_sock *a, anet_sock *b) {
    static uint8_t buf[65536];
    int idle = 0;
    while (idle < 100) {
        anet_pollfd f[2];
        int i;
        f[0].sock = a, f[0].events = ANET_POLL_IN, f[1].sock = b, f[1].events = ANET_POLL_IN;
        if (anet_poll(f, 2, 50) <= 0) {
            idle++;
            continue;
        }
        idle = 0;
        for (i = 0; i < 2; i++) {
            size_t n, w;
            if (!(f[i].revents & (ANET_POLL_IN | ANET_POLL_HUP))) continue;
            if (anet_sock_read(f[i].sock, buf, sizeof buf, &n, 0) != ANET_OK) return;
            if (anet_sock_write(i ? a : b, buf, n, &w, 3000) != ANET_OK) return;
        }
    }
}

/* "localhost" and names under it (RFC 6761) */
static int is_localhost(const char *h) {
    size_t n = strlen(h);
    return !strcmp(h, "localhost") || (n > 10 && !strcmp(h + n - 10, ".localhost"));
}

static int read_n(anet_sock *s, uint8_t *b, size_t n) {
    size_t off = 0, got;
    while (off < n)
        if (anet_tcp_read(s, b + off, n - off, &got, 3000) != ANET_OK) return -1;
        else off += got;
    return 0;
}

static void proxy_main(void *p) {
    proxyd *x = (proxyd *)p;
    while (!x->stop) {
        anet_sock *c = 0, *t = 0;
        anet_addr to;
        uint8_t b[1024];
        size_t n = 0, w;
        if (anet_tcp_accept(x->l, &c, 0, 100) != ANET_OK) continue;
        memset(&to, 0, sizeof to);
        if (!x->socks) { /* CONNECT host:port, a head read byte by byte */
            size_t end;
            char host[300], *sp;
            while (n < sizeof b - 1 && read_n(c, b + n, 1) == 0 && anet_h1_head_end(b, ++n, &end) <= 0) {}
            b[n] = 0;
            if (!strncmp((char *)b, "GET http://", 11)) { /* a forward proxy: the request goes on in origin form */
                char *path, line[1100];
                size_t hl;
                if (x->need_auth && !strstr((char *)b, "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n")) goto done;
                path = strchr((char *)b + 11, '/');
                hl = path ? (size_t)(path - (char *)b - 11) : 0;
                if (!path || hl >= sizeof host) goto done;
                memcpy(host, b + 11, hl), host[hl] = 0;
                if (anet_addr_parse(&to, host, 80) || anet_tcp_connect(&t, &to, 2000)) goto done;
                n = (size_t)snprintf(line, sizeof line, "GET %s", path);
                anet_tcp_write(t, line, n, &w, 1000);
                x->tunnels++;
                relay(c, t);
                goto done;
            }
            if (strncmp((char *)b, "CONNECT ", 8) || !(sp = strchr((char *)b + 8, ' ')) || (size_t)(sp - (char *)b - 8) >= sizeof host) goto done;
            memcpy(host, b + 8, (size_t)(sp - (char *)b - 8)), host[sp - (char *)b - 8] = 0;
            if (x->need_auth && !strstr((char *)b, "Proxy-Authorization: Basic dXNlcjpwYXNz\r\n")) {
                anet_tcp_write(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n", 66, &w, 1000);
                goto done;
            }
            if (anet_addr_parse(&to, !strncmp(host, "localhost:", 10) ? "127.0.0.1" : host, 0) || anet_tcp_connect(&t, &to, 2000)) {
                anet_tcp_write(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n", 47, &w, 1000);
                goto done;
            }
            if (!to.port) {
                char *colon = strrchr(host, ':');
                to.port = (uint16_t)atoi(colon ? colon + 1 : "80");
                anet_tcp_close(t), t = 0;
                if (anet_tcp_connect(&t, &to, 2000)) goto done;
            }
            x->tunnels++; /* counted before the answer: the client checks the count as soon as it has it */
            anet_tcp_write(c, "HTTP/1.1 200 Connection Established\r\n\r\n", 39, &w, 1000);
        } else { /* SOCKS5 */
            if (read_n(c, b, 2) || b[0] != 5 || read_n(c, b + 2, b[1])) goto done;
            if (x->need_auth) {
                size_t ul, pl;
                char up[600];
                anet_tcp_write(c, "\x05\x02", 2, &w, 1000);
                if (read_n(c, b, 2) || b[0] != 1 || read_n(c, b + 2, b[1])) goto done;
                ul = b[1], memcpy(up, b + 2, ul), up[ul] = ':';
                if (read_n(c, b, 1) || read_n(c, b + 1, b[0])) goto done;
                pl = b[0], memcpy(up + ul + 1, b + 1, pl), up[ul + 1 + pl] = 0;
                anet_tcp_write(c, strcmp(up, "user:pass") ? "\x01\x01" : "\x01\x00", 2, &w, 1000);
                if (strcmp(up, "user:pass")) goto done;
            } else {
                anet_tcp_write(c, "\x05\x00", 2, &w, 1000);
            }
            if (read_n(c, b, 4) || b[0] != 5 || b[1] != 1) goto done;
            if (b[3] == 1) {
                if (read_n(c, b + 4, 6)) goto done;
                to.family = 4, memcpy(to.ip, b + 4, 4), to.port = (uint16_t)(b[8] << 8 | b[9]);
            } else if (b[3] == 3) {
                char host[300];
                if (read_n(c, b + 4, 1) || read_n(c, b + 5, (size_t)b[4] + 2)) goto done;
                memcpy(host, b + 5, b[4]), host[b[4]] = 0;
                anet_addr_parse(&to, is_localhost(host) ? "127.0.0.1" : host, 0);
                to.port = (uint16_t)(b[5 + b[4]] << 8 | b[6 + b[4]]);
            } else {
                goto done;
            }
            if (!to.family || anet_tcp_connect(&t, &to, 2000)) {
                anet_tcp_write(c, "\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00", 10, &w, 1000);
                goto done;
            }
            x->tunnels++;
            anet_tcp_write(c, "\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x00", 10, &w, 1000);
        }
        relay(c, t);
    done:
        anet_tcp_close(c);
        anet_tcp_close(t);
    }
}

static uint16_t proxy_start(proxyd *x, int socks, int need_auth) {
    anet_addr a;
    memset(x, 0, sizeof *x);
    x->socks = socks, x->need_auth = need_auth;
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    anet_tcp_listen(&x->l, &a, 8);
    anet_sock_local(x->l, &a);
    anet_thread_start(&x->t, proxy_main, x);
    return a.port;
}

static void proxy_stop(proxyd *x) {
    x->stop = 1;
    anet_thread_join(x->t);
    anet_tcp_close(x->l);
}

/* ------------------------------------------------------------------ transport */

static void test_transport(void) {
    anet_sock *l = 0, *c = 0, *s = 0, *u1 = 0, *u2 = 0;
    anet_addr a, peer, list[2];
    char buf[64];
    size_t n, w;
    uint64_t t0;
    int rc;
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    CHECK(anet_tcp_listen(&l, &a, 8) == ANET_OK && anet_sock_local(l, &a) == ANET_OK && a.port, "listen on a free port");
    t0 = anet_now_ms();
    CHECK(anet_tcp_accept(l, &s, &peer, 100) == ANET_ERR_TIMEOUT && anet_now_ms() - t0 >= 90, "accept times out");
    CHECK(anet_tcp_accept(l, &s, &peer, 0) == ANET_WANT_READ, "accept without waiting");
    CHECK(anet_tcp_connect(&c, &a, 2000) == ANET_OK && anet_tcp_accept(l, &s, &peer, 2000) == ANET_OK && peer.family == ANET_AF_INET, "connect, accept");
    CHECK(anet_tcp_write(c, "ping", 4, &w, 1000) == ANET_OK && w == 4 && anet_tcp_read(s, buf, sizeof buf, &n, 1000) == ANET_OK && n == 4, "a round trip");
    t0 = anet_now_ms();
    rc = anet_tcp_read(s, buf, sizeof buf, &n, 150);
    CHECK(rc == ANET_ERR_TIMEOUT && anet_now_ms() - t0 >= 140 && anet_now_ms() - t0 < 2000, "a read deadline: %d after %llu ms", rc,
          (unsigned long long)(anet_now_ms() - t0));
    CHECK(anet_tcp_read(s, buf, sizeof buf, &n, 0) == ANET_WANT_READ, "a read without waiting");
    CHECK(anet_tcp_shutdown(c) == ANET_OK && anet_tcp_read(s, buf, sizeof buf, &n, 1000) == ANET_CLOSED, "FIN seen as the end");
    CHECK(anet_tcp_read(0, buf, 1, &n, 0) == ANET_ERR_ARG && anet_tcp_read(s, buf, 1, &n, -1) == ANET_ERR_ARG, "bad arguments");
    anet_tcp_close(c), anet_tcp_close(s), c = s = 0;
    /* Happy Eyeballs: the first address refuses (on Windows a refusal takes about 2 s), the second wins in time */
    { /* the new listener before the old one closes: the closed port can never be the new one's */
        anet_sock *old = l;
        list[0] = a;
        anet_addr_parse(&a, "127.0.0.1:0", 0);
        anet_tcp_listen(&l, &a, 8), anet_sock_local(l, &a);
        list[1] = a;
        anet_tcp_close(old);
    }
    {
        size_t win = 9;
        t0 = anet_now_ms();
        rc = anet_tcp_connect_happy(&c, list, 2, 5000, &win);
        CHECK(rc == ANET_OK && win == 1 && anet_now_ms() - t0 < 1500, "Happy Eyeballs: %d, winner %u in %llu ms", rc, (unsigned)win,
              (unsigned long long)(anet_now_ms() - t0));
        anet_tcp_close(c), c = 0;
        anet_tcp_accept(l, &s, &peer, 1000), anet_tcp_close(s), s = 0;
    }
    t0 = anet_now_ms();
    rc = anet_tcp_connect(&c, list, 300);
    CHECK(rc != ANET_OK && anet_now_ms() - t0 < 2500, "connect to a closed port fails within its deadline: %d", rc);
    anet_tcp_close(l);
    /* UDP */
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    CHECK(anet_udp_open(&u1, ANET_AF_INET) == ANET_OK && anet_udp_bind(u1, &a) == ANET_OK && anet_sock_local(u1, &a) == ANET_OK, "UDP bind");
    CHECK(anet_udp_open(&u2, ANET_AF_INET) == ANET_OK && anet_udp_send(u2, "dgram", 5, &a) == ANET_OK, "UDP send");
    CHECK(anet_udp_recv(u1, buf, sizeof buf, &n, &peer, 1000) == ANET_OK && n == 5 && !memcmp(buf, "dgram", 5) && peer.family == 4, "UDP receive");
    CHECK(anet_udp_recv(u1, buf, sizeof buf, &n, &peer, 50) == ANET_ERR_TIMEOUT, "UDP deadline");
    anet_udp_close(u1), anet_udp_close(u2), u1 = u2 = 0;
    anet_addr_parse(&a, "[::1]:0", 0);
    if (anet_udp_open(&u1, ANET_AF_INET6) == ANET_OK && anet_udp_bind(u1, &a) == ANET_OK) { /* IPv6 where the machine has it */
        anet_sock_local(u1, &a);
        CHECK(anet_udp_open(&u2, ANET_AF_INET6) == ANET_OK && anet_udp_send(u2, "six", 3, &a) == ANET_OK && anet_udp_recv(u1, buf, sizeof buf, &n, &peer, 1000) == ANET_OK &&
                  n == 3 && peer.family == 6,
              "UDP over IPv6");
    }
    anet_udp_close(u1), anet_udp_close(u2);
}

static void ipc_server(void *p) {
    anet_sock *l = (anet_sock *)p, *c = 0;
    char buf[65536];
    size_t n, w;
    if (anet_ipc_accept(l, &c, 3000) != ANET_OK) return;
    while (anet_ipc_read(c, buf, sizeof buf, &n, 3000) == ANET_OK) anet_ipc_write(c, buf, n, &w, 3000);
    anet_ipc_close(c);
}

/* an endpoint nobody else has: several of these programs may run at once */
static void ipc_name(char *out, size_t cap, const char *what) {
#if defined(_WIN32)
    uint32_t r = 0;
    anet_random(&r, sizeof r);
    snprintf(out, cap, "acuens-net-%s-%08x", what, (unsigned)r);
#else
    snprintf(out, cap, "%.80s/%s.sock", work, what); /* within sun_path: 104 bytes (macOS), 108 (Linux) */
#endif
}

static void test_ipc(void) {
    char name[200], buf[65536];
    anet_sock *l = 0, *c = 0;
    anet_thread *t = 0;
    size_t n, w, got = 0;
    uint64_t t0;
    int rc;
    ipc_name(name, sizeof name, "test");
    CHECK(anet_ipc_listen(&l, name) == ANET_OK, "IPC listen");
    if (!l) return;
    {
        anet_sock *l2 = 0;
        int k, refused = 0;
        for (k = 0; k < 3; k++) refused += anet_ipc_listen(&l2, name) != ANET_OK, anet_ipc_close(l2), l2 = 0;
        CHECK(refused == 3, "a second listener on the same name refused (3 tries)");
    }
    t0 = anet_now_ms();
    /* the refused listeners' probes left nothing in the accept queue */
    CHECK(anet_ipc_accept(l, &c, 80) == ANET_ERR_TIMEOUT && anet_now_ms() - t0 >= 70, "IPC accept times out");
    if (c) anet_ipc_close(c), c = 0;
#if !defined(_WIN32)
    { /* a socket file whose listener is gone (moved aside while listening, then closed) is taken over;
         a regular file in the way never is */
        char moved[200], stale[200];
        anet_sock *l3 = 0;
        FILE *f;
        snprintf(moved, sizeof moved, "%.90s/moved.sock", work), snprintf(stale, sizeof stale, "%.90s/stale.sock", work);
        remove(moved), remove(stale);
        CHECK(anet_ipc_listen(&l3, moved) == ANET_OK && rename(moved, stale) == 0, "a socket file moved aside");
        anet_ipc_close(l3), l3 = 0;
        CHECK(anet_ipc_listen(&l3, stale) == ANET_OK, "a stale socket file taken over");
        anet_ipc_close(l3), l3 = 0;
        if ((f = fopen(stale, "wb")) != 0) fclose(f);
        CHECK(anet_ipc_listen(&l3, stale) != ANET_OK, "a regular file never replaced");
        anet_ipc_close(l3), l3 = 0;
        remove(stale);
    }
#endif
    anet_thread_start(&t, ipc_server, l);
    CHECK(anet_ipc_connect(&c, name, 2000) == ANET_OK, "IPC connect");
    for (rc = ANET_OK; rc == ANET_OK && got < 200000;) { /* 20000 bytes out, their echo back, ten times */
        size_t sent = got, back = got;
        rc = anet_ipc_write(c, big + sent, 20000, &w, 3000);
        while (rc == ANET_OK && back < sent + 20000 && (rc = anet_ipc_read(c, buf, sizeof buf, &n, 3000)) == ANET_OK) {
            if (memcmp(buf, big + back, n)) rc = ANET_ERR_PROTOCOL;
            back += n;
        }
        got = back;
    }
    CHECK(got == 200000, "IPC echo: %u bytes", (unsigned)got);
    t0 = anet_now_ms();
    CHECK(anet_ipc_read(c, buf, sizeof buf, &n, 100) == ANET_ERR_TIMEOUT && anet_now_ms() - t0 >= 90, "IPC read deadline");
    CHECK(anet_ipc_read(c, buf, sizeof buf, &n, 0) == ANET_WANT_READ, "IPC read without waiting");
    anet_ipc_close(c), c = 0;
    anet_thread_join(t);
    anet_ipc_close(l);
    CHECK(anet_ipc_connect(&c, name, 200) != ANET_OK, "IPC connect after the listener closed");
}

/* ------------------------------------------------------------------ the event loop */

static const char *loop_name; /* --backend: every loop here must be this one */
static int lorder;            /* callbacks so far, for their order */

typedef struct lrec { /* what a callback said */
    int calls, status, order;
    size_t n;
    uint64_t id;
    anet_sock *client;
    anet_addr peer;
} lrec;

static void lsaw(lrec *r, uint64_t id, int status, size_t n) { r->calls++, r->id = id, r->status = status, r->n = n, r->order = ++lorder; }
static void on_io(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) { (void)l, lsaw((lrec *)u, op, status, n); }
static void on_conn(anet_loop *l, anet_loop_op op, int status, void *u) { (void)l, lsaw((lrec *)u, op, status, 0); }
static void on_shut(anet_loop *l, anet_loop_handle h, void *u) { (void)l, lsaw((lrec *)u, h, 0, 0); }
static void on_tick(anet_loop *l, anet_timer_id id, void *u) { (void)l, lsaw((lrec *)u, id, 0, 0); }
static void on_accept(anet_loop *l, anet_loop_op op, int status, anet_sock *c, const anet_addr *peer, void *u) {
    lrec *r = (lrec *)u;
    (void)l, lsaw(r, op, status, 0);
    r->client = c, r->peer = *peer;
}
static void on_dgram(anet_loop *l, anet_loop_op op, int status, size_t n, const anet_addr *from, void *u) {
    (void)l, lsaw((lrec *)u, op, status, n);
    ((lrec *)u)->peer = *from;
}

/* turns of l until *v is want at least; 0 when that takes longer than ms */
static int spin(anet_loop *l, const int *v, int want, int ms) {
    uint64_t dl = anet_deadline(ms);
    while (*v < want && anet_left(dl))
        if (anet_loop_run(l, ANET_MIN(anet_left(dl), 200)) < 0) break;
    return *v >= want;
}

static anet_loop *loop_new(void) {
    anet_loop *l = 0;
    int rc = anet_loop_new(&l, 0);
    CHECK(rc == ANET_OK && l, "a loop: %s", anet_strerror(rc));
    return l;
}

static uint32_t in_flight(anet_loop *l) {
    anet_loop_stats st;
    anet_loop_stats_get(l, &st);
    return st.in_flight_ops;
}

static int listen_on(anet_loop *l, const char *at, anet_loop_handle *h, anet_addr *a) {
    anet_sock *s = 0;
    int rc;
    anet_addr_parse(a, at, 0);
    if ((rc = anet_tcp_listen(&s, a, 512)) != 0) return rc;
    anet_sock_local(s, a);
    if ((rc = anet_loop_attach(l, s, h)) != 0) anet_sock_close(s);
    return rc;
}

/* a connected pair in the loop: 0 the client, 1 the server */
static int loop_pair(anet_loop *l, const char *at, anet_loop_handle h[2]) {
    anet_loop_handle lh = 0;
    anet_sock *s = 0;
    anet_addr a;
    lrec ac, cn;
    int rc;
    memset(&ac, 0, sizeof ac), memset(&cn, 0, sizeof cn);
    h[0] = h[1] = 0;
    if ((rc = listen_on(l, at, &lh, &a)) != 0) return rc;
    if (!rc) rc = anet_loop_accept(l, lh, 0, on_accept, &ac);
    if (!rc) rc = anet_tcp_open(&s, a.family);
    if (!rc && (rc = anet_loop_attach(l, s, &h[0])) != 0) anet_sock_close(s);
    if (!rc) rc = anet_loop_connect(l, h[0], &a, 0, on_conn, &cn);
    if (!rc && (!spin(l, &cn.calls, 1, 5000) || !spin(l, &ac.calls, 1, 5000))) rc = ANET_ERR_TIMEOUT;
    if (!rc) rc = cn.status ? cn.status : ac.status;
    if (!rc) rc = anet_loop_attach(l, ac.client, &h[1]);
    if (rc && ac.client) anet_sock_close(ac.client);
    memset(&cn, 0, sizeof cn);
    anet_loop_close(l, lh, on_shut, &cn), spin(l, &cn.calls, 1, 5000);
    return rc;
}

static void test_loop_timers(void) {
    static lrec r[64], many[2000];
    anet_loop *l = loop_new();
    anet_timer_id id[64], one;
    anet_loop_stats st;
    uint64_t t0;
    int i, ok, n;
    if (!l) return;
    memset(r, 0, sizeof r);
    CHECK(!loop_name || !strcmp(anet_loop_backend(l), loop_name), "the backend is %s", anet_loop_backend(l));
    t0 = anet_now_ms();
    CHECK(anet_loop_run(l, 60) == 0 && anet_now_ms() - t0 >= 59, "nothing to do: the whole wait");
    CHECK(anet_loop_run(l, 0) == 0, "no wait at all");
    /* at once, in order; one added by a callback waits for the next turn */
    for (i = 0; i < 5; i++) anet_timer_add(l, &id[i], 0, 0, on_tick, &r[i]);
    n = anet_loop_run(l, 1000);
    for (ok = 1, i = 0; i < 5; i++) ok &= r[i].calls == 1 && r[i].id == id[i] && (!i || r[i].order == r[i - 1].order + 1);
    CHECK(ok && n == 5, "five timers of 0 ms in one turn, in order: %d", n);
    /* three callbacks are not ANET_CLOSED */
    for (i = 0; i < 3; i++) anet_timer_add(l, 0, 0, 0, on_tick, &r[i]);
    CHECK((n = anet_loop_run(l, 1000)) == 4, "a turn of three callbacks: %d", n);
    /* never early; the same time in the order they were added, whatever the order around them */
    memset(r, 0, sizeof r);
    t0 = anet_now_ms();
    anet_timer_add(l, 0, 45, 0, on_tick, &r[9]);
    for (i = 0; i < 6; i++) anet_timer_add(l, 0, 30, 0, on_tick, &r[i]);
    anet_timer_add(l, 0, 15, 0, on_tick, &r[8]);
    CHECK(spin(l, &r[5].calls, 1, 2000) && anet_now_ms() - t0 >= 30 && r[8].order < r[0].order, "not before 30 ms, the earlier one first");
    CHECK(spin(l, &r[9].calls, 1, 2000) && anet_now_ms() - t0 >= 45 && r[9].order > r[5].order, "the later one last");
    for (ok = 1, i = 1; i < 6; i++) ok &= r[i].order > r[i - 1].order;
    CHECK(ok, "timers due at the same time fire in the order they were added");
    /* cancelled: the top of the heap, the middle, the end; the rest in order */
    memset(r, 0, sizeof r);
    for (i = 0; i < 20; i++) anet_timer_add(l, &id[i], (uint64_t)(10 + i), 0, on_tick, &r[i]);
    CHECK(anet_timer_cancel(l, id[0]) == ANET_OK && anet_timer_cancel(l, id[9]) == ANET_OK && anet_timer_cancel(l, id[19]) == ANET_OK, "three cancelled");
    CHECK(anet_timer_cancel(l, id[9]) == ANET_CLOSED && anet_timer_cancel(l, 0) == ANET_CLOSED, "cancelled again: gone");
    CHECK(spin(l, &r[18].calls, 1, 2000), "the last one left");
    for (ok = 1, n = 0, i = 0; i < 20; i++) ok &= r[i].calls == (i != 0 && i != 9 && i != 19) && (!r[i].calls || r[i].order > n), n = r[i].calls ? r[i].order : n;
    CHECK(ok, "the others fired once, in order");
    CHECK(anet_timer_cancel(l, id[5]) == ANET_CLOSED, "one that fired is gone");
    /* an old id never cancels the timer in its slot */
    anet_timer_add(l, &one, 10, 0, on_tick, &r[40]);
    CHECK((uint32_t)one == (uint32_t)id[18] || one != id[18], "a slot again");
    for (i = 0; i < 20; i++) anet_timer_cancel(l, id[i]);
    CHECK(spin(l, &r[40].calls, 1, 2000), "an old id left the new timer alone");
    /* delays at the end of 64 bits */
    CHECK(anet_timer_add(l, &id[0], UINT64_MAX, 0, on_tick, &r[41]) == ANET_OK && anet_timer_add(l, &id[1], UINT64_MAX - 5, UINT64_MAX, on_tick, &r[41]) == ANET_OK &&
              anet_timer_add(l, &id[2], 0, UINT64_MAX, on_tick, &r[42]) == ANET_OK,
          "endless timers");
    CHECK(anet_loop_run(l, 20) == 1 && anet_loop_run(l, 20) == 0 && r[42].calls == 1 && !r[41].calls, "they never come");
    for (i = 0; i < 3; i++) CHECK(anet_timer_cancel(l, id[i]) == ANET_OK, "an endless timer cancelled");
    /* repeating: its beat stays, beats missed are skipped */
    memset(r, 0, sizeof r);
    t0 = anet_now_ms();
    anet_timer_add(l, &one, 10, 10, on_tick, &r[0]);
    CHECK(spin(l, &r[0].calls, 5, 3000) && anet_now_ms() - t0 >= 50 && r[0].id == one, "five beats of 10 ms");
    anet_sleep_ms(120);
    n = r[0].calls;
    anet_loop_run(l, 0);
    CHECK(r[0].calls == n + 1 && anet_loop_run(l, 0) <= 1 && r[0].calls <= n + 2, "a dozen beats missed are one: %d", r[0].calls - n);
    CHECK(anet_timer_cancel(l, one) == ANET_OK && anet_loop_run(l, 30) == 0, "it stops when cancelled");
    /* many, random */
    memset(many, 0, sizeof many);
    {
        static anet_timer_id mid[2000];
        static uint64_t due[2000];
        int left = 0;
        t0 = anet_now_ms();
        for (i = 0; i < 2000; i++) due[i] = rnd() % 150, anet_timer_add(l, &mid[i], due[i], 0, on_tick, &many[i]);
        for (i = 0; i < 2000; i += 3) anet_timer_cancel(l, mid[i]);
        anet_loop_stats_get(l, &st);
        CHECK(st.timers == 1333, "timers of the loop: %u", (unsigned)st.timers);
        while (st.timers && anet_now_ms() - t0 < 5000) anet_loop_run(l, 50), anet_loop_stats_get(l, &st);
        for (ok = 1, i = 0; i < 2000; i++) ok &= many[i].calls == (i % 3 != 0), left += many[i].calls;
        CHECK(ok && !st.timers, "1333 of 2000 timers fired: %d", left);
    }
    CHECK(anet_timer_add(l, 0, 0, 0, 0, 0) == ANET_ERR_ARG && anet_timer_add(0, 0, 0, 0, on_tick, 0) == ANET_ERR_ARG && anet_timer_cancel(0, 1) == ANET_ERR_ARG, "timer arguments");
    anet_timer_add(l, 0, 5, 5, on_tick, &r[1]);
    anet_loop_free(l); /* with a timer still there */
    CHECK(!r[1].calls, "timers end silently with the loop");
}

static void test_loop_args(void) {
    anet_loop_opts o;
    anet_loop *l = 0, *l2 = 0;
    anet_sock *s = 0, *u = 0, *c = 0;
    anet_loop_handle h[4], x;
    anet_addr a, b;
    anet_loop_op op[4];
    lrec r;
    char buf[8];
    size_t n;
    int i, k = 0;
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_new(0, 0) == ANET_ERR_ARG, "no place for the loop");
    memset(&o, 0, sizeof o);
    for (i = 1; i <= 4; i++) {
        o.backend = i;
        if (anet_loop_new(&l, &o) != ANET_OK) {
            CHECK(!l, "no loop left behind");
            continue;
        }
        k++;
        CHECK(anet_loop_run(l, 1) == 0, "backend %d turns", i);
        anet_loop_free(l), l = 0;
    }
    CHECK(k >= 1 && k <= 2, "%d backends here", k);
    o.backend = 5;
    CHECK(anet_loop_new(&l, &o) == ANET_ERR_ARG, "an unknown backend");
    o.backend = 0, o.max_handles = 2, o.max_ops = 3, o.max_timers = 2, o.ring_entries = 5000;
    CHECK(anet_loop_new(&l, &o) == ANET_OK && anet_loop_new(&l2, 0) == ANET_OK, "a small loop");
    if (!l || !l2) return;
    CHECK(anet_timer_add(l, 0, 9999, 0, on_tick, &r) == ANET_OK && anet_timer_add(l, 0, 9999, 0, on_tick, &r) == ANET_OK &&
              anet_timer_add(l, 0, 9999, 0, on_tick, &r) == ANET_ERR_LIMIT,
          "max_timers");
    CHECK(listen_on(l, "127.0.0.1:0", &h[0], &a) == ANET_OK && anet_udp_open(&u, ANET_AF_INET) == ANET_OK && anet_loop_attach(l, u, &h[1]) == ANET_OK, "two handles");
    CHECK(anet_tcp_open(&s, ANET_AF_INET) == ANET_OK && anet_loop_attach(l, s, &h[2]) == ANET_ERR_LIMIT && !h[2], "max_handles");
    for (i = 0; i < 3; i++) CHECK(anet_loop_recvfrom(l, h[1], buf, sizeof buf, &op[i], on_dgram, &r) == ANET_OK && op[i], "operation %d", i);
    CHECK(anet_loop_recvfrom(l, h[1], buf, sizeof buf, &op[3], on_dgram, &r) == ANET_ERR_LIMIT && !op[3] && in_flight(l) == 3, "max_ops");
    for (i = 0; i < 3; i++) CHECK(anet_loop_cancel(l, op[i]) == ANET_OK, "cancel %d", i);
    CHECK(!r.calls && spin(l, &r.calls, 3, 3000) && r.status == ANET_CLOSED && !in_flight(l), "called back later, by a turn");
    /* the socket not taken is still the caller's, in every way */
    b = a, b.port = a.port;
    CHECK(anet_loop_attach(l2, s, &h[2]) == ANET_OK && anet_loop_attach(l2, s, &x) == ANET_ERR_STATE && anet_loop_attach(l, s, &x) == ANET_ERR_STATE, "one loop per socket");
    CHECK(anet_loop_sock(l2, h[2]) == s && !anet_loop_sock(l2, h[2] + ((uint64_t)1 << 32)) && !anet_loop_sock(l2, 0) && !anet_loop_sock(0, 1), "its socket");
    CHECK(anet_loop_read(l2, h[2], buf, 1, 0, on_io, &r) == ANET_ERR_STATE && anet_loop_write(l2, h[2], buf, 1, 0, on_io, &r) == ANET_ERR_STATE, "not connected yet");
    CHECK(anet_loop_accept(l2, h[2], 0, on_accept, &r) == ANET_ERR_STATE && anet_loop_recvfrom(l2, h[2], buf, 1, 0, on_dgram, &r) == ANET_ERR_STATE &&
              anet_loop_connect(l, h[0], &a, 0, on_conn, &r) == ANET_ERR_STATE && anet_loop_read(l, h[0], buf, 1, 0, on_io, &r) == ANET_ERR_STATE &&
              anet_loop_write(l, h[1], buf, 1, 0, on_io, &r) == ANET_ERR_STATE,
          "operations of another kind of handle");
    anet_addr_parse(&b, "[::1]:9", 0);
    CHECK(anet_loop_connect(l2, h[2], &b, 0, on_conn, &r) == ANET_ERR_ARG && anet_loop_sendto(l, h[1], "x", 1, &b, 0, on_io, &r) == ANET_ERR_ARG, "an address of the other family");
    CHECK(anet_loop_read(l2, h[2], 0, 1, 0, on_io, &r) == ANET_ERR_ARG && anet_loop_read(l2, h[2], buf, 0, 0, on_io, &r) == ANET_ERR_ARG &&
              anet_loop_read(l2, h[2], buf, 1, 0, 0, &r) == ANET_ERR_ARG && anet_loop_write(l2, h[2], 0, 1, 0, on_io, &r) == ANET_ERR_ARG &&
              anet_loop_read(0, h[2], buf, 1, 0, on_io, &r) == ANET_ERR_ARG && anet_loop_connect(l2, h[2], 0, 0, on_conn, &r) == ANET_ERR_ARG &&
              anet_loop_recvfrom(l, h[1], buf, 0, 0, on_dgram, &r) == ANET_ERR_ARG && anet_loop_sendto(l, h[1], big, 65508, &a, 0, on_io, &r) == ANET_ERR_ARG &&
              anet_loop_attach(l, 0, &x) == ANET_ERR_ARG && anet_loop_attach(0, s, &x) == ANET_ERR_ARG,
          "operation arguments");
    CHECK(anet_loop_run(l, -1) == ANET_ERR_ARG && anet_loop_run(0, 0) == ANET_ERR_ARG && anet_loop_wake(0) == ANET_ERR_ARG && anet_loop_cancel(0, 1) == ANET_ERR_ARG &&
              anet_loop_close(0, 1, 0, 0) == ANET_ERR_ARG,
          "loop arguments");
    CHECK(anet_tcp_open(0, 4) == ANET_ERR_ARG && anet_tcp_open(&c, 5) == ANET_ERR_ARG && !c, "anet_tcp_open arguments");
    /* the direct calls on what a loop has */
    CHECK(anet_tcp_read(s, buf, 1, &n, 0) == ANET_ERR_STATE && anet_tcp_write(s, buf, 1, &n, 0) == ANET_ERR_STATE &&
              anet_tcp_accept(anet_loop_sock(l, h[0]), &c, 0, 0) == ANET_ERR_STATE && anet_udp_send(u, "x", 1, &a) == ANET_ERR_STATE &&
              anet_udp_recv(u, buf, 1, &n, 0, 0) == ANET_ERR_STATE,
          "direct calls refused");
    anet_sock_close(s);
    CHECK(anet_loop_sock(l2, h[2]) == s, "anet_sock_close leaves it alone");
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_close(l2, h[2], on_shut, &r) == ANET_OK && anet_loop_close(l2, h[2], on_shut, &r) == ANET_CLOSED && !r.calls, "closed once");
    CHECK(anet_loop_connect(l2, h[2], &a, 0, on_conn, &r) == ANET_ERR_STATE, "nothing new on a closing handle");
    CHECK(spin(l2, &r.calls, 1, 2000) && r.id == h[2] && !anet_loop_sock(l2, h[2]), "on_close, then the handle is gone");
    anet_loop_run(l2, 0);
    CHECK(r.calls == 1, "on_close once");
    anet_loop_free(l), anet_loop_free(l2), anet_loop_free(0);
}

static void test_loop_tcp(const char *at) {
    static uint8_t in[sizeof big];
    static lrec w[16], rd[16];
    anet_loop *l = loop_new();
    anet_loop_handle h[2], x = 0, lh;
    anet_loop_op op;
    anet_sock *s = 0;
    anet_addr a, b, p;
    lrec r;
    size_t got, k;
    int rc, i, ok;
    if (!l) return;
    if ((rc = loop_pair(l, at, h)) != 0) {
        CHECK(at[0] == '[', "%s: connected (%s)", at, anet_strerror(rc)); /* IPv6 where the machine has it */
        anet_loop_free(l);
        return;
    }
    CHECK(anet_sock_local(anet_loop_sock(l, h[0]), &a) == ANET_OK && anet_sock_peer(anet_loop_sock(l, h[1]), &p) == ANET_OK && a.port == p.port &&
              anet_sock_peer(anet_loop_sock(l, h[0]), &b) == ANET_OK && b.family == a.family,
          "%s: both ends know each other", at);
    /* 16 writes and 16 reads queued: in order, each once */
    memset(w, 0, sizeof w), memset(rd, 0, sizeof rd);
    for (ok = 1, i = 0; i < 16; i++) ok &= anet_loop_read(l, h[1], in + i * 100, 100, 0, on_io, &rd[i]) == ANET_OK;
    for (i = 0; i < 16; i++) ok &= anet_loop_write(l, h[0], big + i * 100, 100, 0, on_io, &w[i]) == ANET_OK;
    CHECK(ok && in_flight(l) == 32, "%s: 32 in flight", at);
    CHECK(spin(l, &w[15].calls, 1, 3000), "%s: written", at);
    for (got = 0, i = 0; i < 16; i++) { /* a read may take less or more than one write's */
        if (!spin(l, &rd[i].calls, 1, got < 1600 ? 3000 : 0)) break;
        ok &= !rd[i].status && !memcmp(in + i * 100, big + got, rd[i].n) && (!i || rd[i].order > rd[i - 1].order);
        got += rd[i].n;
    }
    for (i = 0; i < 16; i++) ok &= w[i].calls == 1 && !w[i].status && w[i].n == 100 && (!i || w[i].order > w[i - 1].order);
    CHECK(ok && got == 1600, "%s: 1600 bytes in order: %u", at, (unsigned)got);
    /* 1 MiB in one write: done when all of it is taken */
    memset(&w[0], 0, sizeof w[0]);
    anet_loop_close(l, h[0], 0, 0), anet_loop_close(l, h[1], 0, 0);
    while (in_flight(l)) anet_loop_run(l, 100);
    CHECK(loop_pair(l, at, h) == ANET_OK, "%s: another pair", at);
    CHECK(anet_loop_write(l, h[0], big, sizeof big, 0, on_io, &w[0]) == ANET_OK, "%s: 1 MiB", at);
    for (got = 0; got < sizeof big; got += r.n) {
        memset(&r, 0, sizeof r);
        if (anet_loop_read(l, h[1], in + got, sizeof big - got, 0, on_io, &r) || !spin(l, &r.calls, 1, 5000) || r.status) break;
    }
    CHECK(got == sizeof big && !memcmp(in, big, sizeof big) && spin(l, &w[0].calls, 1, 2000) && !w[0].status && w[0].n == sizeof big, "%s: 1 MiB there: %u", at, (unsigned)got);
    /* nothing to write is written; the end of the stream */
    memset(&w[0], 0, sizeof w[0]), memset(&r, 0, sizeof r);
    CHECK(anet_loop_write(l, h[0], 0, 0, 0, on_io, &w[0]) == ANET_OK && !w[0].calls && spin(l, &w[0].calls, 1, 1000) && !w[0].status && !w[0].n, "%s: an empty write", at);
    memset(w, 0, 3 * sizeof *w); /* one between two others: in its turn */
    anet_loop_write(l, h[0], "a", 1, 0, on_io, &w[0]), anet_loop_write(l, h[0], 0, 0, 0, on_io, &w[1]), anet_loop_write(l, h[0], "b", 1, 0, on_io, &w[2]);
    CHECK(spin(l, &w[2].calls, 1, 1000) && w[0].order < w[1].order && w[1].order < w[2].order && !w[1].status && !w[1].n && w[2].n == 1, "%s: an empty write in between", at);
    for (got = 0; got < 2; got += r.n) {
        memset(&r, 0, sizeof r);
        if (anet_loop_read(l, h[1], in + got, 2 - got, 0, on_io, &r) || !spin(l, &r.calls, 1, 1000) || r.status) break;
    }
    CHECK(got == 2 && !memcmp(in, "ab", 2), "%s: what was around it", at);
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_read(l, h[1], in, 10, &op, on_io, &r) == ANET_OK && anet_tcp_shutdown(anet_loop_sock(l, h[0])) == ANET_OK, "%s: FIN", at);
    CHECK(spin(l, &r.calls, 1, 3000) && r.status == ANET_CLOSED && !r.n && r.id == op, "%s: the end of the stream", at);
    memset(&r, 0, sizeof r), memset(&w[0], 0, sizeof w[0]);
    CHECK(anet_loop_read(l, h[0], in, 10, 0, on_io, &r) == ANET_OK && anet_loop_write(l, h[1], "half", 4, 0, on_io, &w[0]) == ANET_OK && spin(l, &r.calls, 1, 3000) && r.n == 4 &&
              !memcmp(in, "half", 4),
          "%s: the other direction still goes", at);
    /* the peer is gone in the middle of a large write: it fails, once */
    memset(&w[1], 0, sizeof w[1]);
    CHECK(anet_loop_close(l, h[0], 0, 0) == ANET_OK, "%s: gone", at);
    for (k = 0, i = 0; i < 50 && !w[1].status; i++) {
        w[1].calls = 0;
        if (anet_loop_write(l, h[1], big, sizeof big, 0, on_io, &w[1]) != ANET_OK || !spin(l, &w[1].calls, 1, 5000)) break;
        k++;
    }
    CHECK(w[1].calls == 1 && w[1].status == ANET_ERR_IO && w[1].n < sizeof big, "%s: a write to nobody: %d after %u", at, w[1].status, (unsigned)k);
    /* a port nobody listens on */
    memset(&r, 0, sizeof r), memset(&w[2], 0, sizeof w[2]);
    CHECK(listen_on(l, at, &lh, &b) == ANET_OK && anet_loop_close(l, lh, on_shut, &w[2]) == ANET_OK && spin(l, &w[2].calls, 1, 2000), "%s: a closed port", at);
    CHECK(anet_tcp_open(&s, b.family) == ANET_OK && anet_loop_attach(l, s, &x) == ANET_OK && anet_loop_connect(l, x, &b, 0, on_conn, &r) == ANET_OK, "%s: connecting to it", at);
    CHECK(spin(l, &r.calls, 1, 8000) && r.status < 0, "%s: refused: %d", at, r.status);
    CHECK(anet_loop_connect(l, x, &b, 0, on_conn, &r) == ANET_ERR_STATE && anet_loop_read(l, x, in, 1, 0, on_io, &r) == ANET_ERR_STATE, "%s: a socket for one try", at);
    anet_loop_free(l);
}

static void test_loop_udp(const char *at) {
    static uint8_t in[64][1500], bigd[60000];
    static lrec tx[64], rx[64];
    anet_loop *l = loop_new();
    anet_sock *u[2] = {0, 0};
    anet_loop_handle h[2];
    anet_addr a[2];
    lrec r;
    int i, j, ok = 1, seen[64];
    if (!l) return;
    for (i = 0; i < 2; i++) {
        anet_addr_parse(&a[i], at, 0);
        if (anet_udp_open(&u[i], a[i].family) || anet_udp_bind(u[i], &a[i])) {
            CHECK(at[0] == '[', "%s: UDP", at);
            anet_udp_close(u[0]), anet_udp_close(u[1]), anet_loop_free(l);
            return;
        }
        anet_sock_local(u[i], &a[i]);
        CHECK(anet_loop_attach(l, u[i], &h[i]) == ANET_OK, "%s: attached", at);
    }
    memset(tx, 0, sizeof tx), memset(rx, 0, sizeof rx), memset(seen, 0, sizeof seen);
    for (i = 0; i < 64; i++) ok &= anet_loop_recvfrom(l, h[1], in[i], sizeof in[i], 0, on_dgram, &rx[i]) == ANET_OK;
    for (i = 0; i < 64; i++) {
        ok &= anet_loop_sendto(l, h[0], big + i, 200 + (size_t)i * 20, &a[1], 0, on_io, &tx[i]) == ANET_OK;
    }
    CHECK(ok, "%s: 128 datagram operations", at);
    for (i = 0; i < 64; i++) spin(l, &rx[i].calls, 1, 3000), spin(l, &tx[i].calls, 1, 3000);
    for (i = 0; i < 64; i++) {
        ok &= rx[i].calls == 1 && !rx[i].status && rx[i].peer.port == a[0].port && rx[i].peer.family == a[0].family && tx[i].calls == 1 && !tx[i].status && tx[i].n == 200 + (size_t)i * 20;
        j = (int)(rx[i].n - 200) / 20;
        if (rx[i].n >= 200 && j < 64 && !memcmp(in[i], big + j, rx[i].n)) seen[j]++;
    }
    for (i = 0; i < 64; i++) ok &= seen[i] == 1;
    CHECK(ok, "%s: 64 datagrams, each whole and once", at);
    /* larger than one frame, longer than the buffer, empty */
    memset(&r, 0, sizeof r), memset(&tx[0], 0, sizeof tx[0]);
    CHECK(anet_loop_sendto(l, h[0], big, sizeof bigd, &a[1], 0, on_io, &tx[0]) == ANET_OK && spin(l, &tx[0].calls, 1, 3000), "%s: 60000 bytes sent", at);
    if (!tx[0].status) /* macOS: 9216 at most */
        CHECK(anet_loop_recvfrom(l, h[1], bigd, sizeof bigd, 0, on_dgram, &r) == ANET_OK && spin(l, &r.calls, 1, 3000) && !r.status && r.n == sizeof bigd && !memcmp(bigd, big, sizeof bigd),
              "%s: 60000 bytes in one datagram", at);
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_recvfrom(l, h[0], bigd, 10, 0, on_dgram, &r) == ANET_OK && anet_loop_sendto(l, h[1], "0123456789abc", 13, &a[0], 0, on_io, &tx[1]) == ANET_OK && spin(l, &r.calls, 1, 3000) &&
              r.status == ANET_ERR_LIMIT && r.n == 10 && !memcmp(bigd, "0123456789", 10) && r.peer.port == a[1].port,
          "%s: cut to the buffer: %d, %u bytes", at, r.status, (unsigned)r.n);
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_recvfrom(l, h[0], bigd, 10, 0, on_dgram, &r) == ANET_OK && anet_loop_sendto(l, h[1], 0, 0, &a[0], 0, on_io, &tx[2]) == ANET_OK && spin(l, &r.calls, 1, 3000) && !r.status && !r.n,
          "%s: an empty datagram", at);
    /* one to a closed port does not break the socket */
    {
        anet_sock *g = 0;
        anet_addr dead;
        anet_addr_parse(&dead, at, 0);
        anet_udp_open(&g, dead.family), anet_udp_bind(g, &dead), anet_sock_local(g, &dead), anet_udp_close(g);
        memset(&r, 0, sizeof r);
        anet_loop_sendto(l, h[0], "x", 1, &dead, 0, on_io, &tx[3]);
        for (i = 0; i < 3; i++) anet_loop_run(l, 10);
        CHECK(anet_loop_recvfrom(l, h[0], bigd, 10, 0, on_dgram, &r) == ANET_OK && anet_loop_run(l, 20) >= 0 && anet_loop_sendto(l, h[1], "ok", 2, &a[0], 0, on_io, &tx[4]) == ANET_OK &&
                  spin(l, &r.calls, 1, 3000) && !r.status && r.n == 2,
              "%s: still receives after a datagram to nobody: %d", at, r.status);
    }
    anet_loop_free(l);
}

static void test_loop_ipc(void) {
    static uint8_t in[300000];
    anet_loop *l = loop_new(), *l2 = loop_new();
    anet_sock *ls = 0, *c[3] = {0, 0, 0}, *left = 0;
    anet_loop_handle lh = 0, h[3], sh[3], x;
    lrec ac, r, w, k;
    char name[200], buf[64];
    size_t got, n;
    int i;
    if (!l || !l2) return;
    ipc_name(name, sizeof name, "loop");
    CHECK(anet_ipc_listen(&ls, name) == ANET_OK && anet_loop_attach(l, ls, &lh) == ANET_OK, "IPC: a listener in the loop");
    CHECK(anet_ipc_accept(ls, &left, 0) == ANET_ERR_STATE, "IPC: the direct accept refused");
    for (i = 0; i < 3; i++) {
        memset(&ac, 0, sizeof ac);
        CHECK(anet_loop_accept(l, lh, 0, on_accept, &ac) == ANET_OK && anet_loop_run(l, 0) == 0, "IPC: accept %d waits", i);
        CHECK(anet_ipc_connect(&c[i], name, 2000) == ANET_OK && spin(l, &ac.calls, 1, 3000) && !ac.status && ac.client, "IPC: client %d", i);
        CHECK(ac.client && anet_loop_attach(l, ac.client, &sh[i]) == ANET_OK && anet_loop_attach(l, c[i], &h[i]) == ANET_OK, "IPC: both ends in the loop");
    }
    for (i = 0; i < 3; i++) { /* more than a pipe holds, there and back */
        memset(&w, 0, sizeof w);
        CHECK(anet_loop_write(l, i & 1 ? sh[i] : h[i], big, sizeof in, 0, on_io, &w) == ANET_OK, "IPC: 300000 bytes");
        for (got = 0; got < sizeof in; got += r.n) {
            memset(&r, 0, sizeof r);
            if (anet_loop_read(l, i & 1 ? h[i] : sh[i], in + got, sizeof in - got, 0, on_io, &r) || !spin(l, &r.calls, 1, 5000) || r.status) break;
        }
        CHECK(got == sizeof in && !memcmp(in, big, sizeof in) && spin(l, &w.calls, 1, 2000) && !w.status && w.n == sizeof in, "IPC: 300000 bytes there: %u", (unsigned)got);
    }
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_read(l, sh[0], in, 10, 0, on_io, &r) == ANET_OK && anet_loop_close(l, h[0], 0, 0) == ANET_OK && spin(l, &r.calls, 1, 3000) && r.status == ANET_CLOSED, "IPC: the end: %d", r.status);
    memset(&r, 0, sizeof r);
    CHECK(anet_loop_read(l, sh[1], in, 10, 0, on_io, &r) == ANET_OK && anet_loop_close(l, sh[1], on_shut, &w) == ANET_OK && spin(l, &r.calls, 1, 3000) && r.status == ANET_CLOSED, "IPC: closed under a read");
    /* two accepts at once; one of the two is used without the loop, one goes at once */
    memset(&ac, 0, sizeof ac), memset(&k, 0, sizeof k);
    CHECK(anet_loop_accept(l, lh, 0, on_accept, &ac) == ANET_OK && anet_loop_accept(l, lh, 0, on_accept, &k) == ANET_OK, "IPC: two accepts");
    c[0] = c[1] = 0;
    CHECK(anet_ipc_connect(&c[0], name, 2000) == ANET_OK && spin(l, &ac.calls, 1, 3000) && !ac.status, "IPC: the first");
    CHECK(anet_ipc_connect(&c[1], name, 2000) == ANET_OK && spin(l, &k.calls, 1, 3000) && !k.status, "IPC: the second");
    if (ac.client && k.client) {
        CHECK(anet_ipc_write(c[0], "direct", 6, &n, 1000) == ANET_OK && anet_ipc_read(ac.client, buf, sizeof buf, &n, 1000) == ANET_OK && n == 6 && !memcmp(buf, "direct", 6), "IPC: read without the loop");
        CHECK(anet_ipc_write(ac.client, "back", 4, &n, 1000) == ANET_OK && anet_ipc_read(c[0], buf, sizeof buf, &n, 1000) == ANET_OK && n == 4, "IPC: written without the loop");
        CHECK(anet_ipc_read(ac.client, buf, sizeof buf, &n, 30) == ANET_ERR_TIMEOUT && anet_loop_run(l, 10) == 0, "IPC: and the loop hears nothing of it");
        i = anet_loop_attach(l2, ac.client, &x);
#if defined(_WIN32)
        CHECK(i == ANET_ERR_STATE, "IPC: an accepted pipe belongs to its loop: %d", i);
        CHECK(anet_ipc_read(ac.client, buf, sizeof buf, &n, 0) == ANET_WANT_READ, "IPC: and still works");
        anet_ipc_close(ac.client);
#else
        CHECK(i == ANET_OK, "IPC: into another loop: %d", i);
#endif
        anet_ipc_close(k.client);
    }
    anet_ipc_close(c[0]), anet_ipc_close(c[1]);
    memset(&ac, 0, sizeof ac);
    CHECK(anet_loop_accept(l, lh, 0, on_accept, &ac) == ANET_OK && anet_loop_close(l, lh, on_shut, &w) == ANET_OK && spin(l, &ac.calls, 1, 3000) && ac.status == ANET_CLOSED && !ac.client, "IPC: an accept closed");
    anet_loop_free(l), anet_loop_free(l2);
    c[0] = 0;
    CHECK(anet_ipc_connect(&c[0], name, 200) != ANET_OK, "IPC: nobody listens any more");
    anet_ipc_close(c[0]);
}

/* a server and its clients in one loop: every client sends its own bytes in pieces, they come back, both sides check */
#define MESH 300
#define MESH_LEN 5000
#define MESH_ROUNDS 6
typedef struct mesh mesh;
typedef struct mend { /* one end of a connection */
    mesh *m;
    anet_loop_handle h;
    uint8_t buf[MESH_LEN];
    size_t got;
    int id, rounds;
} mend;
struct mesh {
    mend cl[MESH], sv[MESH];
    anet_loop_handle lh;
    int nsv, connected, done, closed, bad;
};

static void mesh_closed(anet_loop *l, anet_loop_handle h, void *u) { (void)l, (void)h, ((mend *)u)->m->closed++; }
static void mesh_read(anet_loop *l, mend *e);
static const uint8_t *mesh_bytes(int id, int round) { return big + (id * 977 + round * 31) % 900000; }

static void mesh_wrote(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    mend *e = (mend *)u;
    (void)op;
    if (status || n != MESH_LEN) e->m->bad++;
    e->got = 0;
    mesh_read(l, e);
}

static void mesh_send(anet_loop *l, mend *e) {
    if (anet_loop_write(l, e->h, e >= e->m->sv && e < e->m->sv + MESH ? e->buf : mesh_bytes(e->id, e->rounds), MESH_LEN, 0, mesh_wrote, e)) e->m->bad++;
}

static void mesh_got(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    mend *e = (mend *)u;
    mesh *m = e->m;
    int server = e >= m->sv && e < m->sv + MESH;
    (void)op;
    if (server && status == ANET_CLOSED) {
        anet_loop_close(l, e->h, mesh_closed, e);
        return;
    }
    if (status) {
        m->bad++;
        return;
    }
    if ((e->got += n) < MESH_LEN) {
        mesh_read(l, e);
        return;
    }
    if (server) {
        mesh_send(l, e);
        return;
    }
    if (memcmp(e->buf, mesh_bytes(e->id, e->rounds), MESH_LEN)) m->bad++;
    if (++e->rounds < MESH_ROUNDS) mesh_send(l, e);
    else if (++m->done == MESH) { /* all of them were connected all the time; now they go */
        int i;
        anet_loop_stats st;
        anet_loop_stats_get(l, &st);
        if (st.handles != 2 * MESH + 1) m->bad++;
        for (i = 0; i < MESH; i++) anet_loop_close(l, m->cl[i].h, mesh_closed, &m->cl[i]);
    }
}

static void mesh_read(anet_loop *l, mend *e) {
    if (anet_loop_read(l, e->h, e->buf + e->got, MESH_LEN - e->got, 0, mesh_got, e)) e->m->bad++;
}

static void mesh_accept(anet_loop *l, anet_loop_op op, int status, anet_sock *c, const anet_addr *peer, void *u) {
    mesh *m = (mesh *)u;
    mend *e = &m->sv[m->nsv];
    (void)op, (void)peer;
    if (status) {
        m->bad += status != ANET_CLOSED;
        return;
    }
    e->m = m, e->id = m->nsv++;
    if (anet_loop_attach(l, c, &e->h)) m->bad++;
    else mesh_read(l, e);
    if (m->nsv < MESH && anet_loop_accept(l, m->lh, 0, mesh_accept, m)) m->bad++;
}

static void mesh_connected(anet_loop *l, anet_loop_op op, int status, void *u) {
    mend *e = (mend *)u;
    (void)op;
    if (status) e->m->bad++;
    else e->m->connected++, mesh_send(l, e);
}

static void test_loop_many(void) {
    static mesh m;
    anet_loop *l = loop_new();
    anet_loop_stats st;
    anet_addr a;
    uint64_t t0 = anet_now_ms();
    int i, ok = 1;
    if (!l) return;
    memset(&m, 0, sizeof m);
    CHECK(listen_on(l, "127.0.0.1:0", &m.lh, &a) == ANET_OK && anet_loop_accept(l, m.lh, 0, mesh_accept, &m) == ANET_OK, "a listener for %d", MESH);
    for (i = 0; i < MESH; i++) {
        mend *e = &m.cl[i];
        anet_sock *s = 0;
        e->m = &m, e->id = i;
        ok &= anet_tcp_open(&s, ANET_AF_INET) == ANET_OK && anet_loop_attach(l, s, &e->h) == ANET_OK && anet_loop_connect(l, e->h, &a, 0, mesh_connected, e) == ANET_OK;
    }
    CHECK(ok, "%d clients", MESH);
    CHECK(spin(l, &m.closed, 2 * MESH, 60000), "%d connections at once: %d accepted, %d connected, %d done, %d ends closed", MESH, m.nsv, m.connected, m.done, m.closed);
    anet_loop_stats_get(l, &st);
    CHECK(!m.bad && m.done == MESH && !st.in_flight_ops && st.handles == 1, "every byte right both ways: %d wrong", m.bad);
    if (anet_now_ms() - t0 > 20000) printf("  %d connections took %u ms\n", MESH, (unsigned)(anet_now_ms() - t0));
    anet_loop_free(l);
}

static void test_loop_cancel(void) {
    static uint8_t in[32][64];
    static lrec r[64], w;
    anet_loop *l = loop_new();
    anet_loop_handle h[2], lh, c[8];
    anet_loop_op op[64], one = 0;
    anet_sock *s = 0;
    anet_addr a;
    lrec ac, x;
    int i, n, ok;
    if (!l) return;
    /* one of each kind that waits */
    memset(&ac, 0, sizeof ac), memset(r, 0, sizeof r), memset(&w, 0, sizeof w), memset(&x, 0, sizeof x);
    CHECK(listen_on(l, "127.0.0.1:0", &lh, &a) == ANET_OK && anet_loop_accept(l, lh, &one, on_accept, &ac) == ANET_OK, "an accept waits");
    CHECK(anet_loop_run(l, 20) == 0 && anet_loop_cancel(l, one) == ANET_OK && anet_loop_cancel(l, one) == ANET_OK && !ac.calls, "cancelled, twice");
    CHECK(spin(l, &ac.calls, 1, 3000) && ac.status == ANET_CLOSED && !ac.client && ac.id == one && anet_loop_cancel(l, one) == ANET_CLOSED, "an accept cancelled");
    CHECK(loop_pair(l, "127.0.0.1:0", h) == ANET_OK, "a pair");
    /* reads: the one at work, one behind it; the third gets the bytes */
    for (i = 0; i < 3; i++) anet_loop_read(l, h[1], in[i], 64, &op[i], on_io, &r[i]);
    anet_loop_run(l, 10);
    CHECK(anet_loop_cancel(l, op[1]) == ANET_OK && anet_loop_cancel(l, op[0]) == ANET_OK, "two of three reads cancelled");
    CHECK(spin(l, &r[0].calls, 1, 3000) && spin(l, &r[1].calls, 1, 3000) && r[0].status == ANET_CLOSED && r[1].status == ANET_CLOSED && !r[2].calls, "called back");
    anet_loop_write(l, h[0], "third", 5, 0, on_io, &w);
    CHECK(spin(l, &r[2].calls, 1, 3000) && !r[2].status && r[2].n == 5 && !memcmp(in[2], "third", 5), "the third read has the bytes: %d", r[2].status);
    /* a write nobody reads */
    memset(&w, 0, sizeof w);
    for (i = 0; i < 40; i++) memset(&r[i], 0, sizeof r[i]), anet_loop_write(l, h[0], big, sizeof big, &op[i], on_io, &r[i]);
    for (i = 0; i < 5; i++) anet_loop_run(l, 20);
    for (i = 0; i < 40; i++) anet_loop_cancel(l, op[i]);
    for (ok = 1, n = 0, i = 0; i < 40; i++) ok &= spin(l, &r[i].calls, 1, 5000) && r[i].calls == 1 && r[i].n <= sizeof big, n += r[i].status == ANET_CLOSED;
    CHECK(ok && n > 0 && !in_flight(l), "40 MiB of writes cancelled: %d of 40", n);
    /* connects that wait for room in the backlog */
    {
        anet_sock *full = 0;
        anet_addr_parse(&a, "127.0.0.1:0", 0);
        anet_tcp_listen(&full, &a, 1), anet_sock_local(full, &a);
        memset(r, 0, sizeof r);
        for (ok = 1, i = 0; i < 8; i++)
            ok &= anet_tcp_open(&s, ANET_AF_INET) == ANET_OK && anet_loop_attach(l, s, &c[i]) == ANET_OK && anet_loop_connect(l, c[i], &a, &op[i], on_conn, &r[i]) == ANET_OK;
        for (i = 0; i < 8; i++) anet_loop_cancel(l, op[i]);
        for (i = 0; i < 8; i++) ok &= spin(l, &r[i].calls, 1, 5000) && r[i].calls == 1 && r[i].status == ANET_CLOSED;
        CHECK(ok, "8 connects cancelled");
        for (i = 0; i < 8; i++) anet_loop_close(l, c[i], 0, 0);
        anet_sock_close(full);
    }
    /* closed with 32 in flight: every one called back once, before on_close */
    CHECK(loop_pair(l, "127.0.0.1:0", h) == ANET_OK, "a pair");
    memset(r, 0, sizeof r), memset(&x, 0, sizeof x);
    for (ok = 1, i = 0; i < 32; i++) ok &= anet_loop_read(l, h[1], in[i], 64, 0, on_io, &r[i]) == ANET_OK;
    anet_loop_run(l, 10);
    CHECK(ok && anet_loop_close(l, h[1], on_shut, &x) == ANET_OK && spin(l, &x.calls, 1, 5000), "closed with 32 reads in flight");
    for (i = 0; i < 32; i++) ok &= r[i].calls == 1 && r[i].status == ANET_CLOSED && r[i].order < x.order;
    CHECK(ok, "32 callbacks, then on_close");
    /* the loop freed with 32 in flight, writes and reads, an accept, a datagram, a timer */
    CHECK(loop_pair(l, "127.0.0.1:0", h) == ANET_OK, "a pair");
    memset(r, 0, sizeof r), memset(&ac, 0, sizeof ac), memset(&x, 0, sizeof x), memset(&w, 0, sizeof w);
    for (i = 0; i < 32; i++) i & 1 ? anet_loop_read(l, h[1], in[i], 64, 0, on_io, &r[i]) : anet_loop_write(l, h[0], big, 200000, 0, on_io, &r[i]);
    anet_loop_read(l, h[0], in[0], 64, 0, on_io, &r[32]);
    anet_loop_accept(l, lh, 0, on_accept, &ac);
    anet_udp_open(&s, ANET_AF_INET), anet_loop_attach(l, s, &c[0]), anet_loop_recvfrom(l, c[0], in[1], 64, 0, on_dgram, &w);
    anet_loop_close(l, c[0], on_shut, &x);
    anet_timer_add(l, 0, 1, 1, on_tick, &r[60]);
    anet_loop_run(l, 0);
    anet_loop_free(l);
    for (ok = 1, i = 0; i < 33; i++) ok &= r[i].calls == 1 || (r[i].calls == 1 && r[i].status == ANET_OK);
    CHECK(ok && ac.calls == 1 && ac.status == ANET_CLOSED && w.calls == 1 && x.calls == 1, "the loop freed with 36 in flight: each called back once");
}

/* what callbacks may do */
typedef struct reent {
    anet_loop_handle h[2], more[100];
    anet_timer_id t[3];
    anet_loop *sub;
    uint8_t b[2][32];
    int calls, closed, nested, added, status[2], mode;
    lrec w[100];
} reent;

static void re_closed(anet_loop *l, anet_loop_handle h, void *u) { (void)l, (void)h, ((reent *)u)->closed++; }

static void re_read(anet_loop *l, anet_loop_op op, int status, size_t n, void *u) {
    reent *x = (reent *)u;
    int i;
    (void)op, (void)n;
    if (x->calls < 2) x->status[x->calls] = status;
    x->calls++;
    x->nested = anet_loop_run(l, 0);
    if (status) return;
    switch (x->mode) {
    case 0: /* closes its own handle, and starts on it */
        anet_loop_close(l, x->h[1], re_closed, x);
        if (anet_loop_read(l, x->h[1], x->b[0], 32, 0, re_read, x) != ANET_ERR_STATE) x->calls += 100;
        break;
    case 1: /* the other one's, whose bytes are there already, too */
        anet_loop_close(l, x->h[0], re_closed, x), anet_loop_close(l, x->h[1], re_closed, x);
        break;
    case 2: /* 100 more handles: every table grows below this callback */
        for (i = 0; i < 100; i++) {
            anet_sock *s = 0;
            if (anet_udp_open(&s, ANET_AF_INET) || anet_loop_attach(l, s, &x->more[i])) break;
            if (anet_loop_recvfrom(l, x->more[i], x->b[1], 32, 0, on_dgram, &x->w[i])) break;
            x->added++;
        }
        anet_loop_close(l, x->h[1], re_closed, x);
        break;
    case 3: anet_loop_stop(l); break;
    default: anet_loop_free(l); break;
    }
}

static void re_timer(anet_loop *l, anet_timer_id id, void *u) {
    reent *x = (reent *)u;
    x->calls++;
    if (id != x->t[0]) return;
    anet_timer_cancel(l, x->t[0]), anet_timer_cancel(l, x->t[1]); /* itself (repeating) and the next one due now */
    anet_timer_add(l, &x->t[2], 0, 0, re_timer, x);
}

static void test_loop_callbacks(void) {
    static reent x;
    anet_loop_handle h[2], old;
    anet_loop_op op, op2;
    lrec r, r2;
    char b[16];
    int mode, i, ok = 0;
    for (mode = 0; mode < 5; mode++) {
        anet_loop *l = loop_new();
        if (!l) return;
        memset(&x, 0, sizeof x), memset(&r, 0, sizeof r);
        x.mode = mode;
        CHECK(loop_pair(l, "127.0.0.1:0", x.h) == ANET_OK, "a pair");
        CHECK(anet_loop_read(l, x.h[1], x.b[1], 32, 0, re_read, &x) == ANET_OK && anet_loop_read(l, x.h[0], x.b[0], 32, 0, re_read, &x) == ANET_OK &&
                  anet_loop_write(l, x.h[0], "to 1", 4, 0, on_io, &r) == ANET_OK,
              "reads on both ends");
        if (mode == 1) anet_loop_write(l, x.h[1], "to 0", 4, 0, on_io, &r);
        switch (mode) {
        case 0:
            CHECK(spin(l, &x.closed, 1, 3000) && x.calls >= 1 && x.calls < 100 && !x.status[0], "a callback closes its own handle");
            break;
        case 1:
            CHECK(spin(l, &x.closed, 2, 3000) && x.calls == 2 && !x.status[0] && x.status[1] == ANET_CLOSED, "a callback closes the other handle: %d calls, then %d", x.calls, x.status[1]);
            break;
        case 2:
            CHECK(spin(l, &x.closed, 1, 3000) && x.added == 100 && in_flight(l) >= 100, "100 handles added by a callback");
            for (ok = 1, i = 0; i < 100; i++) ok &= anet_loop_sock(l, x.more[i]) != 0;
            CHECK(ok, "all of them there");
            break;
        case 3:
            for (i = 0; i < 100 && (ok = anet_loop_run(l, 100)) != ANET_CLOSED; i++) {}
            CHECK(x.calls >= 1 && ok == ANET_CLOSED && anet_loop_run(l, 100) == ANET_CLOSED, "stopped by a callback, for good");
            break;
        default:
            for (i = 0; i < 100 && (ok = anet_loop_run(l, 100)) != ANET_CLOSED; i++) {}
            CHECK(x.calls == 2 && ok == ANET_CLOSED, "freed by a callback: the other read called back too (%d)", x.calls);
            l = 0;
            break;
        }
        CHECK(x.nested == ANET_ERR_STATE, "no turn in a turn: %d", x.nested);
        anet_loop_free(l);
    }
    {
        anet_loop *l = loop_new();
        if (!l) return;
        memset(&x, 0, sizeof x);
        anet_timer_add(l, &x.t[0], 5, 5, re_timer, &x), anet_timer_add(l, &x.t[1], 5, 0, re_timer, &x);
        anet_sleep_ms(8);
        CHECK(anet_loop_run(l, 1000) == 1 && x.calls == 1 && anet_loop_run(l, 1000) == 1 && x.calls == 2 && anet_loop_run(l, 20) == 0, "a timer cancels itself and its sibling: %d", x.calls);
        /* old ids: the slot is used again, the id is not */
        CHECK(loop_pair(l, "127.0.0.1:0", h) == ANET_OK, "a pair");
        memset(&r, 0, sizeof r), memset(&r2, 0, sizeof r2);
        anet_loop_read(l, h[1], b, 16, &op, on_io, &r), anet_loop_cancel(l, op), spin(l, &r.calls, 1, 3000);
        CHECK(anet_loop_read(l, h[1], b, 16, &op2, on_io, &r2) == ANET_OK && op2 != op && (uint32_t)op2 == (uint32_t)op, "the slot again, another id");
        CHECK(anet_loop_cancel(l, op) == ANET_CLOSED && anet_loop_run(l, 20) == 0 && !r2.calls, "the old id cancels nothing");
        CHECK(anet_loop_cancel(l, h[1]) == ANET_CLOSED && anet_timer_cancel(l, op2) == ANET_CLOSED && anet_loop_close(l, op2, 0, 0) == ANET_CLOSED, "an id of another kind neither");
        old = h[0];
        memset(&r, 0, sizeof r);
        anet_loop_close(l, h[0], on_shut, &r), spin(l, &r.calls, 1, 3000);
        for (i = 0; i < 4; i++) CHECK(loop_pair(l, "127.0.0.1:0", h) == ANET_OK && h[0] != old && h[1] != old, "a pair");
        CHECK(anet_loop_close(l, old, on_shut, &r) == ANET_CLOSED && !anet_loop_sock(l, old) && anet_loop_read(l, old, b, 16, 0, on_io, &r) == ANET_ERR_STATE && r.calls == 1, "nor an old handle");
        anet_loop_free(l);
    }
}

/* random operations on a few dozen sockets, with buffers that live exactly as long as their operation: a callback
   too many, too few or too late shows as a double free, a leak or a use after free (ASan) */
typedef struct storm {
    anet_loop *l;
    anet_loop_handle h[48], lh;
    anet_loop_op last[64];
    anet_timer_id tm[16];
    anet_addr at, udp;
    int n, started, called, closing, closed, budget;
} storm;
typedef struct drop {
    storm *s;
    uint8_t b[700];
} drop;

static void storm_step(storm *s);
static void storm_end(storm *s, drop *d) {
    s->called++;
    memset(d->b, 0xdd, sizeof d->b);
    anet_free(d);
    if (rnd() % 3 == 0) storm_step(s);
}
static void storm_io(anet_loop *l, anet_loop_op op, int st, size_t n, void *u) { (void)l, (void)op, (void)st, (void)n, storm_end(((drop *)u)->s, (drop *)u); }
static void storm_conn(anet_loop *l, anet_loop_op op, int st, void *u) { (void)l, (void)op, (void)st, storm_end(((drop *)u)->s, (drop *)u); }
static void storm_dg(anet_loop *l, anet_loop_op op, int st, size_t n, const anet_addr *a, void *u) { (void)l, (void)op, (void)st, (void)n, (void)a, storm_end(((drop *)u)->s, (drop *)u); }
static void storm_shut(anet_loop *l, anet_loop_handle h, void *u) { (void)l, (void)h, ((storm *)u)->closed++; }
static void storm_tick(anet_loop *l, anet_timer_id id, void *u) { (void)l, (void)id, storm_step((storm *)u); }
static void storm_keep(storm *s, anet_sock *k) {
    int i = (int)(rnd() % 48);
    if (!k) return;
    if (anet_loop_sock(s->l, s->h[i])) s->closing += anet_loop_close(s->l, s->h[i], storm_shut, s) == ANET_OK;
    if (anet_loop_attach(s->l, k, &s->h[i])) anet_sock_close(k);
}
static void storm_accept(anet_loop *l, anet_loop_op op, int st, anet_sock *c, const anet_addr *a, void *u) {
    (void)l, (void)op, (void)st, (void)a;
    storm_keep(((drop *)u)->s, c);
    storm_end(((drop *)u)->s, (drop *)u);
}

static void storm_step(storm *s) {
    anet_loop_handle h = s->h[rnd() % 48];
    anet_loop_op op = 0;
    anet_sock *k = 0;
    drop *d;
    int rc = ANET_ERR_STATE;
    uint32_t what = rnd() % 16;
    if (s->budget <= 0) return;
    s->budget--;
    if (what == 0) {
        s->closing += anet_loop_close(s->l, h, storm_shut, s) == ANET_OK;
        return;
    }
    if (what == 1) {
        anet_loop_cancel(s->l, s->last[rnd() % 64]);
        return;
    }
    if (what == 2) {
        int i = (int)(rnd() % 16);
        anet_timer_cancel(s->l, s->tm[i]);
        anet_timer_add(s->l, &s->tm[i], rnd() % 3, rnd() % 4, storm_tick, s);
        return;
    }
    if (what == 3) {
        if (rnd() & 1) anet_udp_open(&k, ANET_AF_INET);
        else anet_tcp_open(&k, ANET_AF_INET);
        storm_keep(s, k);
        return;
    }
    if (!(d = (drop *)anet_alloc(sizeof *d))) return;
    d->s = s;
    if (what == 4) rc = anet_loop_accept(s->l, s->lh, &op, storm_accept, d);
    else if (what < 7) rc = anet_loop_connect(s->l, h, &s->at, &op, storm_conn, d);
    else if (what < 10) rc = anet_loop_read(s->l, h, d->b, sizeof d->b, &op, storm_io, d);
    else if (what < 13) rc = anet_loop_write(s->l, h, memset(d->b, (int)what, sizeof d->b), sizeof d->b, &op, storm_io, d);
    else if (what < 15) rc = anet_loop_recvfrom(s->l, h, d->b, sizeof d->b, &op, storm_dg, d);
    else rc = anet_loop_sendto(s->l, h, memset(d->b, 1, 100), 100, &s->udp, &op, storm_io, d);
    if (rc) anet_free(d);
    else s->started++, s->last[rnd() % 64] = op;
}

static void test_loop_storm(int rounds) {
    static storm s;
    int k, total = 0;
    for (k = 0; k < rounds; k++) {
        anet_sock *u = 0;
        memset(&s, 0, sizeof s);
        if (!(s.l = loop_new())) return;
        anet_addr_parse(&s.udp, "127.0.0.1:0", 0);
        if (listen_on(s.l, "127.0.0.1:0", &s.lh, &s.at) || anet_udp_open(&u, ANET_AF_INET) || anet_udp_bind(u, &s.udp)) return;
        anet_sock_local(u, &s.udp), anet_loop_attach(s.l, u, &s.h[0]);
        s.budget = 3000;
        while (s.budget > 0) {
            int i;
            for (i = 0; i < 20; i++) storm_step(&s);
            anet_loop_run(s.l, 0);
        }
        anet_loop_run(s.l, 1);
        anet_loop_free(s.l); /* with whatever is in flight */
        CHECK(s.started == s.called && s.closing == s.closed, "a storm of operations: %d started, %d called back; %d closed, %d on_close", s.started, s.called, s.closing, s.closed);
        total += s.started;
    }
    CHECK(total > rounds * 300, "the storms did something: %d", total);
}

typedef struct waker {
    anet_loop *l;
    int how, n;
} waker;

static void waker_main(void *p) {
    waker *w = (waker *)p;
    int i;
    if (!w->how) anet_sleep_ms(60);
    for (i = 0; i < w->n; i++) w->how == 2 ? anet_loop_stop(w->l) : (void)anet_loop_wake(w->l);
}

static void test_loop_threads(void) {
    anet_loop *l = loop_new();
    anet_thread *t[4] = {0, 0, 0, 0};
    waker w[4];
    lrec r;
    uint64_t t0;
    int i, k;
    if (!l) return;
    CHECK(anet_loop_wake(l) == ANET_OK && anet_loop_wake(l) == ANET_OK, "woken before it waits");
    t0 = anet_now_ms();
    CHECK(anet_loop_run(l, 5000) == 0 && anet_now_ms() - t0 < 2000 && anet_loop_run(l, 30) == 0, "the next turn returns at once, the one after waits");
    w[0].l = l, w[0].how = 0, w[0].n = 1;
    t0 = anet_now_ms();
    anet_thread_start(&t[0], waker_main, &w[0]);
    CHECK(anet_loop_run(l, 10000) == 0 && anet_now_ms() - t0 >= 40 && anet_now_ms() - t0 < 5000, "woken by a thread after %u ms", (unsigned)(anet_now_ms() - t0));
    anet_thread_join(t[0]);
    /* four threads wake it as fast as they can while timers run */
    memset(&r, 0, sizeof r);
    anet_timer_add(l, 0, 1, 1, on_tick, &r);
    for (i = 0; i < 4; i++) w[i].l = l, w[i].how = 1, w[i].n = 20000, anet_thread_start(&t[i], waker_main, &w[i]);
    CHECK(spin(l, &r.calls, 20, 10000), "20 beats in a storm of wake-ups");
    for (i = 0; i < 4; i++) anet_thread_join(t[i]);
    for (i = 0; i < 4; i++) w[i].how = 2, w[i].n = 5, anet_thread_start(&t[i], waker_main, &w[i]);
    for (i = 0; i < 1000 && anet_loop_run(l, 1000) != ANET_CLOSED; i++) {}
    for (k = 0; k < 4; k++) anet_thread_join(t[k]);
    CHECK(i < 1000 && anet_loop_run(l, 1000) == ANET_CLOSED, "stopped by four threads");
    anet_loop_free(l);
}

/* more at once than any ring or batch holds, and nothing lost of it */
static void test_loop_flood(void) {
    enum { N = 6000 };
    static lrec one;
    anet_loop_opts o;
    anet_loop *l = 0;
    anet_sock *u = 0;
    anet_loop_handle h = 0;
    anet_loop_stats st;
    anet_addr a;
    int i, ok = 1;
    memset(&o, 0, sizeof o), memset(&one, 0, sizeof one);
    o.ring_entries = 1;
    CHECK(anet_loop_new(&l, &o) == ANET_OK, "a loop with a ring of one");
    if (!l) return;
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    CHECK(anet_udp_open(&u, ANET_AF_INET) == ANET_OK && anet_udp_bind(u, &a) == ANET_OK && anet_sock_local(u, &a) == ANET_OK && anet_loop_attach(l, u, &h) == ANET_OK, "a socket");
    for (i = 0; i < N; i++) ok &= anet_loop_sendto(l, h, "flood", 5, &a, 0, on_io, &one) == ANET_OK;
    CHECK(ok && in_flight(l) == N && !one.calls, "%d operations before the first turn", N);
    CHECK(spin(l, &one.calls, N, 20000) && one.calls == N && !one.status, "each called back once: %d", one.calls);
    anet_loop_stats_get(l, &st);
    CHECK(st.completions == N && !st.in_flight_ops && st.ticks > 0, "counted: %llu", (unsigned long long)st.completions);
    anet_loop_free(l);
}

typedef struct mover {
    anet_loop *l;
    anet_loop_handle h;
    uint8_t *b;
    lrec *r;
    int rc;
} mover;

static void mover_main(void *p) {
    mover *m = (mover *)p;
    m->rc = anet_loop_read(m->l, m->h, m->b, 16, 0, on_io, m->r);
    if (anet_loop_run(m->l, 10) < 0) m->rc = ANET_ERR_STATE;
}

/* a loop goes on in another thread: what the first one started does not end with it */
static void test_loop_moves(void) {
    anet_loop *l = loop_new();
    anet_loop_handle h[2];
    anet_thread *t = 0;
    uint8_t b[16];
    lrec r, w;
    mover m;
    if (!l) return;
    memset(&r, 0, sizeof r), memset(&w, 0, sizeof w);
    CHECK(loop_pair(l, "127.0.0.1:0", h) == ANET_OK, "a pair");
    m.l = l, m.h = h[1], m.b = b, m.r = &r;
    CHECK(anet_thread_start(&t, mover_main, &m) == ANET_OK, "a thread");
    anet_thread_join(t);
    CHECK(m.rc == ANET_OK && anet_loop_run(l, 20) == 0 && !r.calls, "its read still waits: %d", r.status);
    CHECK(anet_loop_write(l, h[0], "moved", 5, 0, on_io, &w) == ANET_OK && spin(l, &r.calls, 1, 3000) && !r.status && r.n == 5 && !memcmp(b, "moved", 5), "and is done in this one: %d", r.status);
    anet_loop_free(l);
}

/* ---- a server that is stopped while everybody talks to it */

static int brief(void *ctx, const anet_server_req *rq, anet_server_resp *w) {
    anet_server **quit = (anet_server **)ctx;
    int rc = anet_server_respond(w, 200, 0, 0, "brief", 5);
    if (!strcmp(rq->path, "/quit")) anet_server_stop(*quit);
    return rc;
}

typedef struct caller {
    anet_addr a;
    int asked, answered;
} caller;

static void caller_main(void *p) {
    caller *c = (caller *)p;
    int i;
    for (i = 0; i < 40; i++) {
        anet_sock *s = 0;
        char b[512];
        size_t n = 0;
        if (anet_tcp_connect(&s, &c->a, 200) != ANET_OK) break;
        c->asked++;
        if (anet_tcp_write(s, "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", 46, &n, 500) == ANET_OK && anet_tcp_read(s, b, sizeof b, &n, 500) == ANET_OK && n > 12 &&
            !memcmp(b, "HTTP/1.1 200", 12))
            c->answered++;
        anet_tcp_close(s);
    }
}

static void stopper_main(void *p) { anet_server_stop((anet_server *)p); }

static void test_server_stop(int rounds) {
    anet_server *s;
    anet_server_opts o;
    int k, i, answered = 0;
    memset(&o, 0, sizeof o);
    o.handler = brief, o.ctx = &s;
    for (k = 0; k < rounds; k++) {
        anet_thread *t[6];
        caller c[3];
        uint64_t t0;
        s = 0;
        CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_spawn(s) == ANET_OK, "a server");
        if (!s) return;
        CHECK(!loop_name || !strcmp(anet_server_backend(s), loop_name), "its loop is %s", anet_server_backend(s));
        for (i = 0; i < 3; i++) memset(&c[i], 0, sizeof c[i]), anet_server_addr(s, &c[i].a), anet_thread_start(&t[i], caller_main, &c[i]);
        anet_sleep_ms(k % 4 * 5);
        (void)anet_server_served(s);
        for (i = 3; i < 6; i++) anet_thread_start(&t[i], stopper_main, s);
        for (i = 3; i < 6; i++) anet_thread_join(t[i]);
        t0 = anet_now_ms();
        anet_server_free(s);
        CHECK(anet_now_ms() - t0 < 3000, "stopped and gone in %u ms", (unsigned)(anet_now_ms() - t0));
        for (i = 0; i < 3; i++) anet_thread_join(t[i]), answered += c[i].answered;
    }
    CHECK(answered > 0, "answers before the end: %d", answered);
    { /* stopped by its own handler: that answer still goes out */
        anet_sock *c = 0;
        anet_addr a;
        char b[512];
        size_t n = 0;
        s = 0;
        CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_addr(s, &a) == ANET_OK && anet_tcp_connect(&c, &a, 1000) == ANET_OK, "a server run by hand");
        CHECK(anet_tcp_write(c, "GET /quit HTTP/1.1\r\nHost: x\r\n\r\n", 32, &n, 1000) == ANET_OK, "/quit");
        for (i = 0; i < 100 && anet_server_run(s, 100) != ANET_CLOSED; i++) {}
        CHECK(i < 100 && anet_server_run(s, 100) == ANET_CLOSED && anet_server_served(s) == 1, "stopped by its handler");
        anet_server_free(s);
        CHECK(anet_tcp_read(c, b, sizeof b, &n, 2000) == ANET_OK && n > 12 && !memcmp(b, "HTTP/1.1 200", 12), "the last answer is there");
        anet_tcp_close(c);
    }
}

static void test_loop(int storms) {
    test_loop_timers();
    test_loop_args();
    test_loop_tcp("127.0.0.1:0");
    test_loop_tcp("[::1]:0");
    test_loop_udp("127.0.0.1:0");
    test_loop_udp("[::1]:0");
    test_loop_ipc();
    test_loop_many();
    test_loop_cancel();
    test_loop_callbacks();
    test_loop_storm(storms);
    test_loop_threads();
    test_loop_flood();
    test_loop_moves();
    test_server_stop(storms > 20 ? 40 : 8);
}

/* ------------------------------------------------------------------ DNS over the network */

static void test_dns_net(void) {
    dnsd d;
    anet_dns_opts o;
    anet_addr out[64];
    anet_dns_msg m;
    static anet_dns_rr rr[8];
    size_t n = 0;
    int rc, tcp = 0;
    anet_addr used;
    char hosts[600];
    static const char hosts_text[] = "# a test hosts file\r\n10.1.2.3   hostsname.test alias.test\r\n::1 six.test\n\n  # nothing\n10.9.9.9 \talias2.test # comment\n";
    if (dnsd_start(&d)) {
        CHECK(0, "the fake DNS server");
        return;
    }
    memset(&o, 0, sizeof o);
    o.servers = &d.addr, o.n_servers = 1, o.no_hosts = 1, o.timeout_ms = 3000;
    rc = anet_dns_resolve("a.test", 0, out, 64, &n, &o);
    CHECK(rc == ANET_OK && n == 2 && out[0].family == 6 && out[1].family == 4 && out[1].ip[3] == 1, "A and AAAA at once: %d, %u", rc, (unsigned)n);
    rc = anet_dns_resolve("a.test", ANET_AF_INET, out, 64, &n, &o);
    CHECK(rc == ANET_OK && n == 1 && out[0].family == 4, "A only");
    { /* an IPv4 server whose ip[4..15] hold junk (an embedder's struct on the stack): its replies still count */
        anet_addr junk = d.addr;
        memset(junk.ip + 4, 0xa5, sizeof junk.ip - 4);
        o.servers = &junk;
        rc = anet_dns_resolve("a.test", ANET_AF_INET, out, 64, &n, &o);
        CHECK(rc == ANET_OK && n == 1 && out[0].family == 4, "an IPv4 server with junk past its 4 bytes: %d", rc);
        o.servers = &d.addr;
    }
    rc = anet_dns_resolve("cname.test", ANET_AF_INET, out, 64, &n, &o);
    CHECK(rc == ANET_OK && n == 1 && out[0].ip[3] == 1, "through a CNAME in the answer");
    rc = anet_dns_resolve("chain.test", ANET_AF_INET, out, 64, &n, &o);
    CHECK(rc == ANET_OK && n == 1 && out[0].ip[3] == 1, "a CNAME alone: asked again for its target: %d", rc);
    rc = anet_dns_resolve("big.test", ANET_AF_INET, out, 64, &n, &o);
    CHECK(rc == ANET_OK && n == 30 && d.tcp_queries >= 1, "TC=1: over TCP (RFC 7766): %d, %u addresses, %d TCP queries", rc, (unsigned)n, d.tcp_queries);
    rc = anet_dns_resolve("spoof.test", ANET_AF_INET, out, 64, &n, &o);
    CHECK(rc == ANET_OK && n == 1 && out[0].ip[3] == 99, "a reply with another id ignored: %d, last byte %u", rc, n ? out[0].ip[3] : 0);
    CHECK(anet_dns_resolve("nx.test", 0, out, 64, &n, &o) == ANET_ERR_DNS, "NXDOMAIN");
    CHECK(anet_dns_resolve("fail.test", 0, out, 64, &n, &o) == ANET_ERR_DNS, "SERVFAIL");
    o.timeout_ms = 600;
    CHECK(anet_dns_resolve("slow.test", 0, out, 64, &n, &o) == ANET_ERR_TIMEOUT, "no answer: the deadline");
    o.timeout_ms = 3000;
    CHECK(anet_dns_query("txt.test", ANET_DNS_TXT, &o, &m, rr, 8, &n, &used, &tcp) == ANET_OK && n == 1 && !strcmp(rr[0].txt, "v=spf1 -all") && !tcp, "TXT");
    CHECK(anet_dns_query("_sip._tcp.srv.test", ANET_DNS_SRV, &o, &m, rr, 8, &n, &used, &tcp) == ANET_OK && n == 1 && rr[0].port == 5060, "SRV");
    CHECK(anet_dns_query("1.2.0.192.in-addr.arpa", ANET_DNS_PTR, &o, &m, rr, 8, &n, &used, &tcp) == ANET_OK && n == 1 && !strcmp(rr[0].target, "a.test"), "PTR");
    o.tcp = 1;
    CHECK(anet_dns_query("a.test", ANET_DNS_A, &o, &m, rr, 8, &n, &used, &tcp) == ANET_OK && n == 1 && tcp, "TCP only");
    o.tcp = 0;
    CHECK(anet_dns_query("nx.test", ANET_DNS_A, &o, &m, rr, 8, &n, &used, &tcp) == ANET_ERR_DNS && m.rcode == 3, "NXDOMAIN through anet_dns_query");
    /* no network: literals, localhost, the hosts file */
    CHECK(anet_dns_resolve("192.0.2.5", 0, out, 64, &n, &o) == ANET_OK && n == 1 && out[0].ip[3] == 5, "an IPv4 literal");
    CHECK(anet_dns_resolve("[2001:db8::5]", 0, out, 64, &n, &o) == ANET_OK && n == 1 && out[0].family == 6, "an IPv6 literal");
    CHECK(anet_dns_resolve("localhost", 0, out, 64, &n, &o) == ANET_OK && n == 2 && out[0].family == 6, "localhost");
    CHECK(anet_dns_resolve("x.localhost", ANET_AF_INET, out, 64, &n, &o) == ANET_OK && n == 1 && out[0].ip[0] == 127, "*.localhost");
    path_of(hosts, sizeof hosts, "hosts");
    put_file(hosts, hosts_text, sizeof hosts_text - 1);
    o.no_hosts = 0, o.hosts_path = hosts;
    CHECK(anet_dns_resolve("ALIAS.test.", 0, out, 64, &n, &o) == ANET_OK && n == 1 && out[0].ip[0] == 10 && out[0].ip[3] == 3, "the hosts file");
    CHECK(anet_dns_resolve("alias2.test", 0, out, 64, &n, &o) == ANET_OK && n == 1 && out[0].ip[3] == 9, "the hosts file, a tab and a comment");
    CHECK(anet_dns_resolve("six.test", ANET_AF_INET6, out, 64, &n, &o) == ANET_OK && n == 1 && out[0].family == 6, "the hosts file, IPv6");
    CHECK(anet_dns_resolve("bad name", 0, out, 64, &n, &o) != ANET_OK, "a name with a space");
    dnsd_stop(&d);
}

/* ------------------------------------------------------------------ HTTP over the network */

static int get(anet_client *c, const char *url, anet_resp *r, int version) {
    anet_req q;
    memset(&q, 0, sizeof q);
    q.url = url, q.http_version = version, q.timeout_ms = 10000;
    return anet_client_do(c, &q, r);
}

typedef struct pump_src {
    size_t left;
} pump_src;

static int body_src(void *ctx, void *buf, size_t cap, size_t *n) {
    pump_src *p = (pump_src *)ctx;
    *n = p->left < cap ? p->left : cap;
    if (*n > 7777) *n = 7777;
    memcpy(buf, big + (300000 - p->left), *n);
    p->left -= *n;
    return 0;
}

static int is_huge(const anet_resp *r) { /* /huge: big three times over */
    size_t i;
    if (r->body_len != 3 * sizeof big) return 0;
    for (i = 0; i < 3; i++)
        if (memcmp(r->body + i * sizeof big, big, sizeof big)) return 0;
    return 1;
}

static int sse_count;
static int sse_seen(void *ctx, const anet_sse_event *ev) {
    (void)ctx;
    if ((sse_count == 0 && !strcmp(ev->data, "line 1\nmore 1")) || (sse_count == 1 && !strcmp(ev->type, "special")) || (sse_count == 2 && !strcmp(ev->id, "3")))
        sse_count++;
    return 0;
}

static void test_http_net(void) {
    anet_server *s = start_server(1, 0, 0, 0), *s2 = start_server(0, 0, 0, 0);
    anet_client *c = 0;
    anet_client_opts co;
    anet_resp r, rs[16];
    anet_req q[16];
    char url[300], base[64], base2[64], fdir[600], fpath[700];
    int rc, i, errs[16];
    if (!s || !s2) {
        CHECK(0, "the test servers");
        anet_server_free(s), anet_server_free(s2);
        return;
    }
    snprintf(base, sizeof base, "http://127.0.0.1:%u", port_of(s));
    snprintf(base2, sizeof base2, "http://127.0.0.1:%u", port_of(s2));
    memset(&co, 0, sizeof co);
    anet_client_new(&c, &co);
    /* keep-alive and the pool */
    snprintf(url, sizeof url, "%s/hello", base);
    rc = get(c, url, &r, 1);
    CHECK(rc == ANET_OK && r.status == 200 && r.body_len == 11 && !memcmp(r.body, "hello world", 11) && !r.reused && r.http_version == 11, "GET: %d", rc);
    anet_resp_free(&r);
    rc = get(c, url, &r, 1);
    CHECK(rc == ANET_OK && r.reused && anet_client_pooled(c) == 1, "the pooled connection reused: %d reused %d", rc, r.reused);
    anet_resp_free(&r);
    for (i = 1; i <= 2; i++) {
        snprintf(url, sizeof url, "%s/huge", base);
        rc = get(c, url, &r, i);
        CHECK(rc == ANET_OK && is_huge(&r), "3 MiB over HTTP/%d: %d", i, rc);
        if (!rc) anet_resp_free(&r);
    }
    /* chunked, gzip, a bomb */
    snprintf(url, sizeof url, "%s/chunked", base);
    rc = get(c, url, &r, 1);
    CHECK(rc == ANET_OK && r.body_len == 100012 && !memcmp(r.body, "part1-part2-", 12) && !memcmp(r.body + 12, big, 100000) &&
              anet_resp_header(&r, "transfer-encoding") && !strcmp(anet_resp_header(&r, "transfer-encoding"), "chunked"),
          "chunked: %d, %u bytes", rc, (unsigned)r.body_len);
    anet_resp_free(&r);
    snprintf(url, sizeof url, "%s/gzip", base);
    rc = get(c, url, &r, 1);
    {
        static uint8_t text[4096];
        size_t tl = unhex(TEXT_HEX, text);
        CHECK(rc == ANET_OK && r.body_len == tl && !memcmp(r.body, text, tl) && r.wire_bytes == gzlen, "gzip decoded: %d, %u bytes from %llu", rc, (unsigned)r.body_len,
              (unsigned long long)r.wire_bytes);
    }
    anet_resp_free(&r);
    {
        anet_client *small = 0;
        anet_client_opts so;
        memset(&so, 0, sizeof so);
        so.max_body = 100000;
        anet_client_new(&small, &so);
        snprintf(url, sizeof url, "%s/bomb", base);
        rc = get(small, url, &r, 1);
        CHECK(rc == ANET_ERR_LIMIT, "a decompression bomb stopped at max_body: %d", rc);
        if (!rc) anet_resp_free(&r);
        snprintf(url, sizeof url, "%s/big", base);
        rc = get(small, url, &r, 1);
        CHECK(rc == ANET_ERR_LIMIT, "a body over max_body: %d", rc);
        if (!rc) anet_resp_free(&r);
        anet_client_free(small);
    }
    /* SSE over HTTP/1.1 chunked and over h2c */
    for (i = 1; i <= 2; i++) {
        memset(&q[0], 0, sizeof q[0]);
        snprintf(url, sizeof url, "%s/sse", base);
        q[0].url = url, q[0].on_sse = sse_seen, q[0].http_version = i;
        sse_count = 0;
        rc = anet_client_do(c, &q[0], &r);
        CHECK(rc == ANET_OK && sse_count == 3, "SSE over HTTP/%d: %d, %d events", i, rc, sse_count);
        if (!rc) anet_resp_free(&r);
    }
    /* POST bodies: whole, streamed with a length, streamed chunked, over h2c */
    for (i = 0; i < 4; i++) {
        pump_src src;
        memset(&q[0], 0, sizeof q[0]);
        snprintf(url, sizeof url, "%s/echo", base);
        q[0].url = url, q[0].method = "POST", q[0].http_version = i == 3 ? 2 : 1;
        src.left = 300000;
        if (i == 0 || i == 3) q[0].body = big, q[0].body_len = 300000;
        else q[0].body_read = body_src, q[0].ctx = &src, q[0].body_size = i == 1 ? 300000 : -1;
        memset(&HS, 0, sizeof HS);
        rc = anet_client_do(c, &q[0], &r);
        CHECK(rc == ANET_OK && HS.body_len == 300000 && HS.body_crc == anet_crc32(0, big, 300000) && !strcmp(HS.method, "POST"), "POST %d: %d, %u bytes", i, rc,
              (unsigned)HS.body_len);
        if (!rc) anet_resp_free(&r);
    }
    /* redirects: method rules, a cross-origin hop drops credentials, the limit */
    {
        static const int codes[5] = {301, 302, 303, 307, 308};
        static const char *const want[5] = {"GET", "GET", "GET", "POST", "POST"};
        anet_header h[3];
        h[0].name = "Authorization", h[0].value = "Bearer secret";
        h[1].name = "Cookie", h[1].value = "s=1";
        h[2].name = "X-Keep", h[2].value = "kept";
        for (i = 0; i < 5; i++) {
            memset(&q[0], 0, sizeof q[0]);
            snprintf(url, sizeof url, "%s/redirect?%d:/echo", base, codes[i]);
            q[0].url = url, q[0].method = "POST", q[0].body = "abc", q[0].body_len = 3, q[0].follow = 3, q[0].headers = h, q[0].n_headers = 3;
            memset(&HS, 0, sizeof HS);
            rc = anet_client_do(c, &q[0], &r);
            CHECK(rc == ANET_OK && r.status == 200 && r.redirects == 1 && !strcmp(HS.method, want[i]) && HS.body_len == (i < 3 ? 0u : 3u) &&
                      !strcmp(HS.auth, "Bearer secret"),
                  "%d: %d, method %s, body %u", codes[i], rc, HS.method, (unsigned)HS.body_len);
            if (!rc) anet_resp_free(&r);
        }
        memset(&q[0], 0, sizeof q[0]);
        snprintf(url, sizeof url, "%s/redirect?302:%s/echo", base, base2);
        q[0].url = url, q[0].follow = 2, q[0].headers = h, q[0].n_headers = 3;
        memset(&HS, 0, sizeof HS);
        rc = anet_client_do(c, &q[0], &r);
        CHECK(rc == ANET_OK && !HS.auth[0] && !HS.cookie[0] && !strcmp(HS.keep, "kept") && r.url && !strcmp(r.url + strlen(r.url) - 5, "/echo"),
              "a cross-origin redirect drops Authorization and Cookie: %d [%s] [%s] [%s]", rc, HS.auth, HS.cookie, HS.keep);
        if (!rc) anet_resp_free(&r);
        snprintf(url, sizeof url, "%s/redirect?302:/redirect?302:/echo", base);
        q[0].url = url, q[0].follow = 1, q[0].headers = 0, q[0].n_headers = 0;
        rc = anet_client_do(c, &q[0], &r);
        CHECK(rc == ANET_ERR_REDIRECT, "too many redirects: %d", rc);
        if (!rc) anet_resp_free(&r);
        q[0].follow = 0;
        rc = anet_client_do(c, &q[0], &r);
        CHECK(rc == ANET_OK && r.status == 302 && anet_resp_header(&r, "location"), "no following: the 302 itself");
        if (!rc) anet_resp_free(&r);
    }
    /* files: ranges and escapes */
    path_of(fdir, sizeof fdir, "files");
    MKDIR(fdir);
    snprintf(fpath, sizeof fpath, "%s/a.txt", fdir);
    put_file(fpath, "0123456789abcdefghij", 20);
    snprintf(fpath, sizeof fpath, "%s/index.html", fdir);
    put_file(fpath, "<p>index</p>", 12);
    {
        static const struct {
            const char *path, *range;
            int status;
            const char *body;
        } f[] = {{"/files/a.txt", 0, 200, "0123456789abcdefghij"},
                 {"/files/a.txt", "bytes=10-14", 206, "abcde"},
                 {"/files/a.txt", "bytes=15-", 206, "fghij"},
                 {"/files/a.txt", "bytes=-3", 206, "hij"},
                 {"/files/a.txt", "bytes=30-40", 416, ""},
                 {"/files/a.txt", "bytes=1-2,4-5", 200, "0123456789abcdefghij"},
                 {"/files/", 0, 200, "<p>index</p>"},
                 {"/files/../test_net.c", 0, 403, 0},
                 {"/files/%2e%2e/hosts", 0, 403, 0},
                 {"/files/..%2fhosts", 0, 403, 0},
                 {"/files/a.txt%00.png", 0, 400, 0},
                 {"/files/missing.txt", 0, 404, 0},
                 {"/files/.%2E/hosts", 0, 403, 0}};
        size_t k;
        for (k = 0; k < sizeof f / sizeof *f; k++) {
            anet_header h[1];
            memset(&q[0], 0, sizeof q[0]);
            snprintf(url, sizeof url, "%s%s", base, f[k].path);
            h[0].name = "Range", h[0].value = f[k].range;
            q[0].url = url, q[0].headers = h, q[0].n_headers = f[k].range ? 1 : 0;
            rc = anet_client_do(c, &q[0], &r);
            CHECK(rc == ANET_OK && r.status == f[k].status && (!f[k].body || (r.body_len == strlen(f[k].body) && !memcmp(r.body, f[k].body, r.body_len))),
                  "file %s %s: %d, status %d", f[k].path, f[k].range ? f[k].range : "", rc, r.status);
            if (!rc) anet_resp_free(&r);
        }
    }
    /* HTTP/2 with prior knowledge: 16 streams at once */
    for (i = 0; i < 16; i++) {
        memset(&q[i], 0, sizeof q[i]);
        q[i].url = url, q[i].http_version = 2;
    }
    snprintf(url, sizeof url, "%s/chunked", base);
    rc = anet_client_do_many(c, q, rs, 16, errs);
    {
        int okn = 0;
        for (i = 0; i < 16; i++) {
            okn += !errs[i] && rs[i].status == 200 && rs[i].http_version == 20 && rs[i].body_len == 100012 && !memcmp(rs[i].body + 12, big, 100000);
            anet_resp_free(&rs[i]);
        }
        CHECK(rc == ANET_OK && okn == 16, "16 h2c streams on one connection: %d, %d whole", rc, okn);
    }
    { /* one batch of h2c streams: each its own path and query; a bad header fails its request alone, with ANET_ERR_ARG */
        static const anet_header no_name[1] = {{0, "x"}}, te[1] = {{"Transfer-Encoding", "chunked"}}, crlf[1] = {{"X-A", "b\r\nX-C: d"}};
        char urls[4][100], want[32];
        int okn = 0;
        for (i = 0; i < 7; i++) {
            memset(&q[i], 0, sizeof q[i]);
            q[i].http_version = 2, q[i].url = urls[i % 4];
            if (i < 4) snprintf(urls[i], sizeof urls[i], "%s/target?s=%d", base, i);
        }
        q[4].headers = no_name, q[5].headers = te, q[6].headers = crlf, q[4].n_headers = q[5].n_headers = q[6].n_headers = 1;
        rc = anet_client_do_many(c, q, rs, 7, errs);
        for (i = 0; i < 4; i++) {
            snprintf(want, sizeof want, "/target?s=%d", i);
            okn += !errs[i] && rs[i].status == 200 && rs[i].http_version == 20 && rs[i].body_len == strlen(want) && !memcmp(rs[i].body, want, rs[i].body_len);
        }
        CHECK(okn == 4, "a batch of 4 h2c streams, each answered for its own target: %d", okn);
        CHECK(rc == ANET_ERR_ARG && errs[4] == ANET_ERR_ARG && errs[5] == ANET_ERR_ARG && errs[6] == ANET_ERR_ARG,
              "bad headers in a batch: ANET_ERR_ARG, not ANET_ERR_NOMEM: %d %d %d %d", rc, errs[4], errs[5], errs[6]);
        for (i = 0; i < 7; i++) anet_resp_free(&rs[i]);
    }
    anet_client_free(c);
    anet_server_free(s), anet_server_free(s2);
}

/* the client against scripted servers: smuggling-shaped responses, the retry */
static void test_http_script(void) {
    static const struct {
        const char *resp;
        int want;
        const char *what;
    } cases[] = {{"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n", ANET_ERR_HTTP, "CL + TE"},
                 {"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok", ANET_ERR_HTTP, "conflicting CL"},
                 {"HTTP/1.1 200 OK\nContent-Length: 2\n\nok", ANET_ERR_HTTP, "bare LF"},
                 {"HTTP/1.1 200 OK\r\nX: a\r\n b\r\nContent-Length: 2\r\n\r\nok", ANET_ERR_HTTP, "obs-fold"},
                 {"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort", ANET_ERR_HTTP, "a body shorter than its length"},
                 {"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nab", ANET_ERR_HTTP, "a chunked body cut short"},
                 {"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nxxxx", ANET_ERR_DECOMPRESS, "corrupt gzip"},
                 {"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", ANET_OK, "100 Continue skipped"},
                 {"HTTP/1.0 200 OK\r\n\r\nto the end", ANET_OK, "a body to the close"}};
    size_t k;
    anet_client *c = 0;
    anet_client_opts co;
    anet_resp r;
    char url[100];
    int rc;
    memset(&co, 0, sizeof co);
    for (k = 0; k < sizeof cases / sizeof *cases; k++) {
        script s;
        memset(&s, 0, sizeof s);
        s.resp[0] = cases[k].resp, s.n = 1;
        snprintf(url, sizeof url, "http://127.0.0.1:%u/", script_start(&s));
        anet_client_new(&c, &co);
        rc = get(c, url, &r, 1);
        CHECK(rc == cases[k].want, "%s: %d, want %d", cases[k].what, rc, cases[k].want);
        if (!rc) anet_resp_free(&r);
        anet_client_free(c);
        script_stop(&s);
    }
    { /* HEAD, 304 and 204 name an encoding but carry no body: no decoder, nothing to inflate, the connection kept */
        static const char *const want_m[3] = {"HEAD", "GET", "GET"};
        static const int want_st[3] = {200, 304, 204};
        anet_req q;
        script s;
        int k;
        memset(&s, 0, sizeof s);
        s.resp[0] = "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 123\r\n\r\n";
        s.resp[1] = "HTTP/1.1 304 Not Modified\r\nContent-Encoding: gzip\r\n\r\n";
        s.resp[2] = "HTTP/1.1 204 No Content\r\nContent-Encoding: deflate\r\n\r\n", s.n = 3;
        snprintf(url, sizeof url, "http://127.0.0.1:%u/", script_start(&s));
        anet_client_new(&c, &co);
        for (k = 0; k < 3; k++) {
            memset(&q, 0, sizeof q);
            q.url = url, q.method = want_m[k], q.http_version = 1, q.timeout_ms = 10000;
            rc = anet_client_do(c, &q, &r);
            CHECK(rc == ANET_OK && r.status == want_st[k] && r.body_len == 0 && r.reused == (k > 0), "%s answered %d with Content-Encoding and no body: %d, status %d",
                  want_m[k], want_st[k], rc, r.status);
            if (!rc) anet_resp_free(&r);
        }
        anet_client_free(c);
        script_stop(&s);
    }
    { /* the pooled connection dies with the second request: sent again on a new one */
        script s;
        memset(&s, 0, sizeof s);
        s.resp[0] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", s.resp[1] = 0, s.resp[2] = "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nok2", s.n = 3;
        snprintf(url, sizeof url, "http://127.0.0.1:%u/", script_start(&s));
        anet_client_new(&c, &co);
        rc = get(c, url, &r, 1);
        if (!rc) anet_resp_free(&r);
        rc = get(c, url, &r, 1);
        CHECK(rc == ANET_OK && r.retried && r.body_len == 3, "an idempotent request retried once: %d retried %d", rc, r.retried);
        if (!rc) anet_resp_free(&r);
        anet_client_free(c);
        script_stop(&s);
    }
}

/* a server that answers every request with the same bytes and closes a connection only after the client did */
typedef struct fixed {
    anet_sock *l;
    anet_buf out;
    int conns, stop;
    anet_thread *t;
} fixed;

static void fixed_main(void *p) {
    fixed *f = (fixed *)p;
    while (!f->stop) {
        anet_sock *c = 0;
        int rc = ANET_OK;
        if (anet_tcp_accept(f->l, &c, 0, 100) != ANET_OK) continue;
        f->conns++;
        while (!rc && !f->stop) {
            char buf[4096];
            size_t got = 0, n, end;
            while (!f->stop && got < sizeof buf && anet_h1_head_end((uint8_t *)buf, got, &end) <= 0) {
                rc = anet_tcp_read(c, buf + got, sizeof buf - got, &n, 100);
                if (!rc) got += n;
                else if (rc != ANET_ERR_TIMEOUT) break;
            }
            if (!rc) rc = anet_tcp_write(c, f->out.p, f->out.n, &n, 5000);
        }
        anet_tcp_close(c);
    }
}

/* v1.0.1: whether the connection is kept is decided by the head, before the body is read over the head's bytes in the
   connection's buffer. No body here holds a NUL: a name still pointing there runs off the heap (ASan), and in every build
   Connection: close (or an HTTP/1.0 keep-alive) is lost. Two requests each: one connection when kept, else two */
static void test_client_keep_alive(void) {
    static const struct {
        const char *what, *head;
        size_t pad, body;
        int chunked, keep;
    } cases[] = {{"Content-Length, Connection: close", "HTTP/1.1 200 OK\r\nConnection: close\r\n", 0, 65536, 0, 0},
                 {"Content-Length, kept by default", "HTTP/1.1 200 OK\r\n", 0, 65536, 0, 1},
                 {"chunked, Connection: close, keep-alive forged in the body", "HTTP/1.1 200 OK\r\nConnection: close\r\n", 0, 65536, 1, 0},
                 {"a head of 40 KB, kept by default", "HTTP/1.1 200 OK\r\n", 40000, 262144, 0, 1},
                 {"a head of 40 KB, Connection: close", "HTTP/1.1 200 OK\r\nConnection: close\r\n", 40000, 262144, 0, 0},
                 {"HTTP/1.0, Connection: keep-alive", "HTTP/1.0 200 OK\r\nConnection: keep-alive\r\n", 0, 65536, 0, 1}};
    static const char forged[] = "\r\nConnection: keep-alive\r\n\r\n";
    size_t k, i;
    for (k = 0; k < sizeof cases / sizeof *cases; k++) {
        fixed f;
        anet_buf body;
        anet_client *c = 0;
        anet_client_opts co;
        anet_addr a;
        char url[100], line[1001];
        int rc = ANET_OK, turn;
        memset(&f, 0, sizeof f), memset(&body, 0, sizeof body), memset(&co, 0, sizeof co);
        memset(line, 'A', 1000), line[1000] = 0;
        while (!rc && body.n < cases[k].body) {
            if (cases[k].chunked && body.n % 5000 == 0) rc = anet_buf_put(&body, forged, sizeof forged - 1);
            if (!rc) rc = anet_buf_put(&body, line, ANET_MIN(1000 - body.n % 1000, cases[k].body - body.n));
        }
        if (!rc) rc = anet_buf_str(&f.out, cases[k].head);
        for (i = 0; !rc && i < cases[k].pad; i += 1000)
            if ((rc = anet_buf_str(&f.out, "X-Pad: ")) == 0 && (rc = anet_buf_str(&f.out, line)) == 0) rc = anet_buf_str(&f.out, "\r\n");
        if (!rc && cases[k].chunked) {
            rc = anet_buf_str(&f.out, "Transfer-Encoding: chunked\r\n\r\n");
            for (i = 0; !rc && i < body.n; i += 5000) rc = anet_chunk_put(&f.out, body.p + i, ANET_MIN(5000, body.n - i));
            if (!rc) rc = anet_chunk_put(&f.out, 0, 0);
        } else if (!rc && (rc = anet_buf_str(&f.out, "Content-Length: ")) == 0 && (rc = anet_buf_u64(&f.out, body.n)) == 0 &&
                   (rc = anet_buf_str(&f.out, "\r\n\r\n")) == 0) {
            rc = anet_buf_put(&f.out, body.p, body.n);
        }
        CHECK(rc == ANET_OK && !memchr(f.out.p, 0, f.out.n), "%s: the response is built, without a NUL: %d", cases[k].what, rc);
        anet_addr_parse(&a, "127.0.0.1:0", 0);
        anet_tcp_listen(&f.l, &a, 8);
        anet_sock_local(f.l, &a);
        anet_thread_start(&f.t, fixed_main, &f);
        snprintf(url, sizeof url, "http://127.0.0.1:%u/", a.port);
        anet_client_new(&c, &co);
        for (turn = 0; turn < 2; turn++) {
            anet_resp r;
            rc = get(c, url, &r, 1);
            CHECK(rc == ANET_OK && r.status == 200 && r.body_len == body.n && !memcmp(r.body, body.p, body.n), "%s: request %d: %d", cases[k].what, turn + 1, rc);
            if (rc) continue;
            CHECK(r.reused == (turn && cases[k].keep) && !r.retried, "%s: request %d: reused %d, retried %d", cases[k].what, turn + 1, r.reused, r.retried);
            anet_resp_free(&r);
        }
        anet_client_free(c);
        f.stop = 1;
        anet_thread_join(f.t);
        anet_tcp_close(f.l);
        CHECK(f.conns == (cases[k].keep ? 1 : 2), "%s: %d connections", cases[k].what, f.conns);
        anet_buf_free(&f.out), anet_buf_free(&body);
    }
}

/* raw requests to the server: smuggling shapes get 400 and the connection closes */
/* ------------------------------------------------------------------ the server on its loop */

/* a client's whole input up to the end, or until want bytes: how much came; the time between reads */
static size_t drink(anet_sock *s, uint8_t *b, size_t cap, size_t want, size_t sip, int pause) {
    size_t got = 0, n;
    while (got < want && anet_sock_read(s, b + got, ANET_MIN(cap - got, sip), &n, 5000) == ANET_OK) {
        got += n;
        if (pause) anet_sleep_ms(pause);
    }
    return got;
}

static anet_ws *heard; /* the session of the last message */
static int ws_keep(void *ctx, anet_ws *ws, int op, const uint8_t *d, size_t n) {
    (void)ctx;
    if (heard && heard != ws) anet_ws_send(heard, op, d, n); /* to the other one, from this one's callback */
    heard = ws;
    return ANET_OK;
}

static int ws_raw(anet_server *s, const anet_addr *a, anet_sock **c) { /* a WebSocket by hand; the server runs in this thread */
    static const char up[] = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    char b[512];
    size_t n;
    int i;
    if (anet_tcp_connect(c, a, 1000) || anet_tcp_write(*c, up, sizeof up - 1, &n, 1000)) return 0;
    for (i = 0; i < 100; i++) {
        anet_server_run(s, 10);
        if (anet_tcp_read(*c, b, sizeof b, &n, 0) == ANET_OK) return n > 12 && !memcmp(b, "HTTP/1.1 101", 12);
    }
    return 0;
}

static int ws_hears(anet_server *s, anet_sock *c, const char *text) {
    uint8_t b[64];
    size_t n, k = strlen(text);
    int i;
    for (i = 0; i < 100; i++) {
        anet_server_run(s, 5);
        if (anet_tcp_read(c, b, sizeof b, &n, 0) == ANET_OK) return n == k + 2 && b[0] == 0x81 && b[1] == k && !memcmp(b + 2, text, k);
    }
    return 0;
}

static void test_server_loop(void) {
    static const char big_rq[] = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n", hello_rq[] = "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n";
    static uint8_t in[24u << 20];
    enum { MANY = 300 };
    static anet_sock *many[MANY];
    anet_server_opts o;
    anet_server *s = 0;
    anet_sock *c = 0, *c2 = 0;
    anet_addr a;
    size_t n, got, i, k, one;
    uint64_t t0;
    char rq[1024], *p = rq;
    int ok;
    memset(&o, 0, sizeof o);
    o.handler = handler, o.max_conns = MANY + 20, o.idle_timeout_ms = 400, o.max_body = 100000;
    CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_spawn(s) == ANET_OK && anet_server_addr(s, &a) == ANET_OK, "a server");
    if (!s) return;
    CHECK(!loop_name || !strcmp(anet_server_backend(s), loop_name), "its loop is %s", anet_server_backend(s));
    /* one answer, to know its length */
    CHECK(anet_tcp_connect(&c, &a, 1000) == ANET_OK && anet_tcp_write(c, big_rq, sizeof big_rq - 1, &n, 1000) == ANET_OK && anet_tcp_shutdown(c) == ANET_OK, "a client that sends FIN with its request");
    one = drink(c, in, sizeof in, sizeof in, 1 << 20, 0);
    CHECK(one > sizeof big && !memcmp(in, "HTTP/1.1 200", 12) && !memcmp(in + one - sizeof big, big, sizeof big), "gets the whole answer: %u", (unsigned)one);
    anet_tcp_close(c), c = 0;
    /* 20 requests at once, their 20 MiB read slowly: more than twice the idle timeout, never all in memory */
    for (i = 0; i < 20; i++) memcpy(p, big_rq, sizeof big_rq - 1), p += sizeof big_rq - 1;
    anet_mutex_lock(mu);
    peak = now_bytes, k = now_bytes;
    anet_mutex_unlock(mu);
    t0 = anet_now_ms();
    CHECK(anet_tcp_connect(&c, &a, 1000) == ANET_OK && anet_tcp_write(c, rq, (size_t)(p - rq), &n, 1000) == ANET_OK, "20 requests in one write");
    got = drink(c, in, sizeof in, 20 * one, 200000, 10);
    for (ok = got == 20 * one, i = 0; ok && i < 20; i++) ok = !memcmp(in + i * one, "HTTP/1.1 200", 12) && !memcmp(in + (i + 1) * one - sizeof big, big, sizeof big);
    CHECK(ok, "20 answers of 1 MiB to a slow reader: %u of %u bytes in %u ms", (unsigned)got, (unsigned)(20 * one), (unsigned)(anet_now_ms() - t0));
    anet_mutex_lock(mu);
    n = peak - k;
    anet_mutex_unlock(mu);
    CHECK(n < (6u << 20), "at most a few of them in memory: %u bytes", (unsigned)n);
    anet_tcp_close(c), c = 0;
    /* idle: closed after its time, not before */
    CHECK(anet_tcp_connect(&c, &a, 1000) == ANET_OK && anet_tcp_write(c, hello_rq, sizeof hello_rq - 1, &n, 1000) == ANET_OK && drink(c, in, sizeof in, 60, 1000, 0) >= 60, "one more");
    t0 = anet_now_ms();
    CHECK(anet_tcp_read(c, in, 1, &n, 5000) == ANET_CLOSED && anet_now_ms() - t0 >= 250 && anet_now_ms() - t0 < 3000, "an idle connection closed after %u ms", (unsigned)(anet_now_ms() - t0));
    anet_tcp_close(c), c = 0;
    /* a body too large: the refusal arrives though the client is still sending */
    for (ok = 1, i = 0; i < 5; i++) {
        static const char up[] = "POST /echo HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\n";
        CHECK(anet_tcp_connect(&c, &a, 1000) == ANET_OK && anet_tcp_write(c, up, sizeof up - 1, &n, 1000) == ANET_OK, "an upload");
        for (k = 0; k < 20; k++) anet_tcp_write(c, big, 50000, &n, 1000), anet_sleep_ms(1);
        ok &= anet_tcp_read(c, in, 1000, &n, 3000) == ANET_OK && n > 12 && !memcmp(in, "HTTP/1.1 413", 12);
        anet_tcp_close(c), c = 0;
    }
    CHECK(ok, "413 seen by a client that sends its body anyway");
    /* 300 connections at once, each asked twice */
    for (ok = 1, i = 0; i < MANY; i++) ok &= anet_tcp_connect(&many[i], &a, 5000) == ANET_OK && anet_tcp_write(many[i], hello_rq, sizeof hello_rq - 1, &n, 1000) == ANET_OK;
    for (i = 0; i < MANY; i++) ok &= anet_tcp_read(many[i], in, 1000, &n, 5000) == ANET_OK && n > 11 && !memcmp(in + n - 11, "hello world", 11);
    for (i = 0; i < MANY; i++) anet_tcp_close(many[i]), many[i] = 0;
    CHECK(ok, "%d connections at once", MANY);
    anet_server_free(s), s = 0;
    /* never more than max_conns: the next one waits until one goes */
    o.max_conns = 1, o.idle_timeout_ms = 30000;
    CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_spawn(s) == ANET_OK && anet_server_addr(s, &a) == ANET_OK, "a server for one");
    CHECK(anet_tcp_connect(&c, &a, 1000) == ANET_OK && anet_tcp_write(c, hello_rq, sizeof hello_rq - 1, &n, 1000) == ANET_OK && anet_tcp_read(c, in, 1000, &n, 3000) == ANET_OK, "the first");
    CHECK(anet_tcp_connect(&c2, &a, 1000) == ANET_OK && anet_tcp_write(c2, hello_rq, sizeof hello_rq - 1, &n, 1000) == ANET_OK && anet_tcp_read(c2, in, 1000, &n, 150) == ANET_ERR_TIMEOUT, "the second waits");
    anet_tcp_close(c), c = 0;
    CHECK(anet_tcp_read(c2, in, 1000, &n, 3000) == ANET_OK && n > 11, "and is served then");
    anet_tcp_close(c2), c2 = 0;
    anet_server_free(s), s = 0;
    /* messages from outside of the server's callbacks, and from another connection's */
    memset(&o, 0, sizeof o);
    o.handler = handler, o.on_ws = ws_keep;
    heard = 0;
    CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_addr(s, &a) == ANET_OK && ws_raw(s, &a, &c) && ws_raw(s, &a, &c2), "two WebSockets on a server run by hand");
    {
        uint8_t f[32];
        n = frame_of(f, 1, 1, 1, "one", 3);
        anet_tcp_write(c, f, n, &k, 1000);
        for (i = 0; i < 100 && !heard; i++) anet_server_run(s, 10);
        CHECK(heard && anet_ws_send(heard, 1, "outside", 7) == ANET_OK && ws_hears(s, c, "outside"), "sent from outside");
        n = frame_of(f, 1, 1, 1, "two", 3);
        anet_tcp_write(c2, f, n, &k, 1000);
        CHECK(ws_hears(s, c, "two"), "sent by the other connection's callback");
    }
    anet_tcp_close(c), anet_tcp_close(c2);
    anet_server_free(s);
}

/* ---- a server run by hand and an HTTP/2 client that reads, or does not */

static int open_yet(int rc) { return rc == ANET_OK || rc == ANET_WANT_READ || rc == ANET_WANT_WRITE; } /* a read or write that does not wait */

typedef struct h2peer {
    anet_server *s;
    anet_sock *k;
    hpeer c;
    int hits, gone; /* requests that reached the handler; the connection ended */
} h2peer;

static int bulk(void *ctx, const anet_server_req *rq, anet_server_resp *w) { /* /N: N bytes, the stream's own */
    size_t n = (size_t)atol(rq->path + 1), i;
    uint8_t *b;
    int rc;
    ((h2peer *)ctx)->hits++;
    if (!strncmp(rq->path, "/files/", 7)) return anet_server_file(w, work, rq);
    if (!(b = (uint8_t *)malloc(n + 1))) return 1;
    for (i = 0; i < n; i++) b[i] = pat(i, rq->stream);
    rc = anet_server_respond(w, 200, 0, 0, b, n);
    free(b);
    return rc;
}

static int h2_send_raw(h2peer *p, int type, int flags, uint32_t id, const void *d, size_t n) { /* behind the session's back */
    size_t done;
    raw.n = 0;
    raw_frame(type, flags, id, d, n);
    return anet_tcp_write(p->k, raw.p, raw.n, &done, 1000);
}

static int h2_say(h2peer *p) { /* what the client's session has to send */
    const uint8_t *d;
    size_t n, done;
    if (anet_h2_out(p->c.h, &d, &n) != ANET_OK) return ANET_ERR_NOMEM;
    if (!open_yet(anet_tcp_write(p->k, d, n, &done, 0))) p->gone = 1; /* no more than the server takes now */
    return anet_h2_out_commit(p->c.h, done);
}

static int h2_hear(h2peer *p, size_t most) { /* up to most bytes of what is there: whether anything came */
    static uint8_t b[65536];
    size_t n;
    int rc = anet_tcp_read(p->k, b, ANET_MIN(most, sizeof b), &n, 0);
    if (!open_yet(rc) || (rc == ANET_OK && anet_h2_recv(p->c.h, b, n) != ANET_OK)) p->gone = 1;
    return rc == ANET_OK;
}

static uint32_t h2_ask(h2peer *p, const char *path) {
    anet_header h[4];
    uint32_t id = 0;
    req_headers(h, path);
    if (anet_h2_request(p->c.h, h, 4, 1, &id) != ANET_OK) return 0;
    h2_say(p);
    return id;
}

static int h2_open(h2peer *p, size_t max_body, uint32_t window) {
    anet_server_opts o;
    anet_h2_settings st;
    anet_addr a;
    memset(p, 0, sizeof *p), memset(&o, 0, sizeof o), memset(&st, 0, sizeof st);
    o.handler = bulk, o.ctx = p, o.http2 = 1, o.max_body = max_body;
    st.initial_window_size = window;
    return anet_server_new(&p->s, &o) || anet_server_addr(p->s, &a) || anet_tcp_connect(&p->k, &a, 1000) || anet_h2_new(&p->c.h, 0, &st, hp_cb, &p->c);
}

static void h2_shut(h2peer *p) {
    anet_h2_free(p->c.h);
    anet_tcp_close(p->k);
    anet_server_free(p->s);
}

static void h2_turns(h2peer *p, int n) { /* the server alone */
    while (n--) anet_server_run(p->s, 1);
}

/* on until so many streams ended here, or the connection did */
static void h2_until(h2peer *p, int ends) {
    uint64_t dl = anet_deadline(20000);
    while (p->c.ends < ends && !p->gone && !p->c.goaways && anet_left(dl)) {
        anet_server_run(p->s, 1);
        while (h2_hear(p, 65536)) {}
        h2_say(p);
    }
}

static size_t peak_from(size_t base) {
    size_t n;
    anet_mutex_lock(mu);
    n = peak - base;
    anet_mutex_unlock(mu);
    return n;
}

static size_t peak_start(void) {
    size_t n;
    anet_mutex_lock(mu);
    n = peak = now_bytes;
    anet_mutex_unlock(mu);
    return n;
}

static void test_server_h2(void) {
    enum { MANY = 40, EACH = 200000 };
    h2peer p;
    uint8_t w[8];
    uint32_t ids[MANY], id, small;
    size_t base, most; /* bytes sent, in the flood */
    char path[600];
    int i, k, ok, hits;
    /* 2 MiB while the client says what clients say: SETTINGS ACK, PING, another request */
    ok = !h2_open(&p, 0, 4u << 20);
    CHECK(ok, "an HTTP/2 client and its server");
    id = h2_ask(&p, "/2097152");
    for (i = 0; i < 20 && !p.c.heads; i++) h2_turns(&p, 1), h2_hear(&p, 1000);
    memcpy(w, "acuens!!", 8);
    anet_h2_ping(p.c.h, w);
    small = h2_ask(&p, "/5");
    h2_until(&p, 2);
    CHECK(p.c.goaways == 0 && p.c.pings == 1 && p.c.got[id / 2] == 2097152 && p.c.sum[id / 2] == 2097152 && p.c.got[small / 2] == 5,
          "2 MiB, a PING and a second stream: %u and %u bytes, %d GOAWAY (code %u)", (unsigned)p.c.got[id / 2], (unsigned)p.c.got[small / 2], p.c.goaways,
          p.c.last_code);
    h2_shut(&p);
    /* a real flood: PINGs from a client that reads nothing */
    ok = !h2_open(&p, 0, 4u << 20);
    h2_ask(&p, "/2097152");
    h2_turns(&p, 10);
    raw.n = 0;
    for (i = 0; i < 1000; i++) raw_frame(6, 0, 0, "12345678", 8);
    base = peak_start();
    for (most = 0, i = 0; ok && i < 20000 && most < (32u << 20); i++) { /* 32 MB, or as much as the server takes */
        size_t done = 0, off = most % raw.n;
        if (!open_yet(anet_tcp_write(p.k, raw.p + off, raw.n - off, &done, 0))) break;
        if (!done && i > 500) break;
        most += done;
        anet_server_run(p.s, 0);
    }
    CHECK(peak_from(base) < (8u << 20), "PINGs from a client that reads nothing: %u bytes in memory", (unsigned)peak_from(base));
    h2_until(&p, 1000);
    CHECK(p.c.goaways == 1 && p.c.last_code == 11 && most < (32u << 20), "and refused: %d GOAWAY, code %u, after %u KB", p.c.goaways, p.c.last_code, (unsigned)(most >> 10));
    h2_shut(&p);
    /* 40 answers of 200 KB to a client that opens no window (k 0), or does not read (k 1): a few are made and wait,
       the other requests wait for them; once the client lets go, all of them arrive */
    for (k = 0; k < 2; k++) {
        static const uint8_t none[6] = {0, 4, 0, 0, 0, 0}, inc[4] = {0, 4, 0, 0};
        ok = !h2_open(&p, 65536, 4u << 20) && !h2_say(&p) && (k || !h2_send_raw(&p, 4, 0, 0, none, 6));
        h2_turns(&p, 5);
        base = peak_start();
        for (i = 0; ok && i < MANY; i++) {
            char at[16];
            snprintf(at, sizeof at, "/%d", EACH);
            ids[i] = h2_ask(&p, at);
            h2_turns(&p, 2);
            if (!k) h2_hear(&p, 65536);
        }
        h2_turns(&p, 20);
        hits = p.hits, most = peak_from(base);
        CHECK(ok && most < (3u << 20), "k %d: %d of 40 answers made, %u bytes in memory", k, hits, (unsigned)most);
        if (!k) {
            CHECK(hits >= 1 && hits <= 4 && p.c.ends == 0, "no window: %d answers made", hits);
            anet_h2_ping(p.c.h, w), h2_say(&p);
            for (i = 0; i < 100 && !p.c.pings; i++) h2_turns(&p, 1), h2_hear(&p, 65536);
            CHECK(p.c.pings == 1, "the connection is still read: a PING is answered");
            anet_h2_reset(p.c.h, ids[0], 8), anet_h2_reset(p.c.h, ids[MANY - 1], 8); /* one that waits for a window, one for its turn */
            h2_say(&p), h2_turns(&p, 5);
            CHECK(p.hits == hits + 1, "a reset makes room for the next: %d", p.hits);
            for (i = 1; i < MANY - 1; i++) h2_send_raw(&p, 8, 0, ids[i], inc, 4), h2_turns(&p, 1);
        }
        h2_until(&p, k ? MANY : MANY - 2);
        for (ok = 0, i = 0; i < MANY; i++) ok += p.c.got[ids[i] / 2] == EACH && p.c.sum[ids[i] / 2] == EACH;
        CHECK(ok == (k ? MANY : MANY - 2) && p.c.goaways == 0, "k %d: %d answers whole, %d GOAWAY", k, ok, p.c.goaways);
        CHECK(peak_from(base) < (6u << 20), "never much in memory: %u bytes", (unsigned)peak_from(base));
        h2_shut(&p);
    }
    /* a long file is no backlog: another answer overtakes it, however small max_body is */
    path_of(path, sizeof path, "files");
    MKDIR(path);
    path_of(path, sizeof path, "files/long.bin");
    for (i = 0; i < 4; i++) memcpy(big3 + i * 262144, big, 262144);
    CHECK(put_file(path, big3, sizeof big3) == 0, "a file");
    ok = !h2_open(&p, 1000, 4u << 20);
    for (i = 0; i < 3; i++) ids[i] = h2_ask(&p, "/files/long.bin");
    h2_turns(&p, 10);
    small = h2_ask(&p, "/7");
    for (i = 0; ok && i < 10000 && !p.gone && !p.c.got[small / 2]; i++) h2_turns(&p, 1), h2_hear(&p, 65536), h2_say(&p);
    CHECK(ok && p.c.got[small / 2] == 7 && p.c.ends == 1, "a small answer overtakes three files: %u bytes, %d ended", (unsigned)p.c.got[small / 2], p.c.ends);
    h2_until(&p, 4);
    CHECK(p.c.got[ids[0] / 2] == sizeof big3 && p.c.got[ids[2] / 2] == sizeof big3, "and the files are whole");
    h2_shut(&p);
    anet_buf_free(&raw);
}

/* a WebSocket message and a PING while allocations fail, by hand: both answers, or the connection ends */
static void test_ws_nomem(void) {
    static uint8_t in[80000], out[80000];
    static const char up[] = "GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
    int behind, whole = 0, ended = 0;
    long k, was = injected;
    for (behind = 0; behind < 2; behind++) /* 1: the frames come right behind the upgrade */
        for (k = 0; k < 200; k++) {
            anet_server_opts o;
            anet_server *s = 0;
            anet_sock *c = 0;
            anet_addr a;
            size_t n, m, got = 0, sent = 0, want = 70000 + 10 + 4 + 2;
            long before = injected;
            int i, rc = ANET_OK;
            memset(&o, 0, sizeof o);
            o.handler = handler, o.on_ws = ws_echo;
            if (anet_server_new(&s, &o) || anet_server_addr(s, &a)) break;
            m = behind ? sizeof up - 1 : 0, want += behind ? 129 : 0;
            memcpy(out, up, m);
            CHECK(behind ? anet_tcp_connect(&c, &a, 1000) == ANET_OK : ws_raw(s, &a, &c), "a WebSocket");
            m += frame_of(out + m, 1, 2, 1, big, 70000);
            m += frame_of(out + m, 1, 9, 1, "ping", 4);
            anet_server_run(s, 0);
            inject(k);
            for (i = 0; i < 400 && got < want && open_yet(rc); i++) {
                n = 0;
                if (sent < m) anet_tcp_write(c, out + sent, ANET_MIN(m - sent, (size_t)9000), &n, 0), sent += n;
                anet_server_run(s, 1);
                rc = anet_tcp_read(c, in + got, sizeof in - got, &n, 0);
                if (rc == ANET_OK) got += n;
            }
            inject(-1);
            CHECK(got == want || !open_yet(rc), "allocation %ld failing (%d): %u of %u bytes and the connection still open", k, behind,
                  (unsigned)got, (unsigned)want);
            whole += got == want, ended += got != want;
            anet_tcp_close(c);
            anet_server_free(s);
            if (injected == before) break; /* nothing failed: the end */
        }
    CHECK(whole >= 2 && ended >= 5, "%d answered, %d ended by %ld failures", whole, ended, injected - was);
}

static size_t deny; /* allocations of this size and more fail */
static void *deny_alloc(void *ctx, size_t n) { return deny && n >= deny ? NULL : t_alloc(ctx, n); }

/* no memory for a connection: accepting pauses; and what max_requests does to the other connections */
static void test_server_edges(void) {
    enum { MANY = 48 };
    static const char hello[] = "GET /hello HTTP/1.1\r\nHost: x\r\n\r\n", bigrq[] = "GET /big HTTP/1.1\r\nHost: x\r\n\r\n";
    static const char chunked_rq[] = "POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n61a80\r\n";
    static uint8_t in[sizeof big + 4096];
    anet_server_opts o;
    anet_server *s = 0;
    anet_sock *c[MANY] = {0};
    anet_addr a;
    size_t n, got = 0;
    uint64_t t0, ms;
    int i, k, shut = 0, rc = ANET_OK, ends = 0;
    memset(&o, 0, sizeof o);
    o.handler = handler;
    CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_addr(s, &a) == ANET_OK, "a server");
    anet_server_run(s, 0);
    anet_set_allocator(deny_alloc, t_free, 0);
    deny = 16384; /* a connection's own */
    t0 = anet_now_ms();
    for (i = 0; i < MANY; i++) anet_tcp_connect(&c[i], &a, 1000);
    for (i = 0; i < 100; i++) anet_server_run(s, 0);
    ms = anet_now_ms() - t0;
    for (i = 0; i < MANY; i++) shut += c[i] && !open_yet(anet_tcp_read(c[i], in, 1, &n, 0));
    CHECK(shut >= 1 && shut <= 16 * (1 + (int)(ms / 50)), "no memory: %d connections refused in %u ms, the others wait", shut, (unsigned)ms);
    deny = 0;
    for (i = 0, k = 0; i < MANY; i++) { /* the last: memory is back */
        if (!c[i]) continue;
        anet_tcp_write(c[i], hello, sizeof hello - 1, &n, 1000);
        for (rc = ANET_WANT_READ, t0 = anet_deadline(3000); rc == ANET_WANT_READ && anet_left(t0);) anet_server_run(s, 1), rc = anet_tcp_read(c[i], in, 1000, &n, 0);
        k += rc == ANET_OK;
        anet_tcp_close(c[i]), c[i] = 0;
    }
    anet_set_allocator(t_alloc, t_free, 0);
    CHECK(k == MANY - shut, "and are served once there is memory: %d of %d", k, MANY - shut);
    anet_server_free(s), s = 0;
    /* 0 idle, 1 with half a request, 2 with a long answer under way and another request behind it, 3 asks last */
    o.max_requests = 2;
    CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_addr(s, &a) == ANET_OK, "a server for 2 requests");
    for (i = 0; i < 4; i++) CHECK(anet_tcp_connect(&c[i], &a, 1000) == ANET_OK, "client %d", i);
    anet_tcp_write(c[1], hello, 10, &n, 1000);
    anet_tcp_write(c[2], bigrq, sizeof bigrq - 1, &n, 1000), anet_tcp_write(c[2], hello, sizeof hello - 1, &n, 1000);
    for (i = 0; i < 100 && !anet_server_served(s); i++) anet_server_run(s, 5);
    anet_tcp_write(c[3], hello, sizeof hello - 1, &n, 1000), anet_tcp_write(c[3], hello, sizeof hello - 1, &n, 1000);
    t0 = anet_now_ms(), rc = ANET_OK;
    for (k = ANET_OK; k == ANET_OK && anet_now_ms() - t0 < 10000;) {
        k = anet_server_run(s, 5);
        if (open_yet(rc)) rc = anet_tcp_read(c[2], in + got, sizeof in - got, &n, 0), got += rc == ANET_OK ? n : 0;
        else anet_tcp_close(c[2]), c[2] = 0;
    }
    ms = anet_now_ms() - t0;
    CHECK(k == ANET_CLOSED && ms < 5000 && anet_server_served(s) == 2, "after max_requests: %d after %u ms, %u served", k, (unsigned)ms, (unsigned)anet_server_served(s));
    CHECK(got > sizeof big && !memcmp(in + got - sizeof big, big, sizeof big), "the answer under way is whole: %u bytes", (unsigned)got);
    for (i = 0; i < 4; i++)
        if (c[i]) {
            for (rc = ANET_OK, got = 0; rc == ANET_OK;) rc = anet_tcp_read(c[i], in + got, 4096, &n, 1000), got += rc == ANET_OK ? n : 0;
            ends += rc != ANET_ERR_TIMEOUT && (i == 3) == (got > 0);
        }
    CHECK(ends == 3, "the others were closed: %d", ends);
    for (i = 0; i < 4; i++) anet_tcp_close(c[i]);
    anet_server_free(s), s = 0;
    /* max_requests and HTTP/2: one of three requests at once is answered, the others are refused; a second
       connection with half a request hears GOAWAY, and the rest of that request changes nothing */
    {
        static const anet_header post[4] = {{":method", "POST"}, {":scheme", "http"}, {":authority", "x"}, {":path", "/7"}};
        h2peer p, b;
        uint32_t half = 0;
        memset(&p, 0, sizeof p), memset(&b, 0, sizeof b);
        o.max_requests = 1, o.handler = bulk, o.ctx = &p, o.http2 = 1;
        CHECK(!anet_server_new(&p.s, &o) && !anet_server_addr(p.s, &a) && !anet_tcp_connect(&p.k, &a, 1000) && !anet_tcp_connect(&b.k, &a, 1000) &&
                  !anet_h2_new(&p.c.h, 0, 0, hp_cb, &p.c) && !anet_h2_new(&b.c.h, 0, 0, hp_cb, &b.c), "an HTTP/2 server for one request");
        b.s = p.s;
        CHECK(anet_h2_request(b.c.h, post, 4, 0, &half) == ANET_OK && h2_say(&b) == ANET_OK, "half a request");
        h2_turns(&b, 10);
        for (i = 0; i < 3; i++) {
            anet_header h[4];
            uint32_t id;
            req_headers(h, "/5");
            anet_h2_request(p.c.h, h, 4, 1, &id);
        }
        h2_say(&p);
        for (i = 0; i < 200 && !(p.c.goaways && b.c.goaways); i++) h2_turns(&p, 1), h2_hear(&p, 65536), h2_hear(&b, 65536);
        CHECK(p.hits == 1 && p.c.ends == 1 && p.c.resets == 2 && p.c.last_code == 7 && p.c.goaways == 1, "3 requests, max_requests 1: %d answered, %d refused, %d GOAWAY", p.hits, p.c.resets, p.c.goaways);
        CHECK(b.c.goaways == 1 && !b.c.resets, "the other connection: %d GOAWAY", b.c.goaways);
        anet_h2_data(b.c.h, half, "abc", 3, 1), h2_say(&b);
        for (k = ANET_OK, i = 0; i < 400 && k == ANET_OK; i++) k = anet_server_run(p.s, 5), h2_hear(&b, 65536);
        CHECK(k == ANET_CLOSED && p.hits == 1 && anet_server_served(p.s) == 1 && b.c.resets == 1 && b.c.last_code == 7, "its request is refused and the server ends: %d, %d answered, code %u", k, p.hits,
              (unsigned)b.c.last_code);
        anet_h2_free(b.c.h), anet_tcp_close(b.k);
        h2_shut(&p);
    }
    /* no memory anywhere on the way to a file: said so, never "no such file" */
    {
        char path[600];
        path_of(path, sizeof path, "files");
        MKDIR(path);
        path_of(path, sizeof path, "files/nomem.txt");
        put_file(path, "x", 1);
        for (i = 0; i < 20; i++) {
            anet_file *f = 0;
            uint64_t size;
            long before = injected;
            int kind;
            inject(i);
            rc = anet_file_open(&f, work, "files/nomem.txt", &size, &kind);
            inject(-1);
            anet_file_close(f);
            if (injected == before) break;
            CHECK(rc == ANET_ERR_NOMEM, "allocation %d of a file's opening fails: %d", i, rc);
        }
        CHECK(i > 0 && rc == ANET_OK, "then it opens: %d after %d", rc, i);
    }
    /* a max_body as large as size_t goes: no sum with it wraps */
    memset(&o, 0, sizeof o);
    o.handler = handler, o.max_body = o.max_header_bytes = (size_t)-1;
    CHECK(anet_server_new(&s, &o) == ANET_OK && anet_server_addr(s, &a) == ANET_OK && anet_tcp_connect(&c[0], &a, 1000) == ANET_OK, "a server without a limit");
    anet_tcp_write(c[0], chunked_rq, sizeof chunked_rq - 1, &n, 1000);
    for (i = 0; i < 8; i++) anet_tcp_write(c[0], big, 50000, &n, 1000), anet_server_run(s, 1), anet_server_run(s, 1), anet_server_run(s, 1), anet_server_run(s, 1);
    anet_tcp_write(c[0], "\r\n0\r\n\r\n", 7, &n, 1000);
    for (rc = ANET_WANT_READ, i = 0; i < 1000 && rc == ANET_WANT_READ; i++) anet_server_run(s, 2), rc = anet_tcp_read(c[0], in, 1000, &n, 0);
    in[rc ? 0 : n] = 0;
    CHECK(strstr((char *)in, "POST 400000"), "400000 bytes in a chunk: [%.40s]", (char *)in);
    anet_tcp_close(c[0]);
    anet_server_free(s);
}

static void test_server_guards(void) {
    static const struct {
        const char *req;
        const char *want;
    } cases[] = {{"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab", "HTTP/1.1 400"},
                 {"GET /hello HTTP/1.1\r\nHost: a\nX: y\r\n\r\n", "HTTP/1.1 400"},
                 {"GET /hello HTTP/1.1\r\nHost: a\r\nX: y\r\n z\r\n\r\n", "HTTP/1.1 400"},
                 {"GET /hello HTTP/1.1\r\nHost : a\r\n\r\n", "HTTP/1.1 400"},
                 {"GET /hello HTTP/1.1\r\n\r\n", "HTTP/1.1 400"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", "HTTP/1.1 400"},
                 {"GET /hello HTTP/1.1\r\nHost: a\r\n\r\nGET /hello HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", "HTTP/1.1 200 OK"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3\r\nabc\r\n0\r\n\r\n", "POST 3"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length:\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", "HTTP/1.1 400"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length:\r\n\r\n", "HTTP/1.1 400"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length:   \r\n\r\n", "HTTP/1.1 400"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 5,\r\n\r\nabcde", "HTTP/1.1 400"},
                 {"POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: ,5\r\n\r\nabcde", "HTTP/1.1 400"},
                 {"GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\r\n", "HTTP/1.1 400"}};
    anet_server *s = start_server(0, 0, 0, 0);
    size_t k;
    anet_addr a;
    if (!s) return;
    anet_server_addr(s, &a);
    for (k = 0; k < sizeof cases / sizeof *cases; k++) {
        anet_sock *c = 0;
        char buf[2048];
        size_t n, w, got = 0;
        int rc = anet_tcp_connect(&c, &a, 2000), closed = 0;
        if (!rc) anet_tcp_write(c, cases[k].req, strlen(cases[k].req), &w, 2000);
        while (!rc && got < sizeof buf - 1) {
            rc = anet_tcp_read(c, buf + got, sizeof buf - 1 - got, &n, 3000);
            if (rc == ANET_CLOSED) closed = 1;
            if (rc) break;
            got += n;
        }
        buf[got] = 0;
        CHECK((closed || k == sizeof cases / sizeof *cases - 1) && strstr(buf, cases[k].want), "raw request %u: [%.40s] closed %d", (unsigned)k, buf,
              closed); /* the last, a bad upgrade: 400, kept */
        anet_tcp_close(c);
    }
    anet_server_free(s);
}

/* two requests in one write on one connection, the first a file: each response whole and in its place.
   3: both 200 with their bodies; 2: whole and in order, one not 200 (allocations failing); 1: the connection
   ended early (allocations failing); 0: bytes out of place (a response inside another's body) or no end */
static char pipe_a[70000], pipe_b[1000];
static const char *pipe_why = "";

static void pipe_files(void) {
    char path[600];
    memcpy(pipe_a, big + 1, sizeof pipe_a), memcpy(pipe_b, big + 7, sizeof pipe_b);
    path_of(path, sizeof path, "files");
    MKDIR(path);
    path_of(path, sizeof path, "files/pipe-a.txt");
    put_file(path, pipe_a, sizeof pipe_a);
    path_of(path, sizeof path, "files/pipe-b.txt");
    put_file(path, pipe_b, sizeof pipe_b);
}

static int pipe_check(uint16_t port, const char *p1, const char *b1, size_t l1, const char *p2, const char *b2, size_t l2) {
    static uint8_t got[300000];
    char rq[300];
    anet_addr a;
    anet_sock *c = 0;
    size_t n = 0, k, off = 0, w;
    int rc, ok200 = 0, step;
    const char *body[2];
    size_t blen[2];
    body[0] = b1, body[1] = b2, blen[0] = l1, blen[1] = l2;
    anet_addr_parse(&a, "127.0.0.1", port);
    snprintf(rq, sizeof rq, "GET %s HTTP/1.1\r\nHost: a\r\n\r\nGET %s HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n", p1, p2);
    if (anet_tcp_connect(&c, &a, 2000) != ANET_OK) return 1;
    rc = anet_tcp_write(c, rq, strlen(rq), &w, 2000);
    while (!rc && n < sizeof got && (rc = anet_tcp_read(c, got + n, sizeof got - n, &k, 5000)) == ANET_OK) n += k;
    anet_tcp_close(c);
    if (rc != ANET_CLOSED && rc != ANET_ERR_CONNECT && rc != ANET_ERR_IO) return pipe_why = "no end", 0; /* a hang */
    for (step = 0; step < 2; step++) { /* each response by its Content-Length */
        size_t hl;
        uint64_t cl = 0;
        const char *p;
        int he = anet_h1_head_end(got + off, n - off, &hl);
        if (he <= 0) return he < 0 ? (pipe_why = "a bad head", 0) : 1; /* a head cut by the close: an early end */
        if (memcmp(got + off, "HTTP/1.1 ", 9) || !(p = strstr((const char *)got + off, "Content-Length: ")) || (size_t)(p - (const char *)got) > off + hl)
            return pipe_why = "not a head with a length", 0;
        cl = strtoull(p + 16, 0, 10);
        if (off + hl + cl > n) return 1; /* cut short by the close */
        if (!memcmp(got + off + 9, "200", 3)) { /* another status (500; 404 when the path could not be resolved) is whole by its length */
            if (cl != blen[step] || memcmp(got + off + hl, body[step], blen[step])) return pipe_why = "a body not its own", 0;
            ok200++;
        }
        off += hl + (size_t)cl;
    }
    return off != n ? (pipe_why = "bytes after the last response", 0) : 2 + (ok200 == 2);
}

static void test_pipeline(void) {
    anet_server *s = start_server(0, 0, 0, 0);
    int r1, r2;
    if (!s) return;
    pipe_files();
    r1 = pipe_check(port_of(s), "/files/pipe-a.txt", pipe_a, sizeof pipe_a, "/hello", "hello world", 11);
    r2 = pipe_check(port_of(s), "/files/pipe-a.txt", pipe_a, sizeof pipe_a, "/files/pipe-b.txt", pipe_b, sizeof pipe_b);
    CHECK(r1 == 3 && r2 == 3, "pipelined behind a file: the 70000-byte body whole before the next response (%d, %d)", r1, r2);
    anet_server_free(s);
}

static void test_ws_net(int tls) {
    anet_server *s;
    anet_ws_opts o;
    anet_ws *w = 0;
    char url[100];
    const uint8_t *d;
    size_t n;
    int op, rc;
    memset(&o, 0, sizeof o);
#ifndef ANET_NO_TLS
    s = start_server(0, tls ? P.leaf : 0, tls ? P.key : 0, 0);
    o.tls.ca_pem = P.root, o.tls.ca_len = strlen(P.root), o.tls.no_system_roots = 1;
#else
    s = start_server(0, 0, 0, 0);
#endif
    if (!s) return;
    snprintf(url, sizeof url, "%s://localhost:%u/ws", tls ? "wss" : "ws", port_of(s));
    rc = anet_ws_connect(&w, url, &o);
    CHECK(rc == ANET_OK, "WebSocket connect (%s): %d", tls ? "wss" : "ws", rc);
    if (!rc) {
        CHECK(anet_ws_send(w, ANET_WS_TEXT, "h\xc3\xa9llo", 6) == ANET_OK && anet_ws_recv(w, &op, &d, &n, 3000) == ANET_OK && op == ANET_WS_TEXT && n == 6 &&
                  !memcmp(d, "h\xc3\xa9llo", 6),
              "text echo");
        CHECK(anet_ws_send(w, ANET_WS_BINARY, big, 100000) == ANET_OK && anet_ws_recv(w, &op, &d, &n, 3000) == ANET_OK && op == ANET_WS_BINARY && n == 100000 &&
                  !memcmp(d, big, 100000),
              "binary echo of 100000 bytes");
        CHECK(anet_ws_ping(w, "p", 1) == ANET_OK && anet_ws_send(w, ANET_WS_TEXT, "\xff", 1) == ANET_ERR_ARG, "ping; non-UTF-8 text refused");
        CHECK(anet_ws_close(w, 1000, "done") == ANET_OK && anet_ws_close_code(w) == 1000, "closing handshake: %d", anet_ws_close_code(w));
        CHECK(anet_ws_recv(w, &op, &d, &n, 100) == ANET_CLOSED, "closed");
        anet_ws_free(w);
    }
    anet_server_free(s);
}

static void test_proxy_net(void) {
    anet_server *s = start_server(0, 0, 0, 0);
    proxyd hp, sp;
    anet_proxy px;
    anet_client *c = 0;
    anet_client_opts co;
    anet_resp r;
    anet_sock *t = 0;
    char url[200], purl[200];
    int rc, k;
    if (!s) return;
    for (k = 0; k < 4; k++) { /* HTTP CONNECT (plain URLs go absolute-form; https:// tunnels), SOCKS5 and SOCKS5h, with credentials */
        int socks = k >= 2;
        uint16_t pp = proxy_start(socks ? &sp : &hp, socks, 1);
        snprintf(purl, sizeof purl, "%s://user:pass@127.0.0.1:%u", k == 3 ? "socks5h" : socks ? "socks5" : "http", pp);
        CHECK(anet_proxy_parse(&px, purl) == ANET_OK && !strcmp(px.user, "user") && px.port == pp, "proxy URL %s", purl);
        if (k == 1) { /* the tunnel itself */
            rc = anet_proxy_connect(&t, &px, "127.0.0.1", port_of(s), 3000);
            CHECK(rc == ANET_OK && hp.tunnels == 1, "CONNECT tunnel: %d", rc);
            anet_sock_close(t), t = 0;
        } else {
            memset(&co, 0, sizeof co);
            co.proxy = &px;
            anet_client_new(&c, &co);
            snprintf(url, sizeof url, "http://%s:%u/hello", k == 3 ? "localhost" : "127.0.0.1", port_of(s));
            rc = get(c, url, &r, 1);
            CHECK(rc == ANET_OK && r.status == 200 && r.body_len == 11, "GET through %s: %d", purl, rc);
            if (!rc) anet_resp_free(&r);
            anet_client_free(c);
        }
        snprintf(purl, sizeof purl, "%s://user:wrong@127.0.0.1:%u", socks ? "socks5" : "http", pp);
        anet_proxy_parse(&px, purl);
        CHECK(anet_proxy_connect(&t, &px, "127.0.0.1", port_of(s), 3000) == ANET_ERR_PROXY, "wrong credentials refused (%s)", socks ? "SOCKS5" : "CONNECT");
        CHECK(anet_proxy_connect(&t, &px, "127.0.0.1\r\nX: y", 80, 3000) == ANET_ERR_ARG, "CR LF in the target refused");
        proxy_stop(socks ? &sp : &hp);
    }
    { /* a pool key past 480 bytes: a 237-byte origin through a 237-byte proxy name, both under localhost */
        char th[240], ph[240], lurl[300], lpurl[300];
        size_t j;
        uint16_t pp = proxy_start(&sp, 1, 1);
        for (j = 0; j < 228; j++) th[j] = j % 57 == 56 ? '.' : (char)('a' + j % 26), ph[j] = j % 57 == 56 ? '.' : (char)('z' - j % 26);
        memcpy(th + 228, "localhost", 10), memcpy(ph + 228, "localhost", 10);
        snprintf(lpurl, sizeof lpurl, "socks5h://user:pass@%s:%u", ph, pp);
        snprintf(lurl, sizeof lurl, "http://%s:%u/hello", th, port_of(s));
        CHECK(strlen(th) == 237 && anet_proxy_parse(&px, lpurl) == ANET_OK && strlen(px.host) == 237, "a 237-byte proxy name");
        memset(&co, 0, sizeof co);
        co.proxy = &px;
        anet_client_new(&c, &co);
        for (k = 0; k < 2; k++) {
            rc = get(c, lurl, &r, 1);
            CHECK(rc == ANET_OK && r.status == 200 && r.body_len == 11 && r.reused == k, "a long origin through a long proxy name (request %d): %d", k + 1, rc);
            if (!rc) anet_resp_free(&r);
        }
        anet_client_free(c), c = 0;
        memset(px.host, 'a', sizeof px.host); /* no NUL: refused, nothing read past the field */
        anet_client_new(&c, &co);
        CHECK(get(c, lurl, &r, 1) == ANET_ERR_ARG, "a proxy host without its NUL refused");
        anet_client_free(c), c = 0;
        proxy_stop(&sp);
    }
    CHECK(anet_proxy_parse(&px, "ftp://h:1") != ANET_OK && anet_proxy_parse(&px, "http://h/x") != ANET_OK, "bad proxy URLs");
    CHECK(anet_proxy_parse(&px, "socks5://h") == ANET_OK && px.port == 1080 && px.type == ANET_PROXY_SOCKS5, "the default port");
    CHECK(anet_proxy_from_env(&px, "http", "127.0.0.1") == ANET_CLOSED && anet_proxy_from_env(&px, "http", "localhost") == ANET_CLOSED, "loopback never proxied");
    anet_server_free(s);
}

/* a streamed request body: left bytes of big, in pieces as asked; the fail_on-th call fails */
typedef struct up_src {
    size_t left, sent;
    int calls, fail_on;
} up_src;

static long up_fail_calls; /* allocations counted (since inject) when a read failed */

static int up_read(void *ctx, void *buf, size_t cap, size_t *n) {
    up_src *u = (up_src *)ctx;
    if (++u->calls == u->fail_on) {
        anet_mutex_lock(mu);
        up_fail_calls = calls;
        anet_mutex_unlock(mu);
        return -1;
    }
    *n = u->left < cap ? u->left : cap;
    memcpy(buf, big + u->sent, *n);
    u->left -= *n, u->sent += *n;
    return 0;
}

/* ---- request bodies read as they go up over HTTP/2, against a server of our making: it says nothing but its
   SETTINGS until the body is whole, or it answers, resets or goes away in the middle, or holds its window shut;
   over TLS a NewSessionTicket of its own follows everything it reads */

enum { UP_WHOLE, UP_EARLY, UP_RESET, UP_AWAY, UP_STALL };

typedef struct upsrv {
    anet_sock *l;
    anet_thread *t;
    int tls, mode, stop; /* the ints below are shared: sget, sadd */
    int conns, tickets, answered, resets, fed, fed_then, push; /* push: a ticket out of the blue */
    size_t got;          /* of the upload */
    uint32_t window;
    uint32_t crc;
    anet_h2 *h;
#ifndef ANET_NO_TLS
    uint8_t cert[2048], seed[32];
    size_t ncert;
#endif
} upsrv;

static int sget(const int *p) {
    int v;
    anet_mutex_lock(mu);
    v = *p;
    anet_mutex_unlock(mu);
    return v;
}

static void sadd(int *p, int v) {
    anet_mutex_lock(mu);
    *p += v;
    anet_mutex_unlock(mu);
}

#ifndef ANET_NO_TLS
/* the server's side of a TLS 1.3 connection by hand (RFC 8446): X25519, TLS_AES_128_GCM_SHA256, Ed25519, ALPN h2.
   acuens/tls never sends a ticket, and its connections do not give their keys away */
typedef struct t13 {
    anet_sock *k;
    atls_aead rd, wr;
    uint8_t riv[12], wiv[12], in[1 << 16];
    uint64_t rn, wn;
    size_t n, off;
} t13;

static void t13_keys(atls_aead *a, uint8_t iv[12], uint64_t *seq, const uint8_t secret[32]) {
    uint8_t key[16];
    atls_hkdf_expand_label(ATLS_SHA256, secret, "key", 0, 0, key, 16);
    atls_hkdf_expand_label(ATLS_SHA256, secret, "iv", 0, 0, iv, 12);
    atls_aead_init(a, ATLS_AES128_GCM, key, 16);
    *seq = 0;
}

static void t13_nonce(uint8_t out[12], const uint8_t iv[12], uint64_t seq) {
    int i;
    memcpy(out, iv, 12);
    for (i = 0; i < 8; i++) out[11 - i] ^= (uint8_t)(seq >> 8 * i);
}

static int t13_send(t13 *t, int type, const void *d, size_t n) {
    static uint8_t r[5 + 16384 + 1 + 16];
    const uint8_t *p = (const uint8_t *)d;
    while (n) {
        size_t k = ANET_MIN(n, (size_t)16384), w;
        uint8_t nonce[12];
        r[0] = 23, r[1] = r[2] = 3, r[3] = (uint8_t)((k + 17) >> 8), r[4] = (uint8_t)(k + 17);
        memcpy(r + 5, p, k), r[5 + k] = (uint8_t)type;
        t13_nonce(nonce, t->wiv, t->wn++);
        atls_aead_seal(&t->wr, nonce, r, 5, r + 5, k + 1, r + 5, r + 6 + k);
        if (anet_tcp_write(t->k, r, 22 + k, &w, 3000) != ANET_OK) return -1;
        p += k, n -= k;
    }
    return 0;
}

/* the next record: its type and, in place, its text; 0 none within ms, -1 the end */
static int t13_recv(t13 *t, uint8_t **p, size_t *n, int ms) {
    for (;;) {
        uint8_t *r = t->in + t->off;
        size_t have = t->n - t->off, len = have >= 5 ? (size_t)r[3] << 8 | r[4] : 0, got;
        uint8_t nonce[12];
        int rc;
        if (have >= 5 && have >= 5 + len) {
            t->off += 5 + len;
            *p = r + 5, *n = len;
            if (r[0] == 20) continue; /* change_cipher_spec: for middleboxes */
            if (r[0] != 23) return r[0];
            if (len < 17) return -1;
            t13_nonce(nonce, t->riv, t->rn++);
            if (atls_aead_open(&t->rd, nonce, r, 5, r + 5, len - 16, r + 5 + len - 16, r + 5) != ATLS_OK) return -1;
            for (*n = len - 16; *n && !(*p)[*n - 1]; --*n) {}
            return *n ? (*p)[--*n] : -1;
        }
        memmove(t->in, r, have), t->n = have, t->off = 0;
        rc = anet_tcp_read(t->k, t->in + have, sizeof t->in - have, &got, ms);
        if (rc == ANET_ERR_TIMEOUT) return 0;
        if (rc != ANET_OK) return -1;
        t->n += got;
    }
}

static int t13_accept(t13 *t, const upsrv *d) {
    static const uint8_t zero[32];
    uint8_t m[4096], priv[32], pub[32], peer[32], ss[32], h[32], hs[32], c_hs[32], s_hs[32], c_ap[32], s_ap[32], none[32], k[32], cv[130], *p;
    atls_sha256_ctx th, x;
    size_t n, i, o, sid, end;
    int found = 0;
    if (t13_recv(t, &p, &n, 3000) != 22 || n < 50 || p[0] != 1) return -1;
    sid = p[38], i = 39 + sid;
    if (i + 2 > n) return -1;
    i += 2 + ((size_t)p[i] << 8 | p[i + 1]);
    if (i + 1 > n) return -1;
    i += 1 + (size_t)p[i] + 2;
    while (!found && i + 4 <= n) { /* extensions: the X25519 key share */
        size_t len = (size_t)p[i + 2] << 8 | p[i + 3], at = i + 6;
        end = i + 4 + len;
        if (end > n) return -1;
        while (p[i] == 0 && p[i + 1] == 51 && !found && at + 4 <= end) {
            size_t sl = (size_t)p[at + 2] << 8 | p[at + 3];
            if (p[at] == 0 && p[at + 1] == 0x1d && sl == 32 && at + 36 <= end) memcpy(peer, p + at + 4, 32), found = 1;
            at += 4 + sl;
        }
        i = end;
    }
    if (!found || atls_x25519_keygen(priv, pub) || atls_x25519(ss, priv, peer)) return -1;
    atls_sha256_init(&th), atls_sha256_update(&th, p, n);
    o = 9; /* the record's head and the message's */
    m[o++] = 3, m[o++] = 3, anet_random(m + o, 32), o += 32;
    m[o++] = (uint8_t)sid, memcpy(m + o, p + 39, sid), o += sid;
    memcpy(m + o, "\x13\x01\x00\x00\x2e\x00\x2b\x00\x02\x03\x04\x00\x33\x00\x24\x00\x1d\x00\x20", 19), o += 19;
    memcpy(m + o, pub, 32), o += 32;
    m[0] = 22, m[1] = m[2] = 3, m[3] = (uint8_t)((o - 5) >> 8), m[4] = (uint8_t)(o - 5);
    m[5] = 2, m[6] = 0, m[7] = (uint8_t)((o - 9) >> 8), m[8] = (uint8_t)(o - 9);
    atls_sha256_update(&th, m + 5, o - 5);
    if (anet_tcp_write(t->k, m, o, &n, 3000) != ANET_OK) return -1;
    x = th, atls_sha256_final(&x, h);
    atls_hkdf_extract(ATLS_SHA256, zero, 32, zero, 32, k); /* the early secret, without a PSK */
    atls_sha256("", 0, none);
    atls_hkdf_expand_label(ATLS_SHA256, k, "derived", none, 32, k, 32);
    atls_hkdf_extract(ATLS_SHA256, k, 32, ss, 32, hs);
    atls_hkdf_expand_label(ATLS_SHA256, hs, "c hs traffic", h, 32, c_hs, 32);
    atls_hkdf_expand_label(ATLS_SHA256, hs, "s hs traffic", h, 32, s_hs, 32);
    atls_hkdf_expand_label(ATLS_SHA256, hs, "derived", none, 32, k, 32);
    atls_hkdf_extract(ATLS_SHA256, k, 32, zero, 32, hs); /* the master secret */
    t13_keys(&t->rd, t->riv, &t->rn, c_hs), t13_keys(&t->wr, t->wiv, &t->wn, s_hs);
    memcpy(m, "\x08\x00\x00\x0b\x00\x09\x00\x10\x00\x05\x00\x03\x02h2", 15), o = 15; /* EncryptedExtensions: ALPN h2 */
    n = d->ncert;
    m[o++] = 11, m[o++] = 0, m[o++] = (uint8_t)((n + 9) >> 8), m[o++] = (uint8_t)(n + 9), m[o++] = 0;
    m[o++] = 0, m[o++] = (uint8_t)((n + 5) >> 8), m[o++] = (uint8_t)(n + 5);
    m[o++] = 0, m[o++] = (uint8_t)(n >> 8), m[o++] = (uint8_t)n;
    memcpy(m + o, d->cert, n), o += n, m[o++] = 0, m[o++] = 0;
    atls_sha256_update(&th, m, o);
    memset(cv, 32, 64), memcpy(cv + 64, "TLS 1.3, server CertificateVerify", 34);
    x = th, atls_sha256_final(&x, cv + 98);
    memcpy(m + o, "\x0f\x00\x00\x44\x08\x07\x00\x40", 8);
    atls_ed25519_public(k, d->seed), atls_ed25519_sign(m + o + 8, cv, 130, d->seed, k);
    atls_sha256_update(&th, m + o, 72), o += 72;
    x = th, atls_sha256_final(&x, h);
    atls_hkdf_expand_label(ATLS_SHA256, s_hs, "finished", 0, 0, k, 32);
    memcpy(m + o, "\x14\x00\x00\x20", 4), atls_hmac(ATLS_SHA256, k, 32, h, 32, m + o + 4);
    atls_sha256_update(&th, m + o, 36), o += 36;
    if (t13_send(t, 22, m, o)) return -1;
    x = th, atls_sha256_final(&x, h);
    atls_hkdf_expand_label(ATLS_SHA256, hs, "c ap traffic", h, 32, c_ap, 32);
    atls_hkdf_expand_label(ATLS_SHA256, hs, "s ap traffic", h, 32, s_ap, 32);
    atls_hkdf_expand_label(ATLS_SHA256, c_hs, "finished", 0, 0, k, 32);
    atls_hmac(ATLS_SHA256, k, 32, h, 32, h);
    if (t13_recv(t, &p, &n, 3000) != 22 || n != 36 || p[0] != 20 || memcmp(p + 4, h, 32)) return -1;
    t13_keys(&t->rd, t->riv, &t->rn, c_ap), t13_keys(&t->wr, t->wiv, &t->wn, s_ap);
    return 0;
}

static int t13_ticket(t13 *t) { /* NewSessionTicket: an hour, a nonce of 1, 16 bytes of ticket, no extension */
    uint8_t m[34] = {4, 0, 0, 30, 0, 0, 14, 16, 1, 2, 3, 4, 1, 7, 0, 16};
    anet_random(m + 16, 16);
    return t13_send(t, 22, m, sizeof m);
}
#endif

static int up_ev(void *ctx, const anet_h2_event *ev) {
    static const anet_header ok[1] = {{":status", "200"}}, late[1] = {{":status", "413"}};
    upsrv *d = (upsrv *)ctx;
    uint32_t id = ev->stream;
    char text[40];
    if (ev->type == ANET_H2_RESET) sadd(&d->resets, 1);
    if (ev->type != ANET_H2_DATA && ev->type != ANET_H2_HEADERS) return 0;
    if (ev->type == ANET_H2_HEADERS) d->got = 0, d->crc = 0;
    d->got += ev->len, d->crc = anet_crc32(d->crc, ev->data, ev->len);
    if (ev->end_stream) {
        snprintf(text, sizeof text, "%lu %08x", (unsigned long)d->got, (unsigned)d->crc);
        anet_h2_response(d->h, id, ok, 1, 0);
        anet_h2_data(d->h, id, text, strlen(text), 1);
    } else if (d->got >= (d->mode == UP_STALL ? 1 : 50000) && !sget(&d->answered)) {
        if (d->mode == UP_EARLY) anet_h2_response(d->h, id, late, 1, 1); /* and no RST_STREAM: the client's turn */
        else if (d->mode == UP_RESET) anet_h2_reset(d->h, id, 11);
        else if (d->mode == UP_STALL) { /* what would open the window again waits */
            anet_sleep_ms(300);
            sadd(&d->fed_then, sget(&d->fed));
        }
        sadd(&d->answered, 1);
    }
    return 0;
}

static void upsrv_main(void *arg) {
    static const uint8_t away[17] = {0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}; /* GOAWAY: no stream was looked at */
    static uint8_t b[1 << 16];
    upsrv *d = (upsrv *)arg;
    while (!sget(&d->stop)) {
        anet_h2_settings st;
        anet_sock *k = 0;
        int rc = ANET_OK;
#ifndef ANET_NO_TLS
        static t13 t;
#endif
        if (anet_tcp_accept(d->l, &k, 0, 20) != ANET_OK) continue;
        sadd(&d->conns, 1);
        memset(&st, 0, sizeof st);
        st.initial_window_size = d->window;
#ifndef ANET_NO_TLS
        memset(&t, 0, sizeof t), t.k = k;
        if (d->tls && t13_accept(&t, d)) rc = ANET_ERR_TLS, printf("FAIL the handshake by hand\n");
#endif
        if (anet_h2_new(&d->h, 1, &st, up_ev, d)) rc = ANET_ERR_NOMEM;
        while (!rc && !sget(&d->stop)) {
            const uint8_t *o;
            uint8_t *in = b;
            size_t n, w;
            if ((rc = anet_h2_out(d->h, &o, &n)) != 0) break;
#ifndef ANET_NO_TLS
            if (d->tls && sget(&d->push)) rc = t13_ticket(&t), sadd(&d->push, -1);
            if (rc) break;
            if (d->tls) rc = t13_send(&t, 23, o, n);
            else
#endif
                rc = anet_tcp_write(k, o, n, &w, 3000);
            anet_h2_out_commit(d->h, n);
            if (rc) break;
#ifndef ANET_NO_TLS
            if (d->tls) {
                int type = t13_recv(&t, &in, &n, 20);
                if (type != 23) {
                    rc = type ? ANET_ERR_TLS : ANET_OK; /* close_notify, or nothing yet */
                    continue;
                }
            } else
#endif
            {
                rc = anet_tcp_read(k, b, sizeof b, &n, 20);
                if (rc == ANET_ERR_TIMEOUT) {
                    rc = ANET_OK;
                    continue;
                }
            }
            if (!rc) rc = anet_h2_recv(d->h, in, n);
#ifndef ANET_NO_TLS
            if (!rc && d->tls) rc = t13_ticket(&t), sadd(&d->tickets, 1);
#endif
            if (!rc && d->mode == UP_AWAY && sget(&d->answered) == 1) {
                sadd(&d->answered, 1); /* once: the next connection is served */
                anet_h2_out(d->h, &o, &n), anet_h2_out_commit(d->h, n);
#ifndef ANET_NO_TLS
                if (d->tls) rc = t13_send(&t, 23, away, sizeof away);
                else
#endif
                    rc = anet_tcp_write(k, away, sizeof away, &w, 3000);
            }
        }
        anet_h2_free(d->h), d->h = 0;
        anet_tcp_close(k);
    }
}

/* the body: big over and over. Past every 64 KiB it waits until the server sent what the client is to come across */
typedef struct flow {
    upsrv *d;
    size_t left, sent;
    uint32_t crc;
    int seen;
} flow;

static int flow_read(void *ctx, void *buf, size_t cap, size_t *n) {
    flow *f = (flow *)ctx;
    upsrv *d = f->d;
    size_t at = f->sent % sizeof big;
    uint64_t dl = anet_deadline(2000);
    if (f->sent && f->sent % 65536 == 0) {
        while (d->tls && sget(&d->tickets) <= f->seen && anet_left(dl)) anet_sleep_ms(1);
        while (d->mode != UP_WHOLE && d->mode != UP_STALL && !sget(&d->answered) && anet_left(dl)) anet_sleep_ms(1);
        f->seen = sget(&d->tickets);
    }
    *n = ANET_MIN(ANET_MIN(cap, f->left), sizeof big - at);
    memcpy(buf, big + at, *n);
    f->crc = anet_crc32(f->crc, buf, *n);
    f->left -= *n, f->sent += *n;
    sadd(&d->fed, (int)*n);
    return 0;
}

static void upload_to(int tls, int mode, int streamed) {
    static const char *const names[] = {"whole", "answered early", "reset", "gone away", "a window shut for a while"};
    const size_t size = mode == UP_WHOLE || mode == UP_STALL ? 307200 + 11 : (size_t)1 << 30;
    upsrv d;
    anet_addr a;
    anet_client *c = 0;
    anet_client_opts co;
    anet_req q;
    anet_resp r;
    char url[80], want[40];
    char *cert = 0, *key = 0;
    int rc, v;
    memset(&d, 0, sizeof d), memset(&co, 0, sizeof co);
    d.tls = tls, d.mode = mode, d.window = mode == UP_STALL || !streamed ? 65535 : 1u << 20;
#ifndef ANET_NO_TLS
    if (tls) {
        uint8_t *der = 0;
        char label[40];
        size_t pos = 0, n = 0, cl = 0, kl = 0;
        rc = anet_tls_ephemeral(&cert, &cl, &key, &kl);
        if (!rc && !(rc = atls_pem_next(cert, cl, &pos, label, sizeof label, &der, &n)) && n <= sizeof d.cert) memcpy(d.cert, der, d.ncert = n);
        atls_free(der), der = 0, pos = 0;
        if (!rc && !(rc = atls_pem_next(key, kl, &pos, label, sizeof label, &der, &n)) && n == 48) memcpy(d.seed, der + 16, 32);
        atls_free(der);
        CHECK(!rc && d.ncert, "a certificate");
        co.tls.ca_pem = cert, co.tls.ca_len = cl, co.tls.no_system_roots = 1;
    }
#endif
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    if (anet_tcp_listen(&d.l, &a, 8) || anet_sock_local(d.l, &a) || anet_thread_start(&d.t, upsrv_main, &d) || anet_client_new(&c, &co)) {
        CHECK(0, "a server for uploads");
        return;
    }
    snprintf(url, sizeof url, "http%s://127.0.0.1:%u/up", tls ? "s" : "", (unsigned)a.port);
    for (v = 0; v < 2; v++) { /* on a new connection, then on the one in the pool */
        int conns = sget(&d.conns), resets;
        uint64_t t0 = anet_now_ms();
        flow f;
        memset(&f, 0, sizeof f), memset(&q, 0, sizeof q), memset(&r, 0, sizeof r);
        f.d = &d, f.left = size;
        anet_mutex_lock(mu);
        d.answered = d.fed = d.fed_then = d.resets = 0;
        f.seen = d.tickets;
        anet_mutex_unlock(mu);
        q.url = url, q.method = "POST", q.http_version = 2, q.timeout_ms = 5000;
        if (streamed) q.body_read = flow_read, q.ctx = &f, q.body_size = v ? (int64_t)size : -1;
        else q.body = big, q.body_len = sizeof big;
        rc = anet_client_do(c, &q, &r);
        if (mode == UP_WHOLE || mode == UP_STALL) {
            snprintf(want, sizeof want, "%lu %08x", (unsigned long)size, (unsigned)f.crc);
            CHECK(rc == ANET_OK && r.status == 200 && f.sent == size && r.body_len == strlen(want) && !memcmp(r.body, want, r.body_len),
                  "an upload over h2%s, %s (%d): %d (%s), %u of %u bytes read, %d tickets", tls ? "" : "c", names[mode], v, rc, anet_strerror(rc),
                  (unsigned)f.sent, (unsigned)size, sget(&d.tickets));
            if (mode == UP_STALL) CHECK(sget(&d.fed_then) >= 65535 && sget(&d.fed_then) <= 65535 + 65535 + 16384, "no more is read than the window and one piece hold: %d", sget(&d.fed_then));
        } else {
            CHECK(mode == UP_EARLY ? rc == ANET_OK && r.status == 413 : rc == ANET_ERR_H2, "an upload over h2%s, %s (%d, %d): %d, status %d", tls ? "" : "c", names[mode], v,
                  streamed, rc, r.status);
            CHECK(f.sent <= 4 * 65536, "seen at once: %u bytes read", (unsigned)f.sent);
        }
        CHECK(anet_now_ms() - t0 < 4000, "without waiting: %u ms", (unsigned)(anet_now_ms() - t0));
        CHECK(sget(&d.conns) == conns + (v == 0 || mode == UP_AWAY), "%s connection", v ? "the same" : "a new");
        anet_resp_free(&r);
        /* a request after it: on the same connection unless that went away, whatever ticket came meanwhile, and the
           upload is no longer open on it */
        if (tls && mode != UP_AWAY) {
            sadd(&d.push, 1);
            for (t0 = anet_deadline(2000); sget(&d.push) && anet_left(t0);) anet_sleep_ms(1);
            anet_sleep_ms(5);
        }
        q.method = "GET", q.body_read = 0, q.body = 0, q.body_len = 0;
        rc = anet_client_do(c, &q, &r), resets = sget(&d.resets);
        CHECK(rc == ANET_OK && r.status == 200 && r.reused == (mode != UP_AWAY) && r.body_len == 10, "and a GET: %d, reused %d", rc, r.reused);
        CHECK(resets == (mode == UP_EARLY || mode == UP_RESET), "%s: %d streams reset", names[mode], resets);
        anet_resp_free(&r);
        if (mode == UP_AWAY) break;
    }
    anet_client_free(c);
    sadd(&d.stop, 1);
    anet_thread_join(d.t);
    anet_tcp_close(d.l);
    if (tls) CHECK(sget(&d.tickets) > 4, "tickets were sent: %d", sget(&d.tickets));
    anet_free(cert), anet_free(key);
}

static void test_uploads(int tls) {
    static const size_t sizes[3] = {65536, 307200, 1000000};
    const char *cert = 0, *key = 0;
    anet_server *s;
    anet_client_opts co;
    int mode, v;
    memset(&co, 0, sizeof co);
#ifndef ANET_NO_TLS
    if (tls) cert = P.leaf, key = P.key, co.tls.ca_pem = P.root, co.tls.ca_len = strlen(P.root), co.tls.no_system_roots = 1;
#endif
    if ((s = start_server(1, cert, key, 0)) != 0) { /* anet_server answers when the body is whole */
        for (v = 0; v < 6; v++) { /* each size on a new connection and on the one in the pool */
            static anet_client *c;
            size_t size = sizes[v / 2];
            char url[80], want[40];
            anet_req q;
            anet_resp r;
            up_src u;
            int rc;
            if (v % 2 == 0) anet_client_free(c), c = 0, anet_client_new(&c, &co);
            memset(&q, 0, sizeof q), memset(&u, 0, sizeof u);
            u.left = size;
            snprintf(url, sizeof url, "http%s://localhost:%u/echo", tls ? "s" : "", port_of(s)), snprintf(want, sizeof want, "POST %lu", (unsigned long)size);
            q.url = url, q.body_read = up_read, q.ctx = &u, q.body_size = v % 2 ? -1 : (int64_t)size, q.http_version = tls ? 0 : 2, q.timeout_ms = 5000;
            rc = anet_client_do(c, &q, &r);
            CHECK(rc == ANET_OK && r.status == 200 && r.http_version == 20 && r.reused == v % 2 && r.body_len == strlen(want) && !memcmp(r.body, want, r.body_len) &&
                      HS.body_crc == anet_crc32(0, big, size),
                  "a body of %u bytes read as it goes up, h2%s, %s connection: %d (%s), %u read", (unsigned)size, tls ? "" : "c", v % 2 ? "a pooled" : "a new", rc,
                  anet_strerror(rc), (unsigned)u.sent);
            if (!rc) anet_resp_free(&r);
            if (v == 5) anet_client_free(c), c = 0;
        }
        anet_server_free(s);
    } else {
        CHECK(0, "a server for uploads");
    }
    for (mode = UP_WHOLE; mode <= UP_STALL; mode++) upload_to(tls, mode, 1);
    upload_to(tls, UP_EARLY, 0); /* a body in memory, too */
}

#ifndef ANET_NO_TLS
/* a TLS server of one connection that answers with a body to the close, with close_notify or without */
typedef struct tlsd {
    anet_sock *l;
    anet_tls_ctx *x;
    int notify;
    anet_thread *t;
} tlsd;

static const char tlsd_body[] = "the body runs to the close";

static int td_out(anet_sock *s, anet_tls *t) {
    const uint8_t *p;
    size_t n, w;
    while (anet_tls_out_buf(t, &p, &n) == ANET_OK && n) {
        if (anet_tcp_write(s, p, n, &w, 3000) != ANET_OK) return -1;
        anet_tls_out_commit(t, w);
    }
    return 0;
}

static int td_in(anet_sock *s, anet_tls *t) {
    uint8_t *p;
    size_t cap, n;
    if (anet_tls_in_buf(t, &p, &cap) != ANET_OK || !cap || anet_tcp_read(s, p, cap, &n, 3000) != ANET_OK) return -1;
    return anet_tls_in_commit(t, n) < 0 ? -1 : 0;
}

static void tlsd_main(void *arg) {
    tlsd *d = (tlsd *)arg;
    anet_sock *c = 0;
    anet_tls *t = 0;
    char buf[2048];
    size_t got = 0, n, taken;
    int st;
    if (anet_tcp_accept(d->l, &c, 0, 5000) != ANET_OK || anet_tls_new(&t, d->x, 0, 0) != ANET_OK) goto out;
    while ((st = anet_tls_step(t)) != ANET_OK)
        if (st < 0 || td_out(c, t) || (st == ANET_WANT_READ && td_in(c, t))) goto out;
    if (td_out(c, t)) goto out;
    for (buf[0] = 0; !strstr(buf, "\r\n\r\n");) { /* the request head */
        st = anet_tls_read(t, buf + got, sizeof buf - 1 - got, &n);
        if (st == ANET_OK) {
            got += n, buf[got] = 0;
            continue;
        }
        if (st != ANET_WANT_READ || got >= sizeof buf - 1 || td_out(c, t) || td_in(c, t)) goto out;
    }
    snprintf(buf, sizeof buf, "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n%s", tlsd_body);
    anet_tls_write(t, buf, strlen(buf), &taken);
    if (d->notify) anet_tls_close(t);
    td_out(c, t);
out:
    anet_tls_free(t);
    anet_tcp_close(c);
}

static void test_tls_net(void) {
    anet_server *s = start_server(1, P.leaf, P.key, 0), *ex = start_server(0, P.expired, P.key, 0);
    anet_client *c = 0;
    anet_client_opts co;
    anet_resp r;
    char url[200];
    int rc, v;
    if (!s || !ex) {
        CHECK(0, "the TLS servers");
        anet_server_free(s), anet_server_free(ex);
        return;
    }
    memset(&co, 0, sizeof co);
    co.tls.ca_pem = P.root, co.tls.ca_len = strlen(P.root), co.tls.no_system_roots = 1;
    anet_client_new(&c, &co);
    for (v = 0; v <= 2; v++) {
        snprintf(url, sizeof url, "https://localhost:%u/hello", port_of(s));
        rc = get(c, url, &r, v);
        CHECK(rc == ANET_OK && r.status == 200 && r.tls_group == 0x11EC && !strcmp(r.alpn, v == 1 ? "http/1.1" : "h2") && r.http_version == (v == 1 ? 11 : 20),
              "HTTPS version %d: %d, group %04x, ALPN %s", v, rc, r.tls_group, r.alpn);
        if (!rc) anet_resp_free(&r);
    }
    for (v = 1; v <= 2; v++) {
        snprintf(url, sizeof url, "https://localhost:%u/huge", port_of(s));
        rc = get(c, url, &r, v);
        CHECK(rc == ANET_OK && is_huge(&r), "3 MiB over TLS, HTTP/%d: %d", v, rc);
        if (!rc) anet_resp_free(&r);
    }
    snprintf(url, sizeof url, "https://127.0.0.1:%u/big", port_of(s));
    rc = get(c, url, &r, 2);
    CHECK(rc == ANET_OK && r.body_len == sizeof big && !memcmp(r.body, big, sizeof big), "1 MiB over h2 and TLS by IP address: %d", rc);
    if (!rc) anet_resp_free(&r);
    anet_client_free(c);
    /* refusals: another name, an expired leaf, an untrusted root */
    co.tls.server_name = "wrong.test";
    anet_client_new(&c, &co);
    snprintf(url, sizeof url, "https://localhost:%u/hello", port_of(s));
    CHECK(get(c, url, &r, 0) == ANET_ERR_TLS, "a name the certificate does not hold");
    anet_client_free(c);
    co.tls.server_name = 0;
    anet_client_new(&c, &co);
    snprintf(url, sizeof url, "https://localhost:%u/hello", port_of(ex));
    CHECK(get(c, url, &r, 0) == ANET_ERR_TLS, "an expired certificate");
    anet_client_free(c);
    co.tls.ca_pem = P.other, co.tls.ca_len = strlen(P.other);
    anet_client_new(&c, &co);
    snprintf(url, sizeof url, "https://localhost:%u/hello", port_of(s));
    CHECK(get(c, url, &r, 0) == ANET_ERR_TLS, "an untrusted root");
    anet_client_free(c);
    co.tls.insecure = 1;
    anet_client_new(&c, &co);
    rc = get(c, url, &r, 0);
    CHECK(rc == ANET_OK && r.status == 200, "insecure: no check at all");
    if (!rc) anet_resp_free(&r);
    anet_client_free(c);
    co.tls.insecure = 0, co.tls.ca_pem = P.root, co.tls.ca_len = strlen(P.root);
    anet_client_new(&c, &co);
    for (v = 0; v < 2; v++) { /* RFC 8446 6.1: a body to the close is whole only after close_notify; a bare TCP close truncates */
        tlsd d;
        anet_addr a;
        memset(&d, 0, sizeof d);
        d.notify = !v;
        anet_addr_parse(&a, "127.0.0.1:0", 0);
        if (anet_tls_ctx_server(&d.x, P.leaf, strlen(P.leaf), P.key, strlen(P.key), 0) || anet_tcp_listen(&d.l, &a, 4) || anet_sock_local(d.l, &a)) {
            CHECK(0, "a TLS server of our making");
        } else {
            anet_thread_start(&d.t, tlsd_main, &d);
            snprintf(url, sizeof url, "https://127.0.0.1:%u/", (unsigned)a.port);
            rc = get(c, url, &r, 1);
            if (v) CHECK(rc == ANET_ERR_TLS, "a body to the close cut by a bare TCP close: ANET_ERR_TLS, not ANET_OK: %d", rc);
            else CHECK(rc == ANET_OK && r.status == 200 && r.body_len == strlen(tlsd_body) && !memcmp(r.body, tlsd_body, r.body_len),
                       "a body to the close ended by close_notify: %d", rc);
            if (!rc) anet_resp_free(&r);
            anet_thread_join(d.t);
        }
        anet_tcp_close(d.l), anet_tls_ctx_free(d.x);
    }
    anet_client_free(c);
    { /* the server's graceful close: close_notify after "Connection: close", so reading on ends in ANET_CLOSED, not ANET_ERR_TLS */
        static const char rq[] = "GET /hello HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
        anet_tls_ctx *cx = 0;
        anet_conn cn;
        char why[200];
        uint64_t dl = anet_deadline(5000);
        memset(&cn, 0, sizeof cn);
        rc = anet_tls_ctx_client(&cx, &co.tls, ANET_ALPN_H1);
        if (!rc) rc = anet_conn_open(&cn, "127.0.0.1", port_of(s), 0, 0, 0, cx, "localhost", ANET_ALPN_H1, dl, why, sizeof why);
        if (!rc) rc = anet_conn_write(&cn, rq, sizeof rq - 1, dl);
        while (!rc) rc = anet_conn_fill(&cn, dl);
        CHECK(rc == ANET_CLOSED && cn.rlen >= 11 && !memcmp(cn.rb + cn.rlen - 11, "hello world", 11), "anet_server ends TLS with close_notify: %d", rc);
        anet_conn_close(&cn);
        anet_tls_ctx_free(cx);
    }
    { /* a client that is gone without close_notify leaves its place at once; one that says all it has to say and closes is answered */
        static const char rq[] = "GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n";
        anet_server_opts so;
        anet_server *one = 0;
        anet_tls_ctx *cx = 0;
        char why[200];
        memset(&so, 0, sizeof so);
        so.handler = handler, so.max_conns = 1, so.cert_pem = P.leaf, so.cert_len = strlen(P.leaf), so.key_pem = P.key, so.key_len = strlen(P.key);
        CHECK(anet_server_new(&one, &so) == ANET_OK && anet_server_spawn(one) == ANET_OK && anet_tls_ctx_client(&cx, &co.tls, ANET_ALPN_H1) == ANET_OK, "a TLS server for one");
        for (v = 0; v < 4 && one && cx; v++) {
            anet_conn cn;
            uint64_t dl = anet_deadline(5000);
            memset(&cn, 0, sizeof cn);
            rc = anet_conn_open(&cn, "127.0.0.1", port_of(one), 0, 0, 0, cx, "localhost", ANET_ALPN_H1, dl, why, sizeof why);
            if (!rc) rc = anet_conn_write(&cn, rq, sizeof rq - 1, dl);
            if (v == 3 && !rc && (anet_tls_close(cn.tls) || td_out(cn.s, cn.tls))) rc = ANET_ERR_TLS;
            if (!rc) rc = anet_conn_fill(&cn, dl);
            CHECK(rc == ANET_OK && cn.rlen >= 11 && !memcmp(cn.rb + cn.rlen - 11, "hello world", 11), "TLS client %d after the one before it was gone: %d", v, rc);
            if (cn.tls) anet_tls_free(cn.tls), cn.tls = 0; /* no close_notify */
            anet_conn_close(&cn);
        }
        anet_tls_ctx_free(cx);
        anet_server_free(one);
    }
    anet_server_free(s), anet_server_free(ex);
    test_uploads(1);
    test_ws_net(1);
}
#endif

static void test_ipc_http(void) {
    char name[200], url[64];
    anet_server *s;
    anet_client *c = 0;
    anet_client_opts co;
    anet_resp r;
    int rc;
    ipc_name(name, sizeof name, "http");
    if (!(s = start_server(0, 0, 0, name))) {
        CHECK(0, "an HTTP server on IPC");
        return;
    }
    memset(&co, 0, sizeof co);
    co.ipc_path = name;
    anet_client_new(&c, &co);
    snprintf(url, sizeof url, "http://localhost/hello");
    rc = get(c, url, &r, 1);
    CHECK(rc == ANET_OK && r.status == 200 && r.body_len == 11, "HTTP/1.1 over local IPC: %d", rc);
    if (!rc) anet_resp_free(&r);
    rc = get(c, url, &r, 1);
    CHECK(rc == ANET_OK && r.reused, "keep-alive over local IPC: %d", rc);
    if (!rc) anet_resp_free(&r);
    anet_client_free(c);
    anet_server_free(s);
}

/* ------------------------------------------------------------------ allocation failures */

typedef int (*scen_fn)(void);

static void settle(long base) {
    int i;
    for (i = 0; i < 100 && live() != base; i++) anet_sleep_ms(10);
}

static long run_oom(const char *what, scen_fn fn, long max) {
    long k, left, base = live();
    int rc = ANET_ERR_NOMEM;
    for (k = 0; k < max; k++) {
        long before, s0 = seq;
        inject(k);
        rc = fn();
        anet_mutex_lock(mu);
        before = calls;
        anet_mutex_unlock(mu);
        inject(-1);
        settle(base);
        left = live() - base;
        CHECK(!left, "%s: leaked %ld blocks at failure %ld (rc %d)", what, left, k, rc);
        if (left && getenv("LEAKDBG")) show_live(s0);
        if (rc == ANET_OK && before <= k) break; /* no allocation failed: done */
    }
    CHECK(rc == ANET_OK, "%s: never completed (%d)", what, rc);
    return k;
}

static int s_inflate(void) {
    static uint8_t in[2048];
    uint8_t *out;
    size_t len, n = unhex(GZ_DYN, in);
    int rc = anet_inflate_buf(ANET_INFLATE_GZIP, in, n, 1 << 20, &out, &len);
    if (!rc) anet_free(out);
    return rc;
}

static int s_hpack(void) {
    static const anet_header h[3] = {{":status", "200"}, {"x-a", "1"}, {"set-cookie", "abc"}};
    anet_hpack *e = 0, *d = 0;
    uint8_t b[256];
    char store[512];
    anet_header got[4];
    size_t len = 0, c;
    int rc = anet_hpack_new(&e, 256);
    if (!rc) rc = anet_hpack_new(&d, 256);
    if (!rc) rc = anet_hpack_encode(e, h, 3, 1, b, sizeof b, &len);
    if (!rc) rc = anet_hpack_decode(d, b, len, got, 4, &c, store, sizeof store);
    anet_hpack_free(e), anet_hpack_free(d);
    return rc;
}

static int s_h2(void) {
    hpeer c, s;
    anet_header h[4];
    uint32_t id;
    int rc;
    memset(&c, 0, sizeof c), memset(&s, 0, sizeof s);
    s.server = 1, s.body_len = 1000;
    if ((rc = anet_h2_new(&c.h, 0, 0, hp_cb, &c)) != 0) return rc;
    if ((rc = anet_h2_new(&s.h, 1, 0, hp_cb, &s)) != 0) {
        anet_h2_free(c.h);
        return rc;
    }
    req_headers(h, "/");
    rc = anet_h2_request(c.h, h, 4, 1, &id);
    if (!rc && hp_pump(&c, &s, 1 << 20) < 0) rc = ANET_ERR_H2;
    if (!rc && (c.got[id / 2] != 1000 || c.ends != 1)) rc = ANET_ERR_H2;
    hp_free(&c, &s);
    return rc;
}

static int s_sse(void) {
    sse_log l;
    return sse_run("data: a\ndata: b\nid: 1\n\nevent: x\ndata: c\n\n", 40, 3, &l, 0);
}

static int s_ws(void) {
    static uint8_t f[300];
    anet_ws_msg m;
    int count, code;
    size_t n = frame_of(f, 0, ANET_WS_TEXT, 1, "abc", 3);
    n += frame_of(f + n, 1, ANET_WS_CONT, 1, big, 200);
    return ws_run(1, f, n, 0, &m, &count, &code) == ANET_OK && count == 1 ? ANET_OK : ANET_ERR_NOMEM;
}

/* The network scenarios start their own servers and free them (joining their threads) before they
   return: a server thread that accepted a connection late could otherwise allocate after the count. */
static int s_client_at(int version, const char *path, size_t want) {
    anet_server *srv = start_server(1, 0, 0, 0);
    anet_client *c = 0;
    anet_client_opts co;
    anet_resp r;
    char url[80];
    int rc;
    if (!srv) return ANET_ERR_NOMEM;
    memset(&co, 0, sizeof co);
    snprintf(url, sizeof url, "http://127.0.0.1:%u%s", port_of(srv), path);
    if ((rc = anet_client_new(&c, &co)) == 0) {
        rc = get(c, url, &r, version);
        if (!rc && r.status == 200 && r.body_len != want) printf("FAIL a cut body taken as whole: %u bytes\n", (unsigned)r.body_len), fails++;
        if (rc == ANET_ERR_TIMEOUT) /* a head whose body never came, never reset, never closed */
            printf("FAIL the HTTP/%d client waited out its deadline: a response left open (allocation %ld failing)\n", version == 2 ? 2 : 1, fail_at), fails++;
        if (!rc) anet_resp_free(&r);
        anet_client_free(c);
    }
    anet_server_free(srv);
    return rc;
}

static int s_client_h1(void) { return s_client_at(1, "/chunked", 100012); }
static int s_client_h2(void) { return s_client_at(2, "/chunked", 100012); }
/* one anet_server_respond of 1 MiB: its body can fail after the head went out */
static int s_client_big_h1(void) { return s_client_at(1, "/big", sizeof big); }
static int s_client_big_h2(void) { return s_client_at(2, "/big", sizeof big); }

static int s_dns(void) {
    anet_dns_opts o;
    anet_addr out[8];
    size_t n;
    dnsd d;
    int rc;
    if (dnsd_start(&d)) return ANET_ERR_NOMEM;
    memset(&o, 0, sizeof o);
    o.servers = &d.addr, o.n_servers = 1, o.no_hosts = 1, o.timeout_ms = 2000;
    rc = anet_dns_resolve("big.test", ANET_AF_INET, out, 8, &n, &o);
    dnsd_stop(&d);
    return rc;
}

static int s_ws_net(void) {
    anet_server *srv = start_server(1, 0, 0, 0);
    anet_ws_opts o;
    anet_ws *w = 0;
    char url[80];
    const uint8_t *d;
    size_t n;
    int op, rc;
    if (!srv) return ANET_ERR_NOMEM;
    memset(&o, 0, sizeof o);
    snprintf(url, sizeof url, "ws://127.0.0.1:%u/ws", port_of(srv));
    if ((rc = anet_ws_connect(&w, url, &o)) == 0) {
        rc = anet_ws_send(w, ANET_WS_TEXT, "x", 1);
        if (!rc) rc = anet_ws_recv(w, &op, &d, &n, 2000);
        if (!rc) anet_ws_close(w, 1000, 0);
        anet_ws_free(w);
    }
    anet_server_free(srv);
    return rc;
}

/* HTTP/2 requests that fail while their header block (two frames) goes out: the stream is gone, and a
   session that still opens streams queued whole frames only, so the next request works */
static int s_h2_send(void) {
    static char v[20001];
    hpeer c, s;
    anet_header h[5];
    uint32_t id = 0;
    int rc, rc2;
    memset(v, 'v', 20000);
    memset(&c, 0, sizeof c), memset(&s, 0, sizeof s);
    s.server = 1;
    if ((rc = anet_h2_new(&c.h, 0, 0, hp_cb, &c)) != 0) return rc;
    if ((rc = anet_h2_new(&s.h, 1, 0, hp_cb, &s)) != 0) {
        anet_h2_free(c.h);
        return rc;
    }
    req_headers(h, "/");
    h[4].name = "x-big", h[4].value = v;
    rc = anet_h2_request(c.h, h, 5, 1, &id);
    if (rc && anet_h2_active(c.h)) printf("FAIL a request that failed (%d) left its stream open\n", rc), fails++;
    if (rc && anet_h2_can_open(c.h)) { /* the failure took nothing out of step: one more request */
        req_headers(h, "/");
        rc2 = anet_h2_request(c.h, h, 4, 1, &id);
        if (rc2 || hp_pump(&c, &s, 1 << 20) < 0 || c.ends != 1 || s.resets || anet_h2_goaway_code(s.h))
            printf("FAIL the request after a failed one (%d): %d, ends %d\n", rc, rc2, c.ends), fails++;
    } else if (!rc && (hp_pump(&c, &s, 1 << 20) < 0 || c.ends != 1)) {
        rc = ANET_ERR_H2;
    }
    hp_free(&c, &s);
    return rc;
}

/* a raw h2c server that allocates nothing but its sockets: it answers each stream that ends with a bare
   200, and counts the streams opened while an earlier one was still open on the connection (the requests
   come one after another, so that is a request left half sent on a connection that was used again) */
typedef struct h2raw {
    anet_sock *l;
    anet_thread *t;
    int stop, stale;
} h2raw;

static void h2raw_main(void *arg) {
    static const uint8_t settings[9] = {0, 0, 0, 4, 0, 0, 0, 0, 0}, ack[9] = {0, 0, 0, 4, 1, 0, 0, 0, 0};
    static uint8_t b[1 << 16];
    h2raw *d = (h2raw *)arg;
    while (!d->stop) {
        anet_sock *c = 0;
        uint32_t open[16];
        size_t n = 0, got, w;
        int nopen = 0, pre = 0;
        if (anet_tcp_accept(d->l, &c, 0, 20) != ANET_OK) continue;
        anet_tcp_write(c, settings, 9, &w, 1000);
        while (n < sizeof b && anet_tcp_read(c, b + n, sizeof b - n, &got, 3000) == ANET_OK) {
            size_t off = 0;
            n += got;
            if (!pre && n >= 24) off = 24, pre = 1; /* the client preface */
            while (pre && n - off >= 9) {
                size_t len = (size_t)b[off] << 16 | (size_t)b[off + 1] << 8 | b[off + 2];
                int type = b[off + 3], fl = b[off + 4], k;
                uint32_t id = (uint32_t)(b[off + 5] & 0x7f) << 24 | (uint32_t)b[off + 6] << 16 | (uint32_t)b[off + 7] << 8 | b[off + 8];
                if (n - off < 9 + len) break;
                off += 9 + len;
                if (type == 4 && !(fl & 1)) anet_tcp_write(c, ack, 9, &w, 1000);
                if (type == 1) { /* HEADERS: a new stream */
                    if (nopen) d->stale++;
                    if (nopen < 16) open[nopen++] = id;
                }
                if (((type == 0 || type == 1) && (fl & 1)) || type == 3) { /* END_STREAM (answered) or RST_STREAM: no longer open */
                    uint8_t r[10] = {0, 0, 1, 1, 5, 0, 0, 0, 0, 0x88};
                    r[5] = (uint8_t)(id >> 24), r[6] = (uint8_t)(id >> 16), r[7] = (uint8_t)(id >> 8), r[8] = (uint8_t)id;
                    if (type != 3) anet_tcp_write(c, r, 10, &w, 1000);
                    for (k = 0; k < nopen; k++)
                        if (open[k] == id) open[k--] = open[--nopen];
                }
            }
            memmove(b, b + off, n - off), n -= off;
        }
        anet_tcp_close(c);
    }
}

/* a POST over h2c (one at a time, as a batch of one, or a streamed body whose reading fails), then a GET
   on the same client */
static int s_client_h2_up(int many) {
    h2raw d;
    anet_addr a;
    anet_client *c = 0;
    anet_client_opts co;
    anet_req q;
    anet_resp r;
    char url[80];
    int rc, rc2 = ANET_ERR_NOMEM, e = 0;
    memset(&d, 0, sizeof d);
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    if (anet_tcp_listen(&d.l, &a, 8) != ANET_OK) return ANET_ERR_NOMEM;
    anet_sock_local(d.l, &a);
    if (anet_thread_start(&d.t, h2raw_main, &d) != ANET_OK) {
        anet_tcp_close(d.l);
        return ANET_ERR_NOMEM;
    }
    memset(&co, 0, sizeof co);
    snprintf(url, sizeof url, "http://127.0.0.1:%u/up", (unsigned)a.port);
    if ((rc = anet_client_new(&c, &co)) == 0) {
        up_src u;
        memset(&q, 0, sizeof q), memset(&u, 0, sizeof u);
        q.url = url, q.method = "POST", q.body = "abc", q.body_len = 3, q.http_version = 2, q.timeout_ms = 5000;
        if (many == 2) q.body = 0, q.body_len = 0, q.body_read = up_read, q.ctx = &u, q.body_size = -1, u.left = 50000, u.fail_on = 2;
        rc = many == 1 ? anet_client_do_many(c, &q, &r, 1, &e) : anet_client_do(c, &q, &r);
        if (!rc) anet_resp_free(&r);
        if (many == 2 && !rc) printf("FAIL a body whose reading failed was taken\n"), fails++;
        if (many == 2) rc = ANET_OK; /* it fails by design: what counts is the connection after it */
        q.body_read = 0;
        q.method = "GET", q.body = 0, q.body_len = 0;
        if ((rc2 = anet_client_do(c, &q, &r)) == 0) anet_resp_free(&r);
        anet_client_free(c);
    }
    d.stop = 1;
    anet_thread_join(d.t);
    anet_tcp_close(d.l);
    if (d.stale) printf("FAIL a request left half sent on a pooled HTTP/2 connection (%s, rc %d)\n", many == 2 ? "read failed" : many ? "batch" : "one", rc), fails++;
    return rc ? rc : rc2;
}

static int s_client_h2_one(void) { return s_client_h2_up(0); }
static int s_client_h2_readfail(void) { return s_client_h2_up(2); }
static int s_client_h2_many(void) { return s_client_h2_up(1); }

/* One round: a GET (the connection, pooled), a POST whose first body read fails, padded by pad bytes of
   head, with allocation fail_k after inject() failing (a huge one: count only), then a GET. The stale count
   of the raw server: a stream left open on a connection used again. */
static int h2_readfail_round(size_t pad, long fail_k, long *seen) {
    static char padv[400];
    h2raw d;
    anet_addr a;
    anet_client *c = 0;
    anet_client_opts co;
    anet_req q;
    anet_resp r;
    anet_header xh[1];
    up_src u;
    char url[80];
    memset(&d, 0, sizeof d);
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    if (anet_tcp_listen(&d.l, &a, 8) || anet_sock_local(d.l, &a) || anet_thread_start(&d.t, h2raw_main, &d)) {
        anet_tcp_close(d.l);
        return -1;
    }
    memset(&co, 0, sizeof co);
    snprintf(url, sizeof url, "http://127.0.0.1:%u/r", (unsigned)a.port);
    if (anet_client_new(&c, &co) == 0) {
        memset(&q, 0, sizeof q), memset(&u, 0, sizeof u);
        q.url = url, q.http_version = 2, q.timeout_ms = 5000;
        if (!anet_client_do(c, &q, &r)) anet_resp_free(&r);
        memset(padv, 'Z', pad), padv[pad] = 0;
        xh[0].name = "x-pad", xh[0].value = padv;
        u.left = 50000, u.fail_on = 1;
        q.method = "POST", q.headers = xh, q.n_headers = 1, q.body_read = up_read, q.ctx = &u, q.body_size = -1;
        inject(fail_k);
        if (!anet_client_do(c, &q, &r)) anet_resp_free(&r);
        inject(-1);
        *seen = up_fail_calls;
        q.method = "GET", q.headers = 0, q.n_headers = 0, q.body_read = 0;
        if (!anet_client_do(c, &q, &r)) anet_resp_free(&r);
        anet_client_free(c);
    }
    d.stop = 1;
    anet_thread_join(d.t);
    anet_tcp_close(d.l);
    return d.stale;
}

/* a body read that fails, and the RST_STREAM for it cannot be queued (its buffer's growth failing): the
   connection is not pooled. Pads of head move the output buffer to the edge where the RST needs room. */
static void test_reset_fail(void) {
    size_t pad;
    long seen = 0, base = live();
    int stale = 0, runs = 0;
    for (pad = 140; pad < 340; pad++) {
        if (h2_readfail_round(pad, 1L << 30, &seen) < 0) continue;
        stale += h2_readfail_round(pad, seen, &seen) > 0, runs++;
    }
    settle(base);
    CHECK(!stale && runs > 150 && live() == base, "a failed body read whose RST_STREAM cannot be queued: the connection never pooled (%d of %d pads)", stale,
          runs);
}

/* a streamed upload of 50000 bytes over h2c: never a 200 for fewer bytes than were read */
static int s_client_h2_stream(void) {
    anet_server *srv = start_server(1, 0, 0, 0);
    anet_client *c = 0;
    anet_client_opts co;
    anet_req q;
    anet_resp r;
    up_src u;
    char url[80];
    int rc;
    if (!srv) return ANET_ERR_NOMEM;
    memset(&co, 0, sizeof co);
    snprintf(url, sizeof url, "http://127.0.0.1:%u/echo", port_of(srv));
    if ((rc = anet_client_new(&c, &co)) == 0) {
        memset(&q, 0, sizeof q), memset(&u, 0, sizeof u);
        u.left = 50000;
        q.url = url, q.method = "POST", q.body_read = up_read, q.ctx = &u, q.body_size = -1, q.http_version = 2, q.timeout_ms = 5000;
        if ((rc = anet_client_do(c, &q, &r)) == 0) {
            if (r.status == 200 && (r.body_len != 10 || memcmp(r.body, "POST 50000", 10)))
                printf("FAIL a streamed upload cut short, answered as whole: %.*s\n", (int)r.body_len, (const char *)r.body), fails++;
            if (r.status != 200) rc = ANET_ERR_HTTP;
            anet_resp_free(&r);
        }
        anet_client_free(c);
    }
    anet_server_free(srv);
    return rc;
}

/* trailers that fail half added, then tried again: the peer gets exactly the three fields */
static int s_h2_trailers(void) {
    static char longv[3001];
    anet_header tr[3];
    hpeer c, s;
    anet_header h[4];
    uint32_t id = 0;
    int rc;
    memset(longv, 'v', 3000); /* the buffer grows for the second field: a failure there leaves the first behind */
    tr[0].name = "x-a", tr[0].value = "1", tr[1].name = "x-b", tr[1].value = longv, tr[2].name = "x-c", tr[2].value = "3";
    memset(&c, 0, sizeof c), memset(&s, 0, sizeof s);
    s.server = 1;
    if ((rc = anet_h2_new(&c.h, 0, 0, hp_cb, &c)) != 0) return rc;
    if ((rc = anet_h2_new(&s.h, 1, 0, hp_cb, &s)) != 0) {
        anet_h2_free(c.h);
        return rc;
    }
    req_headers(h, "/t");
    h[0].value = "POST";
    if ((rc = anet_h2_request(c.h, h, 4, 0, &id)) == 0) {
        rc = anet_h2_trailers(c.h, id, tr, 3);
        if (rc && anet_h2_trailers(c.h, id, tr, 3) != ANET_OK) printf("FAIL trailers tried again after a failure (%d)\n", rc), fails++;
        if (hp_pump(&c, &s, 1 << 20) < 0) {
            if (!rc) rc = ANET_ERR_H2;
        } else if (s.heads == 2 && (s.hn_count != 3 || strcmp(s.hn[0], "x-a") || strcmp(s.hn[1], "x-b") || strcmp(s.hn[2], "x-c"))) {
            printf("FAIL trailers after a failed try: %u fields, %s %s %s\n", (unsigned)s.hn_count, s.hn[0], s.hn[1], s.hn[2]), fails++;
        }
    }
    hp_free(&c, &s);
    return rc;
}

/* the pipelined pair to the server while its allocations fail: whole responses in order, or an early end */
/* a loop with some of everything: whatever fails, each operation started is called back once and all memory comes back */
static int s_loop(void) {
    anet_loop *l = 0;
    anet_loop_handle h[2] = {0, 0}, uh = 0;
    anet_sock *u = 0;
    anet_addr a;
    static lrec r[8], tm[40];
    uint8_t in[200];
    int rc, i, started = 0, called = 0;
    memset(r, 0, sizeof r), memset(tm, 0, sizeof tm);
    if ((rc = anet_loop_new(&l, 0)) != 0) return rc;
    for (i = 0; !rc && i < 40; i++) rc = anet_timer_add(l, 0, (uint64_t)(i % 7), 0, on_tick, &tm[i]);
    if (!rc) rc = loop_pair(l, "127.0.0.1:0", h);
    if (!rc) rc = anet_loop_read(l, h[1], in, 100, 0, on_io, &r[0]), started += !rc;
    if (!rc) rc = anet_loop_write(l, h[0], big, 100, 0, on_io, &r[1]), started += !rc;
    if (!rc) rc = spin(l, &r[0].calls, 1, 3000) ? r[0].status : ANET_ERR_TIMEOUT;
    if (!rc && memcmp(in, big, r[0].n)) rc = ANET_ERR_PROTOCOL;
    anet_addr_parse(&a, "127.0.0.1:0", 0);
    if (!rc && !(rc = anet_udp_open(&u, ANET_AF_INET))) {
        anet_udp_bind(u, &a), anet_sock_local(u, &a);
        if ((rc = anet_loop_attach(l, u, &uh)) != 0) anet_udp_close(u);
    }
    if (!rc) rc = anet_loop_recvfrom(l, uh, in, 100, 0, on_dgram, &r[2]), started += !rc;
    if (!rc) rc = anet_loop_sendto(l, uh, big, 100, &a, 0, on_io, &r[3]), started += !rc;
    if (!rc) rc = spin(l, &r[2].calls, 1, 3000) ? r[2].status : ANET_ERR_TIMEOUT;
    for (i = 4; !rc && i < 7; i++) rc = anet_loop_read(l, h[i & 1], in, 100, 0, on_io, &r[i]), started += !rc; /* in flight at the end */
    anet_loop_free(l);
    for (i = 0; i < 8; i++) called += r[i].calls;
    return called == started ? rc : ANET_ERR_STATE + 1000;
}

static int s_server_pipe(void) {
    anet_server *srv = start_server(0, 0, 0, 0);
    int r;
    if (!srv) return ANET_ERR_NOMEM;
    r = pipe_check(port_of(srv), "/files/pipe-a.txt", pipe_a, sizeof pipe_a, "/hello", "hello world", 11);
    anet_server_free(srv);
    if (!r) printf("FAIL pipelined responses behind a file, allocation %ld failing: %s\n", fail_at, pipe_why), fails++;
    return r == 3 ? ANET_OK : ANET_ERR_NOMEM;
}

/* answers that wait for a window and a request that waits for them: each whole, reset, or the connection ends at once */
static int s_h2_wait(void) {
    static const uint8_t none[15] = {0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0}, wide[15] = {0, 0, 6, 4, 0, 0, 0, 0, 0, 0, 4, 0, 64, 0, 0};
    h2peer p;
    uint32_t ids[3];
    uint64_t dl = anet_deadline(5000);
    size_t n;
    long was = injected;
    int i, ok = !h2_open(&p, 1000, 4u << 20);
    if (ok) h2_say(&p), anet_tcp_write(p.k, none, sizeof none, &n, 1000);
    for (i = 0; ok && i < 3; i++) ok = (ids[i] = h2_ask(&p, i < 2 ? "/400000" : "/300000")) != 0, h2_turns(&p, 2);
    if (ok) {
        CHECK(p.hits <= 2 || injected != was, "the third request waits: %d answers made", p.hits);
        anet_tcp_write(p.k, wide, sizeof wide, &n, 1000);
        while (p.c.ends + p.c.resets < 3 && !p.gone && !p.c.goaways && anet_left(dl)) {
            anet_server_run(p.s, 1);
            while (h2_hear(&p, 65536)) {}
            h2_say(&p);
        }
        CHECK(anet_left(dl), "allocation %ld failing: %d answers, %d resets and the connection still open", fail_at, p.c.ends, p.c.resets);
        for (i = 0; i < 3; i++) ok &= p.c.got[ids[i] / 2] == (i < 2 ? 400000 : 300000) && p.c.sum[ids[i] / 2] == p.c.got[ids[i] / 2];
    }
    h2_shut(&p);
    return ok ? ANET_OK : ANET_ERR_NOMEM;
}

static void test_oom(void) {
    long total = 0;
    total += run_oom("inflate", s_inflate, 100);
    total += run_oom("HPACK", s_hpack, 100);
    total += run_oom("HTTP/2 sessions", s_h2, 400);
    total += run_oom("HTTP/2 requests going out", s_h2_send, 400);
    total += run_oom("HTTP/2 trailers tried again", s_h2_trailers, 200);
    total += run_oom("SSE", s_sse, 100);
    total += run_oom("the event loop", s_loop, 200);
    total += run_oom("WebSocket frames", s_ws, 100);
    total += run_oom("HTTP/1.1 client and server", s_client_h1, 900);
    total += run_oom("HTTP/2 client and server", s_client_h2, 900);
    total += run_oom("HTTP/1.1 client and server, a 1 MiB answer", s_client_big_h1, 900);
    total += run_oom("HTTP/2 client and server, a 1 MiB answer", s_client_big_h2, 900);
    total += run_oom("an HTTP/2 upload, then a GET", s_client_h2_one, 600);
    total += run_oom("an HTTP/2 upload in a batch, then a GET", s_client_h2_many, 600);
    total += run_oom("an HTTP/2 upload whose body fails to read, then a GET", s_client_h2_readfail, 600);
    total += run_oom("a streamed HTTP/2 upload of 50000 bytes", s_client_h2_stream, 900);
    test_reset_fail();
    pipe_files();
    total += run_oom("two pipelined requests behind a file (HTTP/1.1 server)", s_server_pipe, 900);
    total += run_oom("HTTP/2 requests that wait for the answers before them", s_h2_wait, 400);
    total += run_oom("WebSocket client and server", s_ws_net, 900);
    total += run_oom("DNS resolver (UDP, then TCP)", s_dns, 400);
    printf("allocation failures: %ld injected over %ld runs (inflate, HPACK, HTTP/2, HTTP/2 requests and trailers going out, SSE, WebSocket, client "
           "and server over HTTP/1.1, HTTP/2 and WebSocket, HTTP/2 uploads then a GET, streamed uploads, pipelined requests behind a file, HTTP/2 "
           "requests behind a backlog, the DNS resolver); 0 crashes, 0 leaks, no half-sent request pooled, no response out of place\n",
           injected, total);
}

/* ------------------------------------------------------------------ mutation fuzzing */

static size_t mutate(const uint8_t *in, size_t n, uint8_t *out, size_t cap) {
    size_t m = n < cap ? n : cap, k, ops = 1 + rnd() % 4;
    memcpy(out, in, m);
    for (k = 0; k < ops; k++) {
        size_t at = m ? rnd() % m : 0;
        switch (rnd() % 6) {
        case 0:
            if (m) out[at] ^= (uint8_t)(1u << (rnd() % 8));
            break;
        case 1:
            if (m) out[at] = (uint8_t)rnd();
            break;
        case 2:
            if (m < cap) memmove(out + at + 1, out + at, m - at), out[at] = (uint8_t)rnd(), m++;
            break;
        case 3:
            if (m) memmove(out + at, out + at + 1, m - at - 1), m--;
            break;
        case 4: m = at; break;
        default:
            if (m && m + 16 < cap) {
                size_t from = rnd() % m, len = 1 + rnd() % 16;
                if (from + len > m) len = m - from;
                uint8_t tmp[16]; /* the slice as it was before the shift: source and target may overlap */
                memcpy(tmp, out + from, len);
                memmove(out + at + len, out + at, m - at);
                memcpy(out + at, tmp, len);
                m += len;
            }
            break;
        }
    }
    return m;
}

static int fz_h2_cb(void *ctx, const anet_h2_event *ev) {
    (void)ctx;
    (void)ev;
    return 0;
}

static void test_fuzz(long iters) {
    static uint8_t base[16384], m[20000];
    static char text[20000];
    static anet_dns_rr rr[8];
    long i, okn[8] = {0, 0, 0, 0, 0, 0, 0, 0}, a0 = live();
    size_t bn;
    /* URLs */
    for (i = 0; i < iters; i++) {
        static const char *const seeds[] = {"https://user:pw@[2001:db8::1]:8443/a/b/../c?x=%41#f", "http://example.com:80/p;q?r", "ws://h/../..//x", "../g?y#s"};
        anet_url u;
        const char *s = seeds[i % 4];
        size_t n = mutate((const uint8_t *)s, strlen(s), (uint8_t *)text, 400);
        text[n] = 0;
        okn[0] += anet_url_parse(&u, text) == ANET_OK;
        anet_url_resolve((char *)m, 600, "http://a/b/c/d;p?q", text);
    }
    /* DNS replies */
    {
        anet_dns_rr in[4];
        in[0] = mk_rr("svc.test", ANET_DNS_CNAME, "a.test"), in[1] = mk_rr("a.test", ANET_DNS_A, "192.0.2.7"), in[2] = mk_rr("svc.test", ANET_DNS_TXT, "hello");
        in[3] = mk_rr("svc.test", ANET_DNS_SRV, "a.test");
        anet_dns_encode_reply(base, sizeof base, &bn, 7, "svc.test", ANET_DNS_CNAME, 0, 0, in, 4);
    }
    for (i = 0; i < iters; i++) {
        anet_dns_msg dm;
        size_t k, n = mutate(base, bn, m, 600);
        okn[1] += anet_dns_decode(m, n, &dm, rr, 8, &k) == ANET_OK;
    }
    /* inflate */
    for (i = 0; i < iters; i++) {
        const char *src = i % 3 == 0 ? GZ_DYN : i % 3 == 1 ? ZL_TEXT : GZ_FLAGS;
        uint8_t *out;
        size_t len, n = unhex(src, base);
        n = mutate(base, n, m, sizeof m);
        if (anet_inflate_buf(ANET_INFLATE_AUTO, m, n, 1 << 20, &out, &len) == ANET_OK) okn[2]++, anet_free(out);
    }
    /* HTTP/1.1 heads and chunked bodies */
    {
        static const char seed[] = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nX-A: 1\r\n\r\n4;e=1\r\nabcd\r\n0\r\nT: 1\r\n\r\n";
        for (i = 0; i < iters; i++) {
            anet_header hs[16];
            anet_h1_head hd;
            size_t n = mutate((const uint8_t *)seed, sizeof seed - 1, (uint8_t *)text, 1000), len;
            text[n] = 0;
            if (anet_h1_head_end((uint8_t *)text, n, &len) > 0) {
                int kind;
                uint64_t cl;
                memcpy(m, text, n);
                if (anet_h1_parse(&hd, (char *)m, len, i & 1, hs, 16) == ANET_OK && anet_h1_framing(&hd, "GET", &kind, &cl) == ANET_OK) {
                    anet_chunked c;
                    size_t off = len;
                    const uint8_t *d;
                    size_t used, dl;
                    int r;
                    okn[3]++;
                    memset(&c, 0, sizeof c);
                    do r = anet_chunked_step(&c, (const uint8_t *)text + off, n - off, &used, &d, &dl), off += used;
                    while (r == ANET_OK && used && off < n);
                }
            }
        }
    }
    /* HPACK blocks */
    for (i = 0; i < iters; i++) {
        static const char *const seeds[] = {"828684418cf1e3c2e5f23a6ba0ab90f4ff", "488264025885aec3771a4b6196d07abe941054d444a8200595040b8166e082a62d1bff6e919d29ad171863c78f0b97c8e9ae82ae43d3",
                                            "3fe11f82", "400a637573746f6d2d6b65790d637573746f6d2d686561646572"};
        anet_hpack *d = 0;
        anet_header hs[16];
        size_t c, n = unhex(seeds[i % 4], base);
        n = mutate(base, n, m, 300);
        anet_hpack_new(&d, 256);
        okn[4] += anet_hpack_decode(d, m, n, hs, 16, &c, text, 4096) == ANET_OK;
        anet_hpack_free(d);
    }
    /* HTTP/2: a client's bytes into a server session */
    {
        anet_header h[5];
        raw_start();
        req_headers(h, "/fuzz");
        h[4].name = "content-length", h[4].value = "3";
        raw_headers(1, 4, h, 5);
        raw_frame(0, 1, 1, "abc", 3);
        raw_frame(8, 0, 0, "\x00\x00\x10\x00", 4);
        raw_frame(6, 0, 0, "12345678", 8);
        raw_frame(2, 0, 3, "\x00\x00\x00\x01\x10", 5);
        raw_headers(3, 5, h, 4);
        raw_frame(3, 0, 3, "\x00\x00\x00\x08", 4);
        raw_frame(7, 0, 0, "\x00\x00\x00\x03\x00\x00\x00\x00", 8);
        memcpy(base, raw.p, raw.n), bn = raw.n;
        anet_buf_free(&raw), anet_hpack_free(renc), renc = 0;
    }
    for (i = 0; i < iters; i++) {
        anet_h2 *h = 0;
        size_t n = mutate(base, bn, m, sizeof m), off = 0;
        int rc = ANET_OK;
        anet_h2_new(&h, 1, 0, fz_h2_cb, 0);
        while (rc == ANET_OK && off < n) { /* in random pieces */
            size_t k = 1 + rnd() % 64;
            if (k > n - off) k = n - off;
            rc = anet_h2_recv(h, m + off, k);
            off += k;
        }
        okn[5] += rc == ANET_OK;
        anet_h2_free(h);
    }
    /* SSE */
    for (i = 0; i < iters; i++) {
        static const char seed[] = "\xEF\xBB\xBF" "event: a\r\ndata: x\r\ndata\r\nid: 3\r\nretry: 10\r\n\r\n: c\ndata: y\n\n";
        sse_log l;
        size_t n = mutate((const uint8_t *)seed, sizeof seed - 1, (uint8_t *)text, 400);
        okn[6] += sse_run(text, n, 1 + rnd() % 8, &l, 64) == ANET_OK;
    }
    /* WebSocket frames */
    bn = frame_of(base, 0, ANET_WS_TEXT, 1, "Hel", 3);
    bn += frame_of(base + bn, 1, ANET_WS_PING, 1, "p", 1);
    bn += frame_of(base + bn, 1, ANET_WS_CONT, 1, "lo \xe4\xb8\xad", 6);
    bn += frame_of(base + bn, 1, ANET_WS_CLOSE, 1, "\x03\xe8" "bye", 5);
    for (i = 0; i < iters; i++) {
        anet_ws_msg wm;
        int count, code;
        size_t n = mutate(base, bn, m, 400);
        okn[7] += ws_run(1, m, n, 1000, &wm, &count, &code) >= 0;
    }
    CHECK(live() == a0, "fuzz leaked %ld blocks", live() - a0);
    printf("fuzz: %ld mutations each: URL %ld parsed, DNS %ld decoded, inflate %ld whole, HTTP/1.1 %ld heads, HPACK %ld blocks, HTTP/2 %ld sessions, SSE %ld "
           "streams, WebSocket %ld frame runs accepted; 0 crashes, 0 leaks\n",
           iters, okn[0], okn[1], okn[2], okn[3], okn[4], okn[5], okn[6], okn[7]);
}

/* ------------------------------------------------------------------ main */

static void test_server(void) {
    test_server_guards();
    test_server_loop();
    if (getenv("LEAKDBG")) printf("after test_server_loop: %ld live\n", live());
    test_server_h2();
    if (getenv("LEAKDBG")) printf("after test_server_h2: %ld live\n", live());
    test_ws_nomem();
    test_server_edges();
    test_uploads(0);
    test_pipeline();
    if (getenv("LEAKDBG")) printf("after test_pipeline: %ld live\n", live());
}

int main(int argc, char **argv) {
    long fuzz = 5000;
    int i, quick = 0, loop_only = 0, server_only = 0, probe = 0;
    setvbuf(stdout, NULL, _IONBF, 0);
    snprintf(work, sizeof work, "build/test-work");
    for (i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--fuzz") && i + 1 < argc) fuzz = atol(argv[++i]);
        else if (!strcmp(argv[i], "--work") && i + 1 < argc) snprintf(work, sizeof work, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--quick")) quick = 1;
        else if (!strcmp(argv[i], "--loop")) loop_only = 1;
        else if (!strcmp(argv[i], "--server")) server_only = 1;
        else if (!strcmp(argv[i], "--backend") && i + 1 < argc) loop_name = argv[++i];
        else if (!strcmp(argv[i], "--probe") && i + 1 < argc) loop_name = argv[++i], probe = 1;
#ifndef ANET_NO_TLS
        else if (!strcmp(argv[i], "--write-pki") && i + 1 < argc) return write_pki(argv[++i]);
#endif
    }
    if (loop_name) {
        static const char *const names[] = {"", "epoll", "io_uring", "iocp", "kqueue"};
        for (i = 1; i < 5 && strcmp(loop_name, names[i]); i++) {}
        anet_loop_prefer = i; /* 5: refused */
    }
    if (probe) {
        anet_loop *l = 0;
        int rc = anet_loop_new(&l, 0);
        anet_loop_free(l);
        return rc != ANET_OK;
    }
    anet_os_fd_room(2048);
    MKDIR(work);
    if (anet_mutex_new(&mu) != ANET_OK || anet_init() != ANET_OK) return 2;
    anet_set_allocator(t_alloc, t_free, 0);
    for (i = 0; i < (int)sizeof big; i++) big[i] = (uint8_t)(i * 2654435761u >> 13);
    for (i = 0; i < 4000; i++) big2[i] = (uint8_t)i;
    gzlen = unhex(GZ_DYN, gzbody);
    {
        /* /bomb: a small gzip stream (fixed Huffman, one literal then matches) that inflates far past max_body */
        static const uint8_t head[10] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff};
        uint32_t bb = 0;
        int bc = 0;
        size_t o = 10, k;
        memcpy(big2, head, 10);
        bb |= 3u << bc, bc += 3;
        bb |= 0x0cu << bc, bc += 8;
        for (k = 0; k < 2400; k++) {
            while (bc >= 8) big2[o++] = (uint8_t)bb, bb >>= 8, bc -= 8;
            bb |= 0xa3u << bc, bc += 8;
            while (bc >= 8) big2[o++] = (uint8_t)bb, bb >>= 8, bc -= 8;
            bc += 5;
        }
        while (bc > 0) big2[o++] = (uint8_t)bb, bb >>= 8, bc -= 8;
        memset(big2 + o, 0, 8);
    }
    if (loop_only || server_only) {
        if (loop_only) test_loop(quick ? 10 : 100);
        else test_server();
#ifndef ANET_NO_TLS
        if (server_only) pki_make(), test_uploads(1);
#endif
        anet_set_allocator(0, 0, 0);
        CHECK(n_alloc == n_free, "leaked %ld blocks", n_alloc - n_free);
        printf("the %s (%s): %d checks, %d failures\n", loop_only ? "event loop" : "server", loop_name ? loop_name : "its own choice", checks, fails);
        return fails ? 1 : 0;
    }
    test_addr();
    test_url();
    test_dns_codec();
    if (getenv("LEAKDBG")) printf("after test_dns_codec: %ld live\n", live());
    test_inflate();
    if (getenv("LEAKDBG")) printf("after test_inflate: %ld live\n", live());
    test_hpack();
    if (getenv("LEAKDBG")) printf("after test_hpack: %ld live\n", live());
    test_h2();
    if (getenv("LEAKDBG")) printf("after test_h2: %ld live\n", live());
    test_http1();
    test_sse();
    test_ws();
    printf("vectors and negative cases: %d checks, %d failures\n", checks, fails);
#ifndef ANET_NO_TLS
    pki_make();
#endif
    test_transport();
    if (getenv("LEAKDBG")) printf("after test_transport: %ld live\n", live());
    test_ipc();
    test_loop(quick ? 3 : 20);
    if (getenv("LEAKDBG")) printf("after test_ipc: %ld live\n", live());
    test_dns_net();
    if (getenv("LEAKDBG")) printf("after test_dns_net: %ld live\n", live());
    test_http_net();
    if (getenv("LEAKDBG")) printf("after test_http_net: %ld live\n", live());
    test_http_script();
    test_client_keep_alive();
    if (getenv("LEAKDBG")) printf("after test_http_script: %ld live\n", live());
    test_server();
    test_ws_net(0);
    if (getenv("LEAKDBG")) printf("after test_ws_net: %ld live\n", live());
    test_proxy_net();
    if (getenv("LEAKDBG")) printf("after test_proxy_net: %ld live\n", live());
    test_ipc_http();
    if (getenv("LEAKDBG")) printf("after test_ipc_http: %ld live\n", live());
#ifndef ANET_NO_TLS
    test_tls_net();
    if (getenv("LEAKDBG")) printf("after test_tls_net: %ld live\n", live());
#endif
    printf("network on 127.0.0.1 (TCP, Happy Eyeballs, UDP, IPC, DNS, HTTP/1.1, HTTP/2, SSE, WebSocket, proxies%s): %d checks, %d failures\n",
           anet_has_tls() ? ", TLS 1.3" : "", checks, fails);
    if (!quick) test_oom();
    test_fuzz(quick ? fuzz / 10 : fuzz);
    anet_set_allocator(0, 0, 0);
    CHECK(n_alloc == n_free, "leaked %ld blocks over the run", n_alloc - n_free);
    anet_cleanup();
    anet_mutex_free(mu);
    printf("test_net (%s): %d checks, %d failures; %ld allocations, all freed\n", anet_has_tls() ? "with TLS" : "-DANET_NO_TLS", checks, fails, n_alloc);
    return fails ? 1 : 0;
}
