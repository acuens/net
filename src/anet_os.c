/*
 * anet_os.c - every system call of acuens/net but the event loop's (anet_loop.c): sockets
 * (non-blocking, deadlines, no SIGPIPE), Happy Eyeballs, UDP, one poller for sockets and IPC
 * handles, local IPC, clocks, entropy, threads, files under a root, the hosts file and the
 * system's DNS servers.
 *
 *   Windows   Winsock 2 (WS2_32.dll), named pipes with overlapped I/O; iphlpapi.dll and
 *             advapi32.dll are loaded from System32 only when asked for DNS servers or entropy
 *   POSIX     BSD sockets, poll, AF_UNIX, pthreads; MSG_NOSIGNAL (Linux) or SO_NOSIGPIPE (macOS)
 */
#include "anet_os.h"

#include <stdlib.h>

#if defined(_WIN32)
#include <iphlpapi.h>
#define E_WOULD WSAEWOULDBLOCK
#define E_PROGRESS WSAEWOULDBLOCK
#define E_INTR WSAEINTR
typedef WSAPOLLFD pfd;
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET 0x9800000Cu
#endif
#else
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#if defined(__APPLE__) || defined(__linux__)
#include <sys/random.h>
#endif
#define E_WOULD EWOULDBLOCK
#define E_PROGRESS EINPROGRESS
#define E_INTR EINTR
typedef struct pollfd pfd;
#endif

void *anet_os_malloc(size_t n) { return malloc(n); }
void anet_os_free(void *p) { free(p); }
const char *anet_os_getenv(const char *name) { return getenv(name); }

/* ------------------------------------------------------------------ clocks, entropy, threads */

#if defined(_WIN32)

static HMODULE sys_dll(const char *name) {
    /* System32 only (LOAD_LIBRARY_SEARCH_SYSTEM32): never a DLL planted next to the program */
    return LoadLibraryExA(name, NULL, 0x00000800);
}

uint64_t anet_os_now_ns(void) {
    LARGE_INTEGER c, f;
    uint64_t q, r;
    if (!QueryPerformanceCounter(&c) || !QueryPerformanceFrequency(&f) || f.QuadPart <= 0) return (uint64_t)GetTickCount64() * 1000000u;
    q = (uint64_t)c.QuadPart / (uint64_t)f.QuadPart;
    r = (uint64_t)c.QuadPart % (uint64_t)f.QuadPart;
    return q * 1000000000u + r * 1000000000u / (uint64_t)f.QuadPart;
}

void anet_sleep_ms(int ms) { Sleep((DWORD)(ms > 0 ? ms : 0)); }

typedef BOOLEAN(WINAPI *rtl_gen_random_fn)(PVOID, ULONG);

int anet_os_random(void *dst, size_t n) {
    static rtl_gen_random_fn fn;
    uint8_t *p = (uint8_t *)dst;
    if (!fn) {
        HMODULE m = sys_dll("advapi32.dll");
        if (m) fn = (rtl_gen_random_fn)(void (*)(void))GetProcAddress(m, "SystemFunction036");
        if (!fn) return ANET_ERR_IO;
    }
    while (n) {
        ULONG k = n > 0x10000u ? 0x10000u : (ULONG)n;
        if (!fn(p, k)) return ANET_ERR_IO;
        p += k, n -= k;
    }
    return ANET_OK;
}

struct anet_thread {
    HANDLE h;
    void (*fn)(void *);
    void *arg;
};

static DWORD WINAPI thread_main(LPVOID p) {
    anet_thread *t = (anet_thread *)p;
    t->fn(t->arg);
    return 0;
}

int anet_thread_start(anet_thread **out, void (*fn)(void *), void *arg) {
    anet_thread *t = (anet_thread *)anet_zalloc(sizeof *t);
    if (!t) return ANET_ERR_NOMEM;
    t->fn = fn, t->arg = arg;
    if (!(t->h = CreateThread(NULL, 0, thread_main, t, 0, NULL))) {
        anet_free(t);
        return ANET_ERR_IO;
    }
    *out = t;
    return ANET_OK;
}

void anet_thread_join(anet_thread *t) {
    if (!t) return;
    WaitForSingleObject(t->h, INFINITE);
    CloseHandle(t->h);
    anet_free(t);
}

struct anet_mutex {
    SRWLOCK l;
};

int anet_mutex_new(anet_mutex **out) {
    anet_mutex *m = (anet_mutex *)anet_zalloc(sizeof *m);
    if (!m) return ANET_ERR_NOMEM;
    InitializeSRWLock(&m->l);
    *out = m;
    return ANET_OK;
}
void anet_mutex_lock(anet_mutex *m) { AcquireSRWLockExclusive(&m->l); }
void anet_mutex_unlock(anet_mutex *m) { ReleaseSRWLockExclusive(&m->l); }
void anet_mutex_free(anet_mutex *m) { anet_free(m); }

#else

uint64_t anet_os_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000u + (uint64_t)ts.tv_nsec;
}

void anet_sleep_ms(int ms) {
    struct timespec ts;
    if (ms <= 0) return;
    ts.tv_sec = ms / 1000, ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {}
}

static int urandom(uint8_t *p, size_t n) {
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return ANET_ERR_IO;
    while (n) {
        ssize_t k = read(fd, p, n);
        if (k <= 0) {
            if (k < 0 && errno == EINTR) continue;
            close(fd);
            return ANET_ERR_IO;
        }
        p += k, n -= (size_t)k;
    }
    close(fd);
    return ANET_OK;
}

int anet_os_random(void *dst, size_t n) {
    uint8_t *p = (uint8_t *)dst;
#if defined(__APPLE__)
    while (n) {
        size_t k = n > 256 ? 256 : n;
        if (getentropy(p, k) != 0) return urandom(p, n);
        p += k, n -= k;
    }
    return ANET_OK;
#elif defined(__linux__)
    while (n) {
        ssize_t k = getrandom(p, n > 0x2000000u ? 0x2000000u : n, 0);
        if (k < 0) {
            if (errno == EINTR) continue;
            return urandom(p, n);
        }
        p += k, n -= (size_t)k;
    }
    return ANET_OK;
#else
    return urandom(p, n);
#endif
}

struct anet_thread {
    pthread_t t;
    void (*fn)(void *);
    void *arg;
};

static void *thread_main(void *p) {
    anet_thread *t = (anet_thread *)p;
    t->fn(t->arg);
    return 0;
}

int anet_thread_start(anet_thread **out, void (*fn)(void *), void *arg) {
    anet_thread *t = (anet_thread *)anet_zalloc(sizeof *t);
    if (!t) return ANET_ERR_NOMEM;
    t->fn = fn, t->arg = arg;
    if (pthread_create(&t->t, NULL, thread_main, t) != 0) {
        anet_free(t);
        return ANET_ERR_IO;
    }
    *out = t;
    return ANET_OK;
}

void anet_thread_join(anet_thread *t) {
    if (!t) return;
    pthread_join(t->t, NULL);
    anet_free(t);
}

struct anet_mutex {
    pthread_mutex_t m;
};

int anet_mutex_new(anet_mutex **out) {
    anet_mutex *m = (anet_mutex *)anet_zalloc(sizeof *m);
    if (!m) return ANET_ERR_NOMEM;
    if (pthread_mutex_init(&m->m, NULL) != 0) {
        anet_free(m);
        return ANET_ERR_IO;
    }
    *out = m;
    return ANET_OK;
}
void anet_mutex_lock(anet_mutex *m) { pthread_mutex_lock(&m->m); }
void anet_mutex_unlock(anet_mutex *m) { pthread_mutex_unlock(&m->m); }
void anet_mutex_free(anet_mutex *m) {
    if (!m) return;
    pthread_mutex_destroy(&m->m);
    anet_free(m);
}

#endif

/* ------------------------------------------------------------------ socket basics */

int anet_os_net_init(void) {
#if defined(_WIN32)
    WSADATA w;
    return WSAStartup(MAKEWORD(2, 2), &w) ? ANET_ERR_IO : ANET_OK;
#else
    return ANET_OK;
#endif
}

void anet_os_net_cleanup(void) {
#if defined(_WIN32)
    WSACleanup();
#endif
}

/* every socket call may come before anet_init: Winsock is started once on first use */
static int net_ready(void) {
#if defined(_WIN32)
    static volatile LONG done;
    if (!done) {
        if (anet_os_net_init()) return ANET_ERR_IO;
        done = 1;
    }
#endif
    return ANET_OK;
}

int anet_sa_put(const anet_addr *a, struct sockaddr_storage *ss, socklen_t *len) {
    memset(ss, 0, sizeof *ss);
    if (a->family == ANET_AF_INET) {
        struct sockaddr_in *s = (struct sockaddr_in *)ss;
        s->sin_family = AF_INET;
        s->sin_port = htons(a->port);
        memcpy(&s->sin_addr, a->ip, 4);
        *len = (socklen_t)sizeof *s;
    } else if (a->family == ANET_AF_INET6) {
        struct sockaddr_in6 *s = (struct sockaddr_in6 *)ss;
        s->sin6_family = AF_INET6;
        s->sin6_port = htons(a->port);
        memcpy(&s->sin6_addr, a->ip, 16);
        s->sin6_scope_id = a->scope;
        *len = (socklen_t)sizeof *s;
    } else {
        return ANET_ERR_ARG;
    }
    return ANET_OK;
}

void anet_sa_get(const struct sockaddr_storage *ss, anet_addr *a) {
    memset(a, 0, sizeof *a);
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)ss;
        a->family = ANET_AF_INET;
        memcpy(a->ip, &s->sin_addr, 4);
        a->port = ntohs(s->sin_port);
    } else if (ss->ss_family == AF_INET6) {
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)ss;
        a->family = ANET_AF_INET6;
        memcpy(a->ip, &s->sin6_addr, 16);
        a->port = ntohs(s->sin6_port);
        a->scope = s->sin6_scope_id;
        if (!memcmp(a->ip, mapped, 12)) {
            memmove(a->ip, a->ip + 12, 4);
            memset(a->ip + 4, 0, 12);
            a->family = ANET_AF_INET, a->scope = 0;
        }
    }
}

int anet_fd_setup(sfd fd) {
#if defined(_WIN32)
    u_long on = 1;
    SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
    return ioctlsocket(fd, FIONBIO, &on) ? ANET_ERR_IO : ANET_OK;
#else
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    }
#endif
    return fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0 ? ANET_ERR_IO : ANET_OK;
#endif
}

void anet_fd_nodelay(sfd fd) {
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
}

anet_sock *anet_sock_new(int kind, int family, sfd fd) {
    anet_sock *s = (anet_sock *)anet_zalloc(sizeof *s);
    if (!s) return 0;
    s->kind = kind, s->family = family, s->fd = fd;
#if defined(_WIN32)
    s->h = INVALID_HANDLE_VALUE;
#endif
    return s;
}

static sfd open_fd(int family, int type, int proto) {
    sfd fd;
    if (net_ready()) return BAD_FD;
    fd = socket(family == ANET_AF_INET6 ? AF_INET6 : family == ANET_AF_INET ? AF_INET : AF_UNIX, type, proto);
    if (fd == BAD_FD) return BAD_FD;
    if (anet_fd_setup(fd)) {
        close_fd(fd);
        return BAD_FD;
    }
    return fd;
}

/* one socket ready for events (ANET_POLL_*) within ms: > 0 ready, 0 timeout, < 0 error */
static int wait_fd(sfd fd, unsigned events, int ms) {
#if defined(_WIN32)
    WSAPOLLFD p;
    int r;
    p.fd = fd, p.events = (SHORT)((events & ANET_POLL_IN ? POLLRDNORM : 0) | (events & ANET_POLL_OUT ? POLLWRNORM : 0)), p.revents = 0;
    r = WSAPoll(&p, 1, ms);
    return r < 0 ? -1 : r;
#else
    struct pollfd p;
    uint64_t dl = anet_deadline(ms);
    for (;;) {
        int r;
        p.fd = fd, p.events = (short)((events & ANET_POLL_IN ? POLLIN : 0) | (events & ANET_POLL_OUT ? POLLOUT : 0)), p.revents = 0;
        r = poll(&p, 1, ms);
        if (r >= 0) return r;
        if (errno != EINTR) return -1;
        ms = anet_left(dl);
    }
#endif
}

int anet_connect_error(int e) {
#if defined(_WIN32)
    return e == WSAETIMEDOUT ? ANET_ERR_TIMEOUT : ANET_ERR_CONNECT;
#else
    return e == ETIMEDOUT ? ANET_ERR_TIMEOUT : ANET_ERR_CONNECT;
#endif
}

/* start a non-blocking connect: ANET_OK connected, ANET_WANT_WRITE in progress, or an error */
static int connect_start(const anet_addr *a, sfd *out) {
    struct sockaddr_storage ss;
    socklen_t len;
    sfd fd;
    int rc = anet_sa_put(a, &ss, &len), e;
    *out = BAD_FD;
    if (rc) return rc;
    if ((fd = open_fd(a->family, SOCK_STREAM, IPPROTO_TCP)) == BAD_FD) return ANET_ERR_IO;
    anet_fd_nodelay(fd);
    if (connect(fd, (struct sockaddr *)&ss, len) == 0) {
        *out = fd;
        return ANET_OK;
    }
    e = net_err();
    if (e == E_PROGRESS || e == E_WOULD || e == E_INTR) {
        *out = fd;
        return ANET_WANT_WRITE;
    }
    close_fd(fd);
    return anet_connect_error(e);
}

static int connect_result(sfd fd) {
    int e = 0;
    socklen_t l = (socklen_t)sizeof e;
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&e, &l) != 0) return ANET_ERR_CONNECT;
    return e ? anet_connect_error(e) : ANET_OK;
}

/* wait for any of n connecting sockets: the index of one that finished (ok or not), -1 timeout */
static int connect_wait(const sfd *fds, size_t n, int ms) {
#if defined(_WIN32)
    /* select, not WSAPoll: it reports a failed connect in exceptfds on every Windows */
    fd_set w, x;
    struct timeval tv;
    size_t i;
    int r;
    FD_ZERO(&w);
    FD_ZERO(&x);
    for (i = 0; i < n; i++) {
        if (fds[i] == BAD_FD) continue;
        FD_SET(fds[i], &w);
        FD_SET(fds[i], &x);
    }
    tv.tv_sec = ms / 1000, tv.tv_usec = (ms % 1000) * 1000;
    r = select(0, NULL, &w, &x, &tv);
    if (r <= 0) return -1;
    for (i = 0; i < n; i++)
        if (fds[i] != BAD_FD && (FD_ISSET(fds[i], &w) || FD_ISSET(fds[i], &x))) return (int)i;
    return -1;
#else
    struct pollfd p[32];
    size_t i, m = n > 32 ? 32 : n;
    int r;
    for (i = 0; i < m; i++) p[i].fd = fds[i], p[i].events = POLLOUT, p[i].revents = 0;
    r = poll(p, (nfds_t)m, ms);
    if (r <= 0) return -1;
    for (i = 0; i < m; i++)
        if (fds[i] != BAD_FD && p[i].revents) return (int)i;
    return -1;
#endif
}

int anet_tcp_connect(anet_sock **out, const anet_addr *to, int timeout_ms) {
    size_t w;
    return anet_tcp_connect_happy(out, to, 1, timeout_ms, &w);
}

#define HE_MAX 32
#define HE_DELAY 250

int anet_tcp_connect_happy(anet_sock **out, const anet_addr *to, size_t n, int timeout_ms, size_t *winner) {
    sfd fds[HE_MAX];
    size_t started = 0, i, live = 0;
    uint64_t dl, next = 0;
    int last = ANET_ERR_CONNECT, rc;
    if (!out || !to || !n || timeout_ms < 0) return ANET_ERR_ARG;
    *out = 0;
    if (n > HE_MAX) n = HE_MAX;
    dl = anet_deadline(timeout_ms);
    for (i = 0; i < n; i++) fds[i] = BAD_FD;
    for (;;) {
        uint64_t now = anet_now_ms();
        int wait, k;
        if (started < n && (now >= next || !live)) {
            rc = connect_start(&to[started], &fds[started]);
            if (rc == ANET_OK) {
                k = (int)started++;
                goto won;
            }
            if (rc == ANET_WANT_WRITE) live++, next = now + HE_DELAY;
            else last = rc;
            started++;
            continue;
        }
        if (!live) return last;
        if (now >= dl) break;
        wait = anet_left(dl);
        if (started < n && next > now && (int)(next - now) < wait) wait = (int)(next - now);
        k = connect_wait(fds, started, wait);
        if (k < 0) continue;
        if ((rc = connect_result(fds[k])) == ANET_OK) goto won;
        close_fd(fds[k]);
        fds[k] = BAD_FD, live--, last = rc;
        next = 0; /* a failure starts the next attempt at once */
        continue;
    won:
        for (i = 0; i < started; i++)
            if ((int)i != k && fds[i] != BAD_FD) close_fd(fds[i]);
        if (!(*out = anet_sock_new(ANET_SK_TCP, to[k].family, fds[k]))) {
            close_fd(fds[k]);
            return ANET_ERR_NOMEM;
        }
        if (winner) *winner = (size_t)k;
        return ANET_OK;
    }
    for (i = 0; i < started; i++)
        if (fds[i] != BAD_FD) close_fd(fds[i]);
    return ANET_ERR_TIMEOUT;
}

int anet_tcp_open(anet_sock **out, int family) {
    sfd fd;
    if (!out || (family != ANET_AF_INET && family != ANET_AF_INET6)) return ANET_ERR_ARG;
    *out = 0;
    if ((fd = open_fd(family, SOCK_STREAM, IPPROTO_TCP)) == BAD_FD) return ANET_ERR_IO;
    anet_fd_nodelay(fd);
    if (!(*out = anet_sock_new(ANET_SK_TCP, family, fd))) {
        close_fd(fd);
        return ANET_ERR_NOMEM;
    }
    (*out)->fresh = 1;
    return ANET_OK;
}

int anet_tcp_listen(anet_sock **out, const anet_addr *bind_to, int backlog) {
    struct sockaddr_storage ss;
    socklen_t len;
    sfd fd;
    int one = 1, rc;
    if (!out || !bind_to) return ANET_ERR_ARG;
    *out = 0;
    if ((rc = anet_sa_put(bind_to, &ss, &len)) != 0) return rc;
    if ((fd = open_fd(bind_to->family, SOCK_STREAM, IPPROTO_TCP)) == BAD_FD) return ANET_ERR_IO;
#if defined(_WIN32)
    setsockopt(fd, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char *)&one, sizeof one);
#else
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof one);
#endif
    if (bind_to->family == ANET_AF_INET6) {
        static const uint8_t any[16] = {0};
        int v6only = memcmp(bind_to->ip, any, 16) != 0; /* [::] takes IPv4 too */
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&v6only, sizeof v6only);
    }
    if (backlog <= 0) backlog = 128;
#if defined(_WIN32)
    if (backlog > 200) backlog = -ANET_MIN(backlog, 65535); /* SOMAXCONN_HINT: more than 200 only when asked for like this */
#endif
    if (bind(fd, (struct sockaddr *)&ss, len) != 0 || listen(fd, backlog) != 0) {
        close_fd(fd);
        return ANET_ERR_IO;
    }
    if (!(*out = anet_sock_new(ANET_SK_LISTEN, bind_to->family, fd))) {
        close_fd(fd);
        return ANET_ERR_NOMEM;
    }
    return ANET_OK;
}

int anet_tcp_accept(anet_sock *l, anet_sock **out, anet_addr *peer, int timeout_ms) {
    struct sockaddr_storage ss;
    uint64_t dl = anet_deadline(timeout_ms);
    if (!l || !out || timeout_ms < 0 || l->kind != ANET_SK_LISTEN) return ANET_ERR_ARG;
    *out = 0;
    if (l->loop) return ANET_ERR_STATE;
    for (;;) {
        socklen_t len = (socklen_t)sizeof ss;
        sfd fd = accept(l->fd, (struct sockaddr *)&ss, &len);
        int e, r;
        if (fd != BAD_FD) {
            anet_addr a;
            anet_sa_get(&ss, &a);
            if (anet_fd_setup(fd)) {
                close_fd(fd);
                return ANET_ERR_IO;
            }
            anet_fd_nodelay(fd);
            if (!(*out = anet_sock_new(ANET_SK_TCP, a.family, fd))) {
                close_fd(fd);
                return ANET_ERR_NOMEM;
            }
            if (peer) *peer = a;
            return ANET_OK;
        }
        e = net_err();
        if (e != E_WOULD && e != E_INTR
#if !defined(_WIN32)
            && e != EAGAIN && e != ECONNABORTED
#else
            && e != WSAECONNRESET
#endif
        )
            return ANET_ERR_IO;
        if (!timeout_ms) return ANET_WANT_READ;
        r = wait_fd(l->fd, ANET_POLL_IN, anet_left(dl));
        if (r < 0) return ANET_ERR_IO;
        if (r == 0 && !anet_left(dl)) return ANET_ERR_TIMEOUT;
    }
}

static int would_block(int e) {
#if defined(_WIN32)
    return e == WSAEWOULDBLOCK;
#else
    return e == EAGAIN || e == EWOULDBLOCK;
#endif
}

static int tcp_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    uint64_t dl = anet_deadline(timeout_ms);
    for (;;) {
        int k = cap > 0x40000000u ? 0x40000000 : (int)cap, e, r;
        long got = (long)recv(s->fd, (char *)buf, (size_t)k, 0);
        if (got > 0) {
            *n = (size_t)got;
            return ANET_OK;
        }
        if (got == 0) {
            s->eof = 1;
            return ANET_CLOSED;
        }
        e = net_err();
        if (e == E_INTR) continue;
        if (!would_block(e)) return ANET_ERR_IO;
        if (!timeout_ms) return ANET_WANT_READ;
        r = wait_fd(s->fd, ANET_POLL_IN, anet_left(dl));
        if (r < 0) return ANET_ERR_IO;
        if (r == 0 && !anet_left(dl)) return ANET_ERR_TIMEOUT;
    }
}

static int tcp_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms) {
    const char *p = (const char *)data;
    size_t sent = 0;
    uint64_t dl = anet_deadline(timeout_ms);
    while (sent < n) {
        size_t k = n - sent > 0x40000000u ? 0x40000000u : n - sent;
        long w = (long)send(s->fd, p + sent, k, SEND_FLAGS);
        int e, r;
        if (w > 0) {
            sent += (size_t)w;
            continue;
        }
        e = net_err();
        if (w < 0 && e == E_INTR) continue;
        if (w < 0 && !would_block(e)) {
            *done = sent;
            return ANET_ERR_IO;
        }
        if (!timeout_ms) break;
        r = wait_fd(s->fd, ANET_POLL_OUT, anet_left(dl));
        if (r < 0) {
            *done = sent;
            return ANET_ERR_IO;
        }
        if (r == 0 && !anet_left(dl)) {
            *done = sent;
            return ANET_ERR_TIMEOUT;
        }
    }
    *done = sent;
    return sent || !n ? ANET_OK : ANET_WANT_WRITE;
}

int anet_tcp_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    if (n) *n = 0;
    if (!s || !n || (!buf && cap) || timeout_ms < 0 || s->kind != ANET_SK_TCP) return ANET_ERR_ARG;
    if (s->loop) return ANET_ERR_STATE;
    if (!cap) return ANET_OK;
    return tcp_read(s, buf, cap, n, timeout_ms);
}

int anet_tcp_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms) {
    size_t d;
    if (done) *done = 0;
    if (!s || (!data && n) || timeout_ms < 0 || s->kind != ANET_SK_TCP) return ANET_ERR_ARG;
    if (s->loop) return ANET_ERR_STATE;
    return tcp_write(s, data, n, done ? done : &d, timeout_ms);
}

int anet_tcp_shutdown(anet_sock *s) {
    if (!s || s->kind != ANET_SK_TCP) return ANET_ERR_ARG;
#if defined(_WIN32)
    return shutdown(s->fd, SD_SEND) ? ANET_ERR_IO : ANET_OK;
#else
    return shutdown(s->fd, SHUT_WR) ? ANET_ERR_IO : ANET_OK;
#endif
}

int anet_sock_local(const anet_sock *s, anet_addr *a) {
    struct sockaddr_storage ss;
    socklen_t len = (socklen_t)sizeof ss;
    if (!s || !a || s->kind == ANET_SK_IPC || s->kind == ANET_SK_IPC_LISTEN) return ANET_ERR_ARG;
    if (getsockname(s->fd, (struct sockaddr *)&ss, &len) != 0) return ANET_ERR_IO;
    anet_sa_get(&ss, a);
    return ANET_OK;
}

int anet_sock_peer(const anet_sock *s, anet_addr *a) {
    struct sockaddr_storage ss;
    socklen_t len = (socklen_t)sizeof ss;
    if (!s || !a || s->kind != ANET_SK_TCP) return ANET_ERR_ARG;
    if (getpeername(s->fd, (struct sockaddr *)&ss, &len) != 0) return ANET_ERR_IO;
    anet_sa_get(&ss, a);
    return ANET_OK;
}

int anet_sock_kind(const anet_sock *s) { return s ? s->kind : 0; }

/* ------------------------------------------------------------------ UDP */

int anet_udp_open(anet_sock **out, int family) {
    sfd fd;
    if (!out || (family != ANET_AF_INET && family != ANET_AF_INET6)) return ANET_ERR_ARG;
    *out = 0;
    if ((fd = open_fd(family, SOCK_DGRAM, IPPROTO_UDP)) == BAD_FD) return ANET_ERR_IO;
#if defined(_WIN32)
    {
        BOOL off = FALSE;
        DWORD got = 0;
        WSAIoctl(fd, SIO_UDP_CONNRESET, &off, sizeof off, NULL, 0, &got, NULL, NULL); /* no WSAECONNRESET from ICMP */
    }
#endif
    if (!(*out = anet_sock_new(ANET_SK_UDP, family, fd))) {
        close_fd(fd);
        return ANET_ERR_NOMEM;
    }
    return ANET_OK;
}

int anet_udp_bind(anet_sock *s, const anet_addr *a) {
    struct sockaddr_storage ss;
    socklen_t len;
    int rc;
    if (!s || !a || s->kind != ANET_SK_UDP || a->family != s->family) return ANET_ERR_ARG;
    if ((rc = anet_sa_put(a, &ss, &len)) != 0) return rc;
    return bind(s->fd, (struct sockaddr *)&ss, len) ? ANET_ERR_IO : ANET_OK;
}

int anet_udp_send(anet_sock *s, const void *data, size_t n, const anet_addr *to) {
    struct sockaddr_storage ss;
    socklen_t len;
    int rc;
    long w;
    if (!s || !to || (!data && n) || s->kind != ANET_SK_UDP || to->family != s->family || n > 65507) return ANET_ERR_ARG;
    if (s->loop) return ANET_ERR_STATE;
    if ((rc = anet_sa_put(to, &ss, &len)) != 0) return rc;
    w = (long)sendto(s->fd, (const char *)data, n, SEND_FLAGS, (struct sockaddr *)&ss, len);
    if (w < 0) return would_block(net_err()) ? ANET_WANT_WRITE : ANET_ERR_IO;
    return (size_t)w == n ? ANET_OK : ANET_ERR_IO;
}

int anet_udp_recv(anet_sock *s, void *buf, size_t cap, size_t *n, anet_addr *from, int timeout_ms) {
    uint64_t dl = anet_deadline(timeout_ms);
    if (n) *n = 0;
    if (!s || !buf || !n || s->kind != ANET_SK_UDP || timeout_ms < 0) return ANET_ERR_ARG;
    if (s->loop) return ANET_ERR_STATE;
    for (;;) {
        struct sockaddr_storage ss;
        socklen_t len = (socklen_t)sizeof ss;
        long got = (long)recvfrom(s->fd, (char *)buf, cap > 65535 ? 65535 : cap, 0, (struct sockaddr *)&ss, &len);
        int e, r;
        if (got >= 0) {
            *n = (size_t)got;
            if (from) anet_sa_get(&ss, from);
            return ANET_OK;
        }
        e = net_err();
        if (e == E_INTR) continue;
#if defined(_WIN32)
        if (e == WSAEMSGSIZE) continue; /* a datagram larger than cap: dropped */
        if (e == WSAECONNRESET) continue;
#else
        if (e == ECONNREFUSED) continue;
#endif
        if (!would_block(e)) return ANET_ERR_IO;
        if (!timeout_ms) return ANET_WANT_READ;
        r = wait_fd(s->fd, ANET_POLL_IN, anet_left(dl));
        if (r < 0) return ANET_ERR_IO;
        if (r == 0 && !anet_left(dl)) return ANET_ERR_TIMEOUT;
    }
}

void anet_udp_close(anet_sock *s) { anet_sock_close(s); }

/* ------------------------------------------------------------------ IPC */

#if defined(_WIN32)

static WCHAR *pipe_name(const char *name) {
    static const char pre[] = "\\\\.\\pipe\\";
    size_t n = strlen(name), pl = strncmp(name, pre, 9) ? 9 : 0, i;
    int wn;
    WCHAR *w;
    if (!n || n > 240) return 0;
    for (i = 0; i < n; i++)
        if ((unsigned char)name[i] < 0x20 || (pl && (name[i] == '\\' || name[i] == '/'))) return 0;
    if ((wn = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, name, (int)n, NULL, 0)) <= 0) return 0;
    if (!(w = (WCHAR *)anet_alloc(((size_t)wn + pl + 1) * sizeof *w))) return 0;
    for (i = 0; i < pl; i++) w[i] = (WCHAR)pre[i];
    MultiByteToWideChar(CP_UTF8, 0, name, (int)n, w + pl, wn);
    w[pl + (size_t)wn] = 0;
    return w;
}

static HANDLE pipe_instance(const WCHAR *name, int first) {
    return CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0),
                            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | 0x00000008 /* PIPE_REJECT_REMOTE_CLIENTS */,
                            PIPE_UNLIMITED_INSTANCES, 65536, 65536, 0, NULL);
}

/* The event of an OVERLAPPED with its lowest bit set (the system ignores the bit in every other
   use): an operation with it never queues a packet to the completion port its pipe may have joined. */
static int event_of(OVERLAPPED *ov) {
    HANDLE h = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (h) ov->hEvent = (HANDLE)((ULONG_PTR)h | 1);
    return h ? ANET_OK : ANET_ERR_IO;
}

static int pipe_events(anet_sock *s) { return event_of(&s->rov) || event_of(&s->wov) || event_of(&s->cov) ? ANET_ERR_IO : ANET_OK; }

static int pipe_wdone(anet_sock *s, int ms);

static int listen_next(anet_sock *s) {
    HANDLE ev = s->cov.hEvent;
    memset(&s->cov, 0, sizeof s->cov);
    s->cov.hEvent = ev;
    ResetEvent(ev);
    s->connecting = s->connected = 0;
    if (ConnectNamedPipe(s->h, &s->cov)) {
        s->connected = 1;
        return ANET_OK;
    }
    switch (GetLastError()) {
    case ERROR_IO_PENDING: s->connecting = 1; return ANET_OK;
    case ERROR_NO_DATA: /* a client that came and went: accepted, then at its end */
    case ERROR_PIPE_CONNECTED: s->connected = 1; return ANET_OK;
    default: return ANET_ERR_IO;
    }
}

static void pipe_free(anet_sock *s) {
    DWORD got;
    if (s->h != INVALID_HANDLE_VALUE) {
        if (s->wpending) { /* let a queued write reach the peer (at most a second) */
            if (WaitForSingleObject(s->wov.hEvent, 1000) != WAIT_OBJECT_0) CancelIoEx(s->h, &s->wov);
            GetOverlappedResult(s->h, &s->wov, &got, TRUE);
        }
        if (s->connecting) {
            CancelIoEx(s->h, &s->cov);
            GetOverlappedResult(s->h, &s->cov, &got, TRUE);
        }
        CloseHandle(s->h);
    }
    if (s->rov.hEvent) CloseHandle(s->rov.hEvent);
    if (s->wov.hEvent) CloseHandle(s->wov.hEvent);
    if (s->cov.hEvent) CloseHandle(s->cov.hEvent);
    anet_free(s->wbuf);
    anet_free(s->name);
    anet_free(s);
}

int anet_ipc_listen(anet_sock **out, const char *name) {
    anet_sock *s;
    if (!out || !name) return ANET_ERR_ARG;
    *out = 0;
    if (!(s = anet_sock_new(ANET_SK_IPC_LISTEN, 0, BAD_FD))) return ANET_ERR_NOMEM;
    if (!(s->name = pipe_name(name))) {
        anet_free(s);
        return ANET_ERR_ARG;
    }
    if (pipe_events(s) || (s->h = pipe_instance(s->name, 1)) == INVALID_HANDLE_VALUE || listen_next(s)) {
        pipe_free(s);
        return ANET_ERR_IO;
    }
    *out = s;
    return ANET_OK;
}

static int listener_ready(anet_sock *l, int ms) {
    DWORD got;
    if (l->connected) return 1;
    if (!l->connecting || WaitForSingleObject(l->cov.hEvent, (DWORD)ms) != WAIT_OBJECT_0) return 0;
    l->connecting = 0;
    if (GetOverlappedResult(l->h, &l->cov, &got, FALSE) || GetLastError() == ERROR_PIPE_CONNECTED) {
        l->connected = 1;
        return 1;
    }
    listen_next(l); /* the client went away: wait for the next one */
    return 0;
}

int anet_pipe_take(anet_sock *l, anet_sock **out) {
    anet_sock *s;
    HANDLE h;
    if (!(s = anet_sock_new(ANET_SK_IPC, 0, BAD_FD)) || pipe_events(s)) {
        if (s) pipe_free(s);
        return ANET_ERR_NOMEM;
    }
    if ((h = pipe_instance(l->name, 0)) == INVALID_HANDLE_VALUE) {
        pipe_free(s);
        return ANET_ERR_IO;
    }
    s->h = l->h, s->port = l->port; /* the connected instance becomes the stream, a new one listens */
    l->h = h, l->port = 0;
    *out = s;
    return ANET_OK;
}

int anet_pipe_quiet(anet_sock *s) {
    DWORD got;
    if (s->kind == ANET_SK_IPC && !pipe_wdone(s, 0)) return ANET_ERR_STATE;
    if (s->connecting) { /* a client that comes meanwhile is found by the next ConnectNamedPipe */
        CancelIoEx(s->h, &s->cov);
        GetOverlappedResult(s->h, &s->cov, &got, TRUE);
        s->connecting = 0;
    }
    return ANET_OK;
}

void anet_pipe_listen(anet_sock *l) { listen_next(l); }

int anet_ipc_accept(anet_sock *l, anet_sock **out, int timeout_ms) {
    int rc;
    uint64_t dl = anet_deadline(timeout_ms);
    if (!l || !out || l->kind != ANET_SK_IPC_LISTEN || timeout_ms < 0) return ANET_ERR_ARG;
    *out = 0;
    if (l->loop) return ANET_ERR_STATE;
    while (!listener_ready(l, anet_left(dl)))
        if (!anet_left(dl)) return timeout_ms ? ANET_ERR_TIMEOUT : ANET_WANT_READ;
    if ((rc = anet_pipe_take(l, out)) == ANET_OK) listen_next(l);
    return rc;
}

int anet_ipc_connect(anet_sock **out, const char *name, int timeout_ms) {
    WCHAR *w;
    HANDLE h = INVALID_HANDLE_VALUE;
    anet_sock *s;
    uint64_t dl = anet_deadline(timeout_ms);
    if (!out || !name || timeout_ms < 0) return ANET_ERR_ARG;
    *out = 0;
    if (!(w = pipe_name(name))) return ANET_ERR_ARG;
    for (;;) {
        h = CreateFileW(w, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                        NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_PIPE_BUSY || !anet_left(dl)) {
            int busy = GetLastError() == ERROR_PIPE_BUSY; /* before anet_free, which may change it */
            anet_free(w);
            return busy ? ANET_ERR_TIMEOUT : ANET_ERR_CONNECT;
        }
        WaitNamedPipeW(w, (DWORD)ANET_MIN(anet_left(dl), 50));
    }
    anet_free(w);
    if (!(s = anet_sock_new(ANET_SK_IPC, 0, BAD_FD)) || pipe_events(s)) {
        CloseHandle(h);
        if (s) pipe_free(s);
        return ANET_ERR_NOMEM;
    }
    s->h = h;
    *out = s;
    return ANET_OK;
}

static int pipe_avail(anet_sock *s, DWORD *avail) {
    *avail = 0;
    if (!PeekNamedPipe(s->h, NULL, 0, NULL, avail, NULL)) return GetLastError() == ERROR_BROKEN_PIPE ? ANET_CLOSED : ANET_ERR_IO;
    return ANET_OK;
}

/* an event within ms by the monotonic clock: a wait may end up to a clock tick early, so wait again */
static int wait_event(HANDLE h, int ms) {
    uint64_t dl = anet_deadline(ms);
    DWORD r;
    do r = WaitForSingleObject(h, (DWORD)anet_left(dl));
    while (r == WAIT_TIMEOUT && anet_left(dl) > 0);
    return r == WAIT_OBJECT_0;
}

static int pipe_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    DWORD got = 0, avail, k = cap > 0x100000u ? 0x100000u : (DWORD)cap;
    int rc;
    if (s->eof) return ANET_CLOSED;
    if (!timeout_ms) {
        if ((rc = pipe_avail(s, &avail)) != ANET_OK) {
            if (rc == ANET_CLOSED) s->eof = 1;
            return rc;
        }
        if (!avail) return ANET_WANT_READ;
        if (avail < k) k = avail;
    }
    ResetEvent(s->rov.hEvent);
    s->rov.Offset = s->rov.OffsetHigh = 0;
    if (!ReadFile(s->h, buf, k, NULL, &s->rov)) {
        DWORD e = GetLastError();
        if (e == ERROR_BROKEN_PIPE) {
            s->eof = 1;
            return ANET_CLOSED;
        }
        if (e != ERROR_IO_PENDING) return ANET_ERR_IO;
        if (!wait_event(s->rov.hEvent, timeout_ms ? timeout_ms : 1000)) CancelIoEx(s->h, &s->rov);
    }
    if (!GetOverlappedResult(s->h, &s->rov, &got, TRUE)) {
        DWORD e = GetLastError();
        if (e == ERROR_BROKEN_PIPE) {
            s->eof = 1;
            return ANET_CLOSED;
        }
        if (e == ERROR_OPERATION_ABORTED) return got ? (*n = got, ANET_OK) : ANET_ERR_TIMEOUT;
        return ANET_ERR_IO;
    }
    if (!got) return ANET_ERR_TIMEOUT;
    *n = got;
    return ANET_OK;
}

/* a write in flight finished? */
static int pipe_wdone(anet_sock *s, int ms) {
    DWORD got;
    if (!s->wpending) return 1;
    if (WaitForSingleObject(s->wov.hEvent, (DWORD)ms) != WAIT_OBJECT_0) return 0;
    s->wpending = 0;
    return GetOverlappedResult(s->h, &s->wov, &got, FALSE) && got == s->wlen ? 1 : -1;
}

static int pipe_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms) {
    uint64_t dl = anet_deadline(timeout_ms);
    size_t sent = 0;
    int r;
    while ((r = pipe_wdone(s, anet_left(dl))) == 0)
        if (!anet_left(dl)) return timeout_ms ? ANET_ERR_TIMEOUT : ANET_WANT_WRITE;
    if (r < 0) return ANET_ERR_IO;
    while (sent < n) {
        DWORD k = n - sent > 0x10000u ? 0x10000u : (DWORD)(n - sent), got = 0;
        if (!s->wbuf && !(s->wbuf = (uint8_t *)anet_alloc(0x10000u))) return ANET_ERR_NOMEM;
        memcpy(s->wbuf, (const uint8_t *)data + sent, k);
        ResetEvent(s->wov.hEvent);
        s->wov.Offset = s->wov.OffsetHigh = 0;
        s->wlen = k;
        if (!WriteFile(s->h, s->wbuf, k, NULL, &s->wov)) {
            DWORD e = GetLastError();
            if (e != ERROR_IO_PENDING) {
                *done = sent;
                return e == ERROR_BROKEN_PIPE || e == ERROR_NO_DATA ? ANET_ERR_IO : ANET_ERR_IO;
            }
            s->wpending = 1;
            sent += k; /* copied: it goes out in the background */
            if (!timeout_ms) break;
            while ((r = pipe_wdone(s, anet_left(dl))) == 0) {
                if (!anet_left(dl)) {
                    *done = sent;
                    return ANET_ERR_TIMEOUT;
                }
            }
            if (r < 0) {
                *done = sent - k;
                return ANET_ERR_IO;
            }
            continue;
        }
        GetOverlappedResult(s->h, &s->wov, &got, TRUE);
        sent += got;
    }
    *done = sent;
    return ANET_OK;
}

#else

static int unix_addr(const char *name, struct sockaddr_un *sa, socklen_t *len) {
    size_t n = strlen(name);
    memset(sa, 0, sizeof *sa);
    if (!n || n >= sizeof sa->sun_path) return ANET_ERR_ARG;
    sa->sun_family = AF_UNIX;
    memcpy(sa->sun_path, name, n);
    *len = (socklen_t)sizeof *sa;
    return ANET_OK;
}

int anet_ipc_listen(anet_sock **out, const char *name) {
    struct sockaddr_un sa;
    socklen_t len;
    struct stat st;
    sfd fd;
    anet_sock *s;
    int rc;
    if (!out || !name) return ANET_ERR_ARG;
    *out = 0;
    if ((rc = unix_addr(name, &sa, &len)) != 0) return rc;
    if (lstat(name, &st) == 0) {
        sfd probe;
        int live;
        if (!S_ISSOCK(st.st_mode)) return ANET_ERR_IO; /* never replace a file that is not a socket */
        /* a datagram probe: a live stream listener answers EPROTOTYPE and its accept queue stays
           untouched (a stream connect() would queue a connection there); only ECONNREFUSED means stale */
        if ((probe = open_fd(0, SOCK_DGRAM, 0)) == BAD_FD) return ANET_ERR_IO;
        live = connect(probe, (struct sockaddr *)&sa, len) == 0 || errno != ECONNREFUSED;
        close_fd(probe);
        if (live) return ANET_ERR_IO; /* somebody listens there */
        unlink(name);
    }
    if ((fd = open_fd(0, SOCK_STREAM, 0)) == BAD_FD) return ANET_ERR_IO;
    if (bind(fd, (struct sockaddr *)&sa, len) != 0 || listen(fd, 64) != 0) {
        close_fd(fd);
        return ANET_ERR_IO;
    }
    chmod(name, 0600);
    if (!(s = anet_sock_new(ANET_SK_IPC_LISTEN, 0, fd)) || !(s->path = anet_strdup(name))) {
        if (s) anet_free(s);
        close_fd(fd);
        unlink(name);
        return ANET_ERR_NOMEM;
    }
    *out = s;
    return ANET_OK;
}

int anet_ipc_accept(anet_sock *l, anet_sock **out, int timeout_ms) {
    uint64_t dl = anet_deadline(timeout_ms);
    if (!l || !out || l->kind != ANET_SK_IPC_LISTEN || timeout_ms < 0) return ANET_ERR_ARG;
    *out = 0;
    if (l->loop) return ANET_ERR_STATE;
    for (;;) {
        sfd fd = accept(l->fd, NULL, NULL);
        int r;
        if (fd != BAD_FD) {
            if (anet_fd_setup(fd)) {
                close_fd(fd);
                return ANET_ERR_IO;
            }
            if (!(*out = anet_sock_new(ANET_SK_IPC, 0, fd))) {
                close_fd(fd);
                return ANET_ERR_NOMEM;
            }
            return ANET_OK;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR && errno != ECONNABORTED) return ANET_ERR_IO;
        if (!timeout_ms) return ANET_WANT_READ;
        r = wait_fd(l->fd, ANET_POLL_IN, anet_left(dl));
        if (r < 0) return ANET_ERR_IO;
        if (r == 0 && !anet_left(dl)) return ANET_ERR_TIMEOUT;
    }
}

int anet_ipc_connect(anet_sock **out, const char *name, int timeout_ms) {
    struct sockaddr_un sa;
    socklen_t len;
    sfd fd;
    int rc;
    if (!out || !name || timeout_ms < 0) return ANET_ERR_ARG;
    *out = 0;
    if ((rc = unix_addr(name, &sa, &len)) != 0) return rc;
    if ((fd = open_fd(0, SOCK_STREAM, 0)) == BAD_FD) return ANET_ERR_IO;
    if (connect(fd, (struct sockaddr *)&sa, len) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) {
            close_fd(fd);
            return ANET_ERR_CONNECT;
        }
        if (wait_fd(fd, ANET_POLL_OUT, timeout_ms) <= 0) {
            close_fd(fd);
            return ANET_ERR_TIMEOUT;
        }
        if ((rc = connect_result(fd)) != 0) {
            close_fd(fd);
            return rc;
        }
    }
    if (!(*out = anet_sock_new(ANET_SK_IPC, 0, fd))) {
        close_fd(fd);
        return ANET_ERR_NOMEM;
    }
    return ANET_OK;
}

#endif

int anet_ipc_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    if (n) *n = 0;
    if (!s || !n || (!buf && cap) || timeout_ms < 0 || s->kind != ANET_SK_IPC) return ANET_ERR_ARG;
    if (s->loop) return ANET_ERR_STATE;
    if (!cap) return ANET_OK;
#if defined(_WIN32)
    return pipe_read(s, buf, cap, n, timeout_ms);
#else
    return tcp_read(s, buf, cap, n, timeout_ms);
#endif
}

int anet_ipc_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms) {
    size_t d;
    if (done) *done = 0;
    if (!s || (!data && n) || timeout_ms < 0 || s->kind != ANET_SK_IPC) return ANET_ERR_ARG;
    if (s->loop) return ANET_ERR_STATE;
#if defined(_WIN32)
    return pipe_write(s, data, n, done ? done : &d, timeout_ms);
#else
    return tcp_write(s, data, n, done ? done : &d, timeout_ms);
#endif
}

void anet_ipc_close(anet_sock *s) { anet_sock_close(s); }

int anet_sock_read(anet_sock *s, void *buf, size_t cap, size_t *n, int timeout_ms) {
    if (s && s->kind == ANET_SK_IPC) return anet_ipc_read(s, buf, cap, n, timeout_ms);
    return anet_tcp_read(s, buf, cap, n, timeout_ms);
}

int anet_sock_write(anet_sock *s, const void *data, size_t n, size_t *done, int timeout_ms) {
    if (s && s->kind == ANET_SK_IPC) return anet_ipc_write(s, data, n, done, timeout_ms);
    return anet_tcp_write(s, data, n, done, timeout_ms);
}

void anet_sock_close(anet_sock *s) {
    if (!s || s->loop) return; /* attached: anet_loop_close */
#if defined(_WIN32)
    if (s->kind == ANET_SK_IPC || s->kind == ANET_SK_IPC_LISTEN) {
        pipe_free(s);
        return;
    }
#else
    if (s->path) {
        unlink(s->path);
        anet_free(s->path);
    }
#endif
    if (s->fd != BAD_FD) close_fd(s->fd);
    anet_free(s);
}

void anet_tcp_close(anet_sock *s) { anet_sock_close(s); }

/* ------------------------------------------------------------------ poll */

static unsigned map_revents(int r) {
    unsigned v = 0;
#if defined(_WIN32)
    if (r & (POLLRDNORM | POLLRDBAND)) v |= ANET_POLL_IN;
    if (r & POLLWRNORM) v |= ANET_POLL_OUT;
#else
    if (r & (POLLIN | POLLPRI)) v |= ANET_POLL_IN;
    if (r & POLLOUT) v |= ANET_POLL_OUT;
    if (r & POLLNVAL) v |= ANET_POLL_ERR;
#endif
    if (r & POLLERR) v |= ANET_POLL_ERR;
    if (r & POLLHUP) v |= ANET_POLL_HUP | ANET_POLL_IN;
    return v;
}

#if defined(_WIN32)
static unsigned pipe_revents(anet_sock *s, unsigned ev) {
    unsigned v = 0;
    if (s->kind == ANET_SK_IPC_LISTEN) return (ev & ANET_POLL_IN) && listener_ready(s, 0) ? ANET_POLL_IN : 0;
    if (ev & ANET_POLL_IN) {
        DWORD avail;
        int rc = s->eof ? ANET_CLOSED : pipe_avail(s, &avail);
        if (rc == ANET_CLOSED) v |= ANET_POLL_IN | ANET_POLL_HUP;
        else if (rc) v |= ANET_POLL_ERR;
        else if (avail) v |= ANET_POLL_IN;
    }
    if ((ev & ANET_POLL_OUT) && pipe_wdone(s, 0) != 0) v |= ANET_POLL_OUT;
    return v;
}
#endif

int anet_poll(anet_pollfd *fds, size_t n, int timeout_ms) {
    uint64_t dl = anet_deadline(timeout_ms);
    size_t i, m = 0, ready;
    int r;
#if defined(_WIN32)
    WSAPOLLFD st[64], *p = st;
    int pipes = 0;
#else
    struct pollfd st[64], *p = st;
#endif
    if ((!fds && n) || timeout_ms < 0) return ANET_ERR_ARG;
    for (i = 0; i < n; i++) {
        fds[i].revents = 0;
        if (!fds[i].sock) continue;
#if defined(_WIN32)
        if (fds[i].sock->kind == ANET_SK_IPC || fds[i].sock->kind == ANET_SK_IPC_LISTEN) pipes = 1;
        else
#endif
            m++;
    }
    if (m > 64 && !(p = (pfd *)anet_alloc(m * sizeof *p))) return ANET_ERR_NOMEM;
    for (;;) {
        size_t j = 0;
        int slice = anet_left(dl);
        ready = 0;
#if defined(_WIN32)
        if (pipes) {
            for (i = 0; i < n; i++) {
                anet_sock *s = fds[i].sock;
                if (s && (s->kind == ANET_SK_IPC || s->kind == ANET_SK_IPC_LISTEN) && (fds[i].revents = pipe_revents(s, fds[i].events)) != 0) ready++;
            }
            slice = ready ? 0 : ANET_MIN(slice, 2);
        }
#endif
        for (i = 0; i < n; i++) {
            anet_sock *s = fds[i].sock;
            if (!s) continue;
#if defined(_WIN32)
            if (s->kind == ANET_SK_IPC || s->kind == ANET_SK_IPC_LISTEN) continue;
            p[j].events = (SHORT)((fds[i].events & ANET_POLL_IN ? POLLRDNORM : 0) | (fds[i].events & ANET_POLL_OUT ? POLLWRNORM : 0));
#else
            p[j].events = (short)((fds[i].events & ANET_POLL_IN ? POLLIN : 0) | (fds[i].events & ANET_POLL_OUT ? POLLOUT : 0));
#endif
            p[j].fd = s->fd, p[j].revents = 0, j++;
        }
        if (m) {
#if defined(_WIN32)
            r = WSAPoll(p, (ULONG)m, slice);
#else
            r = poll(p, (nfds_t)m, slice);
            if (r < 0 && errno == EINTR) r = 0;
#endif
            if (r < 0) {
                if (p != st) anet_free(p);
                return ANET_ERR_IO;
            }
            for (i = 0, j = 0; i < n; i++) {
                anet_sock *s = fds[i].sock;
                if (!s) continue;
#if defined(_WIN32)
                if (s->kind == ANET_SK_IPC || s->kind == ANET_SK_IPC_LISTEN) continue;
#endif
                if ((fds[i].revents = map_revents(p[j].revents)) != 0) ready++;
                j++;
            }
        } else if (slice > 0) {
            anet_sleep_ms(ANET_MIN(slice, 1));
        }
        if (ready || !anet_left(dl)) break;
#if !defined(_WIN32)
        if (m) break; /* poll waited the whole time (or was interrupted: the caller retries) */
#endif
    }
    if (p != st) anet_free(p);
    return (int)ready;
}

int anet_sock_readable_now(anet_sock *s) {
    anet_pollfd p;
    if (!s) return 1;
    if (s->eof) return 1;
    p.sock = s, p.events = ANET_POLL_IN;
    return anet_poll(&p, 1, 0) != 0;
}

/* room for n descriptors, as far as the hard limit allows (the CLI's benchmark and the tests) */
void anet_os_fd_room(unsigned n) {
#if defined(_WIN32)
    (void)n;
#else
    struct rlimit r;
    if (getrlimit(RLIMIT_NOFILE, &r) == 0 && r.rlim_cur != RLIM_INFINITY && r.rlim_cur < n) {
        r.rlim_cur = r.rlim_max == RLIM_INFINITY || r.rlim_max >= n ? (rlim_t)n : r.rlim_max;
        setrlimit(RLIMIT_NOFILE, &r);
    }
#endif
}

/* ------------------------------------------------------------------ files */

#define FILE_MAX_PATH 4096

#if defined(_WIN32)

struct anet_file {
    HANDLE h;
};

static WCHAR *wide(const char *s, int *rc) { /* NULL: *rc says why */
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s, -1, NULL, 0);
    WCHAR *w;
    *rc = n <= 0 || n > FILE_MAX_PATH ? ANET_ERR_ARG : ANET_ERR_NOMEM;
    if (*rc == ANET_ERR_ARG || !(w = (WCHAR *)anet_alloc((size_t)n * sizeof *w))) return 0;
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, n);
    return w;
}

static HANDLE open_any(const WCHAR *w) {
    return CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS,
                       NULL);
}

static DWORD final_path(HANDLE h, WCHAR *buf, DWORD cap) {
    DWORD n = GetFinalPathNameByHandleW(h, buf, cap, 0 /* FILE_NAME_NORMALIZED | VOLUME_NAME_DOS */);
    return n && n < cap ? n : 0;
}

static int weq(const WCHAR *a, const WCHAR *b, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = (WCHAR)(x + 32);
        if (y >= 'A' && y <= 'Z') y = (WCHAR)(y + 32);
        if (x != y) return 0;
    }
    return 1;
}

int anet_file_open(anet_file **out, const char *root, const char *rel, uint64_t *size, int *kind) {
    WCHAR *rp, *fp;
    size_t rl = strlen(root), ll = strlen(rel), i;
    char *full;
    WCHAR *w;
    HANDLE hr, h;
    DWORD rn, fn;
    BY_HANDLE_FILE_INFORMATION fi;
    anet_file *f;
    int rc;
    *out = 0;
    if (!rl || rl + ll + 2 > FILE_MAX_PATH) return ANET_ERR_LIMIT;
    for (i = 0; i < ll; i++)
        if (rel[i] == ':' || rel[i] == '\\' || (unsigned char)rel[i] < 0x20) return ANET_ERR_ARG; /* no streams, drives or devices */
    if (!(rp = (WCHAR *)anet_alloc(2 * FILE_MAX_PATH * sizeof *rp))) return ANET_ERR_NOMEM;
    fp = rp + FILE_MAX_PATH;
    if (!(full = (char *)anet_alloc(rl + ll + 2))) {
        anet_free(rp);
        return ANET_ERR_NOMEM;
    }
    memcpy(full, root, rl);
    full[rl] = '\\';
    for (i = 0; i < ll; i++) full[rl + 1 + i] = rel[i] == '/' ? '\\' : rel[i];
    full[rl + 1 + ll] = 0;
    if (!(w = wide(root, &rc))) {
        anet_free(full);
        anet_free(rp);
        return rc;
    }
    hr = open_any(w);
    anet_free(w);
    rn = hr == INVALID_HANDLE_VALUE ? 0 : final_path(hr, rp, FILE_MAX_PATH);
    if (hr != INVALID_HANDLE_VALUE) CloseHandle(hr);
    w = wide(full, &rc);
    anet_free(full);
    if (!rn || !w) {
        rc = !w && rc == ANET_ERR_NOMEM ? rc : ANET_ERR_IO;
        anet_free(w);
        anet_free(rp);
        return rc;
    }
    h = open_any(w);
    anet_free(w);
    if (h == INVALID_HANDLE_VALUE) {
        anet_free(rp);
        return ANET_ERR_IO;
    }
    fn = final_path(h, fp, FILE_MAX_PATH);
    /* the file's real path must be the root's or below it: no link leads out */
    if (!fn || fn < rn || !weq(fp, rp, rn) || (fn > rn && fp[rn] != '\\' && rp[rn - 1] != '\\') || !GetFileInformationByHandle(h, &fi)) {
        CloseHandle(h);
        anet_free(rp);
        return ANET_ERR_ARG;
    }
    anet_free(rp);
    if (!(f = (anet_file *)anet_alloc(sizeof *f))) {
        CloseHandle(h);
        return ANET_ERR_NOMEM;
    }
    f->h = h;
    *kind = fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? ANET_FILE_DIR : ANET_FILE_REG;
    *size = (uint64_t)fi.nFileSizeHigh << 32 | fi.nFileSizeLow;
    *out = f;
    return ANET_OK;
}

int anet_file_read(anet_file *f, uint64_t off, void *buf, size_t n, size_t *got) {
    OVERLAPPED ov;
    DWORD k = 0;
    memset(&ov, 0, sizeof ov);
    ov.Offset = (DWORD)off, ov.OffsetHigh = (DWORD)(off >> 32);
    *got = 0;
    if (!ReadFile(f->h, buf, n > 0x100000u ? 0x100000u : (DWORD)n, &k, &ov) && GetLastError() != ERROR_HANDLE_EOF) return ANET_ERR_IO;
    *got = k;
    return ANET_OK;
}

void anet_file_close(anet_file *f) {
    if (!f) return;
    CloseHandle(f->h);
    anet_free(f);
}

int anet_os_read_file(const char *path, size_t max, char **data, size_t *len) {
    int rc;
    WCHAR *w = wide(path, &rc);
    HANDLE h;
    LARGE_INTEGER sz;
    char *b;
    DWORD got = 0;
    *data = 0, *len = 0;
    if (!w) return rc;
    h = CreateFileW(w, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    anet_free(w);
    if (h == INVALID_HANDLE_VALUE) return ANET_ERR_IO;
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || (uint64_t)sz.QuadPart > max) {
        CloseHandle(h);
        return sz.QuadPart > 0 && (uint64_t)sz.QuadPart > max ? ANET_ERR_LIMIT : ANET_ERR_IO;
    }
    if (!(b = (char *)anet_alloc((size_t)sz.QuadPart + 1))) {
        CloseHandle(h);
        return ANET_ERR_NOMEM;
    }
    if (sz.QuadPart && (!ReadFile(h, b, (DWORD)sz.QuadPart, &got, NULL) || got != (DWORD)sz.QuadPart)) {
        CloseHandle(h);
        anet_free(b);
        return ANET_ERR_IO;
    }
    CloseHandle(h);
    b[got] = 0;
    *data = b, *len = got;
    return ANET_OK;
}

int anet_os_hosts_path(char *buf, size_t cap) {
    char d[MAX_PATH];
    UINT n = GetSystemDirectoryA(d, MAX_PATH);
    static const char tail[] = "\\drivers\\etc\\hosts";
    if (!n || n >= MAX_PATH || n + sizeof tail > cap) return ANET_ERR_IO;
    memcpy(buf, d, n);
    memcpy(buf + n, tail, sizeof tail);
    return ANET_OK;
}

typedef ULONG(WINAPI *gaa_fn)(ULONG, ULONG, PVOID, PIP_ADAPTER_ADDRESSES, PULONG);
typedef LONG(WINAPI *reg_open_fn)(HKEY, LPCSTR, DWORD, REGSAM, PHKEY);
typedef LONG(WINAPI *reg_query_fn)(HKEY, LPCSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LONG(WINAPI *reg_close_fn)(HKEY);

static void add_server(anet_addr *out, size_t max, size_t *n, const anet_addr *a) {
    size_t i;
    if (a->family == ANET_AF_INET6 && a->ip[0] == 0xfe && (a->ip[1] & 0xc0) == 0xc0) return; /* fec0::/10 placeholders */
    for (i = 0; i < *n; i++)
        if (out[i].family == a->family && !memcmp(out[i].ip, a->ip, 16)) return;
    if (*n < max) out[(*n)++] = *a;
}

static void servers_from_text(const char *t, anet_addr *out, size_t max, size_t *n) {
    while (*t) {
        char one[64];
        size_t k = 0;
        anet_addr a;
        while (*t == ' ' || *t == ',' || *t == ';') t++;
        while (*t && *t != ' ' && *t != ',' && *t != ';' && k < sizeof one - 1) one[k++] = *t++;
        one[k] = 0;
        while (*t && *t != ' ' && *t != ',' && *t != ';') t++;
        if (k && anet_addr_parse(&a, one, 53) == ANET_OK) add_server(out, max, n, &a);
    }
}

int anet_os_dns_servers(anet_addr *out, size_t max, size_t *n) {
    HMODULE m;
    *n = 0;
    if ((m = sys_dll("iphlpapi.dll")) != NULL) {
        gaa_fn gaa = (gaa_fn)(void (*)(void))GetProcAddress(m, "GetAdaptersAddresses");
        ULONG len = 16384, rc = ERROR_BUFFER_OVERFLOW;
        IP_ADAPTER_ADDRESSES *buf = 0, *a;
        int tries;
        for (tries = 0; gaa && tries < 4 && rc == ERROR_BUFFER_OVERFLOW; tries++) {
            anet_free(buf);
            if (!(buf = (IP_ADAPTER_ADDRESSES *)anet_alloc(len))) break;
            rc = gaa(AF_UNSPEC, 0x0002 | 0x0004 | 0x0020 /* skip anycast, multicast, friendly name */, NULL, buf, &len);
        }
        if (buf && rc == NO_ERROR) {
            for (a = buf; a; a = a->Next) {
                IP_ADAPTER_DNS_SERVER_ADDRESS *d;
                if (a->OperStatus != IfOperStatusUp || a->IfType == IF_TYPE_SOFTWARE_LOOPBACK) continue;
                for (d = a->FirstDnsServerAddress; d; d = d->Next) {
                    anet_addr x;
                    if (!d->Address.lpSockaddr) continue;
                    anet_sa_get((const struct sockaddr_storage *)(const void *)d->Address.lpSockaddr, &x);
                    if (!x.family) continue;
                    x.port = 53;
                    add_server(out, max, n, &x);
                }
            }
        }
        anet_free(buf);
        FreeLibrary(m);
    }
    if (!*n && (m = sys_dll("advapi32.dll")) != NULL) { /* the registry, as the last resort */
        reg_open_fn ro = (reg_open_fn)(void (*)(void))GetProcAddress(m, "RegOpenKeyExA");
        reg_query_fn rq = (reg_query_fn)(void (*)(void))GetProcAddress(m, "RegQueryValueExA");
        reg_close_fn rcl = (reg_close_fn)(void (*)(void))GetProcAddress(m, "RegCloseKey");
        HKEY k;
        if (ro && rq && rcl && ro(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters", 0, KEY_READ, &k) == 0) {
            static const char *const names[2] = {"NameServer", "DhcpNameServer"};
            int i;
            for (i = 0; i < 2; i++) {
                char v[512];
                DWORD type = 0, vl = sizeof v - 1;
                if (rq(k, names[i], NULL, &type, (LPBYTE)v, &vl) == 0 && type == REG_SZ) {
                    v[vl < sizeof v ? vl : sizeof v - 1] = 0;
                    servers_from_text(v, out, max, n);
                }
            }
            rcl(k);
        }
        FreeLibrary(m);
    }
    return *n ? ANET_OK : ANET_ERR_DNS;
}

#else

struct anet_file {
    int fd;
};

int anet_file_open(anet_file **out, const char *root, const char *rel, uint64_t *size, int *kind) {
    size_t rl = strlen(root), ll = strlen(rel);
    char *full, *rr = 0, *rf = 0;
    struct stat st;
    int fd = -1, rc = ANET_ERR_ARG;
    anet_file *f;
    *out = 0;
    if (!rl || rl + ll + 2 > FILE_MAX_PATH) return ANET_ERR_LIMIT;
    if (!(full = (char *)anet_alloc(rl + ll + 2))) return ANET_ERR_NOMEM;
    memcpy(full, root, rl);
    full[rl] = '/';
    memcpy(full + rl + 1, rel, ll + 1);
    rr = realpath(root, NULL);
    rf = realpath(full, NULL);
    anet_free(full);
    if (!rr || !rf) {
        rc = ANET_ERR_IO;
    } else {
        size_t n = strlen(rr);
        /* the real path must be the root's or below it: no link leads out */
        if (!strncmp(rf, rr, n) && (rf[n] == 0 || rf[n] == '/' || (n == 1 && rr[0] == '/'))) {
            fd = open(rf, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
            rc = fd < 0 ? ANET_ERR_IO : ANET_OK;
        }
    }
    free(rr);
    free(rf);
    if (rc) return rc;
    f = (anet_file *)anet_alloc(sizeof *f);
    if (!f || fstat(fd, &st) != 0) {
        rc = f ? ANET_ERR_IO : ANET_ERR_NOMEM;
        anet_free(f);
        close(fd);
        return rc;
    }
    f->fd = fd;
    *kind = S_ISDIR(st.st_mode) ? ANET_FILE_DIR : S_ISREG(st.st_mode) ? ANET_FILE_REG : 0;
    *size = (uint64_t)st.st_size;
    if (!*kind) {
        anet_file_close(f);
        return ANET_ERR_ARG;
    }
    *out = f;
    return ANET_OK;
}

int anet_file_read(anet_file *f, uint64_t off, void *buf, size_t n, size_t *got) {
    ssize_t k;
    *got = 0;
    do k = pread(f->fd, buf, n > 0x100000u ? 0x100000u : n, (off_t)off);
    while (k < 0 && errno == EINTR);
    if (k < 0) return ANET_ERR_IO;
    *got = (size_t)k;
    return ANET_OK;
}

void anet_file_close(anet_file *f) {
    if (!f) return;
    close(f->fd);
    anet_free(f);
}

int anet_os_read_file(const char *path, size_t max, char **data, size_t *len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    struct stat st;
    char *b;
    size_t got = 0;
    *data = 0, *len = 0;
    if (fd < 0) return ANET_ERR_IO;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return ANET_ERR_IO;
    }
    if (!S_ISREG(st.st_mode) || (uint64_t)st.st_size > max) {
        close(fd);
        return S_ISREG(st.st_mode) ? ANET_ERR_LIMIT : ANET_ERR_IO;
    }
    if (!(b = (char *)anet_alloc((size_t)st.st_size + 1))) {
        close(fd);
        return ANET_ERR_NOMEM;
    }
    while (got < (size_t)st.st_size) {
        ssize_t k = read(fd, b + got, (size_t)st.st_size - got);
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) break;
        got += (size_t)k;
    }
    close(fd);
    b[got] = 0;
    *data = b, *len = got;
    return ANET_OK;
}

int anet_os_hosts_path(char *buf, size_t cap) { return anet_copy(buf, cap, "/etc/hosts", 10); }

int anet_os_dns_servers(anet_addr *out, size_t max, size_t *n) {
    char *t, *line;
    size_t len;
    *n = 0;
    if (anet_os_read_file("/etc/resolv.conf", 65536, &t, &len) != ANET_OK) return ANET_ERR_DNS;
    for (line = t; *line;) {
        char *e = strchr(line, '\n');
        if (e) *e = 0;
        if (!strncmp(line, "nameserver", 10) && (line[10] == ' ' || line[10] == '\t')) {
            char *v = line + 10, *w;
            anet_addr a;
            while (*v == ' ' || *v == '\t') v++;
            for (w = v; *w && *w != ' ' && *w != '\t' && *w != '\r' && *w != '#'; w++) {}
            *w = 0;
            if (anet_addr_parse(&a, v, 53) == ANET_OK && *n < max) out[(*n)++] = a;
        }
        if (!e) break;
        line = e + 1;
    }
    anet_free(t);
    return *n ? ANET_OK : ANET_ERR_DNS;
}

#endif
