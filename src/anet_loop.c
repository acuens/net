/*
 * anet_loop.c - one event loop for thousands of sockets, pipes and timers. Operations are started
 * and called back when they are done (a proactor), the same way over four backends:
 *
 *   iocp       Windows: overlapped operations on an I/O completion port, documented calls only
 *   io_uring   Linux 5.11 or later, by its two system calls, no liburing
 *   epoll      Linux without it; level-triggered
 *   kqueue     macOS and the BSDs
 *
 * iocp and io_uring do the operations themselves. epoll and kqueue say when a handle is ready; the
 * operation is then done here with a non-blocking call (and tried once before anything waits).
 *
 * The engine is the same for all: slots in slabs that never move, so the system can hold on to an
 * operation (OVERLAPPED, msghdr, addresses) and callbacks can grow every table; ids of a generation
 * and a slot; a binary heap of timers. Backends call nobody back: they put what is done into a queue, and
 * only the end of a turn empties it. A slot is free again when the system has given its
 * operation back, never before.
 */
#include "anet_os.h"

#if defined(_WIN32)
#include <mswsock.h>
#elif defined(__linux__)
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#else
#include <sys/event.h>
#include <time.h>
#endif

#define LOAD(p) __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define STORE(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define SWAP(p, v) __atomic_exchange_n((p), (v), __ATOMIC_ACQ_REL)

#define BATCH 64           /* events taken from the system at once */
#define CHUNK 0x40000000u  /* one system call moves at most this */
#define PIPE_CHUNK 0x10000u
#define DRAIN_MS 10000     /* anet_loop_free waits this long for the system at most */

int anet_loop_prefer; /* see anet_internal.h */

/* ------------------------------------------------------------------ slots */

#define SLAB 64u
#define IDX_BITS 28 /* of the lower half of an id; the kind above them: an id of another kind is never found */
#define IDX_MASK ((1u << IDX_BITS) - 1)
#define T_HANDLE (1u << IDX_BITS)
#define T_OP (2u << IDX_BITS)
#define T_TIMER (3u << IDX_BITS)

typedef struct slot { /* the head of everything with an id */
    struct slot *next;
    uint32_t gen, idx;
    int live;
} slot;

typedef struct pool {
    uint8_t **slab;
    uint32_t n, room; /* slabs, and entries slab has room for */
    uint32_t live, max;
    uint32_t tag;
    size_t size;
    slot *free;
} pool;

static uint64_t id_of(const pool *p, const slot *s) { return (uint64_t)s->gen << 32 | p->tag | s->idx; }

static void *find(const pool *p, uint64_t id) {
    uint32_t low = (uint32_t)id, i = low & IDX_MASK;
    slot *s;
    if ((low & ~IDX_MASK) != p->tag || i / SLAB >= p->n) return 0;
    s = (slot *)(void *)(p->slab[i / SLAB] + i % SLAB * p->size);
    return s->live && s->gen == (uint32_t)(id >> 32) ? s : 0;
}

/* an array of pointers with n of *room used: room for one more */
static int more(void *arr, uint32_t n, uint32_t *room) {
    void **p, **old;
    size_t want = *room ? (size_t)*room * 2 : 16;
    if (n < *room) return ANET_OK;
    if (want > SIZE_MAX / sizeof *p || want > UINT32_MAX) return ANET_ERR_LIMIT;
    if (!(p = (void **)anet_alloc(want * sizeof *p))) return ANET_ERR_NOMEM;
    memcpy(&old, arr, sizeof old);
    if (n) memcpy(p, old, n * sizeof *p);
    anet_free(old);
    memcpy(arr, &p, sizeof p);
    *room = (uint32_t)want;
    return ANET_OK;
}

static void *take(pool *p, int *rc) {
    slot *s;
    if (p->live >= p->max) {
        *rc = ANET_ERR_LIMIT;
        return 0;
    }
    if (!p->free) {
        uint8_t *b;
        uint32_t i;
        if ((*rc = more(&p->slab, p->n, &p->room)) != 0) return 0;
        if (!(b = (uint8_t *)anet_zalloc(SLAB * p->size))) {
            *rc = ANET_ERR_NOMEM;
            return 0;
        }
        for (i = SLAB; i--;) {
            s = (slot *)(void *)(b + i * p->size);
            s->gen = 1, s->idx = p->n * SLAB + i;
            s->next = p->free, p->free = s;
        }
        p->slab[p->n++] = b;
    }
    s = p->free, p->free = s->next;
    s->live = 1, p->live++;
    *rc = ANET_OK;
    return s;
}

static void give(pool *p, slot *s) {
    s->live = 0, p->live--;
    if (!++s->gen) s->gen = 1; /* 0 would make an id of 0 possible */
    s->next = p->free, p->free = s;
}

/* the slot at i, live or not; NULL past the end */
static void *at(const pool *p, uint32_t i) { return i / SLAB < p->n ? (void *)(p->slab[i / SLAB] + i % SLAB * p->size) : 0; }

/* ------------------------------------------------------------------ what a loop holds */

/* even: the reading side of a handle, odd: the writing side */
enum { OP_ACCEPT, OP_CONNECT, OP_READ, OP_WRITE, OP_RECVFROM, OP_SENDTO };
#define SIDE(kind) ((kind) & 1)
enum { QUEUED, BUSY, DONE }; /* behind another one, at work, waiting to be called back */

typedef struct extra { /* what else the system reads and writes meanwhile; stays with the slot */
    struct sockaddr_storage ss;
    socklen_t len;
#if defined(_WIN32)
    uint64_t pair[(2 * (sizeof(struct sockaddr_storage) + 16) + 7) / 8]; /* AcceptEx */
#else
    struct msghdr mh;
    struct iovec iov;
#endif
} extra;

typedef struct op {
    slot s;
    struct hnd *h;
    struct op *prev, *next; /* in the queue of its side, then in the loop's of those done */
    int kind, state, status;
    int cancel;
    int waited;             /* readiness was waited for */
    int poll;               /* io_uring: what is in flight is a poll, not the operation */
    int owed;               /* io_uring: 1 not in the ring yet, 2 its cancellation is not */
    uint8_t *buf;
    size_t len, n;
    union {
        anet_io_cb io;
        anet_accept_cb accept;
        anet_connect_cb connect;
        anet_dgram_cb dgram;
    } cb;
    void *user;
    anet_sock *client;
    extra *x;
#if defined(_WIN32)
    OVERLAPPED ov;
    DWORD flags;
#endif
} op;

typedef struct opq {
    op *head, *tail;
} opq;

typedef struct hnd {
    slot s;
    anet_sock *sock;
    opq q[2];
    uint32_t nops;  /* not called back yet */
    unsigned armed; /* epoll, kqueue: 1 reading, 2 writing watched */
    int closing;    /* 2: in the queue of those to close */
    anet_close_cb on_close;
    void *user;
    struct hnd *next;
} hnd;

typedef struct timer {
    slot s;
    uint64_t due, repeat, seq;
    uint32_t pos; /* in the heap */
    anet_timer_cb cb;
    void *user;
} timer;

#if defined(__linux__)

/* the interface of Linux, as in <linux/io_uring.h>, which older systems lack */
struct io_uring_sqe {
    uint8_t opcode, flags;
    uint16_t ioprio;
    int32_t fd;
    uint64_t off, addr;
    uint32_t len, op_flags;
    uint64_t user_data;
    uint64_t rest[3];
};
struct io_uring_cqe {
    uint64_t user_data;
    int32_t res;
    uint32_t flags;
};
struct io_sqring_offsets {
    uint32_t head, tail, ring_mask, ring_entries, flags, dropped, array, resv1;
    uint64_t user_addr;
};
struct io_cqring_offsets {
    uint32_t head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1;
    uint64_t user_addr;
};
struct io_uring_params {
    uint32_t sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd, resv[3];
    struct io_sqring_offsets sq_off;
    struct io_cqring_offsets cq_off;
};
struct io_uring_getevents_arg {
    uint64_t sigmask;
    uint32_t sigmask_sz, pad;
    uint64_t ts;
};
typedef char sqe_is_64_bytes[sizeof(struct io_uring_sqe) == 64 ? 1 : -1];
typedef char cqe_is_16_bytes[sizeof(struct io_uring_cqe) == 16 ? 1 : -1];
typedef char params_are_120_bytes[sizeof(struct io_uring_params) == 120 ? 1 : -1];
typedef char arg_is_24_bytes[sizeof(struct io_uring_getevents_arg) == 24 ? 1 : -1];

typedef struct ring {
    uint32_t *sq_head, *sq_tail, *sq_flags, *sq_array, *cq_head, *cq_tail;
    uint32_t sq_mask, sq_n, cq_mask;
    struct io_uring_sqe *sqes;
    struct io_uring_cqe *cqes;
    void *map;
    size_t map_n, sqes_n;
    int armed; /* the poll of the eventfd is in the ring */
} ring;

#endif

struct anet_loop {
    pool hs, os, ts;
    opq done;          /* operations to call back */
    hnd *shut, *shut_tail; /* handles to close */
    uint32_t ndone, nshut;
    timer **heap;
    uint32_t nheap, room;
    uint64_t seq;
    uint32_t held;     /* operations (and polls) the system holds */
    uint32_t owed;     /* operations with op.owed */
    int backend;
    int running, freeing, doomed, woken;
    int stop, waking;  /* any thread: atomic */
    uint64_t ticks, completions, fires;
#if defined(_WIN32)
    HANDLE port;
    uint64_t uid;
    LPFN_ACCEPTEX accept_ex[2]; /* by family: IPv4, IPv6 */
    LPFN_GETACCEPTEXSOCKADDRS accept_addrs[2];
    LPFN_CONNECTEX connect_ex[2];
#else
    int fd; /* the ring, the epoll or the kqueue */
#if defined(__linux__)
    int efd; /* an eventfd: anet_loop_wake */
    ring r;
#endif
#endif
};

static void put(opq *q, op *o) {
    o->next = 0, o->prev = q->tail;
    if (q->tail) q->tail->next = o;
    else q->head = o;
    q->tail = o;
}

static void pull(opq *q, op *o) {
    if (o->prev) o->prev->next = o->next;
    else q->head = o->next;
    if (o->next) o->next->prev = o->prev;
    else q->tail = o->prev;
}

/* out of its side's queue, into the loop's; n: the bytes moved */
static void finish(anet_loop *l, op *o, int status, size_t n) {
    pull(&o->h->q[SIDE(o->kind)], o);
    if (o->owed) o->owed = 0, l->owed--;
    o->state = DONE, o->status = status, o->n = n;
    put(&l->done, o), l->ndone++;
}

static void woke(anet_loop *l) { /* the wake-up is taken out of the system already: from here a new one goes in again */
    SWAP(&l->waking, 0);
    l->woken = 1;
}

/* ------------------------------------------------------------------ backends
 *
 *   be_open, be_close
 *   be_attach       a handle joins (Windows: its completion port)
 *   be_forget       before its socket is closed
 *   be_start        an operation goes to the system: 1 it waits, 0 it is done (finish was called)
 *   be_cancel       one that is BUSY: done now, or soon by the system
 *   be_wait         up to ms for events, and finish what is done
 *   be_wake         from any thread
 *   serial          operations of one side of the handle go one after another
 *
 * settle() takes what the system said about an operation: it is done, has to go again, or has to wait. */

enum { SETTLED, AGAIN, BLOCKED };

static int be_start(anet_loop *l, op *o);

/* the first of a side to the system, and the next when that is done at once */
static void kick(anet_loop *l, hnd *h, int side) {
    op *o;
    while ((o = h->q[side].head) != 0 && o->state == QUEUED) {
        if (o->cancel) finish(l, o, ANET_CLOSED, o->n);
        else if (o->kind == OP_WRITE && !o->len) finish(l, o, ANET_OK, 0); /* nothing to say to the system */
        else if (be_start(l, o)) break;
    }
}

#if defined(_WIN32)

static int be_open(anet_loop *l, int backend, uint32_t entries) {
    static uint64_t uids;
    (void)entries;
    if (backend != ANET_LOOP_AUTO && backend != ANET_LOOP_IOCP) return ANET_ERR_UNSUPPORTED;
    if (!(l->port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1))) return ANET_ERR_IO;
    l->uid = __atomic_add_fetch(&uids, 1, __ATOMIC_RELAXED); /* the handle of a port is used again, this is not */
    l->backend = ANET_LOOP_IOCP;
    return ANET_OK;
}

static void be_close(anet_loop *l) {
    if (l->port) CloseHandle(l->port);
}

static HANDLE os_handle(const anet_sock *s) { return s->fd != BAD_FD ? (HANDLE)s->fd : s->h; }

static int be_attach(anet_loop *l, anet_sock *s) {
    int rc;
    if (s->port && s->port != l->uid) return ANET_ERR_STATE; /* a pipe another loop accepted */
    if (s->fd == BAD_FD && (rc = anet_pipe_quiet(s)) != 0) return rc;
    if (!s->port) {
        if (!CreateIoCompletionPort(os_handle(s), l->port, 0, 0)) {
            rc = GetLastError() == ERROR_INVALID_PARAMETER ? ANET_ERR_STATE : ANET_ERR_IO;
            if (s->kind == ANET_SK_IPC_LISTEN) anet_pipe_listen(s);
            return rc;
        }
        s->port = l->uid;
    }
    return ANET_OK;
}

static void be_forget(anet_loop *l, hnd *h) { (void)l, (void)h; }

static int serial(const anet_loop *l, const hnd *h) {
    (void)l;
    return h->sock->kind != ANET_SK_UDP && h->sock->kind != ANET_SK_LISTEN;
}

static int ext_fn(anet_sock *s, GUID id, void *fn, size_t n) {
    DWORD got = 0;
    return WSAIoctl(s->fd, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof id, fn, (DWORD)n, &got, NULL, NULL) ? ANET_ERR_UNSUPPORTED : ANET_OK;
}

/* bound to some port, as ConnectEx and WSARecvFrom want it */
static void bind_any(anet_sock *s) {
    struct sockaddr_storage ss;
    socklen_t len = (socklen_t)sizeof ss;
    anet_addr a;
    if (getsockname(s->fd, (struct sockaddr *)&ss, &len) == 0) return;
    memset(&a, 0, sizeof a);
    a.family = s->family;
    if (anet_sa_put(&a, &ss, &len) == ANET_OK) bind(s->fd, (struct sockaddr *)&ss, len); /* a failure shows in the call that follows */
}

static int settle(anet_loop *l, op *o, DWORD e, size_t n) {
    anet_sock *s = o->h->sock;
    int f = s->family == ANET_AF_INET6, rc;
    int moves = o->kind == OP_READ || o->kind == OP_WRITE || o->kind == OP_RECVFROM || o->kind == OP_SENDTO;
    if (o->cancel) {
        finish(l, o, ANET_CLOSED, moves ? o->n + n : 0);
        return SETTLED;
    }
    if (e == ERROR_OPERATION_ABORTED) return AGAIN; /* nobody here asked for that */
    switch (o->kind) {
    case OP_ACCEPT:
        if (s->kind == ANET_SK_IPC_LISTEN) {
            if (e && e != ERROR_PIPE_CONNECTED && e != ERROR_NO_DATA) rc = ANET_ERR_IO;
            else rc = anet_pipe_take(s, &o->client); /* the listener has a new instance now, which launch() gives to the port */
        } else if (e) {
            anet_sock_close(o->client), o->client = 0;
            if (e == WSAECONNRESET || e == WSAECONNABORTED || e == ERROR_NETNAME_DELETED) return AGAIN; /* that client is gone: the next */
            rc = e == ERROR_OUTOFMEMORY ? ANET_ERR_NOMEM : ANET_ERR_IO;
        } else {
            const DWORD half = sizeof(struct sockaddr_storage) + 16;
            struct sockaddr *here = 0, *there = 0;
            INT hl = 0, tl = 0;
            anet_addr a;
            setsockopt(o->client->fd, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (const char *)&s->fd, sizeof s->fd);
            l->accept_addrs[f](o->x->pair, 0, half, half, &here, &hl, &there, &tl);
            memset(&o->x->ss, 0, sizeof o->x->ss);
            if (there && tl > 0 && (size_t)tl <= sizeof o->x->ss) memcpy(&o->x->ss, there, (size_t)tl);
            anet_sa_get(&o->x->ss, &a);
            o->client->family = a.family;
            rc = ANET_OK;
        }
        finish(l, o, rc, 0);
        break;
    case OP_CONNECT:
        if (!e) setsockopt(s->fd, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0);
        finish(l, o, e ? anet_connect_error((int)e) : ANET_OK, 0);
        break;
    case OP_READ:
        if (!e && !n && s->kind == ANET_SK_IPC) return AGAIN; /* somebody wrote no bytes */
        if (!e) rc = n ? ANET_OK : ANET_CLOSED;
        else rc = e == ERROR_BROKEN_PIPE || e == ERROR_PIPE_NOT_CONNECTED || e == ERROR_NO_DATA ? ANET_CLOSED : ANET_ERR_IO;
        if (rc == ANET_CLOSED) s->eof = 1;
        finish(l, o, rc, e ? 0 : n);
        break;
    case OP_WRITE:
        o->n += e ? 0 : n;
        if (!e && o->n < o->len && n) return AGAIN;
        finish(l, o, o->n < o->len ? ANET_ERR_IO : ANET_OK, o->n);
        break;
    case OP_RECVFROM:
        if (e == WSAECONNRESET || e == WSAENETRESET) return AGAIN; /* about a datagram sent before */
        finish(l, o, !e ? ANET_OK : e == WSAEMSGSIZE ? ANET_ERR_LIMIT : ANET_ERR_IO, e == WSAEMSGSIZE ? o->len : e ? 0 : n);
        break;
    default: finish(l, o, e ? ANET_ERR_IO : ANET_OK, e ? 0 : n); break;
    }
    return SETTLED;
}

/* one call; its error, ERROR_IO_PENDING when the port will tell (also when it was done at once: there is one way only) */
static DWORD launch(anet_loop *l, op *o) {
    anet_sock *s = o->h->sock;
    const DWORD half = sizeof(struct sockaddr_storage) + 16;
    int f = s->family == ANET_AF_INET6, pipe = s->fd == BAD_FD, ok = 0, rc;
    DWORD got = 0;
    WSABUF b;
    memset(&o->ov, 0, sizeof o->ov);
    o->flags = 0;
    b.buf = o->n ? (char *)o->buf + o->n : (char *)o->buf; /* an accept has none */
    b.len = (ULONG)ANET_MIN(o->len - o->n, pipe ? PIPE_CHUNK : CHUNK);
    switch (o->kind) {
    case OP_ACCEPT:
        if (pipe) {
            if (!s->port && !CreateIoCompletionPort(s->h, l->port, 0, 0)) return ERROR_NOT_SUPPORTED;
            s->port = l->uid;
            ok = ConnectNamedPipe(s->h, &o->ov);
            break;
        }
        if (!l->accept_ex[f]) {
            const GUID g = WSAID_ACCEPTEX, h = WSAID_GETACCEPTEXSOCKADDRS;
            LPFN_ACCEPTEX fn;
            if (ext_fn(s, h, &l->accept_addrs[f], sizeof l->accept_addrs[f]) || ext_fn(s, g, &fn, sizeof fn)) return ERROR_NOT_SUPPORTED;
            l->accept_ex[f] = fn;
        }
        if ((rc = anet_tcp_open(&o->client, s->family)) != 0) return rc == ANET_ERR_NOMEM ? ERROR_OUTOFMEMORY : ERROR_TOO_MANY_OPEN_FILES;
        o->client->fresh = 0;
        ok = l->accept_ex[f](s->fd, o->client->fd, o->x->pair, 0, half, half, &got, &o->ov);
        break;
    case OP_CONNECT:
        if (!l->connect_ex[f]) {
            const GUID g = WSAID_CONNECTEX;
            LPFN_CONNECTEX fn;
            if (ext_fn(s, g, &fn, sizeof fn)) return ERROR_NOT_SUPPORTED;
            l->connect_ex[f] = fn;
        }
        bind_any(s);
        ok = l->connect_ex[f](s->fd, (struct sockaddr *)&o->x->ss, o->x->len, NULL, 0, NULL, &o->ov);
        break;
    case OP_READ: ok = pipe ? ReadFile(s->h, b.buf, b.len, NULL, &o->ov) : !WSARecv(s->fd, &b, 1, NULL, &o->flags, &o->ov, NULL); break;
    case OP_WRITE: ok = pipe ? WriteFile(s->h, b.buf, b.len, NULL, &o->ov) : !WSASend(s->fd, &b, 1, NULL, 0, &o->ov, NULL); break;
    case OP_RECVFROM:
        bind_any(s);
        o->x->len = (socklen_t)sizeof o->x->ss;
        ok = !WSARecvFrom(s->fd, &b, 1, NULL, &o->flags, (struct sockaddr *)&o->x->ss, &o->x->len, &o->ov, NULL);
        break;
    default: ok = !WSASendTo(s->fd, &b, 1, NULL, 0, (struct sockaddr *)&o->x->ss, o->x->len, &o->ov, NULL); break;
    }
    return ok ? ERROR_IO_PENDING : pipe ? GetLastError() : (DWORD)WSAGetLastError();
}

static int be_start(anet_loop *l, op *o) {
    DWORD e;
    do {
        if ((e = launch(l, o)) == ERROR_IO_PENDING) {
            o->state = BUSY, l->held++;
            return 1;
        }
    } while (settle(l, o, e, 0) != SETTLED);
    return 0;
}

static void be_cancel(anet_loop *l, op *o) {
    (void)l;
    CancelIoEx(os_handle(o->h->sock), &o->ov); /* not found: it is done, its packet on the way */
}

static int be_wait(anet_loop *l, int ms) {
    OVERLAPPED_ENTRY ev[BATCH];
    ULONG n = 0, i;
    if (!GetQueuedCompletionStatusEx(l->port, ev, BATCH, &n, (DWORD)ms, FALSE)) return GetLastError() == WAIT_TIMEOUT ? ANET_OK : ANET_ERR_IO;
    for (i = 0; i < n; i++) {
        op *o;
        hnd *h;
        DWORD e = 0, got = 0, fl = 0;
        int side;
        if (!ev[i].lpOverlapped) {
            woke(l);
            continue;
        }
        o = (op *)(void *)((uint8_t *)ev[i].lpOverlapped - offsetof(op, ov));
        h = o->h, side = SIDE(o->kind);
        l->held--;
        if (o->ov.Internal) { /* an NTSTATUS: the error it stands for */
            if (h->sock->fd != BAD_FD) e = WSAGetOverlappedResult(h->sock->fd, &o->ov, &got, FALSE, &fl) ? 0 : (DWORD)WSAGetLastError();
            else e = GetOverlappedResult(h->sock->h, &o->ov, &got, FALSE) ? 0 : GetLastError();
        }
        if (settle(l, o, e, ev[i].dwNumberOfBytesTransferred) != SETTLED) o->state = QUEUED, be_start(l, o);
        if (serial(l, h)) kick(l, h, side);
    }
    return ANET_OK;
}

static int be_wake(anet_loop *l) { return PostQueuedCompletionStatus(l->port, 0, 0, NULL) ? ANET_OK : ANET_ERR_IO; }

/* the end of a handle whose operations the system still holds */
static void hang_up(anet_sock *s) {
    if (s->fd != BAD_FD) closesocket(s->fd), s->fd = BAD_FD;
    if (s->h != INVALID_HANDLE_VALUE) CloseHandle(s->h), s->h = INVALID_HANDLE_VALUE;
}

#else

/* an accepted descriptor as a socket of its own */
static void adopt(anet_loop *l, op *o, int fd) {
    int ipc = o->h->sock->kind == ANET_SK_IPC_LISTEN, rc = ANET_OK;
    anet_addr a;
    anet_sa_get(&o->x->ss, &a);
    if (!ipc) anet_fd_nodelay(fd);
    if (anet_fd_setup(fd)) rc = ANET_ERR_IO;
    else if (!(o->client = anet_sock_new(ipc ? ANET_SK_IPC : ANET_SK_TCP, a.family, fd))) rc = ANET_ERR_NOMEM;
    if (rc) close(fd);
    finish(l, o, rc, 0);
}

static void message(op *o) {
    extra *x = o->x;
    memset(&x->mh, 0, sizeof x->mh);
    x->iov.iov_base = o->buf, x->iov.iov_len = o->len;
    x->mh.msg_iov = &x->iov, x->mh.msg_iovlen = 1;
    x->mh.msg_name = &x->ss, x->mh.msg_namelen = o->kind == OP_RECVFROM ? (socklen_t)sizeof x->ss : x->len;
}

/* the operation as a non-blocking call: what it returns, or -errno */
static long call(op *o) {
    int fd = o->h->sock->fd;
    size_t k = ANET_MIN(o->len - o->n, CHUNK);
    long r;
    switch (o->kind) {
    case OP_ACCEPT:
        o->x->len = (socklen_t)sizeof o->x->ss;
        r = accept(fd, (struct sockaddr *)&o->x->ss, &o->x->len);
        break;
    case OP_CONNECT:
        if (o->waited) { /* how the one under way ended */
            int e = 0;
            socklen_t n = (socklen_t)sizeof e;
            r = getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &n);
            if (!r) return -(long)e;
        } else {
            r = connect(fd, (struct sockaddr *)&o->x->ss, o->x->len);
        }
        break;
    case OP_READ: r = (long)recv(fd, o->buf, k, 0); break;
    case OP_WRITE: r = (long)send(fd, o->buf + o->n, k, SEND_FLAGS); break;
    case OP_RECVFROM: message(o), r = (long)recvmsg(fd, &o->x->mh, 0); break;
    default: message(o), r = (long)sendmsg(fd, &o->x->mh, SEND_FLAGS); break;
    }
    return r < 0 ? -(long)errno : r;
}

static int settle(anet_loop *l, op *o, long r) {
    if (o->cancel) {
        if (o->kind == OP_ACCEPT && r >= 0) close((int)r);
        finish(l, o, ANET_CLOSED, o->kind != OP_ACCEPT && o->kind != OP_CONNECT && r > 0 ? o->n + (size_t)r : o->n);
        return SETTLED;
    }
    /* ECANCELED: the thread that started it ended, not our doing */
    if (r == -EINTR || r == -ECANCELED || (o->kind == OP_ACCEPT && r == -ECONNABORTED) || (o->kind == OP_RECVFROM && r == -ECONNREFUSED)) return AGAIN;
    if (r == -EAGAIN || r == -EWOULDBLOCK || (o->kind == OP_CONNECT && (r == -EINPROGRESS || r == -EALREADY))) return BLOCKED;
    switch (o->kind) {
    case OP_ACCEPT:
        if (r < 0) finish(l, o, ANET_ERR_IO, 0);
        else adopt(l, o, (int)r);
        break;
    case OP_CONNECT: finish(l, o, r < 0 && r != -EISCONN ? anet_connect_error((int)-r) : ANET_OK, 0); break;
    case OP_READ:
        if (!r) o->h->sock->eof = 1;
        finish(l, o, r > 0 ? ANET_OK : r ? ANET_ERR_IO : ANET_CLOSED, r > 0 ? (size_t)r : 0);
        break;
    case OP_WRITE:
        if (r > 0) o->n += (size_t)r;
        if (r > 0 && o->n < o->len) return AGAIN;
        finish(l, o, o->n < o->len ? ANET_ERR_IO : ANET_OK, o->n);
        break;
    case OP_RECVFROM: finish(l, o, r < 0 ? ANET_ERR_IO : o->x->mh.msg_flags & MSG_TRUNC ? ANET_ERR_LIMIT : ANET_OK, r < 0 ? 0 : (size_t)r); break;
    default: finish(l, o, r < 0 ? ANET_ERR_IO : ANET_OK, r < 0 ? 0 : (size_t)r); break;
    }
    return SETTLED;
}

static void hang_up(anet_sock *s) { shutdown(s->fd, SHUT_RDWR); }

/* ---- readiness: epoll, kqueue */

/* watch what a handle waits for: 1 reading, 2 writing. Nothing: it leaves the set (an error or a
   hang-up is reported as long as it is in there, wanted or not) */
static int watch(anet_loop *l, hnd *h, unsigned want) {
    uint64_t id = id_of(&l->hs, &h->s);
    int fd = h->sock->fd;
    if (want == h->armed) return ANET_OK;
#if defined(__linux__)
    {
        struct epoll_event e;
        memset(&e, 0, sizeof e);
        e.events = (want & 1 ? (uint32_t)EPOLLIN : 0) | (want & 2 ? (uint32_t)EPOLLOUT : 0), e.data.u64 = id;
        if (epoll_ctl(l->fd, !want ? EPOLL_CTL_DEL : h->armed ? EPOLL_CTL_MOD : EPOLL_CTL_ADD, fd, &e) != 0) return ANET_ERR_IO;
    }
#else
    {
        struct kevent e[2];
        int n = 0;
        unsigned diff = want ^ h->armed;
        if (diff & 1) {
            EV_SET(&e[n], (uintptr_t)fd, EVFILT_READ, want & 1 ? EV_ADD | EV_ENABLE : EV_DELETE, 0, 0, (void *)(uintptr_t)id);
            n++;
        }
        if (diff & 2) {
            EV_SET(&e[n], (uintptr_t)fd, EVFILT_WRITE, want & 2 ? EV_ADD | EV_ENABLE : EV_DELETE, 0, 0, (void *)(uintptr_t)id);
            n++;
        }
        if (kevent(l->fd, e, n, NULL, 0, NULL) != 0) return ANET_ERR_IO;
    }
#endif
    h->armed = want;
    return ANET_OK;
}

static int ready_start(anet_loop *l, op *o) {
    for (;;) {
        int k = settle(l, o, call(o));
        if (k == SETTLED) return 0;
        if (k == AGAIN) continue;
        o->waited = 1;
        if (watch(l, o->h, o->h->armed | 1u << SIDE(o->kind)) != ANET_OK) {
            finish(l, o, ANET_ERR_IO, o->n);
            return 0;
        }
        o->state = BUSY;
        return 1;
    }
}

/* a handle is ready: on with what waited for it. What nobody waited for is watched no longer (only now: the
   next read mostly comes before the next event, and needs no change then) */
static void ready(anet_loop *l, uint64_t id, unsigned ev) {
    hnd *h = (hnd *)find(&l->hs, id);
    unsigned want;
    int side;
    if (!h) return;
    for (side = 0; side < 2; side++)
        if ((ev >> side & 1) && h->q[side].head) h->q[side].head->state = QUEUED, kick(l, h, side);
    want = (h->q[0].head ? 1u : 0) | (h->q[1].head ? 2u : 0);
    if (!want || (h->armed & ev & ~want)) watch(l, h, want);
}

#if defined(__linux__)

static int ready_wait(anet_loop *l, int ms) {
    struct epoll_event ev[BATCH];
    int i, n = epoll_wait(l->fd, ev, BATCH, ms);
    if (n < 0) return errno == EINTR ? ANET_OK : ANET_ERR_IO;
    for (i = 0; i < n; i++) {
        uint32_t e = ev[i].events;
        if (!ev[i].data.u64) {
            uint64_t v;
            while (read(l->efd, &v, sizeof v) < 0 && errno == EINTR) {}
            woke(l);
            continue;
        }
        ready(l, ev[i].data.u64, e & (EPOLLERR | EPOLLHUP) ? 3u : (e & EPOLLIN ? 1u : 0) | (e & EPOLLOUT ? 2u : 0));
    }
    return ANET_OK;
}

static int epoll_open(anet_loop *l) {
    struct epoll_event e;
    if ((l->fd = epoll_create1(EPOLL_CLOEXEC)) < 0) return ANET_ERR_IO;
    memset(&e, 0, sizeof e);
    e.events = EPOLLIN; /* data 0: no handle has this id */
    return epoll_ctl(l->fd, EPOLL_CTL_ADD, l->efd, &e) ? ANET_ERR_IO : ANET_OK;
}

/* ---- io_uring */

#define RING_SETUP 425 /* system calls, the same numbers on x86-64 and ARM64 */
#define RING_ENTER 426
#define SETUP_CQSIZE 8u
#define SETUP_CLAMP 16u
/* one mapping, no completion lost, submissions copied, poll instead of a thread for what would block, a timeout for enter */
#define FEATURES (1u | 2u | 4u | 32u | 256u)
#define ENTER_GETEVENTS 1u
#define ENTER_EXT_ARG 8u
#define SQ_CQ_OVERFLOW 2u
#define R_POLL_ADD 6
#define R_SENDMSG 9
#define R_RECVMSG 10
#define R_ACCEPT 13
#define R_CANCEL 14
#define R_CONNECT 16
#define R_SEND 26
#define R_RECV 27
#define UD_NONE 0u /* user_data beside the ids of operations: a cancellation's, */
#define UD_WAKE 1u /* the eventfd's */

static int ring_open(anet_loop *l, uint32_t entries) {
    struct io_uring_params p;
    ring *r = &l->r;
    size_t a, b;
    uint8_t *m;
    void *q;
    memset(&p, 0, sizeof p);
    p.flags = SETUP_CQSIZE | SETUP_CLAMP, p.cq_entries = ANET_MAX(entries * 4, 2048);
    if ((l->fd = (int)syscall(RING_SETUP, entries, &p)) < 0) return errno == ENOMEM ? ANET_ERR_NOMEM : ANET_ERR_UNSUPPORTED;
    if ((p.features & FEATURES) != FEATURES) return ANET_ERR_UNSUPPORTED;
    a = p.sq_off.array + p.sq_entries * sizeof(uint32_t), b = p.cq_off.cqes + p.cq_entries * sizeof(struct io_uring_cqe);
    r->map_n = ANET_MAX(a, b), r->sqes_n = p.sq_entries * sizeof(struct io_uring_sqe);
    if ((q = mmap(0, r->map_n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, l->fd, 0)) == MAP_FAILED) return ANET_ERR_NOMEM;
    r->map = q, m = (uint8_t *)q;
    if ((q = mmap(0, r->sqes_n, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, l->fd, 0x10000000)) == MAP_FAILED) return ANET_ERR_NOMEM;
    r->sqes = (struct io_uring_sqe *)q;
#define AT(off) ((uint32_t *)(void *)(m + (off)))
    r->sq_head = AT(p.sq_off.head), r->sq_tail = AT(p.sq_off.tail), r->sq_flags = AT(p.sq_off.flags), r->sq_array = AT(p.sq_off.array);
    r->cq_head = AT(p.cq_off.head), r->cq_tail = AT(p.cq_off.tail);
    r->sq_mask = *AT(p.sq_off.ring_mask), r->sq_n = p.sq_entries, r->cq_mask = *AT(p.cq_off.ring_mask);
#undef AT
    r->cqes = (struct io_uring_cqe *)(void *)(m + p.cq_off.cqes);
    return ANET_OK;
}

/* back to what a loop is before be_open: epoll may be next */
static void ring_close(anet_loop *l) {
    if (l->r.sqes) munmap(l->r.sqes, l->r.sqes_n);
    if (l->r.map) munmap(l->r.map, l->r.map_n);
    if (l->fd >= 0) close(l->fd);
    memset(&l->r, 0, sizeof l->r);
    l->fd = -1;
}

/* submissions to the system, and wait: ms < 0 for nothing, else for one completion at most that long */
static long ring_enter(anet_loop *l, int ms) {
    ring *r = &l->r;
    struct io_uring_getevents_arg a;
    int64_t ts[2]; /* struct __kernel_timespec */
    uint32_t n = *r->sq_tail - LOAD(r->sq_head);
    if (ms < 0) return syscall(RING_ENTER, l->fd, n, 0, 0, NULL, 0);
    memset(&a, 0, sizeof a);
    ts[0] = ms / 1000, ts[1] = (int64_t)(ms % 1000) * 1000000;
    a.ts = (uint64_t)(uintptr_t)ts;
    return syscall(RING_ENTER, l->fd, n, ms > 0, ENTER_GETEVENTS | ENTER_EXT_ARG, &a, sizeof a);
}

/* one submission into the ring; a full one goes to the system first. 0: no room even so */
static int ring_put(anet_loop *l, int opcode, int fd, const void *addr, size_t len, uint64_t off, uint32_t flags, uint64_t ud) {
    ring *r = &l->r;
    struct io_uring_sqe *e;
    uint32_t tail = *r->sq_tail; /* only this side writes it */
    if (tail - LOAD(r->sq_head) >= r->sq_n) ring_enter(l, -1);
    if (tail - LOAD(r->sq_head) >= r->sq_n) return 0;
    e = &r->sqes[tail & r->sq_mask];
    memset(e, 0, sizeof *e);
    e->opcode = (uint8_t)opcode, e->fd = fd, e->addr = (uint64_t)(uintptr_t)addr, e->len = (uint32_t)len;
    e->off = off, e->op_flags = flags, e->user_data = ud;
    r->sq_array[tail & r->sq_mask] = tail & r->sq_mask;
    STORE(r->sq_tail, tail + 1);
    return 1;
}

/* no room in the ring: be_wait tries again */
static void owe(anet_loop *l, op *o, int what) {
    if (!o->owed) l->owed++;
    o->owed = what;
}

static int ring_start(anet_loop *l, op *o) {
    int fd = o->h->sock->fd, ok;
    uint64_t id = id_of(&l->os, &o->s);
    size_t k = ANET_MIN(o->len - o->n, CHUNK);
    o->state = BUSY;
    if (o->poll) {
        ok = ring_put(l, R_POLL_ADD, fd, 0, 0, 0, SIDE(o->kind) ? EPOLLOUT : EPOLLIN, id); /* POLLIN, POLLOUT: the same bits */
    } else {
        switch (o->kind) {
        case OP_ACCEPT:
            o->x->len = (socklen_t)sizeof o->x->ss;
            ok = ring_put(l, R_ACCEPT, fd, &o->x->ss, 0, (uint64_t)(uintptr_t)&o->x->len, SOCK_CLOEXEC | SOCK_NONBLOCK, id);
            break;
        case OP_CONNECT: ok = ring_put(l, R_CONNECT, fd, &o->x->ss, 0, o->x->len, 0, id); break;
        case OP_READ: ok = ring_put(l, R_RECV, fd, o->buf, k, 0, 0, id); break;
        case OP_WRITE: ok = ring_put(l, R_SEND, fd, o->buf + o->n, k, 0, SEND_FLAGS, id); break;
        case OP_RECVFROM: message(o), ok = ring_put(l, R_RECVMSG, fd, &o->x->mh, 1, 0, 0, id); break;
        default: message(o), ok = ring_put(l, R_SENDMSG, fd, &o->x->mh, 1, 0, SEND_FLAGS, id); break;
        }
    }
    if (ok) l->held++;
    else owe(l, o, 1);
    return 1;
}

static void ring_cancel(anet_loop *l, op *o) {
    if (o->owed == 1) finish(l, o, ANET_CLOSED, o->n); /* the system never saw it */
    else if (!ring_put(l, R_CANCEL, -1, (void *)(uintptr_t)id_of(&l->os, &o->s), 0, 0, 0, UD_NONE)) owe(l, o, 2);
}

static void ring_done(anet_loop *l, uint64_t ud, long res) {
    op *o;
    hnd *h;
    int k, side;
    if (ud == UD_WAKE) {
        uint64_t v;
        while (read(l->efd, &v, sizeof v) < 0 && errno == EINTR) {}
        l->r.armed = 0, l->held--;
        woke(l);
        return;
    }
    if (!(o = (op *)find(&l->os, ud))) return; /* UD_NONE */
    l->held--;
    h = o->h, side = SIDE(o->kind);
    if (o->poll) {
        o->poll = 0;
        if (o->cancel) res = -ECANCELED;
        else if (o->kind == OP_CONNECT) res = call(o);
        else res = -EINTR; /* ready: the operation itself again */
    }
    k = settle(l, o, res);
    if (k == BLOCKED) o->poll = o->waited = 1; /* some versions answer so for non-blocking sockets */
    if (k != SETTLED) ring_start(l, o);
    if (h->q[side].head && h->sock->kind != ANET_SK_UDP && h->sock->kind != ANET_SK_LISTEN && h->sock->kind != ANET_SK_IPC_LISTEN) kick(l, h, side);
}

static int ring_wait(anet_loop *l, int ms) {
    ring *r = &l->r;
    uint32_t head = *r->cq_head, i;
    op *o;
    long rc;
    if (!r->armed && !l->freeing && ring_put(l, R_POLL_ADD, l->efd, 0, 0, 0, EPOLLIN, UD_WAKE)) r->armed = 1, l->held++;
    for (i = 0; l->owed && (o = (op *)at(&l->os, i)) != 0; i++) { /* rare: the system had no room for these */
        int what = o->owed;
        if (!o->s.live || !what) continue;
        o->owed = 0, l->owed--;
        if (what == 1) ring_start(l, o);
        else ring_cancel(l, o);
    }
    if (head != LOAD(r->cq_tail) || l->ndone) ms = 0;
    else if (l->owed || (!r->armed && !l->freeing)) ms = ANET_MIN(ms, 10);
    rc = ring_enter(l, ms);
    if (rc < 0 && errno != ETIME && errno != EINTR && errno != EAGAIN && errno != EBUSY) return ANET_ERR_IO;
    while (head != LOAD(r->cq_tail)) {
        struct io_uring_cqe c = r->cqes[head & r->cq_mask];
        STORE(r->cq_head, ++head);
        ring_done(l, c.user_data, c.res);
        if (head == LOAD(r->cq_tail) && (LOAD(r->sq_flags) & SQ_CQ_OVERFLOW)) ring_enter(l, 0); /* the system kept more back */
    }
    return ANET_OK;
}

static int be_open(anet_loop *l, int backend, uint32_t entries) {
    int rc = ANET_ERR_UNSUPPORTED;
    l->fd = -1;
    if (backend != ANET_LOOP_AUTO && backend != ANET_LOOP_EPOLL && backend != ANET_LOOP_IO_URING) {
        l->efd = -1;
        return ANET_ERR_UNSUPPORTED;
    }
    if ((l->efd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)) < 0) return ANET_ERR_IO;
    if (backend != ANET_LOOP_EPOLL) {
        l->backend = ANET_LOOP_IO_URING;
        if ((rc = ring_open(l, entries)) != 0) ring_close(l);
    }
    if (rc && backend != ANET_LOOP_IO_URING) l->backend = ANET_LOOP_EPOLL, rc = epoll_open(l);
    return rc;
}

static void be_close(anet_loop *l) {
    ring_close(l); /* the epoll, too */
    if (l->efd >= 0) close(l->efd);
}

static int ringing(const anet_loop *l) { return l->backend == ANET_LOOP_IO_URING; }
static int be_wait(anet_loop *l, int ms) { return ringing(l) ? ring_wait(l, ms) : ready_wait(l, ms); }
static int be_start(anet_loop *l, op *o) { return ringing(l) ? ring_start(l, o) : ready_start(l, o); }
static void be_cancel(anet_loop *l, op *o) {
    if (ringing(l)) ring_cancel(l, o);
    else finish(l, o, ANET_CLOSED, o->n);
}
static int serial(const anet_loop *l, const hnd *h) { return !ringing(l) || h->sock->kind == ANET_SK_TCP || h->sock->kind == ANET_SK_IPC; }

static int be_wake(anet_loop *l) {
    static const uint64_t one = 1;
    long r;
    do r = (long)write(l->efd, &one, sizeof one);
    while (r < 0 && errno == EINTR);
    return r < 0 && errno != EAGAIN ? ANET_ERR_IO : ANET_OK; /* EAGAIN: the counter is full, so it is readable */
}

#else

static int be_open(anet_loop *l, int backend, uint32_t entries) {
    struct kevent e;
    (void)entries;
    l->fd = -1;
    if (backend != ANET_LOOP_AUTO && backend != ANET_LOOP_KQUEUE) return ANET_ERR_UNSUPPORTED;
    if ((l->fd = kqueue()) < 0 || fcntl(l->fd, F_SETFD, FD_CLOEXEC) < 0) return ANET_ERR_IO;
    l->backend = ANET_LOOP_KQUEUE;
    EV_SET(&e, 0, EVFILT_USER, EV_ADD | EV_CLEAR, 0, 0, NULL);
    return kevent(l->fd, &e, 1, NULL, 0, NULL) ? ANET_ERR_IO : ANET_OK;
}

static void be_close(anet_loop *l) {
    if (l->fd >= 0) close(l->fd);
}

static int be_wait(anet_loop *l, int ms) {
    struct kevent ev[BATCH];
    struct timespec ts;
    int i, n;
    ts.tv_sec = ms / 1000, ts.tv_nsec = (long)(ms % 1000) * 1000000;
    n = kevent(l->fd, NULL, 0, ev, BATCH, &ts);
    if (n < 0) return errno == EINTR ? ANET_OK : ANET_ERR_IO;
    for (i = 0; i < n; i++) {
        if (ev[i].filter == EVFILT_USER) woke(l);
        else ready(l, (uint64_t)(uintptr_t)ev[i].udata, ev[i].filter == EVFILT_READ ? 1u : 2u);
    }
    return ANET_OK;
}

static int be_start(anet_loop *l, op *o) { return ready_start(l, o); }
static void be_cancel(anet_loop *l, op *o) { finish(l, o, ANET_CLOSED, o->n); }
static int serial(const anet_loop *l, const hnd *h) { return (void)l, (void)h, 1; }

static int be_wake(anet_loop *l) {
    struct kevent e;
    EV_SET(&e, 0, EVFILT_USER, 0, NOTE_TRIGGER, 0, NULL);
    return kevent(l->fd, &e, 1, NULL, 0, NULL) ? ANET_ERR_IO : ANET_OK;
}

#endif

static int be_attach(anet_loop *l, anet_sock *s) { return (void)l, (void)s, ANET_OK; } /* with the first operation that waits */

static void be_forget(anet_loop *l, hnd *h) {
#if defined(__linux__)
    if (ringing(l)) return;
#endif
    watch(l, h, 0); /* a child process may hold the socket open: closing would not take it out */
}

#endif

/* ------------------------------------------------------------------ timers */

static int before(const timer *a, const timer *b) { return a->due < b->due || (a->due == b->due && a->seq < b->seq); }

static void seat(anet_loop *l, timer *t, uint32_t i) { l->heap[i] = t, t->pos = i; }

/* t belongs at i or, the heap being right but for it, above or below */
static void sift(anet_loop *l, timer *t, uint32_t i) {
    while (i && before(t, l->heap[(i - 1) / 2])) seat(l, l->heap[(i - 1) / 2], i), i = (i - 1) / 2;
    for (;;) {
        uint32_t k = 2 * i + 1;
        if (k >= l->nheap) break;
        if (k + 1 < l->nheap && before(l->heap[k + 1], l->heap[k])) k++;
        if (!before(l->heap[k], t)) break;
        seat(l, l->heap[k], i), i = k;
    }
    seat(l, t, i);
}

static void timer_drop(anet_loop *l, timer *t) {
    timer *last = l->heap[--l->nheap];
    if (last != t) sift(l, last, t->pos);
    give(&l->ts, &t->s);
}

static uint64_t later(uint64_t t, uint64_t ms) { return ms > UINT64_MAX - t ? UINT64_MAX : t + ms; }

int anet_timer_add(anet_loop *l, anet_timer_id *out, uint64_t delay_ms, uint64_t repeat_ms, anet_timer_cb cb, void *user) {
    timer *t;
    uint64_t ns;
    int rc;
    if (out) *out = 0;
    if (!l || !cb) return ANET_ERR_ARG;
    if (l->freeing) return ANET_ERR_STATE;
    if ((rc = more(&l->heap, l->nheap, &l->room)) != 0 || !(t = (timer *)take(&l->ts, &rc))) return rc;
    ns = anet_os_now_ns();
    /* the clock is read in whole milliseconds: rounded up here, a timer is never early */
    t->due = delay_ms ? later((ns + 999999) / 1000000, delay_ms) : ns / 1000000;
    t->repeat = repeat_ms, t->seq = l->seq++, t->cb = cb, t->user = user;
    sift(l, t, l->nheap++);
    if (out) *out = id_of(&l->ts, &t->s);
    return ANET_OK;
}

int anet_timer_cancel(anet_loop *l, anet_timer_id id) {
    timer *t;
    if (!l) return ANET_ERR_ARG;
    if (!(t = (timer *)find(&l->ts, id))) return ANET_CLOSED;
    timer_drop(l, t);
    return ANET_OK;
}

/* the milliseconds to the first timer, at most ms */
static int until_timer(const anet_loop *l, int ms) {
    uint64_t now;
    if (!l->nheap) return ms;
    now = anet_now_ms();
    if (l->heap[0]->due <= now) return 0;
    return l->heap[0]->due - now < (uint64_t)ms ? (int)(l->heap[0]->due - now) : ms;
}

/* Every timer due, once. Those added meanwhile have a later seq and a due not before now: they are behind
   everything that was due already, and wait for the next turn. */
static int fire(anet_loop *l) {
    uint64_t now = anet_now_ms(), end = l->seq;
    int n = 0;
    while (l->nheap && l->heap[0]->due <= now && l->heap[0]->seq < end) {
        timer *t = l->heap[0];
        anet_timer_cb cb = t->cb;
        void *user = t->user;
        anet_timer_id id = id_of(&l->ts, &t->s);
        if (t->repeat) { /* the next beat after now */
            uint64_t late = now - t->due;
            t->due = later(t->due, late - late % t->repeat);
            t->due = later(t->due, t->repeat), t->seq = l->seq++;
            sift(l, t, 0);
        } else {
            timer_drop(l, t);
        }
        l->fires++, n++;
        cb(l, id, user);
    }
    return n;
}

/* ------------------------------------------------------------------ the loop */

int anet_loop_new(anet_loop **out, const anet_loop_opts *o) {
    static const anet_loop_opts none = {0, 0, 0, 0, 0};
    anet_loop *l;
    uint32_t want, entries = 1;
    int rc, backend;
    if (!out) return ANET_ERR_ARG;
    *out = 0;
    if (!o) o = &none;
    backend = o->backend ? o->backend : anet_loop_prefer;
    if (backend < ANET_LOOP_AUTO || backend > ANET_LOOP_KQUEUE) return ANET_ERR_ARG;
    if (!(l = (anet_loop *)anet_zalloc(sizeof *l))) return ANET_ERR_NOMEM;
    l->hs.max = ANET_MIN(o->max_handles ? o->max_handles : ANET_LOOP_DEF_MAX_HANDLES, IDX_MASK);
    l->os.max = ANET_MIN(o->max_ops ? o->max_ops : ANET_LOOP_DEF_MAX_OPS, IDX_MASK);
    l->ts.max = ANET_MIN(o->max_timers ? o->max_timers : ANET_LOOP_DEF_MAX_TIMERS, IDX_MASK);
    l->hs.size = sizeof(hnd), l->os.size = sizeof(op), l->ts.size = sizeof(timer);
    l->hs.tag = T_HANDLE, l->os.tag = T_OP, l->ts.tag = T_TIMER;
    want = ANET_MIN(o->ring_entries ? o->ring_entries : 256, 4096);
    while (entries < want) entries *= 2;
    if ((rc = be_open(l, backend, entries)) != 0) {
        be_close(l);
        anet_free(l);
        return rc;
    }
    *out = l;
    return ANET_OK;
}

const char *anet_loop_backend(const anet_loop *l) {
    static const char *const names[5] = {"", "epoll", "io_uring", "iocp", "kqueue"};
    return names[l ? l->backend : 0];
}

int anet_loop_wake(anet_loop *l) {
#if !defined(_WIN32)
    int e = errno; /* a signal handler may be calling */
#endif
    int rc = ANET_OK;
    if (!l) return ANET_ERR_ARG;
    if (!SWAP(&l->waking, 1) && (rc = be_wake(l)) != 0) STORE(&l->waking, 0); /* else one is on its way already */
#if !defined(_WIN32)
    errno = e;
#endif
    return rc;
}

void anet_loop_stop(anet_loop *l) {
    if (!l) return;
    STORE(&l->stop, 1);
    anet_loop_wake(l);
}

void anet_loop_stats_get(const anet_loop *l, anet_loop_stats *st) {
    if (!st) return;
    memset(st, 0, sizeof *st);
    if (!l) return;
    st->handles = l->hs.live, st->in_flight_ops = l->os.live, st->timers = l->ts.live;
    st->ticks = l->ticks, st->completions = l->completions, st->timer_fires = l->fires;
}

/* closing, and nothing left to call back: into the queue of those to close */
static void retire(anet_loop *l, hnd *h) {
    if (h->closing != 1 || h->nops) return;
    h->closing = 2, h->next = 0;
    if (l->shut_tail) l->shut_tail->next = h;
    else l->shut = h;
    l->shut_tail = h, l->nshut++;
}

static void call_back(anet_loop *l, op *o) {
    hnd *h = o->h;
    anet_loop_op id = id_of(&l->os, &o->s);
    int kind = o->kind, status = o->cancel ? ANET_CLOSED : o->status;
    size_t n = o->n;
    void *user = o->user;
    anet_sock *client = o->client;
    anet_addr a;
    union {
        anet_io_cb io;
        anet_accept_cb accept;
        anet_connect_cb connect;
        anet_dgram_cb dgram;
    } cb;
    memcpy(&cb, &o->cb, sizeof cb);
    memset(&a, 0, sizeof a);
    if (status && client) anet_sock_close(client), client = 0;
    if (((kind == OP_ACCEPT && h->sock->kind == ANET_SK_LISTEN) || kind == OP_RECVFROM) && (!status || status == ANET_ERR_LIMIT)) anet_sa_get(&o->x->ss, &a);
    if (kind == OP_CONNECT && !status) h->sock->fresh = 0;
    o->client = 0;
    give(&l->os, &o->s); /* before the callback: it may start the next one in this slot */
    h->nops--, l->completions++;
    retire(l, h);
    switch (kind) {
    case OP_ACCEPT: cb.accept(l, id, status, client, &a, user); break;
    case OP_CONNECT: cb.connect(l, id, status, user); break;
    case OP_RECVFROM: cb.dgram(l, id, status, n, &a, user); break;
    default: cb.io(l, id, status, n, user); break;
    }
}

/* everything done up to now; what the callbacks add waits for the next turn */
static int deliver(anet_loop *l) {
    uint32_t k;
    int n = 0;
    op *o;
    hnd *h;
    for (k = l->ndone; k-- && (o = l->done.head) != 0; n++) {
        pull(&l->done, o), l->ndone--;
        call_back(l, o);
    }
    for (k = l->nshut; k-- && (h = l->shut) != 0;) {
        anet_close_cb cb = h->on_close;
        void *user = h->user;
        anet_loop_handle id = id_of(&l->hs, &h->s);
        if (!(l->shut = h->next)) l->shut_tail = 0;
        l->nshut--;
        be_forget(l, h);
        h->sock->loop = 0;
        anet_sock_close(h->sock);
        give(&l->hs, &h->s);
        if (cb) cb(l, id, user), n++;
    }
    return n;
}

int anet_loop_run(anet_loop *l, int timeout_ms) {
    uint64_t dl;
    int rc, n = 0;
    if (!l || timeout_ms < 0) return ANET_ERR_ARG;
    if (l->running) return ANET_ERR_STATE;
    if (LOAD(&l->stop)) return ANET_CLOSED;
    l->running = 1, l->woken = 0, l->ticks++;
    dl = anet_deadline(timeout_ms);
    do rc = be_wait(l, l->ndone || l->nshut ? 0 : until_timer(l, anet_left(dl)));
    while (!rc && !l->ndone && !l->nshut && !l->woken && until_timer(l, 1) && anet_left(dl));
    if (!rc) n = fire(l), n += deliver(l);
    l->running = 0;
    if (l->doomed) {
        anet_loop_free(l);
        return ANET_CLOSED;
    }
    if (rc) return rc;
    if (LOAD(&l->stop)) return ANET_CLOSED;
    return n == ANET_CLOSED ? n + 1 : n;
}

/* ------------------------------------------------------------------ handles and operations */

int anet_loop_attach(anet_loop *l, anet_sock *s, anet_loop_handle *out) {
    hnd *h;
    int rc;
    if (out) *out = 0;
    if (!l || !s || !out) return ANET_ERR_ARG;
    if (l->freeing || s->loop) return ANET_ERR_STATE;
    if (!(h = (hnd *)take(&l->hs, &rc))) return rc;
    if ((rc = be_attach(l, s)) != 0) {
        give(&l->hs, &h->s);
        return rc;
    }
    s->loop = l;
    h->sock = s, h->closing = 0, h->armed = 0, h->nops = 0, h->on_close = 0, h->user = 0;
    memset(h->q, 0, sizeof h->q);
    *out = id_of(&l->hs, &h->s);
    return ANET_OK;
}

anet_sock *anet_loop_sock(const anet_loop *l, anet_loop_handle h) {
    hnd *p = l ? (hnd *)find(&l->hs, h) : 0;
    return p ? p->sock : 0;
}

static int fits(const anet_sock *s, int kind) {
    switch (kind) {
    case OP_ACCEPT: return s->kind == ANET_SK_LISTEN || s->kind == ANET_SK_IPC_LISTEN;
    case OP_CONNECT: return s->kind == ANET_SK_TCP && s->fresh == 1;
    case OP_READ:
    case OP_WRITE: return (s->kind == ANET_SK_TCP && !s->fresh) || s->kind == ANET_SK_IPC;
    default: return s->kind == ANET_SK_UDP;
    }
}

/* a new operation, checked but not started: go() does that when its callback is set */
static op *begin(anet_loop *l, anet_loop_handle id, int kind, const void *buf, size_t len, const anet_addr *to, void *user, int *rc) {
    hnd *h;
    op *o;
    *rc = ANET_ERR_STATE;
    if (l->freeing || !(h = (hnd *)find(&l->hs, id)) || h->closing || !fits(h->sock, kind)) return 0;
    if (to && to->family != h->sock->family) {
        *rc = ANET_ERR_ARG;
        return 0;
    }
    if (!(o = (op *)take(&l->os, rc))) return 0;
    if (kind != OP_READ && kind != OP_WRITE && !o->x && !(o->x = (extra *)anet_zalloc(sizeof *o->x))) {
        give(&l->os, &o->s);
        *rc = ANET_ERR_NOMEM;
        return 0;
    }
    if (to) anet_sa_put(to, &o->x->ss, &o->x->len); /* a family it knows: just compared */
    memcpy(&o->buf, &buf, sizeof buf); /* a write's data loses its const here and is only read */
    o->h = h, o->kind = kind, o->state = QUEUED, o->len = len, o->n = 0, o->user = user;
    o->status = o->cancel = o->waited = o->poll = o->owed = 0;
    o->client = 0;
    return o;
}

static int go(anet_loop *l, op *o, anet_loop_op *out) {
    hnd *h = o->h;
    int side = SIDE(o->kind);
    if (out) *out = id_of(&l->os, &o->s);
    if (o->kind == OP_CONNECT) h->sock->fresh = 2;
    put(&h->q[side], o), h->nops++;
    if (serial(l, h)) kick(l, h, side);
    else be_start(l, o);
    return ANET_OK;
}

int anet_loop_accept(anet_loop *l, anet_loop_handle listener, anet_loop_op *out, anet_accept_cb cb, void *user) {
    op *o;
    int rc;
    if (out) *out = 0;
    if (!l || !cb) return ANET_ERR_ARG;
    if (!(o = begin(l, listener, OP_ACCEPT, 0, 0, 0, user, &rc))) return rc;
    o->cb.accept = cb;
    return go(l, o, out);
}

int anet_loop_connect(anet_loop *l, anet_loop_handle sock, const anet_addr *to, anet_loop_op *out, anet_connect_cb cb, void *user) {
    op *o;
    int rc;
    if (out) *out = 0;
    if (!l || !cb || !to) return ANET_ERR_ARG;
    if (!(o = begin(l, sock, OP_CONNECT, 0, 0, to, user, &rc))) return rc;
    o->cb.connect = cb;
    return go(l, o, out);
}

static int stream(anet_loop *l, anet_loop_handle h, int kind, const void *buf, size_t n, anet_loop_op *out, anet_io_cb cb, void *user) {
    op *o;
    int rc;
    if (out) *out = 0;
    if (!l || !cb || (!buf && n) || (!n && kind == OP_READ)) return ANET_ERR_ARG;
    if (!(o = begin(l, h, kind, buf, n, 0, user, &rc))) return rc;
    o->cb.io = cb;
    return go(l, o, out);
}

int anet_loop_read(anet_loop *l, anet_loop_handle h, void *buf, size_t cap, anet_loop_op *out, anet_io_cb cb, void *user) {
    return stream(l, h, OP_READ, buf, cap, out, cb, user);
}

int anet_loop_write(anet_loop *l, anet_loop_handle h, const void *data, size_t n, anet_loop_op *out, anet_io_cb cb, void *user) {
    return stream(l, h, OP_WRITE, data, n, out, cb, user);
}

int anet_loop_recvfrom(anet_loop *l, anet_loop_handle udp, void *buf, size_t cap, anet_loop_op *out, anet_dgram_cb cb, void *user) {
    op *o;
    int rc;
    if (out) *out = 0;
    if (!l || !cb || !buf || !cap) return ANET_ERR_ARG;
    if (!(o = begin(l, udp, OP_RECVFROM, buf, ANET_MIN(cap, 65536), 0, user, &rc))) return rc;
    o->cb.dgram = cb;
    return go(l, o, out);
}

int anet_loop_sendto(anet_loop *l, anet_loop_handle udp, const void *data, size_t n, const anet_addr *to, anet_loop_op *out, anet_io_cb cb, void *user) {
    op *o;
    int rc;
    if (out) *out = 0;
    if (!l || !cb || !to || (!data && n) || n > 65507) return ANET_ERR_ARG;
    if (!(o = begin(l, udp, OP_SENDTO, data, n, to, user, &rc))) return rc;
    o->cb.io = cb;
    return go(l, o, out);
}

int anet_loop_cancel(anet_loop *l, anet_loop_op id) {
    op *o;
    hnd *h;
    if (!l) return ANET_ERR_ARG;
    if (!(o = (op *)find(&l->os, id))) return ANET_CLOSED;
    if (o->cancel) return ANET_OK;
    o->cancel = 1, h = o->h;
    if (o->state == QUEUED) finish(l, o, ANET_CLOSED, o->n);
    else if (o->state == BUSY) be_cancel(l, o);
    if (serial(l, h)) kick(l, h, SIDE(o->kind)); /* what waited behind it */
    return ANET_OK;
}

static void shut(anet_loop *l, hnd *h, anet_close_cb on_close, void *user) {
    int side;
    op *o, *next;
    h->closing = 1, h->on_close = on_close, h->user = user;
    for (side = 0; side < 2; side++)
        for (o = h->q[side].head; o; o = next) {
            next = o->next;
            if (o->cancel && o->state == BUSY) continue; /* on its way */
            o->cancel = 1;
            if (o->state == BUSY) be_cancel(l, o);
            else finish(l, o, ANET_CLOSED, o->n);
        }
    for (o = l->done.head; o; o = o->next)
        if (o->h == h) o->cancel = 1;
    retire(l, h);
}

int anet_loop_close(anet_loop *l, anet_loop_handle id, anet_close_cb on_close, void *user) {
    hnd *h;
    if (!l) return ANET_ERR_ARG;
    if (!(h = (hnd *)find(&l->hs, id)) || h->closing) return ANET_CLOSED;
    shut(l, h, on_close, user);
    return ANET_OK;
}

void anet_loop_free(anet_loop *l) {
    uint64_t dl;
    uint32_t i;
    hnd *h;
    op *o;
    if (!l) return;
    if (l->running) { /* from a callback */
        l->doomed = 1;
        anet_loop_stop(l);
        return;
    }
    l->running = l->freeing = 1;
    for (i = 0; (h = (hnd *)at(&l->hs, i)) != 0; i++)
        if (h->s.live && !h->closing) shut(l, h, 0, 0);
    /* everything back from the system before any memory goes: it writes there until then */
    dl = anet_deadline(DRAIN_MS);
    be_wake(l);    /* ends io_uring's poll of the eventfd */
    be_wait(l, 0); /* and what was started after the last turn is in its ring only up to here: a last write still goes out */
    if (l->held || l->owed)
        for (i = 0; (h = (hnd *)at(&l->hs, i)) != 0; i++)
            if (h->s.live && h->nops) hang_up(h->sock);
    while ((l->held || l->owed) && anet_left(dl)) be_wait(l, 10);
    while (l->ndone || l->nshut) deliver(l);
    if (l->held || l->owed) return; /* the system still has some of it: lost, but never written to after it is freed */
    be_close(l);
    for (i = 0; (o = (op *)at(&l->os, i)) != 0; i++) anet_free(o->x);
    for (i = 0; i < l->hs.n; i++) anet_free(l->hs.slab[i]);
    for (i = 0; i < l->os.n; i++) anet_free(l->os.slab[i]);
    for (i = 0; i < l->ts.n; i++) anet_free(l->ts.slab[i]);
    anet_free(l->hs.slab), anet_free(l->os.slab), anet_free(l->ts.slab), anet_free(l->heap);
    anet_free(l);
}
