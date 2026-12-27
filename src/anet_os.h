/*
 * anet_os.h - the system's headers and struct anet_sock, for the two sources that make system calls:
 * anet_os.c (sockets, pipes, files, threads, clocks) and anet_loop.c (the event loop). Include it
 * first: it chooses the feature macros.
 */
#ifndef ANET_OS_H
#define ANET_OS_H

#if defined(__APPLE__)
#define _DARWIN_C_SOURCE 1
#elif !defined(_WIN32)
#define _XOPEN_SOURCE 700
#define _DEFAULT_SOURCE 1 /* syscall() */
#endif

#include "anet_internal.h"

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
typedef SOCKET sfd;
#define BAD_FD INVALID_SOCKET
#define close_fd closesocket
#define net_err() WSAGetLastError()
#define SEND_FLAGS 0
#else
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
typedef int sfd;
#define BAD_FD (-1)
#define close_fd close
#define net_err() errno
#ifdef MSG_NOSIGNAL
#define SEND_FLAGS MSG_NOSIGNAL
#else
#define SEND_FLAGS 0
#endif
#endif

struct anet_sock {
    int kind, family, eof;
    int fresh;               /* anet_tcp_open: 1 not connected yet, 2 a connect was tried */
    anet_loop *loop;         /* attached: the loop owns it and does its I/O, the direct calls refuse */
    sfd fd;
#if defined(_WIN32)
    HANDLE h;                /* a pipe */
    OVERLAPPED rov, wov, cov;/* the direct calls'; their events are tagged: nothing of them reaches a completion port */
    int connecting, connected; /* listener: ConnectNamedPipe in flight, a client is there */
    int wpending;            /* an asynchronous write in flight (wbuf) */
    uint8_t *wbuf;
    size_t wlen;
    WCHAR *name;
    uint64_t port;           /* the loop whose completion port the handle joined, once for its life; 0: none */
#else
    char *path;              /* an AF_UNIX listener: removed on close */
#endif
};

anet_sock *anet_sock_new(int kind, int family, sfd fd);
int anet_sa_put(const anet_addr *a, struct sockaddr_storage *ss, socklen_t *len);
void anet_sa_get(const struct sockaddr_storage *ss, anet_addr *a);
int anet_fd_setup(sfd fd); /* non-blocking, not inherited, no SIGPIPE */
void anet_fd_nodelay(sfd fd);
int anet_connect_error(int e); /* the status for a failed connect */
#if defined(_WIN32)
/* the connected instance of a pipe listener as a stream; the listener goes on with a new instance */
int anet_pipe_take(anet_sock *l, anet_sock **out);
/* before a loop takes a pipe over: no operation of the direct calls left in flight (ANET_ERR_STATE: a write still is) */
int anet_pipe_quiet(anet_sock *s);
void anet_pipe_listen(anet_sock *l); /* and back, when the loop could not take it */
#endif

#endif
