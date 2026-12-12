#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include "libp2p/net/tcp.h"
#include "libp2p/utils/logger.h"

/* Bounded connect: a blocking connect() to an unreachable host can sit for
 * ~75s (macOS default), and the DHT lookup dials strangers sequentially —
 * a few dead peers used to eat the entire fetch window. 10s matches kubo's
 * dial timeout. */
#define TCP_DIAL_CONNECT_TIMEOUT_SECS 10

static int tcp_connect_bounded(int fd, const struct sockaddr* addr, socklen_t addrlen) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0)
        flags = 0;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return connect(fd, addr, addrlen);
    int rc = connect(fd, addr, addrlen);
    if (rc < 0 && errno == EINPROGRESS) {
        fd_set wset;
        FD_ZERO(&wset);
        FD_SET(fd, &wset);
        struct timeval tv;
        tv.tv_sec = TCP_DIAL_CONNECT_TIMEOUT_SECS;
        tv.tv_usec = 0;
        rc = select(fd + 1, NULL, &wset, NULL, &tv);
        if (rc > 0) {
            int soerr = 0;
            socklen_t slen = sizeof(soerr);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0)
                rc = -1;
            else if (soerr != 0) {
                errno = soerr;
                rc = -1;
            } else {
                rc = 0;
            }
        } else {
            if (rc == 0)
                errno = ETIMEDOUT;
            rc = -1;
        }
    }
    int saved = errno;
    fcntl(fd, F_SETFL, flags); /* back to blocking for stream reads */
    errno = saved;
    return rc;
}

struct tcp_stream_context {
    int fd;
};

static ssize_t tcp_stream_read(struct Libp2pV2Stream* stream, unsigned char* buf, size_t count) {
    struct tcp_stream_context* ctx = (struct tcp_stream_context*)stream->stream_context;
    if (ctx == NULL || ctx->fd < 0)
        return -1;
    ssize_t ret = recv(ctx->fd, buf, count, 0);
    return ret;
}

static ssize_t tcp_stream_write(struct Libp2pV2Stream* stream, const unsigned char* buf, size_t count) {
    struct tcp_stream_context* ctx = (struct tcp_stream_context*)stream->stream_context;
    if (ctx == NULL || ctx->fd < 0)
        return -1;
    ssize_t total = 0;
    while ((size_t)total < count) {
#ifdef MSG_NOSIGNAL
        ssize_t ret = send(ctx->fd, buf + total, count - total, MSG_NOSIGNAL);
#else
        ssize_t ret = send(ctx->fd, buf + total, count - total, 0);
#endif
        if (ret < 0) {
            if (errno == EINTR)
                continue;
            libp2p_v2_logger_error("tcp", "fd %d send failed: %s\n", ctx->fd, strerror(errno));
            return -1;
        }
        total += ret;
    }
    return total;
}

static void tcp_stream_shutdown(struct Libp2pV2Stream* stream) {
    if (stream == NULL)
        return;
    struct tcp_stream_context* ctx = (struct tcp_stream_context*)stream->stream_context;
    if (ctx == NULL || ctx->fd < 0)
        return;
    /* Wake a blocked recv() without freeing ctx/stream; the session owner
     * calls tcp_stream_close once its reader thread has exited. */
    shutdown(ctx->fd, SHUT_RDWR);
}

static void tcp_stream_close(struct Libp2pV2Stream* stream) {
    if (stream == NULL)
        return;
    /* Single-winner: concurrent teardown paths (peer GO_AWAY, reader error,
     * supersede goaway) can all reach close on the same stream. The old
     * check-then-free raced into double close(fd)+free — the double free is
     * the malloc abort seen under peer churn, and the double close can hit
     * a REUSED fd (it took down the daemon's listener socket). */
    struct tcp_stream_context* ctx =
        (struct tcp_stream_context*)__sync_lock_test_and_set(&stream->stream_context, NULL);
    if (ctx == NULL)
        return; /* another thread is tearing this stream down / already did */
    if (ctx->fd >= 0) {
        /* shutdown() BEFORE close(): close() alone does not wake threads
         * blocked in recv() on this fd (macOS leaves the syscall parked on
         * the socket object), so a yamux reader stuck in a read on a
         * superseded session never saw the teardown and the session's
         * stream readers slept forever on buf_cond — the daemon shutdown
         * hang where teardown blocks behind a kad query holding
         * topic_assoc's pass_lock. shutdown() delivers EOF/ECONNRESET to
         * the blocked reader, the reader thread exits, broadcasts
         * buf_cond, and every waiter observes session->closed. */
        shutdown(ctx->fd, SHUT_RDWR);
        close(ctx->fd);
    }
    free(ctx);
    free(stream);
}

struct Libp2pV2Stream* libp2p_net_tcp_wrap_fd(int fd) {
    if (fd < 0)
        return NULL;

    struct tcp_stream_context* ctx = (struct tcp_stream_context*)malloc(sizeof(struct tcp_stream_context));
    if (ctx == NULL)
        return NULL;
    ctx->fd = fd;

    struct Libp2pV2Stream* stream = (struct Libp2pV2Stream*)calloc(1, sizeof(struct Libp2pV2Stream));
    if (stream == NULL) {
        free(ctx);
        return NULL;
    }

    stream->stream_context = ctx;
    stream->read = tcp_stream_read;
    stream->write = tcp_stream_write;
    stream->close = tcp_stream_close;
    stream->shutdown = tcp_stream_shutdown;
    return stream;
}

struct Libp2pV2Stream* libp2p_net_tcp_dial(const char* ip_address, uint16_t port) {
    if (ip_address == NULL)
        return NULL;

    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST;

    struct addrinfo* res = NULL;
    int gai_err = getaddrinfo(ip_address, port_str, &hints, &res);
    if (gai_err != 0 || res == NULL) {
        libp2p_v2_logger_error("tcp", "getaddrinfo for %s:%s failed: %s\n", ip_address, port_str, gai_strerror(gai_err));
        return NULL;
    }

    int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (fd < 0) {
        libp2p_v2_logger_error("tcp", "socket creation failed: %s\n", strerror(errno));
        freeaddrinfo(res);
        return NULL;
    }

    if (tcp_connect_bounded(fd, res->ai_addr, res->ai_addrlen) < 0) {
        libp2p_v2_logger_error("tcp", "connect to %s:%u failed: %s\n", ip_address, port, strerror(errno));
        close(fd);
        freeaddrinfo(res);
        return NULL;
    }
    freeaddrinfo(res);

    struct tcp_stream_context* ctx = (struct tcp_stream_context*)malloc(sizeof(struct tcp_stream_context));
    if (ctx == NULL) {
        close(fd);
        return NULL;
    }
    ctx->fd = fd;

    struct Libp2pV2Stream* stream = (struct Libp2pV2Stream*)calloc(1, sizeof(struct Libp2pV2Stream));
    if (stream == NULL) {
        free(ctx);
        close(fd);
        return NULL;
    }

    stream->stream_context = ctx;
    stream->read = tcp_stream_read;
    stream->write = tcp_stream_write;
    stream->close = tcp_stream_close;
    stream->shutdown = tcp_stream_shutdown;

    return stream;
}
