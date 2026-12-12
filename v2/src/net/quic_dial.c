#ifdef HAS_LSQUIC

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>

#include <lsquic.h>
#include <openssl/ssl.h>

#include "libp2p/net/quic.h"
#include "libp2p/conn/tls.h"
#include "libp2p/utils/debug.h"
#include "libp2p/utils/logger.h"

#define QUIC_DIAL_TIMEOUT_MS 30000
#define QUIC_READ_TIMEOUT_MS 30000

struct quic_stream_ctx;

struct quic_dial_ctx {
    lsquic_engine_t *engine;
    int udp_fd;
    struct sockaddr_storage local_addr;
    socklen_t local_addr_len;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
    struct Libp2pTlsIdentity *tls_identity;
    const noise_identity_callbacks_t *callbacks;
    char *expected_peer_id;
    int handshake_status; /* 0 = pending, 1 = ok, -1 = failed */
    lsquic_conn_t *conn;
    lsquic_stream_t *outbound_stream;
    lsquic_stream_t *inbound_stream;
    int outbound_ready;
    int inbound_ready;
    int error;
    pthread_mutex_t lock;
    int closed; /* engine torn down; all streams inert */
    int ref_count; /* owner + 1 per open stream */
    struct quic_stream_ctx *streams;
};

struct quic_stream_ctx {
    struct quic_dial_ctx *dial;
    lsquic_stream_t *ls_stream;
    struct quic_stream_ctx *next;
};

static void quic_dial_retain(struct quic_dial_ctx *dial)
{
    pthread_mutex_lock(&dial->lock);
    dial->ref_count++;
    pthread_mutex_unlock(&dial->lock);
}

static void quic_dial_release(struct quic_dial_ctx *dial)
{
    pthread_mutex_lock(&dial->lock);
    int left = --dial->ref_count;
    pthread_mutex_unlock(&dial->lock);
    if (left > 0)
        return;
    if (dial->conn)
        lsquic_conn_close(dial->conn);
    if (dial->engine) {
        lsquic_engine_process_conns(dial->engine);
        if (lsquic_engine_has_unsent_packets(dial->engine))
            lsquic_engine_send_unsent_packets(dial->engine);
        lsquic_engine_destroy(dial->engine);
        dial->engine = NULL;
    }
    if (dial->udp_fd >= 0)
        close(dial->udp_fd);
    libp2p_tls_identity_free(dial->tls_identity);
    free(dial->expected_peer_id);
    pthread_mutex_destroy(&dial->lock);
    free(dial);
}

static int quic_debug_scope_enabled(void)
{
    return libp2p_v2_debug_scope_enabled("quic");
}

static void quic_dbg(const char *fmt, ...)
{
    if (!quic_debug_scope_enabled())
        return;
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "[quic] ");
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fflush(stderr);
}

static void quic_process_incoming(struct quic_dial_ctx *dial, int max_wait_ms)
{
    struct timeval tv;
    tv.tv_sec = max_wait_ms / 1000;
    tv.tv_usec = (max_wait_ms % 1000) * 1000;

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(dial->udp_fd, &rfds);

    int r = select(dial->udp_fd + 1, &rfds, NULL, NULL, &tv);
    if (r <= 0)
        return;

    unsigned char buf[4096];
    struct sockaddr_storage peer;
    socklen_t peer_len = sizeof(peer);
    ssize_t n = recvfrom(dial->udp_fd, buf, sizeof(buf), 0,
                         (struct sockaddr *)&peer, &peer_len);
    if (n > 0) {
        lsquic_engine_packet_in(dial->engine, buf, (size_t)n,
                                (struct sockaddr *)&dial->local_addr,
                                (struct sockaddr *)&peer, dial, 0);
    }
}

static void quic_drive_engine(struct quic_dial_ctx *dial, int max_wait_ms)
{
    pthread_mutex_lock(&dial->lock);
    if (!dial->closed && dial->engine)
        lsquic_engine_process_conns(dial->engine);
    pthread_mutex_unlock(&dial->lock);
    if (max_wait_ms > 0)
        quic_process_incoming(dial, max_wait_ms);
    pthread_mutex_lock(&dial->lock);
    if (!dial->closed && dial->engine)
        lsquic_engine_process_conns(dial->engine);
    pthread_mutex_unlock(&dial->lock);
}

static int quic_packets_out(void *ctx, const struct lsquic_out_spec *specs,
                            unsigned n_packets_out)
{
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)ctx;
    int total = 0;
    /* Each spec is one UDP datagram; its iovecs (coalesced packets) must be
     * sent together, and the return value counts specs, not iovecs. */
    for (unsigned i = 0; i < n_packets_out; i++) {
        const struct lsquic_out_spec *spec = &specs[i];
        struct msghdr msg;
        memset(&msg, 0, sizeof(msg));
        msg.msg_name = (void *)spec->dest_sa;
        msg.msg_namelen = (spec->dest_sa->sa_family == AF_INET)
                              ? sizeof(struct sockaddr_in)
                              : sizeof(struct sockaddr_in6);
        msg.msg_iov = spec->iov;
        msg.msg_iovlen = spec->iovlen;
        ssize_t n = sendmsg(dial->udp_fd, &msg, 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return total;
            libp2p_v2_logger_error("quic", "sendmsg failed: %s\n", strerror(errno));
            return -1;
        }
        total++;
    }
    return total;
}

static SSL_CTX *quic_get_ssl_ctx(void *peer_ctx, const struct sockaddr *local)
{
    (void)local;
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)peer_ctx;
    if (!dial || !dial->tls_identity)
        return NULL;
    return libp2p_tls_identity_ssl_ctx(dial->tls_identity);
}

static int quic_verify_cert(void *verify_ctx, struct stack_st_X509 *chain)
{
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)verify_ctx;
    if (!dial || !chain)
        return -1;
    if (sk_X509_num(chain) != 1) {
        libp2p_v2_logger_error("quic", "expected exactly one certificate, got %d\n", sk_X509_num(chain));
        quic_dbg("expected exactly one certificate, got %d\n", sk_X509_num(chain));
        return -1;
    }
    X509 *cert = sk_X509_value(chain, 0);
    if (!cert)
        return -1;
    if (!libp2p_tls_verify_peer_cert(cert, dial->expected_peer_id, dial->callbacks)) {
        libp2p_v2_logger_error("quic", "peer certificate verification failed\n");
        quic_dbg("peer certificate verification failed\n");
        return -1;
    }
    libp2p_v2_logger_info("quic", "peer certificate verified\n");
    quic_dbg("peer certificate verified\n");
    return 0;
}

static lsquic_conn_ctx_t *quic_on_new_conn(void *stream_if_ctx, lsquic_conn_t *c)
{
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)stream_if_ctx;
    dial->conn = c;
    libp2p_v2_logger_info("quic", "new QUIC connection\n");
    quic_dbg("new QUIC connection\n");
    return (lsquic_conn_ctx_t *)dial;
}

static void quic_on_conn_closed(lsquic_conn_t *c)
{
    lsquic_conn_ctx_t *conn_ctx = lsquic_conn_get_ctx(c);
    if (!conn_ctx)
        return;
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)conn_ctx;
    dial->error = 1;
    /* lsquic frees the connection and its streams after this callback. */
    dial->conn = NULL;
    dial->outbound_stream = NULL;
    dial->inbound_stream = NULL;
    for (struct quic_stream_ctx *sc = dial->streams; sc; sc = sc->next)
        sc->ls_stream = NULL;
    libp2p_v2_logger_info("quic", "QUIC connection closed\n");
    quic_dbg("QUIC connection closed\n");
}

static void quic_on_hsk_done(lsquic_conn_t *c, enum lsquic_hsk_status s)
{
    lsquic_conn_ctx_t *conn_ctx = lsquic_conn_get_ctx(c);
    if (!conn_ctx)
        return;
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)conn_ctx;
    if (s == LSQ_HSK_OK || s == LSQ_HSK_RESUMED_OK) {
        dial->handshake_status = 1;
        libp2p_v2_logger_info("quic", "QUIC handshake complete\n");
        quic_dbg("QUIC handshake complete\n");
        lsquic_conn_make_stream(c);
    } else {
        dial->handshake_status = -1;
        libp2p_v2_logger_info("quic", "QUIC handshake failed: %d\n", s);
        quic_dbg("QUIC handshake failed: %d\n", s);
    }
}

static lsquic_stream_ctx_t *quic_on_new_stream(void *stream_if_ctx, lsquic_stream_t *s)
{
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)stream_if_ctx;
    lsquic_stream_id_t stream_id = lsquic_stream_id(s);
    /* On a client connection, locally-initiated bidirectional streams have
     * IDs congruent to 0 mod 4; peer-initiated bidirectional streams are 1 mod
     * 4.  Classify by ID rather than arrival order so a server-initiated
     * Identify stream is not mistaken for the outbound stream. */
    int is_local_bidi = (stream_id % 4 == 0);

    if (is_local_bidi) {
        dial->outbound_stream = s;
        dial->outbound_ready = 1;
        /* Outbound bidirectional streams carry both our writes and the peer's
         * replies; lsquic needs wantread set before it will buffer incoming
         * data for synchronous lsquic_stream_read calls. */
        lsquic_stream_wantwrite(s, 1);
        lsquic_stream_wantread(s, 1);
        libp2p_v2_logger_info("quic", "outbound QUIC stream ready (id=%llu)\n",
                              (unsigned long long)stream_id);
        quic_dbg("outbound QUIC stream ready (id=%llu)\n",
                 (unsigned long long)stream_id);
    } else {
        dial->inbound_stream = s;
        dial->inbound_ready = 1;
        /* Inbound streams are bidirectional: we read the peer's request and
         * write our Identify response. */
        lsquic_stream_wantwrite(s, 1);
        lsquic_stream_wantread(s, 1);
        libp2p_v2_logger_info("quic", "inbound QUIC stream ready (id=%llu)\n",
                              (unsigned long long)stream_id);
        quic_dbg("inbound QUIC stream ready (id=%llu)\n",
                 (unsigned long long)stream_id);
    }
    return (lsquic_stream_ctx_t *)dial;
}

/* Data is pulled synchronously via lsquic_stream_read/write.  Keep read
 * interest armed so lsquic continues to buffer incoming data until the
 * synchronous reader consumes it. */
static void quic_on_read(lsquic_stream_t *s, lsquic_stream_ctx_t *h)
{
    (void)h;
    lsquic_stream_wantread(s, 1);
}

static void quic_on_write(lsquic_stream_t *s, lsquic_stream_ctx_t *h)
{
    (void)h;
    lsquic_stream_wantwrite(s, 0);
}

static void quic_on_close(lsquic_stream_t *s, lsquic_stream_ctx_t *h)
{
    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)h;
    if (!dial)
        return;
    if (dial->outbound_stream == s)
        dial->outbound_stream = NULL;
    if (dial->inbound_stream == s)
        dial->inbound_stream = NULL;
    for (struct quic_stream_ctx *sc = dial->streams; sc; sc = sc->next)
        if (sc->ls_stream == s)
            sc->ls_stream = NULL;
}

static const struct lsquic_stream_if quic_stream_if = {
    .on_new_conn = quic_on_new_conn,
    .on_conn_closed = quic_on_conn_closed,
    .on_new_stream = quic_on_new_stream,
    .on_read = quic_on_read,
    .on_write = quic_on_write,
    .on_close = quic_on_close,
    .on_hsk_done = quic_on_hsk_done,
};

static ssize_t quic_stream_read(struct Libp2pV2Stream *stream, unsigned char *buf, size_t count)
{
    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)stream->stream_context;
    if (!sc || !sc->dial)
        return -1;
    struct quic_dial_ctx *dial = sc->dial;
    int waited = 0;
    for (;;) {
        pthread_mutex_lock(&dial->lock);
        if (dial->closed || !dial->engine || !sc->ls_stream) {
            pthread_mutex_unlock(&dial->lock);
            return -1;
        }
        lsquic_stream_wantread(sc->ls_stream, 1);
        ssize_t n = lsquic_stream_read(sc->ls_stream, buf, count);
        if (n > 0) {
            pthread_mutex_unlock(&dial->lock);
            return n;
        }
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            libp2p_v2_logger_error("quic", "lsquic_stream_read error: %s\n", strerror(errno));
            pthread_mutex_unlock(&dial->lock);
            return -1;
        }
        lsquic_engine_process_conns(dial->engine);
        lsquic_stream_wantread(sc->ls_stream, 1);
        n = lsquic_stream_read(sc->ls_stream, buf, count);
        pthread_mutex_unlock(&dial->lock);
        if (n > 0)
            return n;
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            libp2p_v2_logger_error("quic", "lsquic_stream_read error after poll: %s\n", strerror(errno));
            return -1;
        }
        if (waited >= QUIC_READ_TIMEOUT_MS)
            break;
        quic_process_incoming(dial, 10);
        waited += 10;
    }
    libp2p_v2_logger_info("quic", "stream read timed out after %d ms\n", QUIC_READ_TIMEOUT_MS);
    return 0;
}

static ssize_t quic_stream_write(struct Libp2pV2Stream *stream, const unsigned char *buf, size_t count)
{
    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)stream->stream_context;
    if (!sc || !sc->dial)
        return -1;

    struct quic_dial_ctx *dial = sc->dial;
    pthread_mutex_lock(&dial->lock);
    if (dial->closed || !dial->engine || !sc->ls_stream) {
        pthread_mutex_unlock(&dial->lock);
        return -1;
    }
    lsquic_stream_wantwrite(sc->ls_stream, 1);
    ssize_t n = lsquic_stream_write(sc->ls_stream, buf, count);
    if (n > 0) {
        lsquic_stream_flush(sc->ls_stream);
        lsquic_engine_process_conns(dial->engine);
        libp2p_v2_logger_info("quic", "stream wrote %zd/%zu bytes\n", n, count);
    } else if (n < 0) {
        libp2p_v2_logger_error("quic", "lsquic_stream_write failed: %s\n", strerror(errno));
    } else {
        libp2p_v2_logger_info("quic", "lsquic_stream_write returned 0 for %zu bytes\n", count);
    }
    pthread_mutex_unlock(&dial->lock);
    return n;
}

static void quic_stream_shutdown(struct Libp2pV2Stream *stream)
{
    if (!stream)
        return;
    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)stream->stream_context;
    if (sc && sc->dial) {
        struct quic_dial_ctx *dial = sc->dial;
        pthread_mutex_lock(&dial->lock);
        if (!dial->closed && dial->engine) {
            if (dial->conn)
                lsquic_conn_close(dial->conn);
            lsquic_engine_process_conns(dial->engine);
        }
        pthread_mutex_unlock(&dial->lock);
    }
}

static void quic_stream_close(struct Libp2pV2Stream *stream)
{
    if (!stream)
        return;
    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)stream->stream_context;
    if (sc) {
        struct quic_dial_ctx *dial = sc->dial;
        /* Only close streams lsquic still owns (on_close clears the rest).
         * Disable read interest before closing so that the subsequent
         * lsquic_engine_process_conns() does not deliver on_read callbacks for
         * a stream that is already closing; keep write interest so the STREAM
         * FIN can be flushed. */
        pthread_mutex_lock(&dial->lock);
        if (!dial->closed && dial->engine) {
            if (sc->ls_stream) {
                lsquic_stream_wantread(sc->ls_stream, 0);
                lsquic_stream_close(sc->ls_stream);
            }
            lsquic_engine_process_conns(dial->engine);
        }
        struct quic_stream_ctx **pp = &dial->streams;
        while (*pp) {
            if (*pp == sc) {
                *pp = sc->next;
                break;
            }
            pp = &(*pp)->next;
        }
        sc->ls_stream = NULL;
        pthread_mutex_unlock(&dial->lock);
        free(sc);
        quic_dial_release(dial);
    }
    free(stream);
}

static int quic_bind_local(int *out_fd, struct sockaddr_storage *out_addr, socklen_t *out_len,
                           int family)
{
    int fd = socket(family, SOCK_DGRAM, 0);
    if (fd < 0)
        return 0;

    struct sockaddr_storage addr;
    memset(&addr, 0, sizeof(addr));
    addr.ss_family = family;
    if (family == AF_INET) {
        ((struct sockaddr_in *)&addr)->sin_port = 0;
        ((struct sockaddr_in *)&addr)->sin_addr.s_addr = INADDR_ANY;
        *out_len = sizeof(struct sockaddr_in);
    } else {
        ((struct sockaddr_in6 *)&addr)->sin6_port = 0;
        ((struct sockaddr_in6 *)&addr)->sin6_addr = in6addr_any;
        *out_len = sizeof(struct sockaddr_in6);
    }

    if (bind(fd, (struct sockaddr *)&addr, *out_len) != 0) {
        close(fd);
        return 0;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) != 0) {
        close(fd);
        return 0;
    }

    socklen_t len = sizeof(*out_addr);
    if (getsockname(fd, (struct sockaddr *)out_addr, &len) != 0) {
        close(fd);
        return 0;
    }
    *out_len = len;
    *out_fd = fd;
    return 1;
}

struct Libp2pV2Stream* libp2p_net_quic_dial(const char *ip_address, uint16_t port,
                                            void *private_key,
                                            const char *expected_peer_id,
                                            const noise_identity_callbacks_t *callbacks)
{
    if (!ip_address || !private_key || !callbacks)
        return NULL;

    struct quic_dial_ctx *dial = (struct quic_dial_ctx *)calloc(1, sizeof(*dial));
    if (!dial)
        return NULL;
    dial->udp_fd = -1;
    dial->ref_count = 1;
    pthread_mutex_init(&dial->lock, NULL);
    dial->callbacks = callbacks;
    if (expected_peer_id) {
        dial->expected_peer_id = strdup(expected_peer_id);
        if (!dial->expected_peer_id)
            goto err;
    }

    dial->tls_identity = libp2p_tls_identity_new(private_key, callbacks);
    if (!dial->tls_identity) {
        quic_dbg("failed to create TLS identity\n");
        goto err;
    }

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICHOST;

    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo *res = NULL;
    int gai_err = getaddrinfo(ip_address, port_str, &hints, &res);
    if (gai_err != 0 || !res) {
        quic_dbg("getaddrinfo for %s:%s failed: %s\n", ip_address, port_str, gai_strerror(gai_err));
        goto err;
    }

    memcpy(&dial->peer_addr, res->ai_addr, res->ai_addrlen);
    dial->peer_addr_len = res->ai_addrlen;
    int family = res->ai_family;
    freeaddrinfo(res);

    if (!quic_bind_local(&dial->udp_fd, &dial->local_addr, &dial->local_addr_len, family)) {
        quic_dbg("failed to bind local UDP socket\n");
        goto err;
    }

    lsquic_global_init(LSQUIC_GLOBAL_CLIENT);

    struct lsquic_engine_api api;
    memset(&api, 0, sizeof(api));
    api.ea_stream_if = &quic_stream_if;
    api.ea_stream_if_ctx = dial;
    api.ea_packets_out = quic_packets_out;
    api.ea_packets_out_ctx = dial;
    api.ea_get_ssl_ctx = quic_get_ssl_ctx;
    api.ea_verify_cert = quic_verify_cert;
    api.ea_verify_ctx = dial;
    api.ea_alpn = "libp2p";

    struct lsquic_engine_settings settings;
    lsquic_engine_init_settings(&settings, 0);
    /* Match the listener settings so the peer can open bidirectional Identify
     * streams and send data on them.  Disable lsquic's TIMESTAMP extension
     * frames: they are not part of RFC 9000 and quic-go closes the connection
     * with "unknown frame type" when it sees them. */
    settings.es_init_max_streams_bidi = 100;
    settings.es_init_max_stream_data_bidi_local = 1 * 1024 * 1024;
    settings.es_init_max_stream_data_bidi_remote = 1 * 1024 * 1024;
    settings.es_timestamps = 0;
    api.ea_settings = &settings;

    dial->engine = lsquic_engine_new(0, &api);
    if (!dial->engine) {
        quic_dbg("lsquic_engine_new failed\n");
        goto err;
    }

    lsquic_conn_t *conn = lsquic_engine_connect(dial->engine, N_LSQVER,
                                                (struct sockaddr *)&dial->local_addr,
                                                (struct sockaddr *)&dial->peer_addr,
                                                dial, NULL, NULL, 0, NULL, 0, NULL, 0);
    if (!conn) {
        quic_dbg("lsquic_engine_connect failed\n");
        goto err;
    }

    int waited = 0;
    while (waited < QUIC_DIAL_TIMEOUT_MS) {
        quic_drive_engine(dial, 10);
        if (dial->handshake_status == -1 || dial->error) {
            libp2p_v2_logger_error("quic", "QUIC dial failed during handshake\n");
            quic_dbg("QUIC dial failed during handshake\n");
            goto err;
        }
        if (dial->outbound_ready)
            break;
        waited += 10;
    }

    if (!dial->outbound_ready) {
        libp2p_v2_logger_error("quic", "QUIC dial timed out waiting for outbound stream\n");
        quic_dbg("QUIC dial timed out waiting for outbound stream\n");
        goto err;
    }

    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)calloc(1, sizeof(*sc));
    if (!sc)
        goto err;

    struct Libp2pV2Stream *stream = (struct Libp2pV2Stream *)calloc(1, sizeof(*stream));
    if (!stream) {
        free(sc);
        goto err;
    }
    /* The initial dial reference transfers to the first stream. */
    sc->dial = dial;
    sc->ls_stream = dial->outbound_stream;
    sc->next = dial->streams;
    dial->streams = sc;
    stream->stream_context = sc;
    stream->read = quic_stream_read;
    stream->write = quic_stream_write;
    stream->close = quic_stream_close;
    stream->shutdown = quic_stream_shutdown;

    libp2p_v2_logger_info("quic", "QUIC dial to %s:%u succeeded\n", ip_address, port);
    quic_dbg("QUIC dial to %s:%u succeeded\n", ip_address, port);
    return stream;

err:
    if (dial) {
        dial->closed = 1;
        if (dial->outbound_stream)
            lsquic_stream_close(dial->outbound_stream);
        if (dial->inbound_stream)
            lsquic_stream_close(dial->inbound_stream);
        quic_dial_release(dial);
    }
    return NULL;
}

struct Libp2pV2Stream* libp2p_net_quic_accept_stream(struct Libp2pV2Stream *outbound_stream)
{
    if (!outbound_stream)
        return NULL;
    struct quic_stream_ctx *out_sc = (struct quic_stream_ctx *)outbound_stream->stream_context;
    if (!out_sc || !out_sc->dial)
        return NULL;
    struct quic_dial_ctx *dial = out_sc->dial;

    int waited = 0;
    for (;;) {
        pthread_mutex_lock(&dial->lock);
        int ready = !dial->closed && dial->inbound_ready && dial->inbound_stream != NULL;
        int dead = dial->closed || !dial->conn;
        pthread_mutex_unlock(&dial->lock);
        if (ready || dead || waited >= QUIC_DIAL_TIMEOUT_MS)
            break;
        quic_drive_engine(dial, 10);
        waited += 10;
    }

    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)calloc(1, sizeof(*sc));
    if (!sc)
        return NULL;
    struct Libp2pV2Stream *stream = (struct Libp2pV2Stream *)calloc(1, sizeof(*stream));
    if (!stream) {
        free(sc);
        return NULL;
    }
    pthread_mutex_lock(&dial->lock);
    if (dial->closed || !dial->inbound_ready || !dial->inbound_stream) {
        pthread_mutex_unlock(&dial->lock);
        free(sc);
        free(stream);
        return NULL;
    }
    sc->dial = dial;
    sc->ls_stream = dial->inbound_stream;
    sc->next = dial->streams;
    dial->streams = sc;
    dial->ref_count++;
    pthread_mutex_unlock(&dial->lock);

    stream->stream_context = sc;
    stream->read = quic_stream_read;
    stream->write = quic_stream_write;
    stream->close = quic_stream_close;
    stream->shutdown = quic_stream_shutdown;
    return stream;
}

struct Libp2pV2Stream* libp2p_net_quic_dial_open_stream(struct Libp2pV2Stream *existing_stream)
{
    if (!existing_stream)
        return NULL;
    struct quic_stream_ctx *existing_sc =
        (struct quic_stream_ctx *)existing_stream->stream_context;
    if (!existing_sc || !existing_sc->dial)
        return NULL;
    struct quic_dial_ctx *dial = existing_sc->dial;

    pthread_mutex_lock(&dial->lock);
    if (dial->closed || !dial->conn) {
        pthread_mutex_unlock(&dial->lock);
        return NULL;
    }
    /* Extra streams share the refcounted dial context, so the connection and
     * engine stay alive until the LAST stream (in any order) closes. */
    dial->outbound_stream = NULL;
    dial->outbound_ready = 0;
    lsquic_conn_make_stream(dial->conn);
    pthread_mutex_unlock(&dial->lock);

    int waited = 0;
    for (;;) {
        pthread_mutex_lock(&dial->lock);
        int ready = !dial->closed && dial->outbound_ready && dial->outbound_stream != NULL;
        int dead = dial->closed || !dial->conn;
        pthread_mutex_unlock(&dial->lock);
        if (ready || dead || waited >= QUIC_DIAL_TIMEOUT_MS)
            break;
        quic_drive_engine(dial, 10);
        waited += 10;
    }

    struct quic_stream_ctx *sc = (struct quic_stream_ctx *)calloc(1, sizeof(*sc));
    if (!sc)
        return NULL;
    struct Libp2pV2Stream *stream = (struct Libp2pV2Stream *)calloc(1, sizeof(*stream));
    if (!stream) {
        free(sc);
        return NULL;
    }
    pthread_mutex_lock(&dial->lock);
    if (dial->closed || !dial->outbound_ready || !dial->outbound_stream) {
        pthread_mutex_unlock(&dial->lock);
        free(sc);
        free(stream);
        return NULL;
    }
    sc->dial = dial;
    sc->ls_stream = dial->outbound_stream;
    sc->next = dial->streams;
    dial->streams = sc;
    dial->ref_count++;
    pthread_mutex_unlock(&dial->lock);

    stream->stream_context = sc;
    stream->read = quic_stream_read;
    stream->write = quic_stream_write;
    stream->close = quic_stream_close;
    stream->shutdown = quic_stream_shutdown;
    libp2p_v2_logger_info("quic", "opened additional outbound QUIC stream\n");
    return stream;
}

#else /* !HAS_LSQUIC */

#include <stddef.h>
#include "libp2p/net/quic.h"

struct Libp2pV2Stream* libp2p_net_quic_dial(const char *ip_address, uint16_t port,
                                            void *private_key,
                                            const char *expected_peer_id,
                                            const noise_identity_callbacks_t *callbacks)
{
    (void)ip_address;
    (void)port;
    (void)private_key;
    (void)expected_peer_id;
    (void)callbacks;
    return NULL;
}

struct Libp2pV2Stream* libp2p_net_quic_accept_stream(struct Libp2pV2Stream *outbound_stream)
{
    (void)outbound_stream;
    return NULL;
}

struct Libp2pV2Stream* libp2p_net_quic_dial_open_stream(struct Libp2pV2Stream *existing_stream)
{
    (void)existing_stream;
    return NULL;
}

#endif /* HAS_LSQUIC */
