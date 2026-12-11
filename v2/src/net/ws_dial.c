/* v2 WebSocket dial, service-thread pattern (mirrors ws_listen.c).
 *
 * One lws context + one service thread PER DIALED CONNECTION (ws dials are
 * rare — provider/relay endpoints — unlike the listener's many accepts).
 * All lws calls happen on the service thread; stream reads block on a
 * condvar fed by the RECEIVE callback; writes serialize on tx_m and wake
 * the service thread with lws_cancel_service, re-cancelling on a 20ms
 * timed wait because a cancel that lands while the loop is awake is
 * dropped (the ws_listen lesson). The previous implementation pumped
 * lws_service inline from read/write callers, which deadlocked under
 * concurrent yamux traffic (#16).
 *
 * Supports ws and wss (TLS, SNI from the host) and dns4 hostnames —
 * public pinning providers advertise /dns4/<host>/tcp/443/wss.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>

#include "libp2p/net/ws.h"
#include "libp2p/utils/logger.h"

#ifdef HAS_LIBWEBSOCKETS

#include <libwebsockets.h>

#define WS_DIAL_RX_CAP (1 << 20)

struct ws_dial_conn {
    struct lws_context *ctx;
    struct lws *wsi;
    volatile int text_mode; /* LWS_WRITE_TEXT for spec-strict protocols (nostr) */
    pthread_t service_tid;
    volatile int service_stop;

    pthread_mutex_t m;
    pthread_cond_t c;
    pthread_mutex_t tx_m;

    volatile int established;
    volatile int failed;
    volatile int closed;

    unsigned char *rx;
    size_t rx_len;
    size_t rx_pos;
    size_t rx_cap;

    const unsigned char *tx;
    size_t tx_len;
    size_t tx_sent;
    int tx_pending;
    int write_done;
};

/* Service thread only. Returns -1 on fatal write error. */
static int ws_dial_drain(struct ws_dial_conn *c)
{
    pthread_mutex_lock(&c->m);
    if (c->tx != NULL && c->tx_sent < c->tx_len && !c->closed) {
        size_t chunk = c->tx_len - c->tx_sent;
        if (chunk > 65536)
            chunk = 65536;
        unsigned char *wbuf = (unsigned char *)malloc(LWS_PRE + chunk);
        if (wbuf == NULL) {
            c->closed = 1;
            pthread_cond_broadcast(&c->c);
            pthread_mutex_unlock(&c->m);
            return -1;
        }
        memcpy(&wbuf[LWS_PRE], c->tx + c->tx_sent, chunk);
        int n = lws_write(c->wsi, &wbuf[LWS_PRE], chunk,
                          c->text_mode ? LWS_WRITE_TEXT : LWS_WRITE_BINARY);
        free(wbuf);
        if (n < 0) {
            c->closed = 1;
            pthread_cond_broadcast(&c->c);
            pthread_mutex_unlock(&c->m);
            return -1;
        }
        c->tx_sent += (size_t)n;
    }
    if (c->tx == NULL || c->tx_sent >= c->tx_len) {
        c->tx = NULL;
        c->tx_pending = 0;
        c->write_done = 1;
        pthread_cond_signal(&c->c);
    }
    pthread_mutex_unlock(&c->m);
    return 0;
}

static int ws_dial_callback(struct lws *wsi, enum lws_callback_reasons reason,
                            void *user, void *in, size_t len)
{
    struct ws_dial_conn *c = (struct ws_dial_conn *)lws_get_opaque_user_data(wsi);
    (void)user;

    switch (reason) {
    case LWS_CALLBACK_CLIENT_ESTABLISHED:
        if (c != NULL) {
            pthread_mutex_lock(&c->m);
            c->established = 1;
            pthread_cond_broadcast(&c->c);
            pthread_mutex_unlock(&c->m);
        }
        break;

    case LWS_CALLBACK_CLIENT_CONNECTION_ERROR:
        libp2p_v2_logger_error("ws-dial", "connection error: %s\n", in ? (const char*)in : "(none)");
        if (c != NULL) {
            pthread_mutex_lock(&c->m);
            c->failed = 1;
            pthread_cond_broadcast(&c->c);
            pthread_mutex_unlock(&c->m);
        }
        break;

    case LWS_CALLBACK_CLIENT_RECEIVE: {
        if (c == NULL)
            return -1;
        pthread_mutex_lock(&c->m);
        if (c->rx_len + len > WS_DIAL_RX_CAP) {
            pthread_mutex_unlock(&c->m);
            libp2p_v2_logger_error("ws-dial", "receive cap exceeded; closing\n");
            return -1;
        }
        if (c->rx_len + len > c->rx_cap) {
            size_t ncap = c->rx_cap ? c->rx_cap * 2 : 65536;
            while (ncap < c->rx_len + len)
                ncap *= 2;
            unsigned char *nr = (unsigned char *)realloc(c->rx, ncap);
            if (nr == NULL) {
                pthread_mutex_unlock(&c->m);
                return -1;
            }
            c->rx = nr;
            c->rx_cap = ncap;
        }
        memcpy(c->rx + c->rx_len, in, len);
        c->rx_len += len;
        pthread_cond_broadcast(&c->c);
        pthread_mutex_unlock(&c->m);
        break;
    }

    case LWS_CALLBACK_CLIENT_WRITEABLE:
        if (c != NULL)
            ws_dial_drain(c);
        break;

    case LWS_CALLBACK_CLOSED:
        if (c != NULL) {
            pthread_mutex_lock(&c->m);
            c->closed = 1;
            pthread_cond_broadcast(&c->c);
            pthread_mutex_unlock(&c->m);
        }
        break;

    default:
        break;
    }
    return 0;
}

static struct lws_protocols ws_dial_protocols[] = {
    { "libp2p-ws", ws_dial_callback, 0, 65536 },
    { NULL, NULL, 0, 0 }
};

static void *ws_dial_service_thread(void *arg)
{
    struct ws_dial_conn *c = (struct ws_dial_conn *)arg;
    while (!c->service_stop)
        lws_service(c->ctx, 50);
    return NULL;
}

static ssize_t ws_dial_stream_read(struct Libp2pV2Stream* stream, unsigned char* buf, size_t count)
{
    struct ws_dial_conn *c = (struct ws_dial_conn *)stream->stream_context;
    if (c == NULL)
        return -1;

    pthread_mutex_lock(&c->m);
    for (;;) {
        if (c->rx_pos < c->rx_len) {
            size_t avail = c->rx_len - c->rx_pos;
            size_t to_copy = count < avail ? count : avail;
            memcpy(buf, c->rx + c->rx_pos, to_copy);
            c->rx_pos += to_copy;
            if (c->rx_pos == c->rx_len) {
                c->rx_pos = 0;
                c->rx_len = 0;
            }
            pthread_mutex_unlock(&c->m);
            return (ssize_t)to_copy;
        }
        if (c->failed || c->closed) {
            pthread_mutex_unlock(&c->m);
            return -1;
        }
        pthread_cond_wait(&c->c, &c->m);
    }
}

static ssize_t ws_dial_stream_write(struct Libp2pV2Stream* stream, const unsigned char* buf, size_t count)
{
    struct ws_dial_conn *c = (struct ws_dial_conn *)stream->stream_context;
    if (c == NULL || count == 0)
        return -1;

    /* Serialize whole writes: yamux writes from several threads. */
    pthread_mutex_lock(&c->tx_m);
    pthread_mutex_lock(&c->m);
    if (c->failed || c->closed || !c->established) {
        pthread_mutex_unlock(&c->m);
        pthread_mutex_unlock(&c->tx_m);
        return -1;
    }
    c->tx = buf;
    c->tx_len = count;
    c->tx_sent = 0;
    c->write_done = 0;
    c->tx_pending = 1;
    pthread_mutex_unlock(&c->m);

    lws_callback_on_writable(c->wsi);
    lws_cancel_service(c->ctx);

    /* Timed wait + re-cancel: a cancel that lands while the service loop is
     * awake is dropped, so re-arm on every 20ms expiry (ws_listen lesson). */
    pthread_mutex_lock(&c->m);
    while (!c->write_done && !c->failed && !c->closed) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 20L * 1000L * 1000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        pthread_cond_timedwait(&c->c, &c->m, &ts);
        if (!c->write_done && !c->failed && !c->closed) {
            pthread_mutex_unlock(&c->m);
            lws_callback_on_writable(c->wsi);
            lws_cancel_service(c->ctx);
            pthread_mutex_lock(&c->m);
        }
    }
    int ok = c->write_done && !c->failed && !c->closed;
    size_t sent = c->tx_sent;
    pthread_mutex_unlock(&c->m);
    pthread_mutex_unlock(&c->tx_m);
    return ok ? (ssize_t)sent : -1;
}

static void ws_dial_stream_shutdown(struct Libp2pV2Stream* stream)
{
    if (stream == NULL)
        return;
    struct ws_dial_conn *c = (struct ws_dial_conn *)stream->stream_context;
    if (c == NULL)
        return;
    pthread_mutex_lock(&c->m);
    c->closed = 1;
    pthread_cond_broadcast(&c->c);
    pthread_mutex_unlock(&c->m);
    if (c->ctx != NULL)
        lws_cancel_service(c->ctx);
}

static void ws_dial_stream_close(struct Libp2pV2Stream* stream)
{
    if (stream == NULL)
        return;
    struct ws_dial_conn *c = (struct ws_dial_conn *)stream->stream_context;
    if (c != NULL) {
        c->service_stop = 1;
        if (c->ctx != NULL)
            lws_cancel_service(c->ctx);
        pthread_join(c->service_tid, NULL);
        if (c->ctx != NULL)
            lws_context_destroy(c->ctx); /* closes the wsi on this thread */
        pthread_mutex_destroy(&c->m);
        pthread_cond_destroy(&c->c);
        pthread_mutex_destroy(&c->tx_m);
        free(c->rx);
        free(c);
    }
    free(stream);
}

struct Libp2pV2Stream* libp2p_net_ws_dial_ex(const char* host, uint16_t port, int use_tls)
{
    if (host == NULL || host[0] == 0)
        return NULL;

    struct ws_dial_conn *c = (struct ws_dial_conn *)calloc(1, sizeof(struct ws_dial_conn));
    if (c == NULL)
        return NULL;
    pthread_mutex_init(&c->m, NULL);
    pthread_cond_init(&c->c, NULL);
    pthread_mutex_init(&c->tx_m, NULL);

    struct lws_context_creation_info info;
    memset(&info, 0, sizeof(info));
    info.port = CONTEXT_PORT_NO_LISTEN;
    info.protocols = ws_dial_protocols;
    info.uid = (unsigned int)-1;
    info.gid = (unsigned int)-1;
    if (use_tls)
        info.options |= LWS_SERVER_OPTION_DO_SSL_GLOBAL_INIT; /* client TLS on a no-listen context */

    c->ctx = lws_create_context(&info);
    if (c->ctx == NULL) {
        libp2p_v2_logger_error("ws-dial", "failed to create lws context\n");
        goto fail;
    }
    /* lws diagnostics land on stderr (captured in the daemon log); without
     * this a failed lws_client_connect_via_info is silent about why. */
    lws_set_log_level(LLL_ERR | LLL_WARN | LLL_NOTICE | LLL_CLIENT, NULL);

    struct lws_client_connect_info ccinfo;
    memset(&ccinfo, 0, sizeof(ccinfo));
    ccinfo.context = c->ctx;
    ccinfo.address = host; /* lws resolves dns4 hostnames itself */
    ccinfo.port = port;
    ccinfo.path = "/";
    ccinfo.host = host;    /* Host header + SNI */
    ccinfo.origin = host;
    ccinfo.protocol = ws_dial_protocols[0].name;
    /* libp2p's ws transport does not rely on TLS for peer authentication —
     * the noise handshake that runs over this stream authenticates the peer
     * — so relax certificate checks (no CA bundle is plumbed into lws, and
     * provider endpoints rotate through CDNs). */
    ccinfo.ssl_connection = use_tls ? (LCCSCF_USE_SSL | LCCSCF_ALLOW_SELFSIGNED | LCCSCF_SKIP_SERVER_CERT_HOSTNAME_CHECK) : 0;
    ccinfo.opaque_user_data = c;

    c->wsi = lws_client_connect_via_info(&ccinfo);
    if (c->wsi == NULL) {
        libp2p_v2_logger_error("ws-dial", "lws_client_connect_via_info failed for %s:%u\n", host, port);
        goto fail;
    }
    lws_set_opaque_user_data(c->wsi, c);

    if (pthread_create(&c->service_tid, NULL, ws_dial_service_thread, c) != 0)
        goto fail;

    /* Wait for the handshake on the service thread. */
    pthread_mutex_lock(&c->m);
    while (!c->established && !c->failed) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_sec += 15;
        if (pthread_cond_timedwait(&c->c, &c->m, &ts) != 0)
            break;
    }
    int ok = c->established && !c->failed;
    pthread_mutex_unlock(&c->m);
    if (!ok) {
        libp2p_v2_logger_error("ws-dial", "%s handshake to %s:%u failed\n",
                               use_tls ? "wss" : "ws", host, port);
        c->service_stop = 1;
        lws_cancel_service(c->ctx);
        pthread_join(c->service_tid, NULL);
        goto fail;
    }

    struct Libp2pV2Stream* stream = (struct Libp2pV2Stream*)calloc(1, sizeof(struct Libp2pV2Stream));
    if (stream == NULL) {
        c->service_stop = 1;
        lws_cancel_service(c->ctx);
        pthread_join(c->service_tid, NULL);
        goto fail;
    }
    stream->stream_context = c;
    stream->read = ws_dial_stream_read;
    stream->write = ws_dial_stream_write;
    stream->close = ws_dial_stream_close;
    stream->shutdown = ws_dial_stream_shutdown;
    libp2p_v2_logger_info("ws-dial", "%s connection to %s:%u established\n",
                          use_tls ? "wss" : "ws", host, port);
    return stream;

fail:
    if (c->ctx != NULL)
        lws_context_destroy(c->ctx);
    pthread_mutex_destroy(&c->m);
    pthread_cond_destroy(&c->c);
    pthread_mutex_destroy(&c->tx_m);
    free(c->rx);
    free(c);
    return NULL;
}

struct Libp2pV2Stream* libp2p_net_ws_dial(const char* ip_address, uint16_t port)
{
    return libp2p_net_ws_dial_ex(ip_address, port, 0);
}

/* Switch a dialed ws stream to text frames (nostr relays reject binary). */
void libp2p_net_ws_stream_set_text(struct Libp2pV2Stream* stream, int text_mode) {
    if (stream == NULL || stream->stream_context == NULL)
        return;
    struct ws_dial_conn *c = (struct ws_dial_conn *)stream->stream_context;
    c->text_mode = text_mode ? 1 : 0;
}

#else /* !HAS_LIBWEBSOCKETS */

struct Libp2pV2Stream* libp2p_net_ws_dial_ex(const char* host, uint16_t port, int use_tls)
{
    (void)host;
    (void)port;
    (void)use_tls;
    libp2p_v2_logger_error("ws-dial", "libwebsockets not available at compile time\n");
    return NULL;
}

struct Libp2pV2Stream* libp2p_net_ws_dial(const char* ip_address, uint16_t port)
{
    (void)ip_address;
    (void)port;
    libp2p_v2_logger_error("ws-dial", "libwebsockets not available at compile time\n");
    return NULL;
}

void libp2p_net_ws_stream_set_text(struct Libp2pV2Stream* stream, int text_mode)
{
    (void)stream;
    (void)text_mode;
}

#endif
