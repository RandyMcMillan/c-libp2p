/* WebSocket listener for the v2 stack.
 *
 * One lws context + one service thread per listener. All lws_service() calls
 * happen on the service thread — reads block on a condvar fed by the RECEIVE
 * callback, writes hand a buffer to the service thread via the documented
 * lws_cancel_service()/EVENT_WAIT_CANCELLED pattern (lws_callback_on_writable
 * is not thread-safe from foreign threads). Each accepted connection becomes
 * a Libp2pV2Stream, exactly like an accepted TCP fd, so the daemon feeds it
 * to the same inbound pipeline (noise -> yamux -> identify/dispatch).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>

#include "libp2p/net/ws.h"
#include "libp2p/utils/logger.h"

#ifdef HAS_LIBWEBSOCKETS

#include <libwebsockets.h>

#define WS_RX_CAP (1 << 20) /* 1 MiB per-connection receive cap */

struct ws_listener;

struct ws_conn {
    struct lws *wsi;
    struct ws_listener *owner;
    struct ws_conn *next;

    pthread_mutex_t m;
    pthread_cond_t c;
    pthread_mutex_t tx_m; /* serializes whole writes: yamux writes from
                           * several threads; without this a second writer
                           * overwrites tx state while the first waits */

    struct ws_conn *queue_next; /* accept-queue linkage (next is the conn list) */

    uint8_t *rx;
    size_t rx_len, rx_cap;

    const uint8_t *tx;
    size_t tx_len, tx_sent;
    int tx_pending;   /* service thread should request writable */
    int write_done;

    int established;
    int closed;       /* peer or transport closed */
    int close_req;    /* stream->close asked the service thread to close */
    int cb_done;      /* CLOSED callback delivered (wsi is dead) */
    int stream_done;  /* stream close called */
    int text_mode;    /* LWS_WRITE_TEXT for spec-strict protocols (nostr) */
};

struct ws_listener {
    struct lws_context *ctx;
    pthread_t service_tid;
    int stop;

    pthread_mutex_t q_m;
    pthread_cond_t q_c;
    struct ws_conn *accept_head, *accept_tail;

    pthread_mutex_t list_m;   /* guards the conn list for wait-cancelled scans */
    struct ws_conn *conns;

    libp2p_ws_http_info_cb info_cb; /* NIP-11 metadata responder (may be NULL) */
    void *info_ctx;
    libp2p_ws_http_page_cb page_cb; /* browser landing page (may be NULL) */
    void *page_ctx;
};

static void ws_conn_free(struct ws_conn *c) {
    if (c == NULL)
        return;
    if (c->rx)
        free(c->rx);
    pthread_mutex_destroy(&c->m);
    pthread_cond_destroy(&c->c);
    pthread_mutex_destroy(&c->tx_m);
    free(c);
}

static void ws_listener_unlink(struct ws_conn *c) {
    struct ws_listener *l = c->owner;
    pthread_mutex_lock(&l->list_m);
    struct ws_conn **pp = &l->conns;
    while (*pp != NULL && *pp != c)
        pp = &(*pp)->next;
    if (*pp == c)
        *pp = c->next;
    pthread_mutex_unlock(&l->list_m);
}

/* Drain a connection's pending tx. Service thread only. Returns -1 on
 * fatal write error. lws_write is legal from any callback on the service
 * thread (plain TCP here), which lets the wait-cancelled scan write
 * immediately instead of round-tripping through WRITEABLE — that round trip
 * was observed to be deferred ~9s until unrelated inbound traffic. */
static int ws_conn_drain(struct ws_conn *c) {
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
        /* NOTE: each chunk becomes its own ws message; text-mode callers
         * (nostr) must keep single writes under this 64K chunk size */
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

static void ws_listener_drain_all(struct ws_listener *l);

static int ws_listen_callback(struct lws *wsi, enum lws_callback_reasons reason,
                              void *user, void *in, size_t len)
{
    (void)user;
    struct ws_conn *c = (struct ws_conn *)lws_get_opaque_user_data(wsi);

    switch (reason) {
    case LWS_CALLBACK_ESTABLISHED: {
        struct ws_listener *l = (struct ws_listener *)lws_context_user(lws_get_context(wsi));
        c = (struct ws_conn *)calloc(1, sizeof(struct ws_conn));
        if (c == NULL)
            return -1;
        pthread_mutex_init(&c->m, NULL);
        pthread_cond_init(&c->c, NULL);
        pthread_mutex_init(&c->tx_m, NULL);
        c->wsi = wsi;
        c->owner = l;
        c->established = 1;
        lws_set_opaque_user_data(wsi, c);

        pthread_mutex_lock(&l->list_m);
        c->next = l->conns;
        l->conns = c;
        pthread_mutex_unlock(&l->list_m);

        pthread_mutex_lock(&l->q_m);
        if (l->accept_tail != NULL)
            l->accept_tail->queue_next = c;
        else
            l->accept_head = c;
        l->accept_tail = c;
        pthread_cond_signal(&l->q_c);
        pthread_mutex_unlock(&l->q_m);
        libp2p_v2_logger_info("ws-listen", "inbound WebSocket connection established\n");
        break;
    }

    case LWS_CALLBACK_RECEIVE: {
        if (c == NULL)
            return -1;
        pthread_mutex_lock(&c->m);
        libp2p_v2_logger_info("ws-listen", "receive %zu bytes\n", len);
        if (c->rx_len + len > WS_RX_CAP) {
            pthread_mutex_unlock(&c->m);
            libp2p_v2_logger_error("ws-listen", "receive cap exceeded; closing\n");
            return -1;
        }
        if (c->rx_len + len > c->rx_cap) {
            size_t ncap = c->rx_cap ? c->rx_cap : 8192;
            while (ncap < c->rx_len + len)
                ncap *= 2;
            uint8_t *nb = (uint8_t *)realloc(c->rx, ncap);
            if (nb == NULL) {
                pthread_mutex_unlock(&c->m);
                return -1;
            }
            c->rx = nb;
            c->rx_cap = ncap;
        }
        memcpy(c->rx + c->rx_len, in, len);
        c->rx_len += len;
        pthread_cond_signal(&c->c);
        pthread_mutex_unlock(&c->m);
        break;
    }

    case LWS_CALLBACK_SERVER_WRITEABLE: {
        if (c == NULL)
            break;
        if (ws_conn_drain(c) == 0) {
            pthread_mutex_lock(&c->m);
            int more = (c->tx != NULL && c->tx_sent < c->tx_len);
            pthread_mutex_unlock(&c->m);
            if (more)
                lws_callback_on_writable(wsi);
        }
        break;
    }

    case LWS_CALLBACK_EVENT_WAIT_CANCELLED: {
        /* Fast path for cross-thread writers; the service loop's per-tick
         * drain_all is the guaranteed path when this cancel was coalesced. */
        struct ws_listener *l = (struct ws_listener *)lws_context_user(lws_get_context(wsi));
        if (l != NULL)
            ws_listener_drain_all(l);
        break;
    }

    case LWS_CALLBACK_CLOSED: {
        if (c == NULL)
            break;
        libp2p_v2_logger_info("ws-listen", "WebSocket connection closed\n");
        pthread_mutex_lock(&c->m);
        c->closed = 1;
        c->cb_done = 1;
        c->wsi = NULL;
        pthread_cond_broadcast(&c->c);
        pthread_mutex_unlock(&c->m);
        break;
    }

    case LWS_CALLBACK_HTTP: {
        /* Plain HTTP (no ws upgrade): NIP-11 relay-information-document
         * requests carry Accept: application/nostr+json. WS upgrade
         * requests never carry that Accept value, so this cannot shadow
         * the ESTABLISHED path. */
        struct ws_listener *l = (struct ws_listener *)lws_context_user(lws_get_context(wsi));
        if (l == NULL || l->info_cb == NULL)
            break;
        char acc[256];
        int an = lws_hdr_copy(wsi, acc, sizeof(acc) - 1, WSI_TOKEN_HTTP_ACCEPT);
        /* Browser landing page first: browsers send Accept listing
         * text/html; NIP-11 probes (application/nostr+json only) never
         * do, so the metadata path below is unaffected. */
        if (an > 0 && l->page_cb != NULL && strstr(acc, "text/html") != NULL) {
            unsigned char body[LWS_PRE + 4096];
            int blen = l->page_cb((char *)&body[LWS_PRE], 4096, l->page_ctx);
            if (blen > 0) {
                unsigned char hbuf[512 + LWS_PRE], *hp = &hbuf[LWS_PRE], *he = &hbuf[sizeof(hbuf) - 1];
                if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
                                                "text/html; charset=utf-8",
                                                (lws_filepos_t)blen, &hp, he))
                    return 1;
                if (lws_finalize_write_http_header(wsi, &hbuf[LWS_PRE], &hp, he))
                    return 1;
                if (lws_write(wsi, &body[LWS_PRE], (size_t)blen, LWS_WRITE_HTTP) < 0)
                    return 1;
                return lws_http_transaction_completed(wsi);
            }
            /* page hook declined: fall through to the NIP-11/404 logic */
        }
        if (an <= 0 || strstr(acc, "application/nostr+json") == NULL) {
            /* Not a NIP-11 probe: terminate the HTTP transaction with an
             * empty 404 instead of leaving the socket hanging (the
             * pre-existing behavior was no reply at all). */
            unsigned char nb[256 + LWS_PRE], *np = &nb[LWS_PRE], *ne = &nb[sizeof(nb) - 1];
            if (lws_add_http_common_headers(wsi, HTTP_STATUS_NOT_FOUND, "text/plain", 0, &np, ne))
                return 1;
            if (lws_finalize_write_http_header(wsi, &nb[LWS_PRE], &np, ne))
                return 1;
            return lws_http_transaction_completed(wsi);
        }
        unsigned char body[LWS_PRE + 4096];
        int blen = l->info_cb((char *)&body[LWS_PRE], 4096, l->info_ctx);
        if (blen <= 0)
            break;
        unsigned char hbuf[512 + LWS_PRE], *p = &hbuf[LWS_PRE], *end = &hbuf[sizeof(hbuf) - 1];
        if (lws_add_http_common_headers(wsi, HTTP_STATUS_OK,
                                        "application/nostr+json",
                                        (lws_filepos_t)blen, &p, end))
            return 1;
        if (lws_finalize_write_http_header(wsi, &hbuf[LWS_PRE], &p, end))
            return 1;
        if (lws_write(wsi, &body[LWS_PRE], (size_t)blen, LWS_WRITE_HTTP) < 0)
            return 1;
        return lws_http_transaction_completed(wsi);
    }

    default:
        break;
    }
    return 0;
}

static struct lws_protocols ws_listen_protocols[] = {
    { "libp2p-ws", ws_listen_callback, 0, 65536 },
    { NULL, NULL, 0, 0 }
};

/* Drain every connection with a pending writer or close request. Runs on
 * the service thread. lws_cancel_service is only a hint — a cancel that
 * lands while the loop is awake (including our own re-cancel from inside
 * EVENT_WAIT_CANCELLED) is dropped, which stranded a writer holding the
 * yamux session lock until unrelated inbound traffic arrived (observed via
 * lldb: ping echo in cond_wait, service thread asleep in poll). Calling
 * this after EVERY lws_service return bounds writer latency to the service
 * timeout regardless of lost cancels. */
static void ws_listener_drain_all(struct ws_listener *l) {
    pthread_mutex_lock(&l->list_m);
    for (struct ws_conn *it = l->conns; it != NULL; it = it->next) {
        int close_it = 0, drain_it = 0;
        pthread_mutex_lock(&it->m);
        if (it->close_req && it->wsi != NULL)
            close_it = 1;
        else if (it->tx_pending && it->wsi != NULL)
            drain_it = 1;
        pthread_mutex_unlock(&it->m);
        if (close_it) {
            pthread_mutex_lock(&it->m);
            if (it->wsi != NULL) {
                lws_set_timeout(it->wsi, PENDING_TIMEOUT_CLOSE_SEND, LWS_TO_KILL_ASYNC);
                it->wsi = NULL;
            }
            pthread_mutex_unlock(&it->m);
        } else if (drain_it) {
            libp2p_v2_logger_info("ws-listen", "drain_all: draining pending writer tx_len=%zu sent=%zu\n",
                                  it->tx_len, it->tx_sent);
            ws_conn_drain(it);
        }
    }
    pthread_mutex_unlock(&l->list_m);
}

static void *ws_listener_service_thread(void *arg) {
    struct ws_listener *l = (struct ws_listener *)arg;
    int tick = 0;
    while (!l->stop) {
        lws_service(l->ctx, 50);
        if (++tick % 100 == 0)
            libp2p_v2_logger_info("ws-listen", "service tick %d\n", tick);
        ws_listener_drain_all(l);
    }
    return NULL;
}

/* ---- Libp2pV2Stream over an accepted ws_conn ---- */

static ssize_t ws_listen_stream_read(struct Libp2pV2Stream *stream, unsigned char *buf, size_t count) {
    struct ws_conn *c = (struct ws_conn *)stream->stream_context;
    if (c == NULL)
        return -1;
    pthread_mutex_lock(&c->m);
    while (c->rx_len == 0 && !c->closed)
        pthread_cond_wait(&c->c, &c->m);
    if (c->rx_len == 0 && c->closed) {
        pthread_mutex_unlock(&c->m);
        return -1;
    }
    size_t n = count < c->rx_len ? count : c->rx_len;
    memcpy(buf, c->rx, n);
    if (n < c->rx_len)
        memmove(c->rx, c->rx + n, c->rx_len - n);
    c->rx_len -= n;
    pthread_mutex_unlock(&c->m);
    return (ssize_t)n;
}

static ssize_t ws_listen_stream_write(struct Libp2pV2Stream *stream, const unsigned char *buf, size_t count) {
    struct ws_conn *c = (struct ws_conn *)stream->stream_context;
    if (c == NULL || count == 0)
        return -1;
    pthread_mutex_lock(&c->tx_m);
    pthread_mutex_lock(&c->m);
    if (c->closed || c->wsi == NULL) {
        pthread_mutex_unlock(&c->m);
        pthread_mutex_unlock(&c->tx_m);
        return -1;
    }
    c->tx = buf;
    c->tx_len = count;
    c->tx_sent = 0;
    c->write_done = 0;
    c->tx_pending = 1;
    libp2p_v2_logger_info("ws-listen", "[tid=%p] write request %zu bytes; cancelling service\n", (void*)pthread_self(), count);
    lws_cancel_service(c->owner->ctx); /* wakes the service thread */
    /* lws_service does not reliably honor its poll timeout (observed 15s
     * sleeps despite a 50ms request), so a lost/coalesced cancel would park
     * this writer indefinitely. Re-cancel on every timed-wait expiry: the
     * cancel DOES interrupt a sleeping poll, so a waiting writer guarantees
     * its own progress within ~20ms. */
    while (!c->write_done && !c->closed) {
        struct timespec ts;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 20L * 1000L * 1000L;
        if (ts.tv_nsec >= 1000000000L) {
            ts.tv_sec += 1;
            ts.tv_nsec -= 1000000000L;
        }
        if (pthread_cond_timedwait(&c->c, &c->m, &ts) == ETIMEDOUT &&
            !c->write_done && !c->closed) {
            c->tx_pending = 1;
            lws_cancel_service(c->owner->ctx);
        }
    }
    ssize_t sent = c->closed ? -1 : (ssize_t)c->tx_sent;
    libp2p_v2_logger_info("ws-listen", "[tid=%p] write done %zd/%zu closed=%d\n", (void*)pthread_self(), sent, count, c->closed);
    c->tx = NULL;
    pthread_mutex_unlock(&c->m);
    pthread_mutex_unlock(&c->tx_m);
    return sent;
}

void libp2p_net_ws_listener_stream_set_text(struct Libp2pV2Stream *stream, int text_mode) {
    if (stream == NULL)
        return;
    struct ws_conn *c = (struct ws_conn *)stream->stream_context;
    if (c == NULL)
        return;
    c->text_mode = text_mode ? 1 : 0;
}

void libp2p_net_ws_listener_set_http_info_cb(struct WsListener *listener, libp2p_ws_http_info_cb cb, void *ctx) {
    if (listener == NULL)
        return;
    struct ws_listener *l = (struct ws_listener *)listener;
    l->info_cb = cb;
    l->info_ctx = ctx;
}

void libp2p_net_ws_listener_set_http_page_cb(struct WsListener *listener, libp2p_ws_http_page_cb cb, void *ctx) {
    if (listener == NULL)
        return;
    struct ws_listener *l = (struct ws_listener *)listener;
    l->page_cb = cb;
    l->page_ctx = ctx;
}

static void ws_listen_stream_shutdown(struct Libp2pV2Stream *stream) {
    if (stream == NULL)
        return;
    struct ws_conn *c = (struct ws_conn *)stream->stream_context;
    if (c == NULL)
        return;
    pthread_mutex_lock(&c->m);
    c->stream_done = 1;
    c->closed = 1;
    pthread_cond_broadcast(&c->c);
    if (!c->cb_done && c->wsi != NULL) {
        c->close_req = 1;
        lws_cancel_service(c->owner->ctx);
    }
    pthread_mutex_unlock(&c->m);
}

static void ws_listen_stream_close(struct Libp2pV2Stream *stream) {
    if (stream == NULL)
        return;
    struct ws_conn *c = (struct ws_conn *)stream->stream_context;
    if (c != NULL) {
        pthread_mutex_lock(&c->m);
        c->stream_done = 1;
        if (!c->cb_done && c->wsi != NULL) {
            /* Ask the service thread to close the wsi; the CLOSED callback
             * then marks cb_done. */
            c->close_req = 1;
            lws_cancel_service(c->owner->ctx);
        }
        int cb_done = c->cb_done;
        pthread_mutex_unlock(&c->m);
        ws_listener_unlink(c);
        /* If the callback already ran (or the wsi is gone) nothing else
         * references c; otherwise the CLOSED callback only touches c's
         * fields under c->m and never frees it, so freeing here after
         * close_req is safe once the service thread has been told. Give the
         * service thread one tick when the close is still pending. */
        if (!cb_done)
            usleep(100000);
        ws_conn_free(c);
    }
    free(stream);
}

/* ---- public API ---- */

struct WsListener {
    struct ws_listener impl;
};

struct WsListener *libp2p_net_ws_listener_new(const char *ip_address, uint16_t port) {
    (void)ip_address; /* lws binds INADDR_ANY for v4 listeners */
    struct ws_listener *l = (struct ws_listener *)calloc(1, sizeof(struct ws_listener));
    if (l == NULL)
        return NULL;
    pthread_mutex_init(&l->q_m, NULL);
    pthread_cond_init(&l->q_c, NULL);
    pthread_mutex_init(&l->list_m, NULL);

    struct lws_context_creation_info info;
    memset(&info, 0, sizeof(info));
    info.port = port;
    info.protocols = ws_listen_protocols;
    info.user = l;

    l->ctx = lws_create_context(&info);
    if (l->ctx == NULL) {
        libp2p_v2_logger_error("ws-listen", "failed to create listening context on port %u\n", port);
        pthread_mutex_destroy(&l->q_m);
        pthread_cond_destroy(&l->q_c);
        pthread_mutex_destroy(&l->list_m);
        free(l);
        return NULL;
    }
    if (pthread_create(&l->service_tid, NULL, ws_listener_service_thread, l) != 0) {
        lws_context_destroy(l->ctx);
        free(l);
        return NULL;
    }
    libp2p_v2_logger_info("ws-listen", "listening for WebSocket connections on port %u\n", port);
    return (struct WsListener *)l;
}

struct Libp2pV2Stream *libp2p_net_ws_listener_accept(struct WsListener *listener) {
    if (listener == NULL)
        return NULL;
    struct ws_listener *l = (struct ws_listener *)listener;

    pthread_mutex_lock(&l->q_m);
    while (l->accept_head == NULL && !l->stop)
        pthread_cond_wait(&l->q_c, &l->q_m);
    struct ws_conn *c = l->accept_head;
    if (c != NULL) {
        l->accept_head = c->queue_next;
        if (l->accept_head == NULL)
            l->accept_tail = NULL;
        c->queue_next = NULL;
    }
    pthread_mutex_unlock(&l->q_m);
    if (c == NULL)
        return NULL;

    struct Libp2pV2Stream *stream = (struct Libp2pV2Stream *)calloc(1, sizeof(struct Libp2pV2Stream));
    if (stream == NULL) {
        ws_listener_unlink(c);
        ws_conn_free(c);
        return NULL;
    }
    stream->stream_context = c;
    stream->read = ws_listen_stream_read;
    stream->write = ws_listen_stream_write;
    stream->close = ws_listen_stream_close;
    stream->shutdown = ws_listen_stream_shutdown;
    return stream;
}

void libp2p_net_ws_listener_free(struct WsListener *listener) {
    if (listener == NULL)
        return;
    struct ws_listener *l = (struct ws_listener *)listener;
    l->stop = 1;
    lws_cancel_service(l->ctx);
    pthread_mutex_lock(&l->q_m);
    pthread_cond_broadcast(&l->q_c);
    pthread_mutex_unlock(&l->q_m);
    pthread_join(l->service_tid, NULL);
    lws_context_destroy(l->ctx);
    pthread_mutex_destroy(&l->q_m);
    pthread_cond_destroy(&l->q_c);
    pthread_mutex_destroy(&l->list_m);
    free(l);
}

#else /* !HAS_LIBWEBSOCKETS */

struct WsListener { int unused; };

struct WsListener *libp2p_net_ws_listener_new(const char *ip_address, uint16_t port) {
    (void)ip_address;
    (void)port;
    libp2p_v2_logger_error("ws-listen", "libwebsockets not available at compile time\n");
    return NULL;
}

struct Libp2pV2Stream *libp2p_net_ws_listener_accept(struct WsListener *listener) {
    (void)listener;
    return NULL;
}

void libp2p_net_ws_listener_free(struct WsListener *listener) {
    (void)listener;
}

void libp2p_net_ws_listener_set_http_info_cb(struct WsListener *listener, libp2p_ws_http_info_cb cb, void *ctx) {
    (void)listener;
    (void)cb;
    (void)ctx;
}

void libp2p_net_ws_listener_set_http_page_cb(struct WsListener *listener, libp2p_ws_http_page_cb cb, void *ctx) {
    (void)listener;
    (void)cb;
    (void)ctx;
}

#endif
