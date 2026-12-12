#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <time.h>
#include <errno.h>

#include "libp2p/conn/yamux.h"
#include "libp2p/utils/debug.h"
#include "libp2p/utils/logger.h"

#define YAMUX_VERSION 0
#define YAMUX_TYPE_DATA 0
#define YAMUX_TYPE_WINDOW_UPDATE 1
#define YAMUX_TYPE_PING 2
#define YAMUX_TYPE_GO_AWAY 3

#define YAMUX_FLAG_SYN 1
#define YAMUX_FLAG_ACK 2
#define YAMUX_FLAG_FIN 4
#define YAMUX_FLAG_RST 8

#define YAMUX_INITIAL_WINDOW_SIZE (256 * 1024)
#define YAMUX_WINDOW_UPDATE_THRESHOLD (YAMUX_INITIAL_WINDOW_SIZE / 2)
#define YAMUX_MAX_PAYLOAD 65535

#pragma pack(push, 1)
struct YamuxHeader {
    uint8_t version;
    uint8_t type;
    uint16_t flags;
    uint32_t stream_id;
    uint32_t length;
};
#pragma pack(pop)

struct YamuxPendingInbound {
    uint32_t stream_id;
    unsigned char* data;
    size_t data_len;
    size_t data_pos;
    struct YamuxPendingInbound* next;
};

struct YamuxSession {
    struct Libp2pV2Stream* underlying_stream;
    uint32_t next_stream_id;
    int is_server;
    int closed;
    uint32_t ping_seq;
    struct YamuxPendingInbound* pending_inbound;
    /* Guards pending_inbound + pending_cond (reader adds, accept pops). */
    pthread_mutex_t pending_mutex;
    pthread_cond_t pending_cond;
    /* Single-reader demux (server sessions): one thread owns the wire and
     * routes frames to stream buffers; stream reads wait on buf_cond and
     * never touch the underlying stream. */
    pthread_t reader_tid;
    int reader_started;
    int reader_joined;
    int reader_stop;
    /* Serializes whole yamux frames (header+payload) from multiple
     * writer threads (stream writes, reader-issued window updates). */
    pthread_mutex_t write_mutex;
    /* Accepted/opened streams owned by callers; the reader routes frames
     * for these to their buffers. */
    struct YamuxStreamContext* streams;
    /* Streams closed by their owner but not yet freed. The reader can hold
     * a stream pointer across a whole frame-processing step with no lock, so
     * close() must not free: it unlinks and parks the context here, and the
     * reader frees the pile at the top of its loop (where it holds no
     * pointer) and at session teardown. Guarded by pending_mutex. */
    struct YamuxStreamContext* graveyard;
    /* Outstanding-stream refcount: the session struct (and underlying
     * connection) lives until the owner AND every accepted/opened stream
     * have released it. Without this, stream close() after the owner's
     * session_free (e.g. dispatch threads holding accepted streams when the
     * peer hangs up) dereferences freed memory. */
    int ref_count;
    /* Ping completion: the single reader records PING-ACK values here and
     * signals; libp2p_yamux_session_ping waits (timed) instead of reading
     * the wire itself — a second reader would race the session reader and
     * desync the stream (hung test_yamux_v2_ping on loaded CI runners). */
    pthread_mutex_t ping_mutex;
    pthread_cond_t ping_cond;
    uint32_t ping_last_ack;
    int ping_pending;
    /* Whole-call ping serialization: the ack slot is single-valued, so two
     * overlapping pings (keepalive vs user) could each overwrite the ack
     * the other waits for — serialize callers instead. */
    pthread_mutex_t ping_call_mutex;
    /* Keepalive (#6): optional per-session thread pinging on an interval;
     * a failed ping means the peer is gone — goaway so the owner re-dials.
     * The thread holds its own session reference; session_free signals the
     * stop flag before dropping the owner's reference. */
    pthread_t keepalive_tid;
    int keepalive_started;
    volatile int keepalive_stop;
    uint32_t keepalive_interval_ms;
    /* Detached underlying stream after goaway/peer-GO_AWAY: shutdown()
     * wakes a blocked reader without freeing it; close() (which frees the
     * wrapper) runs in yamux_session_release once the reader has exited. */
    struct Libp2pV2Stream* closing_stream;
};

static void yamux_teardown_underlying(struct YamuxSession* session) {
    pthread_mutex_lock(&session->write_mutex);
    struct Libp2pV2Stream* us = session->underlying_stream;
    session->underlying_stream = NULL;
    if (us != NULL) {
        if (us->shutdown != NULL) {
            us->shutdown(us);
            session->closing_stream = us;
        } else {
            us->close(us);
        }
    }
    pthread_mutex_unlock(&session->write_mutex);
}

static void yamux_session_acquire(struct YamuxSession* session) {
    if (session != NULL)
        __sync_add_and_fetch(&session->ref_count, 1);
}

static void yamux_reap_graveyard(struct YamuxSession* session);

static void yamux_session_release(struct YamuxSession* session) {
    if (session == NULL)
        return;
    if (__sync_sub_and_fetch(&session->ref_count, 1) > 0)
        return;
    /* The keepalive thread holds its own reference, so if we are the final
     * release the thread has already exited (or is exiting right now on
     * another CPU) — join it unless we ARE it. */
    if (session->keepalive_started) {
        if (pthread_equal(pthread_self(), session->keepalive_tid))
            pthread_detach(session->keepalive_tid);
        else
            pthread_join(session->keepalive_tid, NULL);
        session->keepalive_started = 0;
    }
    if (session->closing_stream != NULL) {
        session->closing_stream->close(session->closing_stream);
        session->closing_stream = NULL;
    } else if (session->underlying_stream != NULL && !session->closed) {
        session->underlying_stream->close(session->underlying_stream);
    }
    /* Reader has exited (it holds its own session reference), so parked
     * stream contexts can be freed directly. */
    yamux_reap_graveyard(session);
    struct YamuxPendingInbound* pending = session->pending_inbound;
    while (pending) {
        struct YamuxPendingInbound* next = pending->next;
        if (pending->data)
            free(pending->data);
        free(pending);
        pending = next;
    }
    pthread_mutex_destroy(&session->pending_mutex);
    pthread_cond_destroy(&session->pending_cond);
    pthread_mutex_destroy(&session->write_mutex);
    pthread_mutex_destroy(&session->ping_mutex);
    pthread_cond_destroy(&session->ping_cond);
    pthread_mutex_destroy(&session->ping_call_mutex);
    free(session);
}

struct YamuxStreamContext {
    struct YamuxSession* session;
    uint32_t stream_id;
    uint32_t send_window;
    uint32_t recv_window;
    int syn_ack_received;
    int closed;
    /* Set once WE have sent FIN (or the peer RST the stream). Kept separate
     * from `closed` so a peer-FIN (which sets closed to EOF blocked readers)
     * does not suppress our own FIN on close — js-yamux keeps a stream
     * half-open until BOTH sides FIN. */
    int fin_sent;
    /* Buffered payload from a partially-read DATA frame. Guarded by
     * buf_mutex; buf_cond signals arriving payload (reader -> stream read). */
    pthread_mutex_t buf_mutex;
    pthread_cond_t buf_cond;
    /* Optional absolute CLOCK_REALTIME read deadline (guarded by buf_mutex).
     * Used by request/response protocols (e.g. DHT queries) so an
     * unresponsive peer cannot park a reader forever. */
    struct timespec read_deadline;
    int has_read_deadline;
    /* Writer side flow control: a DATA write larger than send_window must
     * BLOCK until the peer's WINDOW_UPDATE credits it (go-yamux semantics).
     * Returning "would block" instead truncated messages just over the
     * 256 KiB initial window: the sender reported failure and closed, the
     * receiver delivered the partial body as complete (2026-12-09 LAN MM
     * finding — missing tail, zero-filled, rehash mismatch). */
    pthread_cond_t window_cond;
    unsigned char* read_buffer;
    size_t read_buffer_len;
    size_t read_buffer_pos;
    struct YamuxStreamContext* next;
    /* Lifetime: 1 ref for the Libp2pV2Stream wrapper, 1 ref for the
     * live-registry/graveyard slot, +1 per active read/write. `closing` is
     * set under session->pending_mutex before unregistering so a racing
     * read/write cannot acquire a ref on a stream being torn down. `ctx`
     * also owns one session reference from register until final free. */
    int ref_count;
    int closing;
};

static void yamux_session_release(struct YamuxSession* session);

static void yamux_stream_ctx_release(struct YamuxStreamContext* ctx) {
    if (ctx == NULL)
        return;
    if (__sync_sub_and_fetch(&ctx->ref_count, 1) > 0)
        return;
    struct YamuxSession* session = ctx->session;
    pthread_mutex_destroy(&ctx->buf_mutex);
    pthread_cond_destroy(&ctx->buf_cond);
    pthread_cond_destroy(&ctx->window_cond);
    free(ctx->read_buffer);
    free(ctx);
    yamux_session_release(session);
}

static struct YamuxStreamContext* yamux_stream_ctx_acquire_io(struct Libp2pV2Stream* stream) {
    if (stream == NULL || stream->stream_context == NULL)
        return NULL;
    struct YamuxStreamContext* ctx = (struct YamuxStreamContext*)stream->stream_context;
    struct YamuxSession* session = ctx->session;
    pthread_mutex_lock(&session->pending_mutex);
    if (ctx->closing) {
        pthread_mutex_unlock(&session->pending_mutex);
        return NULL;
    }
    __sync_add_and_fetch(&ctx->ref_count, 1);
    pthread_mutex_unlock(&session->pending_mutex);
    return ctx;
}

static int yamux_read_full(struct Libp2pV2Stream* stream, unsigned char* buf, size_t len)
{
    if (stream == NULL)
        return 0;
    size_t total = 0;
    while (total < len) {
        ssize_t ret = stream->read(stream, buf + total, len - total);
        if (ret <= 0)
            return 0;
        total += (size_t)ret;
    }
    return 1;
}

/* Unlocked variant: caller holds session->write_mutex. */
static int yamux_send_header_unlocked(struct YamuxSession* session, uint8_t type, uint16_t flags,
                                      uint32_t stream_id, uint32_t length)
{
    /* teardown (supersede/GO_AWAY) NULLs underlying_stream; senders must
     * fail cleanly instead of dereferencing it — ASan-caught BUS error
     * from the bitswap thread opening a stream on a superseded session
     * (#50 family). The teardown takes write_mutex around the NULLing so
     * this check is race-free. */
    struct Libp2pV2Stream* us = session->underlying_stream;
    if (session->closed || us == NULL)
        return 0;
    struct YamuxHeader hdr;
    hdr.version = YAMUX_VERSION;
    hdr.type = type;
    hdr.flags = htons(flags);
    hdr.stream_id = htonl(stream_id);
    hdr.length = htonl(length);

    ssize_t ret = us->write(us,
                                                    (const unsigned char*)&hdr, sizeof(hdr));
    return ret == (ssize_t)sizeof(hdr);
}

static int yamux_send_header(struct YamuxSession* session, uint8_t type, uint16_t flags,
                             uint32_t stream_id, uint32_t length)
{
    int ret;
    pthread_mutex_lock(&session->write_mutex);
    ret = yamux_send_header_unlocked(session, type, flags, stream_id, length);
    pthread_mutex_unlock(&session->write_mutex);
    return ret;
}

static int yamux_read_header(struct YamuxSession* session, struct YamuxHeader* hdr)
{
    /* the supersede/goaway teardown NULLs underlying_stream from another
     * thread (single-winner CAS); the reader's next iteration must not
     * deref it — ASan-caught SEGV at 0x8 (#50, provide-path dial churn) */
    struct Libp2pV2Stream* s = session->underlying_stream;
    if (s == NULL)
        return 0;
    if (!yamux_read_full(s, (unsigned char*)hdr, sizeof(*hdr)))
        return 0;
    hdr->flags = ntohs(hdr->flags);
    hdr->stream_id = ntohl(hdr->stream_id);
    hdr->length = ntohl(hdr->length);
    return 1;
}

static int yamux_send_ping_response(struct YamuxSession* session, uint32_t value)
{
    return yamux_send_header(session, YAMUX_TYPE_PING, YAMUX_FLAG_ACK, 0, value);
}

static struct YamuxPendingInbound* yamux_pending_add(struct YamuxSession* session, uint32_t stream_id)
{
    struct YamuxPendingInbound* node = (struct YamuxPendingInbound*)malloc(sizeof(struct YamuxPendingInbound));
    if (!node)
        return NULL;
    node->stream_id = stream_id;
    node->data = NULL;
    node->data_len = 0;
    node->data_pos = 0;
    node->next = session->pending_inbound;
    session->pending_inbound = node;
    return node;
}

/* Called only by the session reader thread: the registry ref is dropped
 * exclusively by yamux_reap_graveyard on this same thread, so the returned
 * pointer cannot be freed while the reader routes a frame. */
static struct YamuxStreamContext* yamux_find_stream(struct YamuxSession* session, uint32_t stream_id) {
    pthread_mutex_lock(&session->pending_mutex);
    struct YamuxStreamContext* cur = session->streams;
    while (cur != NULL) {
        if (cur->stream_id == stream_id)
            break;
        cur = cur->next;
    }
    pthread_mutex_unlock(&session->pending_mutex);
    return cur;
}

static void yamux_register_stream(struct YamuxSession* session, struct YamuxStreamContext* ctx) {
    pthread_mutex_init(&ctx->buf_mutex, NULL);
    pthread_cond_init(&ctx->buf_cond, NULL);
    pthread_cond_init(&ctx->window_cond, NULL);
    ctx->ref_count = 2; /* wrapper + live-registry/graveyard */
    ctx->closing = 0;
    ctx->has_read_deadline = 0;
    yamux_session_acquire(session);
    pthread_mutex_lock(&session->pending_mutex);
    ctx->next = session->streams;
    session->streams = ctx;
    pthread_mutex_unlock(&session->pending_mutex);
}

/* Caller holds session->pending_mutex. Leaves ctx->next untouched so a
 * concurrent yamux_find_stream walk cannot be truncated mid-list. */
static void yamux_unregister_stream_locked(struct YamuxSession* session, struct YamuxStreamContext* ctx) {
    struct YamuxStreamContext** cur = &session->streams;
    while (*cur != NULL) {
        if (*cur == ctx) {
            *cur = ctx->next;
            return;
        }
        cur = &(*cur)->next;
    }
}

/* Drop the registry/graveyard reference on every parked context. Actual
 * destruction happens in yamux_stream_ctx_release once any in-flight
 * read/write has also returned. Call ONLY from the reader thread at loop
 * top (holding no stream pointer) or at final session teardown. */
static void yamux_reap_graveyard(struct YamuxSession* session) {
    pthread_mutex_lock(&session->pending_mutex);
    struct YamuxStreamContext* dead = session->graveyard;
    session->graveyard = NULL;
    pthread_mutex_unlock(&session->pending_mutex);
    while (dead != NULL) {
        struct YamuxStreamContext* next = dead->next;
        dead->next = NULL;
        yamux_stream_ctx_release(dead);
        dead = next;
    }
}

static void yamux_begin_stream_close(struct YamuxSession* session, struct YamuxStreamContext* ctx) {
    pthread_mutex_lock(&session->pending_mutex);
    ctx->closing = 1;
    yamux_unregister_stream_locked(session, ctx);
    pthread_mutex_unlock(&session->pending_mutex);
}

static void yamux_park_stream(struct YamuxSession* session, struct YamuxStreamContext* ctx) {
    pthread_mutex_lock(&session->pending_mutex);
    ctx->closing = 1;
    yamux_unregister_stream_locked(session, ctx);
    ctx->next = session->graveyard;
    session->graveyard = ctx;
    pthread_mutex_unlock(&session->pending_mutex);
}

static void yamux_discard_stream(struct YamuxSession* session, struct YamuxStreamContext* ctx,
                                 struct Libp2pV2Stream* stream) {
    yamux_park_stream(session, ctx);
    yamux_stream_ctx_release(ctx); /* wrapper ref */
    free(stream);
}

/* Append an out-of-band DATA payload (seen by the accept loop while looking
 * for the next SYN) to an already-accepted stream's buffer. */
static int yamux_route_data_to_stream(struct YamuxSession* session,
                                      struct YamuxStreamContext* ctx,
                                      uint32_t length) {
    /* Grant receive window so the peer can keep sending. A failed send
     * (e.g. the peer already shut down after sending DATA+FIN) must NOT
     * skip draining the payload: the caller still has to apply FIN/RST and
     * keep frame alignment, or its stream readers never see EOF. */
    if (!yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE, 0, ctx->stream_id, length))
        DBG_SCOPE("yamux_read", "stream %u: WINDOW_UPDATE send failed; draining payload anyway\n",
                  ctx->stream_id);
    if (length == 0)
        return 1;
    unsigned char* payload = (unsigned char*)malloc(length);
    if (payload == NULL)
        return 0;
    if (!yamux_read_full(session->underlying_stream, payload, length)) {
        free(payload);
        return 0;
    }
    pthread_mutex_lock(&ctx->buf_mutex);
    size_t old_len = ctx->read_buffer_len - ctx->read_buffer_pos;
    /* Compact the unread tail BEFORE realloc: realloc may move (or, for
     * large mmap'd blocks, unmap) the old buffer, and shrinking it to
     * old_len + length truncates the tail whenever read_buffer_pos > length
     * (observed: SIGSEGV in test_yamux_v2_window_update). */
    if (ctx->read_buffer != NULL && ctx->read_buffer_pos > 0 && old_len > 0)
        memmove(ctx->read_buffer, ctx->read_buffer + ctx->read_buffer_pos, old_len);
    ctx->read_buffer_len = old_len;
    ctx->read_buffer_pos = 0;
    DBG_SCOPE("yamux_read", "stream %u: route %u bytes onto %zu unread\n",
              ctx->stream_id, length, old_len);
    unsigned char* merged = (unsigned char*)realloc(ctx->read_buffer, old_len + length);
    if (merged == NULL) {
        /* fall back: drop the old buffered tail and keep the new payload */
        free(ctx->read_buffer);
        merged = (unsigned char*)malloc(length);
        if (merged == NULL) {
            pthread_mutex_unlock(&ctx->buf_mutex);
            free(payload);
            return 0;
        }
        memcpy(merged, payload, length);
        ctx->read_buffer = merged;
        ctx->read_buffer_len = length;
        ctx->read_buffer_pos = 0;
    } else {
        memcpy(merged + old_len, payload, length);
        ctx->read_buffer = merged;
        ctx->read_buffer_len = old_len + length;
    }
    pthread_mutex_unlock(&ctx->buf_mutex);
    free(payload);
    pthread_cond_signal(&ctx->buf_cond);
    return 1;
}

static int yamux_handle_control_frame(struct YamuxSession* session, const struct YamuxHeader* hdr)
{
    if (hdr->type == YAMUX_TYPE_PING) {
        if (hdr->flags & YAMUX_FLAG_ACK) {
            /* Complete a pending libp2p_yamux_session_ping: record the
             * value and signal.  (Previously the ACK was swallowed here
             * while the ping's private read loop raced the session reader
             * for the wire — on loaded runners the reader won, the ping
             * never saw its ACK, and the suite hung.) */
            pthread_mutex_lock(&session->ping_mutex);
            session->ping_last_ack = hdr->length;
            session->ping_pending = 0;
            pthread_mutex_unlock(&session->ping_mutex);
            pthread_cond_broadcast(&session->ping_cond);
            return 1;
        }
        return yamux_send_ping_response(session, hdr->length);
    }

    if (hdr->type == YAMUX_TYPE_GO_AWAY) {
        /* single-winner with goaway()/supersede; NULLs underlying_stream
         * under write_mutex and defers close() past reader exit. */
        if (!__sync_lock_test_and_set(&session->closed, 1))
            yamux_teardown_underlying(session);
        return 0;
    }

    return 1;
}

static int yamux_discard_payload(struct YamuxSession* session, uint32_t length)
{
    unsigned char discard[1024];
    uint32_t remaining = length;
    while (remaining > 0) {
        uint32_t chunk = remaining > sizeof(discard) ? (uint32_t)sizeof(discard) : remaining;
        if (!yamux_read_full(session->underlying_stream, discard, chunk))
            return 0;
        remaining -= chunk;
    }
    return 1;
}

/* Process-wide v2 bandwidth totals (payload bytes served by yamux streams).
 * Read by the daemon's stats/bw endpoint via libp2p_yamux_bw_totals (#42c). */
static unsigned long long g_yamux_bytes_in = 0;
static unsigned long long g_yamux_bytes_out = 0;

void libp2p_yamux_bw_totals(unsigned long long* total_in, unsigned long long* total_out) {
    if (total_in != NULL)
        *total_in = __sync_fetch_and_add(&g_yamux_bytes_in, 0);
    if (total_out != NULL)
        *total_out = __sync_fetch_and_add(&g_yamux_bytes_out, 0);
}

static ssize_t yamux_stream_write(struct Libp2pV2Stream* stream, const unsigned char* buf, size_t count) {
    struct YamuxStreamContext* ctx = yamux_stream_ctx_acquire_io(stream);
    if (ctx == NULL)
        return -1;

    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u count=%zu send_window=%u\n",
                          ctx->stream_id, count, ctx->send_window);
    /* A peer FIN (ctx->closed) only EOFs the read side — yamux streams are
     * half-closed, so writing must stay possible until WE send FIN or the
     * peer RSTs (both set fin_sent). @libp2p/ping relies on this: it FINs
     * immediately after sending and still expects the echo back. */
    if (ctx->session->closed || ctx->fin_sent) {
        yamux_stream_ctx_release(ctx);
        return -1;
    }

    if (count > YAMUX_MAX_PAYLOAD)
        count = YAMUX_MAX_PAYLOAD;

    /* Flow control: block until the peer's WINDOW_UPDATE credits enough
     * window (go-yamux writer semantics). The old "would block" -1 made
     * senders truncate any message larger than the initial 256 KiB window:
     * the tail write failed, the sender closed the stream, and the peer
     * delivered the partial body as a complete message (2026-12-09 LAN
     * repro: ~40-byte zero-filled tail, rehash mismatch, bitswap want
     * MISS). Closed streams wake waiters so teardown cannot hang us. */
    pthread_mutex_lock(&ctx->buf_mutex);
    while (count > ctx->send_window && !ctx->closed && !ctx->fin_sent &&
           !ctx->session->closed)
        pthread_cond_wait(&ctx->window_cond, &ctx->buf_mutex);
    if (ctx->session->closed || ctx->fin_sent ||
        (ctx->closed && ctx->send_window == 0)) {
        pthread_mutex_unlock(&ctx->buf_mutex);
        yamux_stream_ctx_release(ctx);
        return -1;
    }
    if (count > ctx->send_window)
        count = ctx->send_window;
    ctx->send_window -= (uint32_t)count;
    pthread_mutex_unlock(&ctx->buf_mutex);

    if (count == 0) {
        yamux_stream_ctx_release(ctx);
        return -1;
    }

    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u sending DATA header length=%zu\n",
                          ctx->stream_id, count);
    pthread_mutex_lock(&ctx->session->write_mutex);
    if (!yamux_send_header_unlocked(ctx->session, YAMUX_TYPE_DATA, 0, ctx->stream_id, (uint32_t)count)) {
        pthread_mutex_unlock(&ctx->session->write_mutex);
        yamux_stream_ctx_release(ctx);
        return -1;
    }

    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u sending payload\n", ctx->stream_id);
    /* Write the full DATA payload even when the underlying transport caps a
     * single call below `count`: Noise frames at most 65519 plaintext bytes
     * per record (65535 - 16-byte tag) and returns the consumed count. A
     * single-call write used to send a 65519-byte Noise record and drop the
     * remaining 16 bytes of the 65535-byte DATA frame — the peer's reader
     * then blocked forever mid-frame (2026-12-08 loopback repro: cross-node
     * cat answered in 1s, received after 39s of deadlock, body corrupt). */
    size_t payload_off = 0;
    while (payload_off < count) {
        ssize_t ret = ctx->session->underlying_stream->write(ctx->session->underlying_stream,
                                                             buf + payload_off, count - payload_off);
        if (ret <= 0) {
            pthread_mutex_unlock(&ctx->session->write_mutex);
            libp2p_v2_logger_info("yamux", "stream_write stream_id=%u payload write failed at %zu/%zu\n",
                                  ctx->stream_id, payload_off, count);
            yamux_stream_ctx_release(ctx);
            return -1;
        }
        payload_off += (size_t)ret;
    }
    pthread_mutex_unlock(&ctx->session->write_mutex);
    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u payload ret=%zu\n", ctx->stream_id, payload_off);
    if (payload_off != count) {
        yamux_stream_ctx_release(ctx);
        return -1;
    }

    __sync_add_and_fetch(&g_yamux_bytes_out, (unsigned long long)count);
    yamux_stream_ctx_release(ctx);
    return (ssize_t)count;
}

void libp2p_yamux_stream_set_read_timeout(struct Libp2pV2Stream* stream, int timeout_ms) {
    if (stream == NULL)
        return;
    struct YamuxStreamContext* ctx = yamux_stream_ctx_acquire_io(stream);
    if (ctx == NULL)
        return;
    pthread_mutex_lock(&ctx->buf_mutex);
    if (timeout_ms > 0) {
        clock_gettime(CLOCK_REALTIME, &ctx->read_deadline);
        ctx->read_deadline.tv_sec += timeout_ms / 1000;
        ctx->read_deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
        if (ctx->read_deadline.tv_nsec >= 1000000000L) {
            ctx->read_deadline.tv_sec += 1;
            ctx->read_deadline.tv_nsec -= 1000000000L;
        }
        ctx->has_read_deadline = 1;
    } else {
        ctx->has_read_deadline = 0;
    }
    pthread_cond_broadcast(&ctx->buf_cond);
    pthread_mutex_unlock(&ctx->buf_mutex);
    yamux_stream_ctx_release(ctx);
}

static ssize_t yamux_stream_read(struct Libp2pV2Stream* stream, unsigned char* buf, size_t count) {
    if (buf == NULL)
        return -1;
    struct YamuxStreamContext* ctx = yamux_stream_ctx_acquire_io(stream);
    if (ctx == NULL)
        return -1;

    /* Every session (client and server) runs the single reader thread; it
     * routes frames into per-stream buffers. Reads wait here and never touch
     * the wire - this is what makes concurrent streams safe in both
     * directions. */
    pthread_mutex_lock(&ctx->buf_mutex);
    for (;;) {
        if (ctx->read_buffer != NULL && ctx->read_buffer_pos < ctx->read_buffer_len) {
            size_t avail = ctx->read_buffer_len - ctx->read_buffer_pos;
            size_t to_copy = count < avail ? count : avail;
            memcpy(buf, ctx->read_buffer + ctx->read_buffer_pos, to_copy);
            ctx->read_buffer_pos += to_copy;
            __sync_add_and_fetch(&g_yamux_bytes_in, (unsigned long long)to_copy);
            DBG_SCOPE("yamux_read", "stream %u: served %zu/%zu avail (pos=%zu len=%zu)\n",
                      ctx->stream_id, to_copy, avail, ctx->read_buffer_pos, ctx->read_buffer_len);
            pthread_mutex_unlock(&ctx->buf_mutex);
            yamux_stream_ctx_release(ctx);
            return (ssize_t)to_copy;
        }
        /* Once the session reader exits (reader_stop), no frame can ever be
         * routed here again — treat it as EOF even if neither ctx->closed nor
         * session->closed was set (e.g. reader aborted on a failed write). */
        if (ctx->closed || ctx->session->closed ||
            __atomic_load_n(&ctx->session->reader_stop, __ATOMIC_ACQUIRE)) {
            pthread_mutex_unlock(&ctx->buf_mutex);
            DBG_SCOPE("yamux_read", "stream %u: read on closed stream (reader_stop=%d)\n",
                      ctx->stream_id, ctx->session->reader_stop);
            yamux_stream_ctx_release(ctx);
            return -1;
        }
        DBG_SCOPE("yamux_read", "stream %u: waiting for data (pos=%zu len=%zu)\n",
                  ctx->stream_id, ctx->read_buffer_pos, ctx->read_buffer_len);
        if (ctx->has_read_deadline) {
            int rc = pthread_cond_timedwait(&ctx->buf_cond, &ctx->buf_mutex, &ctx->read_deadline);
            if (rc == ETIMEDOUT && ctx->read_buffer_pos >= ctx->read_buffer_len && !ctx->closed &&
                !__atomic_load_n(&ctx->session->reader_stop, __ATOMIC_ACQUIRE)) {
                pthread_mutex_unlock(&ctx->buf_mutex);
                DBG_SCOPE("yamux_read", "stream %u: read deadline exceeded\n", ctx->stream_id);
                yamux_stream_ctx_release(ctx);
                return -1;
            }
        } else {
            pthread_cond_wait(&ctx->buf_cond, &ctx->buf_mutex);
        }
        DBG_SCOPE("yamux_read", "stream %u: woke from buf_cond (closed=%d session_closed=%d pos=%zu len=%zu)\n",
                  ctx->stream_id, ctx->closed, ctx->session->closed,
                  ctx->read_buffer_pos, ctx->read_buffer_len);
    }
}

void libp2p_yamux_stream_cancel(struct Libp2pV2Stream* stream) {
    if (stream == NULL)
        return;
    struct YamuxStreamContext* ctx = yamux_stream_ctx_acquire_io(stream);
    if (ctx == NULL)
        return;
    struct YamuxSession* session = ctx->session;
    if (!ctx->closed && !session->closed && session->underlying_stream != NULL)
        yamux_send_header(session, YAMUX_TYPE_DATA, YAMUX_FLAG_RST, ctx->stream_id, 0);
    pthread_mutex_lock(&ctx->buf_mutex);
    ctx->closed = 1;
    pthread_cond_broadcast(&ctx->buf_cond);
    pthread_cond_broadcast(&ctx->window_cond);
    pthread_mutex_unlock(&ctx->buf_mutex);
    yamux_stream_ctx_release(ctx);
}

static void yamux_stream_close(struct Libp2pV2Stream* stream) {
    if (stream == NULL)
        return;

    /* single-winner teardown — see tcp_stream_close */
    struct YamuxStreamContext* ctx =
        (struct YamuxStreamContext*)__sync_lock_test_and_set(&stream->stream_context, NULL);
    if (ctx == NULL)
        return;
    struct YamuxSession* session = ctx->session;
    /* Gate new read/write callers out under pending_mutex before signaling. */
    yamux_begin_stream_close(session, ctx);
    /* Send our FIN unless we already did (or the peer RST the stream) —
     * even when ctx->closed is set from the peer's FIN: a yamux stream
     * only fully closes once BOTH sides have sent FIN. */
    if (!ctx->fin_sent && !session->closed && session->underlying_stream != NULL) {
        yamux_send_header(session, YAMUX_TYPE_DATA, YAMUX_FLAG_FIN, ctx->stream_id, 0);
    }
    /* Wake any reader blocked in yamux_stream_read on this ctx. ctx stays
     * allocated until both the reader's graveyard reap AND every in-flight
     * read/write have dropped their references. */
    pthread_mutex_lock(&ctx->buf_mutex);
    ctx->closed = 1;
    DBG_SCOPE("yamux_read", "stream %u: close broadcasting (closed=%d session_closed=%d)\n",
              ctx->stream_id, ctx->closed, session->closed);
    pthread_cond_broadcast(&ctx->buf_cond);
    pthread_cond_broadcast(&ctx->window_cond);
    pthread_mutex_unlock(&ctx->buf_mutex);
    yamux_park_stream(session, ctx);
    free(stream);
    yamux_stream_ctx_release(ctx); /* wrapper ref (session ref drops with ctx) */
}

struct YamuxSession* libp2p_yamux_session_new(struct Libp2pV2Stream* stream, int is_server) {
    if (stream == NULL)
        return NULL;

    struct YamuxSession* session = (struct YamuxSession*)malloc(sizeof(struct YamuxSession));
    if (session != NULL) {
        session->underlying_stream = stream;
        session->is_server = is_server;
        session->next_stream_id = is_server ? 2 : 1;
        session->closed = 0;
        /* go-yamux ping parity: the low bit identifies the SENDER (client
         * pings odd, server pings even); a peer treats a wrong-parity PING
         * as an ACK and never responds. Step by 2 from the parity-correct
         * start or every second keepalive ping times out against kubo and
         * tears down a healthy session (#6 keepalive regression). */
        session->ping_seq = is_server ? 2 : 1;
        session->pending_inbound = NULL;
        pthread_mutex_init(&session->pending_mutex, NULL);
        pthread_cond_init(&session->pending_cond, NULL);
        session->reader_started = 0;
        session->reader_stop = 0;
        session->reader_joined = 0;
        pthread_mutex_init(&session->write_mutex, NULL);
        session->streams = NULL;
        session->graveyard = NULL;
        session->ref_count = 1;
        pthread_mutex_init(&session->ping_mutex, NULL);
        pthread_cond_init(&session->ping_cond, NULL);
        session->ping_last_ack = 0;
        session->ping_pending = 0;
        pthread_mutex_init(&session->ping_call_mutex, NULL);
        session->keepalive_started = 0;
        session->keepalive_stop = 0;
        session->keepalive_interval_ms = 0;
        session->closing_stream = NULL;
    }
    return session;
}

/* Single-reader demux for server sessions. Exactly one thread reads the
 * underlying stream; frames are routed to pending-inbound (SYN) or to the
 * owning stream's buffer (DATA/WINDOW_UPDATE/FIN). Stream read threads wait
 * on condition variables and never touch the wire, so coalesced frames can
 * no longer be shredded between competing readers. */
static void* yamux_server_reader(void* arg) {
    struct YamuxSession* session = (struct YamuxSession*)arg;
    libp2p_v2_logger_info("yamux", "reader started for session %p\n", (void*)session);

    for (;;) {
        if (session->reader_stop || session->closed)
            break;

        /* Free streams closed since the last frame: here (and only here,
         * plus teardown) no stream pointer is held, so the free cannot
         * race an in-flight route. */
        yamux_reap_graveyard(session);

        struct YamuxHeader hdr;
        if (!yamux_read_header(session, &hdr))
            break;

        if (hdr.version != YAMUX_VERSION) {
            if (!yamux_discard_payload(session, hdr.length))
                break;
            continue;
        }

        DBG_SCOPE("yamux_read", "[tid=%p] reader: frame type=%d flags=%u stream=%u len=%u\n",
                  (void*)pthread_self(), hdr.type, hdr.flags, hdr.stream_id, hdr.length);

        if (hdr.type == YAMUX_TYPE_PING || hdr.type == YAMUX_TYPE_GO_AWAY) {
            if (!yamux_handle_control_frame(session, &hdr))
                break;
            continue;
        }

        /* A new stream is opened with SYN, which may be carried on either a
         * WINDOW_UPDATE or a DATA frame. Queue it for accept; buffer any
         * DATA+SYN payload so accept can attach it to the new stream.
         * Per go-yamux v4, the recipient immediately acknowledges the open
         * with a WINDOW_UPDATE bearing ACK (delta zero — the initial window
         * is implicit).  Without this ACK the opener's SYN-ACK wait
         * deadlocks whenever the peer is not go-libp2p (e.g. our own
         * stack): observed as libp2p_yamux_stream_open blocking forever
         * when a listener pushes a stream. */
        if ((hdr.type == YAMUX_TYPE_WINDOW_UPDATE || hdr.type == YAMUX_TYPE_DATA) &&
            (hdr.flags & YAMUX_FLAG_SYN)) {
            pthread_mutex_lock(&session->pending_mutex);
            struct YamuxPendingInbound* node = yamux_pending_add(session, hdr.stream_id);
            if (node != NULL && hdr.type == YAMUX_TYPE_DATA && hdr.length > 0) {
                unsigned char* tmp = (unsigned char*)realloc(node->data, hdr.length);
                if (tmp != NULL && yamux_read_full(session->underlying_stream, tmp, hdr.length)) {
                    node->data = tmp;
                    node->data_len = hdr.length;
                } else if (tmp != NULL) {
                    node->data = tmp;
                }
            }
            pthread_mutex_unlock(&session->pending_mutex);
            pthread_cond_signal(&session->pending_cond);
            yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE,
                              YAMUX_FLAG_ACK, hdr.stream_id, 0);
            continue;
        }

        struct YamuxStreamContext* existing = yamux_find_stream(session, hdr.stream_id);
        if (existing != NULL) {
            if (hdr.type == YAMUX_TYPE_DATA) {
                int routed = yamux_route_data_to_stream(session, existing, hdr.length);
                if (hdr.flags & YAMUX_FLAG_FIN) {
                    pthread_mutex_lock(&existing->buf_mutex);
                    existing->closed = 1;
                    pthread_cond_broadcast(&existing->window_cond);
                    pthread_mutex_unlock(&existing->buf_mutex);
                    pthread_cond_signal(&existing->buf_cond);
                }
                if (!routed)
                    break;
                continue;
            }
            if (hdr.type == YAMUX_TYPE_WINDOW_UPDATE) {
                pthread_mutex_lock(&existing->buf_mutex);
                existing->send_window += hdr.length;
                pthread_cond_broadcast(&existing->window_cond);
                pthread_mutex_unlock(&existing->buf_mutex);
                if ((hdr.flags & YAMUX_FLAG_ACK) && !existing->syn_ack_received) {
                    /* SYN-ACK for a locally opened stream: wake the opener. */
                    pthread_mutex_lock(&existing->buf_mutex);
                    existing->syn_ack_received = 1;
                    pthread_mutex_unlock(&existing->buf_mutex);
                    pthread_cond_signal(&existing->buf_cond);
                }
                /* js-yamux closes streams with FIN on a WINDOW_UPDATE frame
                 * (go-yamux uses an empty DATA+FIN instead). Honor FIN/RST
                 * here too or the stream never closes: blocked readers never
                 * see EOF and the peer keeps the stream half-open — observed
                 * as @libp2p/ping's next interval ping aborting the whole
                 * connection with TooManyOutboundProtocolStreamsError. */
                if (hdr.flags & YAMUX_FLAG_RST) {
                    pthread_mutex_lock(&existing->buf_mutex);
                    existing->closed = 1;
                    existing->fin_sent = 1;
                    pthread_cond_broadcast(&existing->window_cond);
                    pthread_mutex_unlock(&existing->buf_mutex);
                    pthread_cond_signal(&existing->buf_cond);
                } else if (hdr.flags & YAMUX_FLAG_FIN) {
                    pthread_mutex_lock(&existing->buf_mutex);
                    existing->closed = 1;
                    pthread_cond_broadcast(&existing->window_cond);
                    pthread_mutex_unlock(&existing->buf_mutex);
                    pthread_cond_signal(&existing->buf_cond);
                }
                continue;
            }
            if (hdr.flags & YAMUX_FLAG_RST) {
                pthread_mutex_lock(&existing->buf_mutex);
                existing->closed = 1;
                existing->fin_sent = 1;
                pthread_cond_broadcast(&existing->window_cond);
                pthread_mutex_unlock(&existing->buf_mutex);
                pthread_cond_signal(&existing->buf_cond);
                continue;
            }
            if (hdr.flags & YAMUX_FLAG_FIN) {
                pthread_mutex_lock(&existing->buf_mutex);
                existing->closed = 1;
                pthread_cond_broadcast(&existing->window_cond);
                pthread_mutex_unlock(&existing->buf_mutex);
                pthread_cond_signal(&existing->buf_cond);
                continue;
            }
        }

        /* DATA racing ahead of accept (SYN seen, stream not yet registered):
         * buffer it on the pending entry so accept can attach it. */
        if (hdr.type == YAMUX_TYPE_DATA && hdr.length > 0) {
            pthread_mutex_lock(&session->pending_mutex);
            struct YamuxPendingInbound* p = session->pending_inbound;
            while (p != NULL && p->stream_id != hdr.stream_id)
                p = p->next;
            if (p != NULL) {
                unsigned char* payload = (unsigned char*)malloc(hdr.length);
                if (payload != NULL && yamux_read_full(session->underlying_stream, payload, hdr.length)) {
                    unsigned char* merged = (unsigned char*)realloc(p->data, p->data_len + hdr.length);
                    if (merged != NULL) {
                        p->data = merged;
                        memcpy(p->data + p->data_len, payload, hdr.length);
                        p->data_len += hdr.length;
                        libp2p_v2_logger_info("yamux", "reader: buffered %u early bytes for pending stream %u\n",
                                              hdr.length, hdr.stream_id);
                    }
                }
                free(payload);
                pthread_mutex_unlock(&session->pending_mutex);
                yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE, 0, hdr.stream_id, hdr.length);
                continue;
            }
            pthread_mutex_unlock(&session->pending_mutex);
        }

        /* Unknown stream: only DATA carries payload bytes after the header.
         * WINDOW_UPDATE / PING / GO_AWAY / FIN have none — their length
         * field is a delta or code.  Discarding hdr.length bytes for a
         * WINDOW_UPDATE on an already-closed stream eats the next real
         * DATA frame's payload (observed: the client's flow-control
         * WINDOW_UPDATE(446) after the pushed Identify closed consumed
         * stream 1's 446-byte identify payload, deadlocking the peer's
         * protocol read). */
        if (hdr.type == YAMUX_TYPE_DATA && !yamux_discard_payload(session, hdr.length))
            break;
        continue;
    }

    /* Wake accept and any stream readers so they can observe the end. */
    libp2p_v2_logger_info("yamux", "reader exiting for session %p\n", (void*)session);
    pthread_mutex_lock(&session->pending_mutex);
    __atomic_store_n(&session->reader_stop, 1, __ATOMIC_RELEASE);
    struct YamuxStreamContext* c = session->streams;
    for (; c != NULL; c = c->next) {
        pthread_cond_broadcast(&c->buf_cond);
        pthread_cond_broadcast(&c->window_cond);
    }
    pthread_mutex_unlock(&session->pending_mutex);
    pthread_cond_broadcast(&session->pending_cond);

    yamux_session_release(session); /* the reader's own reference */
    return NULL;
}

static int yamux_ensure_reader(struct YamuxSession* session) {
    if (session->reader_started)
        return 1;
    yamux_session_acquire(session); /* keep the session alive for the thread */
    /* Mark BEFORE creating the thread: a racing second caller (e.g. a
     * session thread that stream_open's a push and then stream_accept's
     * inbound streams) must see the flag set and bail out.  Without this
     * ordering both callers spawn a reader, two threads interleave reads
     * on the wire, and frame headers get shredded (observed in the daemon
     * as garbage frames like type=0 stream=446 len=65536 right after a
     * WINDOW_UPDATE). */
    session->reader_started = 1;
    if (pthread_create(&session->reader_tid, NULL, yamux_server_reader, session) != 0) {
        session->reader_started = 0;
        yamux_session_release(session);
        return 0;
    }
    return 1;
}

struct Libp2pV2Stream* libp2p_yamux_stream_open(struct YamuxSession* session) {
    if (session == NULL || session->closed)
        return NULL;

    /* The single reader owns the wire; it catches the SYN-ACK (and any
     * inbound frames) while we wait on the stream's condition. */
    if (!yamux_ensure_reader(session))
        return NULL;

    struct YamuxStreamContext* ctx = (struct YamuxStreamContext*)malloc(sizeof(struct YamuxStreamContext));
    if (ctx == NULL)
        return NULL;

    ctx->session = session;
    ctx->stream_id = session->next_stream_id;
    session->next_stream_id += 2;
    /* go-yamux v4 grants each side an implicit initial send window of
     * 256 KiB; WINDOW_UPDATE frames only extend it. */
    ctx->send_window = YAMUX_INITIAL_WINDOW_SIZE;
    ctx->recv_window = YAMUX_INITIAL_WINDOW_SIZE;
    ctx->syn_ack_received = 0;
    ctx->closed = 0;
    ctx->fin_sent = 0;
    ctx->read_buffer = NULL;
    ctx->read_buffer_len = 0;
    ctx->read_buffer_pos = 0;

    struct Libp2pV2Stream* stream = (struct Libp2pV2Stream*)calloc(1, sizeof(struct Libp2pV2Stream));
    if (stream == NULL) {
        free(ctx);
        return NULL;
    }

    stream->stream_context = ctx;
    stream->read = yamux_stream_read;
    stream->write = yamux_stream_write;
    stream->close = yamux_stream_close;

    yamux_register_stream(session, ctx);

    /* Open the stream with a SYN-bearing WINDOW_UPDATE, exactly like
     * go-yamux v4.  The initial receive window is implicit, so the
     * delta advertised here is zero. */
    if (!yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE,
                           YAMUX_FLAG_SYN, ctx->stream_id, 0)) {
        yamux_discard_stream(session, ctx, stream);
        return NULL;
    }

    /* Wait for the reader to deliver the SYN-ACK — but only briefly. Not every
     * peer sends an explicit SYN-ACK (a WINDOW_UPDATE+ACK) for a new stream;
     * JS-yamux (@libp2p/yamux) does not, while go-yamux does. The stream is
     * usable as soon as our SYN is sent (the initial window is implicit), so
     * proceed after a short timeout instead of blocking forever. */
    struct timespec syn_deadline;
    clock_gettime(CLOCK_REALTIME, &syn_deadline);
    syn_deadline.tv_sec += 1;
    pthread_mutex_lock(&ctx->buf_mutex);
    while (!ctx->syn_ack_received) {
        if (ctx->closed || session->closed || session->reader_stop) {
            pthread_mutex_unlock(&ctx->buf_mutex);
            yamux_discard_stream(session, ctx, stream);
            return NULL;
        }
        if (pthread_cond_timedwait(&ctx->buf_cond, &ctx->buf_mutex, &syn_deadline) == ETIMEDOUT &&
            !ctx->syn_ack_received) {
            DBG_SCOPE("yamux", "stream_open: no SYN-ACK within timeout; proceeding (stream %u)\n",
                      ctx->stream_id);
            break;
        }
    }
    pthread_mutex_unlock(&ctx->buf_mutex);

    return stream;
}

struct Libp2pV2Stream* libp2p_yamux_stream_accept(struct YamuxSession* session) {
    if (session == NULL || session->closed)
        return NULL;

    if (!yamux_ensure_reader(session))
        return NULL;

    /* Peek the next inbound SYN (the reader appends early DATA to the
     * pending entry until the stream is registered, so we must create and
     * register the stream context BEFORE popping it). */
    pthread_mutex_lock(&session->pending_mutex);
    while (session->pending_inbound == NULL) {
        if (session->closed || session->reader_stop) {
            pthread_mutex_unlock(&session->pending_mutex);
            return NULL;
        }
        pthread_cond_wait(&session->pending_cond, &session->pending_mutex);
    }
    uint32_t stream_id = session->pending_inbound->stream_id;
    pthread_mutex_unlock(&session->pending_mutex);

    struct YamuxStreamContext* ctx = (struct YamuxStreamContext*)malloc(sizeof(struct YamuxStreamContext));
    if (ctx == NULL)
        return NULL;

    ctx->session = session;
    ctx->stream_id = stream_id;
    ctx->send_window = YAMUX_INITIAL_WINDOW_SIZE;
    ctx->recv_window = YAMUX_INITIAL_WINDOW_SIZE;
    ctx->syn_ack_received = 1;
    ctx->closed = 0;
    ctx->fin_sent = 0;
    ctx->read_buffer = NULL;
    ctx->read_buffer_len = 0;
    ctx->read_buffer_pos = 0;

    yamux_register_stream(session, ctx);

    /* Now pop THE PENDING ENTRY FOR stream_id (not blindly the head: the
     * reader PREPENDS new SYNs, so between the peek above and this pop a
     * newer entry may have become the head — popping the head would detach
     * the wrong entry, orphan this stream's buffered data, and corrupt the
     * list; observed as ghost stream ctxs (3/4) and a session thread stuck
     * reading a protocol that was buffered on the orphaned entry). */
    pthread_mutex_lock(&session->pending_mutex);
    struct YamuxPendingInbound** pp = &session->pending_inbound;
    while (*pp != NULL && (*pp)->stream_id != stream_id)
        pp = &(*pp)->next;
    struct YamuxPendingInbound* accepted_pending = *pp;
    if (accepted_pending != NULL)
        *pp = accepted_pending->next;
    pthread_mutex_unlock(&session->pending_mutex);

    if (accepted_pending == NULL) {
        /* Entry vanished between peek and pop (should not happen: entries
         * are only removed here).  Unwind rather than proceed with no
         * stream state. */
        yamux_discard_stream(session, ctx, NULL);
        return NULL;
    }

    libp2p_v2_logger_info("yamux", "accept returning queued inbound stream %u\n", stream_id);

    if (accepted_pending->data_len > 0) {
        pthread_mutex_lock(&ctx->buf_mutex);
        size_t old_remaining = ctx->read_buffer_len - ctx->read_buffer_pos;
        if (ctx->read_buffer == NULL) {
            ctx->read_buffer = accepted_pending->data;
            ctx->read_buffer_len = accepted_pending->data_len;
            ctx->read_buffer_pos = 0;
            accepted_pending->data = NULL;
        } else {
            /* Compact before realloc (see yamux_route_data_to_stream). */
            if (ctx->read_buffer_pos > 0 && old_remaining > 0)
                memmove(ctx->read_buffer, ctx->read_buffer + ctx->read_buffer_pos, old_remaining);
            ctx->read_buffer_len = old_remaining;
            ctx->read_buffer_pos = 0;
            unsigned char* merged = (unsigned char*)realloc(
                ctx->read_buffer, old_remaining + accepted_pending->data_len);
            if (merged != NULL) {
                memcpy(merged + old_remaining, accepted_pending->data, accepted_pending->data_len);
                ctx->read_buffer = merged;
                ctx->read_buffer_len = old_remaining + accepted_pending->data_len;
            }
        }
        pthread_mutex_unlock(&ctx->buf_mutex);
        pthread_cond_signal(&ctx->buf_cond);
        libp2p_v2_logger_info("yamux", "accept stream %u: merged %zu early bytes\n",
                              stream_id, accepted_pending->data_len);
    }
    if (accepted_pending->data)
        free(accepted_pending->data);
    free(accepted_pending);

    struct Libp2pV2Stream* stream = (struct Libp2pV2Stream*)calloc(1, sizeof(struct Libp2pV2Stream));
    if (stream == NULL) {
        yamux_discard_stream(session, ctx, NULL);
        return NULL;
    }

    stream->stream_context = ctx;
    stream->read = yamux_stream_read;
    stream->write = yamux_stream_write;
    stream->close = yamux_stream_close;

    /* Acknowledge the new stream with a WINDOW_UPDATE bearing the ACK flag.
     * go-yamux v4 uses a zero delta because the implicit initial send window
     * is already 256 KiB. */
    if (!yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE,
                           YAMUX_FLAG_ACK, ctx->stream_id, 0)) {
        stream->close(stream);
        return NULL;
    }

    return stream;
}

int libp2p_yamux_session_ping(struct YamuxSession* session)
{
    if (session == NULL || session->closed)
        return 0;

    /* The session reader owns the wire; it records PING-ACKs and signals
     * ping_cond.  We only send the PING and wait (timed, so a lost ACK
     * fails the test instead of hanging the suite). The whole call is
     * serialized: the ack slot holds ONE value, so overlapping pings
     * (keepalive vs user) could steal each other's ack. */
    if (!yamux_ensure_reader(session))
        return 0;

    pthread_mutex_lock(&session->ping_call_mutex);

    pthread_mutex_lock(&session->ping_mutex);
    uint32_t value = session->ping_seq;
    session->ping_seq += 2; /* keep the sender parity bit (go-yamux) */
    session->ping_pending = 1;
    pthread_mutex_unlock(&session->ping_mutex);

    if (!yamux_send_header(session, YAMUX_TYPE_PING, 0, 0, value)) {
        pthread_mutex_unlock(&session->ping_call_mutex);
        return 0;
    }

    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += 10;

    pthread_mutex_lock(&session->ping_mutex);
    while (session->ping_last_ack != value) {
        if (pthread_cond_timedwait(&session->ping_cond, &session->ping_mutex, &deadline) != 0)
            break;
    }
    int ok = (session->ping_last_ack == value);
    pthread_mutex_unlock(&session->ping_mutex);
    pthread_mutex_unlock(&session->ping_call_mutex);
    return ok;
}

/* Keepalive worker (#6): ping every interval; a failed ping means the peer
 * is gone (NAT table drop, dead relay) — goaway so the session tears down
 * and the owner's re-dial logic takes over. Sleeps in 100ms slices so
 * stop/close is prompt. */
static void* yamux_keepalive_main(void* arg)
{
    struct YamuxSession* session = (struct YamuxSession*)arg;
    uint32_t waited = 0;
    while (!session->keepalive_stop && !session->closed) {
        usleep(100 * 1000);
        if (session->keepalive_stop || session->closed)
            break;
        waited += 100;
        if (waited < session->keepalive_interval_ms)
            continue;
        waited = 0;
        if (!libp2p_yamux_session_ping(session)) {
            if (!session->closed)
                libp2p_yamux_session_goaway(session, 0);
            break;
        }
    }
    yamux_session_release(session); /* the thread's own reference */
    return NULL;
}

int libp2p_yamux_session_is_closed(struct YamuxSession* session)
{
    return session == NULL || session->closed;
}

int libp2p_yamux_session_start_keepalive(struct YamuxSession* session, uint32_t interval_ms)
{
    if (session == NULL || session->closed || interval_ms < 100)
        return 0;
    if (session->keepalive_started)
        return 1;
    session->keepalive_interval_ms = interval_ms;
    session->keepalive_stop = 0;
    yamux_session_acquire(session);
    if (pthread_create(&session->keepalive_tid, NULL, yamux_keepalive_main, session) != 0) {
        yamux_session_release(session);
        return 0;
    }
    session->keepalive_started = 1;
    return 1;
}

void libp2p_yamux_session_goaway(struct YamuxSession* session, uint32_t code)
{
    if (session == NULL)
        return;
    /* send BEFORE the closed CAS: yamux_send_header_unlocked now refuses
     * to write on a closed session (#50 guard), and the GO_AWAY frame is
     * the whole point of this call. A duplicate GO_AWAY from a racing
     * closer is harmless; the CAS below still picks the single closer. */
    yamux_send_header(session, YAMUX_TYPE_GO_AWAY, 0, 0, code);
    /* single-winner teardown: a supersede goaway can race the reader's
     * GO_AWAY/error path. Detach + shutdown() under write_mutex so guarded
     * senders never dereference a freed stream and the blocked reader wakes
     * without its underlying stream being freed underneath it; close() runs
     * in yamux_session_release once the reader thread has exited. */
    if (__sync_lock_test_and_set(&session->closed, 1))
        return;
    yamux_teardown_underlying(session);
    /* Wake every stream reader immediately: they re-check session->closed
     * when they wake and return -1 instead of waiting for the reader
     * thread's exit broadcast (which required the underlying close to
     * actually interrupt a blocked recv). Under pending_mutex so the walk
     * cannot race the graveyard reaper's cond destruction. */
    pthread_mutex_lock(&session->pending_mutex);
    struct YamuxStreamContext* c = session->streams;
    for (; c != NULL; c = c->next) {
        pthread_cond_broadcast(&c->buf_cond);
        pthread_cond_broadcast(&c->window_cond);
    }
    pthread_mutex_unlock(&session->pending_mutex);
    /* The reader's blocked recv was interrupted by shutdown() above and no
     * lock is held here: join it so callers (and process exit) never race a
     * still-running reader touching session conds or global logger state. */
    if (session->reader_started && !pthread_equal(pthread_self(), session->reader_tid) &&
        !__sync_lock_test_and_set(&session->reader_joined, 1)) {
        pthread_join(session->reader_tid, NULL);
    }
}

void libp2p_yamux_session_free(struct YamuxSession* session) {
    if (session == NULL)
        return;
    /* Stop the keepalive BEFORE dropping the owner's reference: the thread
     * holds its own ref, so the final release (and its join) can only run
     * once the thread has seen the flag and exited. */
    if (session->keepalive_started)
        session->keepalive_stop = 1;
    /* When every caller stream has already been closed (only graveyard
     * entries remain), nothing can use the wire again: shut it down so a
     * reader parked on a silent peer exits instead of pinning the fd and
     * session forever (roundtrip/ping teardown without explicit goaway). */
    if (!session->closed && !pthread_equal(pthread_self(), session->reader_tid)) {
        pthread_mutex_lock(&session->pending_mutex);
        int no_live_streams = (session->streams == NULL);
        pthread_mutex_unlock(&session->pending_mutex);
        if (no_live_streams && !__sync_lock_test_and_set(&session->closed, 1))
            yamux_teardown_underlying(session);
    }
    /* Once closed (local goaway or peer GO_AWAY) or stopping, the reader's
     * recv was interrupted and it never blocks on the owner: join it here
     * too so peer-initiated teardown is equally deterministic on return. */
    if (session->reader_started &&
        (session->closed || session->reader_stop) &&
        !pthread_equal(pthread_self(), session->reader_tid) &&
        !__sync_lock_test_and_set(&session->reader_joined, 1)) {
        pthread_join(session->reader_tid, NULL);
    }
    /* With the reader joined (or never started), no thread holds a raw
     * stream pointer across a frame step: reap parked contexts now so their
     * session refs do not pin the session in a graveyard<->session cycle. */
    if (!session->reader_started || session->reader_joined ||
        pthread_equal(pthread_self(), session->reader_tid)) {
        yamux_reap_graveyard(session);
    }
    /* Drop the owner's reference; the struct survives until every accepted
     * or opened stream has also been closed. */
    yamux_session_release(session);
}
