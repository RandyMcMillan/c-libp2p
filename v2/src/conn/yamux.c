#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <unistd.h>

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
    int reader_stop;
    /* Serializes whole yamux frames (header+payload) from multiple
     * writer threads (stream writes, reader-issued window updates). */
    pthread_mutex_t write_mutex;
    /* Accepted/opened streams owned by callers; the reader routes frames
     * for these to their buffers. */
    struct YamuxStreamContext* streams;
    /* Outstanding-stream refcount: the session struct (and underlying
     * connection) lives until the owner AND every accepted/opened stream
     * have released it. Without this, stream close() after the owner's
     * session_free (e.g. dispatch threads holding accepted streams when the
     * peer hangs up) dereferences freed memory. */
    int ref_count;
};

static void yamux_session_acquire(struct YamuxSession* session) {
    if (session != NULL)
        __sync_add_and_fetch(&session->ref_count, 1);
}

static void yamux_session_release(struct YamuxSession* session) {
    if (session == NULL)
        return;
    if (__sync_sub_and_fetch(&session->ref_count, 1) > 0)
        return;
    if (session->underlying_stream != NULL && !session->closed)
        session->underlying_stream->close(session->underlying_stream);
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
    free(session);
}

struct YamuxStreamContext {
    struct YamuxSession* session;
    uint32_t stream_id;
    uint32_t send_window;
    uint32_t recv_window;
    int syn_ack_received;
    int closed;
    /* Buffered payload from a partially-read DATA frame. Guarded by
     * buf_mutex; buf_cond signals arriving payload (reader -> stream read). */
    pthread_mutex_t buf_mutex;
    pthread_cond_t buf_cond;
    unsigned char* read_buffer;
    size_t read_buffer_len;
    size_t read_buffer_pos;
    struct YamuxStreamContext* next;
};

static int yamux_read_full(struct Libp2pV2Stream* stream, unsigned char* buf, size_t len)
{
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
    struct YamuxHeader hdr;
    hdr.version = YAMUX_VERSION;
    hdr.type = type;
    hdr.flags = htons(flags);
    hdr.stream_id = htonl(stream_id);
    hdr.length = htonl(length);

    ssize_t ret = session->underlying_stream->write(session->underlying_stream,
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
    if (!yamux_read_full(session->underlying_stream, (unsigned char*)hdr, sizeof(*hdr)))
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

static struct YamuxStreamContext* yamux_find_stream(struct YamuxSession* session, uint32_t stream_id) {
    struct YamuxStreamContext* cur = session->streams;
    while (cur != NULL) {
        if (cur->stream_id == stream_id)
            return cur;
        cur = cur->next;
    }
    return NULL;
}

static void yamux_register_stream(struct YamuxSession* session, struct YamuxStreamContext* ctx) {
    pthread_mutex_init(&ctx->buf_mutex, NULL);
    pthread_cond_init(&ctx->buf_cond, NULL);
    ctx->next = session->streams;
    session->streams = ctx;
}

static void yamux_unregister_stream(struct YamuxSession* session, struct YamuxStreamContext* ctx) {
    struct YamuxStreamContext** cur = &session->streams;
    while (*cur != NULL) {
        if (*cur == ctx) {
            *cur = ctx->next;
            ctx->next = NULL;
            pthread_mutex_destroy(&ctx->buf_mutex);
            pthread_cond_destroy(&ctx->buf_cond);
            return;
        }
        cur = &(*cur)->next;
    }
}

/* Append an out-of-band DATA payload (seen by the accept loop while looking
 * for the next SYN) to an already-accepted stream's buffer. */
static int yamux_route_data_to_stream(struct YamuxSession* session,
                                      struct YamuxStreamContext* ctx,
                                      uint32_t length) {
    /* Grant receive window so the peer can keep sending. */
    if (!yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE, 0, ctx->stream_id, length))
        return 0;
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
        if (ctx->read_buffer_pos > 0)
            memmove(merged, ctx->read_buffer + ctx->read_buffer_pos, old_len);
        memcpy(merged + old_len, payload, length);
        ctx->read_buffer = merged;
        ctx->read_buffer_len = old_len + length;
        ctx->read_buffer_pos = 0;
    }
    pthread_mutex_unlock(&ctx->buf_mutex);
    free(payload);
    pthread_cond_signal(&ctx->buf_cond);
    return 1;
}

static int yamux_pending_exists(struct YamuxSession* session, uint32_t stream_id)
{
    struct YamuxPendingInbound* current = session->pending_inbound;
    while (current) {
        if (current->stream_id == stream_id)
            return 1;
        current = current->next;
    }
    return 0;
}

static int yamux_handle_control_frame(struct YamuxSession* session, const struct YamuxHeader* hdr)
{
    if (hdr->type == YAMUX_TYPE_PING) {
        if (hdr->flags & YAMUX_FLAG_ACK)
            return 1; /* ping response; caller must correlate value */
        return yamux_send_ping_response(session, hdr->length);
    }

    if (hdr->type == YAMUX_TYPE_GO_AWAY) {
        session->closed = 1;
        if (session->underlying_stream)
            session->underlying_stream->close(session->underlying_stream);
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

static ssize_t yamux_stream_write(struct Libp2pV2Stream* stream, const unsigned char* buf, size_t count) {
    if (stream == NULL || stream->stream_context == NULL)
        return -1;

    struct YamuxStreamContext* ctx = (struct YamuxStreamContext*)stream->stream_context;
    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u count=%zu send_window=%u\n",
                          ctx->stream_id, count, ctx->send_window);
    if (ctx->session->closed || ctx->closed)
        return -1;

    if (count > YAMUX_MAX_PAYLOAD)
        count = YAMUX_MAX_PAYLOAD;

    if (count > ctx->send_window)
        count = ctx->send_window;

    if (count == 0)
        return -1; /* would block until window update */

    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u sending DATA header length=%zu\n",
                          ctx->stream_id, count);
    pthread_mutex_lock(&ctx->session->write_mutex);
    if (!yamux_send_header_unlocked(ctx->session, YAMUX_TYPE_DATA, 0, ctx->stream_id, (uint32_t)count)) {
        pthread_mutex_unlock(&ctx->session->write_mutex);
        return -1;
    }

    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u sending payload\n", ctx->stream_id);
    ssize_t ret = ctx->session->underlying_stream->write(ctx->session->underlying_stream, buf, count);
    pthread_mutex_unlock(&ctx->session->write_mutex);
    libp2p_v2_logger_info("yamux", "stream_write stream_id=%u payload ret=%zd\n", ctx->stream_id, ret);
    if (ret != (ssize_t)count)
        return -1;

    ctx->send_window -= (uint32_t)count;
    return (ssize_t)count;
}

static ssize_t yamux_stream_read(struct Libp2pV2Stream* stream, unsigned char* buf, size_t count) {
    if (stream == NULL || stream->stream_context == NULL || buf == NULL)
        return -1;

    struct YamuxStreamContext* ctx = (struct YamuxStreamContext*)stream->stream_context;

    /* Server sessions: the single reader thread owns the wire and routes
     * frames into per-stream buffers; reads wait here and never touch the
     * underlying stream. */
    if (ctx->session->is_server) {
        pthread_mutex_lock(&ctx->buf_mutex);
        for (;;) {
            if (ctx->read_buffer != NULL && ctx->read_buffer_pos < ctx->read_buffer_len) {
                size_t avail = ctx->read_buffer_len - ctx->read_buffer_pos;
                size_t to_copy = count < avail ? count : avail;
                memcpy(buf, ctx->read_buffer + ctx->read_buffer_pos, to_copy);
                ctx->read_buffer_pos += to_copy;
                DBG_SCOPE("yamux_read", "stream %u: served %zu/%zu avail (pos=%zu len=%zu)\n",
                          ctx->stream_id, to_copy, avail, ctx->read_buffer_pos, ctx->read_buffer_len);
                pthread_mutex_unlock(&ctx->buf_mutex);
                return (ssize_t)to_copy;
            }
            if (ctx->closed || ctx->session->closed) {
                pthread_mutex_unlock(&ctx->buf_mutex);
                DBG_SCOPE("yamux_read", "stream %u: read on closed stream\n", ctx->stream_id);
                return -1;
            }
            DBG_SCOPE("yamux_read", "stream %u: waiting for data (pos=%zu len=%zu)\n",
                      ctx->stream_id, ctx->read_buffer_pos, ctx->read_buffer_len);
            pthread_cond_wait(&ctx->buf_cond, &ctx->buf_mutex);
        }
    }

    for (;;) {
        if (ctx->session->closed || ctx->closed)
            return -1;

        /* Serve buffered payload first. */
        if (ctx->read_buffer != NULL && ctx->read_buffer_pos < ctx->read_buffer_len) {
            pthread_mutex_lock(&ctx->buf_mutex);
            size_t avail = ctx->read_buffer_len - ctx->read_buffer_pos;
            size_t to_copy = count < avail ? count : avail;
            memcpy(buf, ctx->read_buffer + ctx->read_buffer_pos, to_copy);
            ctx->read_buffer_pos += to_copy;
            pthread_mutex_unlock(&ctx->buf_mutex);
            return (ssize_t)to_copy;
        }

        struct YamuxHeader hdr;
        if (!yamux_read_header(ctx->session, &hdr))
            return -1;

        DBG_SCOPE("yamux_read", "stream %u: frame type=%d flags=%u len=%u\n",
                  ctx->stream_id, hdr.type, hdr.flags, hdr.length);

        if (hdr.version != YAMUX_VERSION) {
            libp2p_v2_logger_error("yamux", "Unsupported yamux version: %d\n", hdr.version);
            return -1;
        }

        if (hdr.type == YAMUX_TYPE_PING || hdr.type == YAMUX_TYPE_GO_AWAY) {
            if (!yamux_handle_control_frame(ctx->session, &hdr))
                return -1;
            continue;
        }

        if (hdr.type == YAMUX_TYPE_WINDOW_UPDATE) {
            if (hdr.stream_id == ctx->stream_id) {
                ctx->send_window += hdr.length;
                if ((hdr.flags & YAMUX_FLAG_ACK) && !ctx->syn_ack_received)
                    ctx->syn_ack_received = 1;
            }
            continue;
        }

        if (hdr.type != YAMUX_TYPE_DATA) {
            /* Unknown frame type: discard payload if any and continue. */
            if (!yamux_discard_payload(ctx->session, hdr.length))
                return -1;
            continue;
        }

        if (hdr.stream_id != ctx->stream_id) {
            /* Buffer DATA payloads for pending inbound streams so they survive
             * until the caller accepts the stream. */
            struct YamuxPendingInbound* pending = ctx->session->pending_inbound;
            while (pending && pending->stream_id != hdr.stream_id)
                pending = pending->next;
            if (pending && hdr.length > 0) {
                yamux_send_header(ctx->session, YAMUX_TYPE_WINDOW_UPDATE, 0,
                                  hdr.stream_id, hdr.length);
                unsigned char* tmp = (unsigned char*)realloc(pending->data,
                                                             pending->data_len + hdr.length);
                if (tmp && yamux_read_full(ctx->session->underlying_stream,
                                           tmp + pending->data_len, hdr.length)) {
                    pending->data = tmp;
                    pending->data_len += hdr.length;
                    libp2p_v2_logger_info("yamux", "stream %u: buffered %u bytes for pending inbound stream %u\n",
                                          ctx->stream_id, hdr.length, hdr.stream_id);
                    continue;
                }
                if (tmp)
                    pending->data = tmp;
            }
            if (!yamux_discard_payload(ctx->session, hdr.length))
                return -1;
            continue;
        }

        /* DATA frame for this stream. */
        uint32_t payload_len = hdr.length;
        int fin = (hdr.flags & YAMUX_FLAG_FIN) != 0;

        if (payload_len == 0) {
            if (fin) {
                ctx->closed = 1;
                return 0;
            }
            continue;
        }

        /* Read the full payload into our stream buffer so later small reads
         * do not have to parse a new yamux frame header each time. */
        if (ctx->read_buffer) {
            free(ctx->read_buffer);
            ctx->read_buffer = NULL;
        }
        ctx->read_buffer = (unsigned char*)malloc(payload_len);
        if (ctx->read_buffer == NULL)
            return -1;
        if (!yamux_read_full(ctx->session->underlying_stream, ctx->read_buffer, payload_len))
            return -1;
        ctx->read_buffer_len = payload_len;
        ctx->read_buffer_pos = 0;

        /* Replenish the receive window so the peer can keep sending. */
        if (ctx->recv_window >= payload_len) {
            ctx->recv_window -= payload_len;
        } else {
            ctx->recv_window = 0;
        }
        uint32_t increment = YAMUX_INITIAL_WINDOW_SIZE - ctx->recv_window;
        if (increment >= YAMUX_WINDOW_UPDATE_THRESHOLD) {
            if (yamux_send_header(ctx->session, YAMUX_TYPE_WINDOW_UPDATE, 0, ctx->stream_id, increment))
                ctx->recv_window += increment;
        }

        if (fin)
            ctx->closed = 1;

        size_t to_copy = count < payload_len ? count : payload_len;
        memcpy(buf, ctx->read_buffer, to_copy);
        ctx->read_buffer_pos = to_copy;
        return (ssize_t)to_copy;
    }
}

static void yamux_stream_close(struct Libp2pV2Stream* stream) {
    if (stream == NULL)
        return;

    if (stream->stream_context != NULL) {
        struct YamuxStreamContext* ctx = (struct YamuxStreamContext*)stream->stream_context;
        struct YamuxSession* session = ctx->session;
        if (!ctx->closed && !session->closed && session->underlying_stream != NULL) {
            yamux_send_header(session, YAMUX_TYPE_DATA, YAMUX_FLAG_FIN, ctx->stream_id, 0);
        }
        ctx->closed = 1;
        yamux_unregister_stream(session, ctx);
        if (ctx->read_buffer)
            free(ctx->read_buffer);
        free(ctx);
        stream->stream_context = NULL;
        yamux_session_release(session);
    }
    free(stream);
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
        session->ping_seq = 1;
        session->pending_inbound = NULL;
        pthread_mutex_init(&session->pending_mutex, NULL);
        pthread_cond_init(&session->pending_cond, NULL);
        session->reader_started = 0;
        session->reader_stop = 0;
        pthread_mutex_init(&session->write_mutex, NULL);
        session->streams = NULL;
        session->ref_count = 1;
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

    for (;;) {
        if (session->reader_stop)
            break;

        struct YamuxHeader hdr;
        if (!yamux_read_header(session, &hdr))
            break;

        if (hdr.version != YAMUX_VERSION) {
            if (!yamux_discard_payload(session, hdr.length))
                break;
            continue;
        }

        DBG_SCOPE("yamux_read", "reader: frame type=%d flags=%u stream=%u len=%u\n",
                  hdr.type, hdr.flags, hdr.stream_id, hdr.length);

        if (hdr.type == YAMUX_TYPE_PING || hdr.type == YAMUX_TYPE_GO_AWAY) {
            if (!yamux_handle_control_frame(session, &hdr))
                break;
            continue;
        }

        /* A new stream is opened with SYN, which may be carried on either a
         * WINDOW_UPDATE or a DATA frame. Queue it for accept; buffer any
         * DATA+SYN payload so accept can attach it to the new stream. */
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
            continue;
        }

        struct YamuxStreamContext* existing = yamux_find_stream(session, hdr.stream_id);
        if (existing != NULL) {
            if (hdr.type == YAMUX_TYPE_DATA) {
                if (!yamux_route_data_to_stream(session, existing, hdr.length))
                    break;
                if (hdr.flags & YAMUX_FLAG_FIN) {
                    pthread_mutex_lock(&existing->buf_mutex);
                    existing->closed = 1;
                    pthread_mutex_unlock(&existing->buf_mutex);
                    pthread_cond_signal(&existing->buf_cond);
                }
                continue;
            }
            if (hdr.type == YAMUX_TYPE_WINDOW_UPDATE) {
                existing->send_window += hdr.length;
                continue;
            }
            if (hdr.flags & YAMUX_FLAG_FIN) {
                pthread_mutex_lock(&existing->buf_mutex);
                existing->closed = 1;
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

        /* Unknown stream without SYN: discard. */
        if (!yamux_discard_payload(session, hdr.length))
            break;
    }

    /* Wake accept and any stream readers so they can observe the end. */
    pthread_mutex_lock(&session->pending_mutex);
    session->reader_stop = 1;
    pthread_mutex_unlock(&session->pending_mutex);
    pthread_cond_broadcast(&session->pending_cond);
    struct YamuxStreamContext* c = session->streams;
    for (; c != NULL; c = c->next)
        pthread_cond_broadcast(&c->buf_cond);

    yamux_session_release(session); /* the reader's own reference */
    return NULL;
}

static int yamux_ensure_reader(struct YamuxSession* session) {
    if (session->reader_started)
        return 1;
    yamux_session_acquire(session); /* keep the session alive for the thread */
    if (pthread_create(&session->reader_tid, NULL, yamux_server_reader, session) != 0) {
        yamux_session_release(session);
        return 0;
    }
    session->reader_started = 1;
    return 1;
}

struct Libp2pV2Stream* libp2p_yamux_stream_open(struct YamuxSession* session) {
    if (session == NULL || session->closed)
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

    /* Open the stream with a SYN-bearing WINDOW_UPDATE, exactly like
     * go-yamux v4.  The initial receive window is implicit, so the
     * delta advertised here is zero. */
    if (!yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE,
                           YAMUX_FLAG_SYN, ctx->stream_id, 0)) {
        free(ctx);
        free(stream);
        return NULL;
    }

    /* Wait for the peer's ACK.  go-yamux v4 acknowledges a new stream with
     * a WINDOW_UPDATE carrying ACK and a zero-length delta. */
    int ack_seen = 0;
    while (!ack_seen) {
        struct YamuxHeader hdr;
        if (!yamux_read_header(session, &hdr)) {
            libp2p_v2_logger_error("yamux", "stream %u: timed out waiting for ACK window update\n", ctx->stream_id);
            free(ctx);
            free(stream);
            return NULL;
        }

        libp2p_v2_logger_info("yamux", "stream %u: open received type=%u flags=0x%x stream_id=%u length=%u\n",
                              ctx->stream_id, hdr.type, hdr.flags, hdr.stream_id, hdr.length);

        if (hdr.type == YAMUX_TYPE_PING || hdr.type == YAMUX_TYPE_GO_AWAY) {
            if (!yamux_handle_control_frame(session, &hdr)) {
                free(ctx);
                free(stream);
                return NULL;
            }
            continue;
        }

        if (hdr.type == YAMUX_TYPE_WINDOW_UPDATE && hdr.stream_id == ctx->stream_id) {
            ctx->send_window += hdr.length;
            if (hdr.flags & YAMUX_FLAG_ACK)
                ack_seen = 1;
            continue;
        }

        /* Accept inbound SYNs for other streams: acknowledge them and queue
         * the stream id so libp2p_yamux_stream_accept can return it. */
        if ((hdr.type == YAMUX_TYPE_WINDOW_UPDATE ||
             hdr.type == YAMUX_TYPE_DATA) &&
            (hdr.flags & YAMUX_FLAG_SYN)) {
            if (!yamux_pending_exists(session, hdr.stream_id)) {
                yamux_send_header(session, YAMUX_TYPE_WINDOW_UPDATE,
                                  YAMUX_FLAG_ACK, hdr.stream_id, 0);
                struct YamuxPendingInbound* pending = yamux_pending_add(session, hdr.stream_id);
                if (pending && hdr.type == YAMUX_TYPE_DATA && hdr.length > 0) {
                    unsigned char* tmp = (unsigned char*)realloc(pending->data, hdr.length);
                    if (tmp && yamux_read_full(session->underlying_stream, tmp, hdr.length)) {
                        pending->data = tmp;
                        pending->data_len = hdr.length;
                        libp2p_v2_logger_info("yamux", "stream %u: buffered %u bytes for inbound DATA+SYN stream %u\n",
                                              ctx->stream_id, hdr.length, hdr.stream_id);
                    } else if (tmp) {
                        pending->data = tmp;
                    }
                } else if (pending) {
                    libp2p_v2_logger_info("yamux", "stream %u: queued inbound SYN for stream %u\n",
                                          ctx->stream_id, hdr.stream_id);
                }
            }
            continue;
        }

        /* Buffer DATA payloads for pending inbound streams so they are available
         * once the caller accepts the stream. */
        if (hdr.type == YAMUX_TYPE_DATA && yamux_pending_exists(session, hdr.stream_id)) {
            struct YamuxPendingInbound* pending = session->pending_inbound;
            while (pending && pending->stream_id != hdr.stream_id)
                pending = pending->next;
            if (pending && hdr.length > 0) {
                unsigned char* tmp = (unsigned char*)realloc(pending->data,
                                                             pending->data_len + hdr.length);
                if (tmp) {
                    pending->data = tmp;
                    if (yamux_read_full(session->underlying_stream,
                                        pending->data + pending->data_len, hdr.length)) {
                        pending->data_len += hdr.length;
                        libp2p_v2_logger_info("yamux", "stream %u: buffered %u bytes for pending inbound stream %u\n",
                                              ctx->stream_id, hdr.length, hdr.stream_id);
                    }
                } else {
                    if (!yamux_discard_payload(session, hdr.length)) {
                        free(ctx);
                        free(stream);
                        return NULL;
                    }
                }
            }
            continue;
        }

        /* Discard frames for other streams / unexpected types. */
        if (!yamux_discard_payload(session, hdr.length)) {
            free(ctx);
            free(stream);
            return NULL;
        }
    }

    ctx->syn_ack_received = 1;
    libp2p_v2_logger_info("yamux", "stream %u: open ACK seen, returning stream %p\n",
                          ctx->stream_id, (void*)stream);
    yamux_session_acquire(session);
    yamux_register_stream(session, ctx);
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
    ctx->read_buffer = NULL;
    ctx->read_buffer_len = 0;
    ctx->read_buffer_pos = 0;

    yamux_session_acquire(session);
    yamux_register_stream(session, ctx);

    /* Now pop the pending entry and merge any early data the reader buffered
     * (under buf_mutex: the reader may be routing into the ctx already). */
    pthread_mutex_lock(&session->pending_mutex);
    struct YamuxPendingInbound* accepted_pending = session->pending_inbound;
    session->pending_inbound = accepted_pending->next;
    pthread_mutex_unlock(&session->pending_mutex);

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
            unsigned char* merged = (unsigned char*)realloc(
                ctx->read_buffer, old_remaining + accepted_pending->data_len);
            if (merged != NULL) {
                if (ctx->read_buffer_pos > 0)
                    memmove(merged, ctx->read_buffer + ctx->read_buffer_pos, old_remaining);
                memcpy(merged + old_remaining, accepted_pending->data, accepted_pending->data_len);
                ctx->read_buffer = merged;
                ctx->read_buffer_len = old_remaining + accepted_pending->data_len;
                ctx->read_buffer_pos = 0;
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
        yamux_unregister_stream(session, ctx);
        yamux_session_release(session);
        if (ctx->read_buffer)
            free(ctx->read_buffer);
        free(ctx);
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

    uint32_t value = session->ping_seq++;
    if (!yamux_send_header(session, YAMUX_TYPE_PING, 0, 0, value))
        return 0;

    for (;;) {
        struct YamuxHeader hdr;
        if (!yamux_read_header(session, &hdr))
            return 0;

        if (hdr.type == YAMUX_TYPE_PING && (hdr.flags & YAMUX_FLAG_ACK) && hdr.length == value)
            return 1;

        if (!yamux_handle_control_frame(session, &hdr))
            return 0;

        /* Discard non-control payloads. */
        if (!yamux_discard_payload(session, hdr.length))
            return 0;
    }
}

void libp2p_yamux_session_goaway(struct YamuxSession* session, uint32_t code)
{
    if (session == NULL || session->closed)
        return;

    yamux_send_header(session, YAMUX_TYPE_GO_AWAY, 0, 0, code);
    session->closed = 1;
    if (session->underlying_stream) {
        session->underlying_stream->close(session->underlying_stream);
        session->underlying_stream = NULL;
    }
}

void libp2p_yamux_session_free(struct YamuxSession* session) {
    /* Drop the owner's reference; the struct survives until every accepted
     * or opened stream has also been closed. */
    yamux_session_release(session);
}
