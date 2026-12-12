#ifndef LIBP2P_CONN_YAMUX_H
#define LIBP2P_CONN_YAMUX_H

#include "libp2p/net/tcp.h"

struct YamuxSession;

struct YamuxSession* libp2p_yamux_session_new(struct Libp2pV2Stream* stream, int is_server);

/* Process-wide v2 payload byte totals (stats/bw endpoint, #42c). */
void libp2p_yamux_bw_totals(unsigned long long* total_in, unsigned long long* total_out);struct Libp2pV2Stream* libp2p_yamux_stream_open(struct YamuxSession* session);
struct Libp2pV2Stream* libp2p_yamux_stream_accept(struct YamuxSession* session);
/* Set (timeout_ms > 0) or clear (timeout_ms <= 0) a per-stream read deadline
 * relative to now; a read that hits the deadline returns -1. */
void libp2p_yamux_stream_set_read_timeout(struct Libp2pV2Stream* stream, int timeout_ms);
/* Race-free cross-thread cancel: sends RST and wakes a blocked reader; the
 * owning thread still calls stream->close() to release the stream. */
void libp2p_yamux_stream_cancel(struct Libp2pV2Stream* stream);
void libp2p_yamux_session_free(struct YamuxSession* session);

/**
 * Send a Yamux ping and wait for the corresponding pong.
 * @return 1 on success, 0 on failure.
 */
int libp2p_yamux_session_ping(struct YamuxSession* session);

/**
 * Send a Yamux GO_AWAY frame and close the session.
 */
void libp2p_yamux_session_goaway(struct YamuxSession* session, uint32_t code);

/**
 * Start a keepalive thread that pings the peer every interval_ms (#6;
 * go-yamux KeepAlive analogue — kubo runs this by default). A failed ping
 * tears the session down (goaway) so the owner's re-dial logic engages.
 * The thread stops automatically on session_free/close. interval_ms >= 100.
 * @return 1 on success (or already running), 0 on failure.
 */
int libp2p_yamux_session_start_keepalive(struct YamuxSession* session, uint32_t interval_ms);

/**
 * Nonzero once the session is closed (goaway, peer GO_AWAY, fatal read).
 * Lets session registries evict corpses instead of serving them (#6).
 */
int libp2p_yamux_session_is_closed(struct YamuxSession* session);

#endif /* LIBP2P_CONN_YAMUX_H */
