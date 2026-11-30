#ifndef LIBP2P_RELAY_RELAY_H
#define LIBP2P_RELAY_RELAY_H

#include <stdint.h>
#include <stddef.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Circuit relay v2 (spec: libp2p circuit-relay v2, /libp2p/circuit/relay/0.2.0)
 *
 * Message layout follows p2p/protocol/circuitv2/pb/circuit.proto:
 *   HopMessage  { type (RESERVE=0|CONNECT=1|STATUS=2), peer, reservation, limit, status }
 *   StopMessage { type (CONNECT=0|STATUS=1), peer, limit, status }
 *   Peer        { id bytes, addrs repeated bytes }
 *   Reservation { expire uint64 unix-utc seconds, addrs repeated bytes, voucher bytes }
 *   Limit       { duration uint32 seconds, data uint64 bytes }
 *   Status      { UNUSED=0, OK=100, RESERVATION_REFUSED=200, RESOURCE_LIMIT_EXCEEDED=201,
 *                 PERMISSION_DENIED=202, CONNECTION_FAILED=203, NO_RESERVATION=204,
 *                 MALFORMED_MESSAGE=400, UNEXPECTED_MESSAGE=401 }
 *
 * All framed messages are varint-length-delimited on the wire (msgio varint),
 * matching go-libp2p's delimited reader/writer.
 */

enum relay_hop_type {
    RELAY_HOP_RESERVE = 0,
    RELAY_HOP_CONNECT = 1,
    RELAY_HOP_STATUS = 2
};

enum relay_stop_type {
    RELAY_STOP_CONNECT = 0,
    RELAY_STOP_STATUS = 1
};

enum relay_status {
    RELAY_STATUS_UNUSED = 0,
    RELAY_STATUS_OK = 100,
    RELAY_STATUS_RESERVATION_REFUSED = 200,
    RELAY_STATUS_RESOURCE_LIMIT_EXCEEDED = 201,
    RELAY_STATUS_PERMISSION_DENIED = 202,
    RELAY_STATUS_CONNECTION_FAILED = 203,
    RELAY_STATUS_NO_RESERVATION = 204,
    RELAY_STATUS_MALFORMED_MESSAGE = 400,
    RELAY_STATUS_UNEXPECTED_MESSAGE = 401
};

#define RELAY_MAX_ADDRS 8
#define RELAY_MAX_ADDR_LEN 300

struct relay_peer {
    uint8_t id[64];
    size_t id_len;
    uint8_t addrs[RELAY_MAX_ADDRS][RELAY_MAX_ADDR_LEN];
    size_t addr_lens[RELAY_MAX_ADDRS];
    size_t addr_count;
};

struct relay_reservation {
    uint64_t expire; /* unix seconds, UTC */
    uint8_t addrs[RELAY_MAX_ADDRS][RELAY_MAX_ADDR_LEN];
    size_t addr_lens[RELAY_MAX_ADDRS];
    size_t addr_count;
};

struct relay_limit {
    int has_duration;
    uint32_t duration; /* seconds */
    int has_data;
    uint64_t data;     /* bytes */
};

struct relay_hop_message {
    int has_type;
    enum relay_hop_type type;
    int has_peer;
    struct relay_peer peer;
    int has_reservation;
    struct relay_reservation reservation;
    int has_limit;
    struct relay_limit limit;
    int has_status;
    enum relay_status status;
};

struct relay_stop_message {
    int has_type;
    enum relay_stop_type type;
    int has_peer;
    struct relay_peer peer;
    int has_limit;
    struct relay_limit limit;
    int has_status;
    enum relay_status status;
};

/* ------------------------------------------------------------------ */
/* Encoders (return bytes written, 0 on error)                          */
/*                                                                     */
/* BARE names return the bare message body (no varint frame) for       */
/* streams that add msgio framing themselves (e.g. the v2 dispatch     */
/* adapter).  *_frame names return the varint-length-delimited frame   */
/* for RAW streams.  Choosing wrong double-frames or under-frames.     */
/* ------------------------------------------------------------------ */
size_t relay_encode_hop(const struct relay_hop_message *msg, uint8_t *out, size_t out_cap);
size_t relay_encode_stop(const struct relay_stop_message *msg, uint8_t *out, size_t out_cap);

/* A varint-length-delimited frame: varint(len) || message */
size_t relay_encode_hop_frame(const struct relay_hop_message *msg, uint8_t *out, size_t out_cap);
size_t relay_encode_stop_frame(const struct relay_stop_message *msg, uint8_t *out, size_t out_cap);

/* Convenience builders (bare = body, *_frame = varint-framed) */
size_t relay_encode_hop_reserve(uint8_t *out, size_t out_cap);
size_t relay_encode_hop_reserve_frame(uint8_t *out, size_t out_cap);
size_t relay_encode_hop_connect(const uint8_t *dst_id, size_t dst_id_len,
                                uint8_t *out, size_t out_cap);
size_t relay_encode_hop_connect_frame(const uint8_t *dst_id, size_t dst_id_len,
                                      uint8_t *out, size_t out_cap);
size_t relay_encode_hop_status(enum relay_status status,
                               const struct relay_reservation *reservation,
                               uint8_t *out, size_t out_cap);
size_t relay_encode_hop_status_frame(enum relay_status status,
                                     const struct relay_reservation *reservation,
                                     uint8_t *out, size_t out_cap);
size_t relay_encode_stop_connect(const uint8_t *src_id, size_t src_id_len,
                                 uint8_t *out, size_t out_cap);
size_t relay_encode_stop_connect_frame(const uint8_t *src_id, size_t src_id_len,
                                       uint8_t *out, size_t out_cap);
size_t relay_encode_stop_status(enum relay_status status, uint8_t *out, size_t out_cap);
size_t relay_encode_stop_status_frame(enum relay_status status, uint8_t *out, size_t out_cap);

/* ------------------------------------------------------------------ */
/* Decoders (return 1 on success, 0 on failure)                         */
/* ------------------------------------------------------------------ */
int relay_decode_hop(const uint8_t *buf, size_t buf_len, struct relay_hop_message *out);
int relay_decode_stop(const uint8_t *buf, size_t buf_len, struct relay_stop_message *out);

#ifdef __cplusplus
}
#endif

#endif /* LIBP2P_RELAY_RELAY_H */
