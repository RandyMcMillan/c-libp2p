#ifndef LIBP2P_RELAY_DCUTR_H
#define LIBP2P_RELAY_DCUTR_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* DCUtR — Direct Connection Upgrade through Relay (hole punching).
 * Spec: https://github.com/libp2p/specs/blob/master/relay/DCUtR.md
 * Proto: p2p/protocol/holepunch/pb/holepunch.proto (proto2).
 *
 *   message HolePunch {
 *     enum Type { CONNECT = 100; SYNC = 300; }
 *     required Type type = 1;
 *     repeated bytes ObsAddrs = 2;   // observed multiaddrs (binary), the
 *                                    // sender's view of its own reachable addrs
 *   }
 *
 * On the wire messages are msgio varint-length-delimited. Over an existing
 * relayed connection the initiator sends CONNECT (with its observed addrs), the
 * responder replies CONNECT (its observed addrs) then SYNC; on SYNC both sides
 * simultaneously dial each other's observed addrs to punch through NAT.
 */

enum dcutr_type {
    DCUTR_CONNECT = 100,
    DCUTR_SYNC = 300
};

#define DCUTR_MAX_ADDRS 16
#define DCUTR_MAX_ADDR_LEN 300

struct dcutr_message {
    int has_type;
    enum dcutr_type type;
    uint8_t addrs[DCUTR_MAX_ADDRS][DCUTR_MAX_ADDR_LEN];
    size_t addr_lens[DCUTR_MAX_ADDRS];
    size_t addr_count;
};

/* ------------------------------------------------------------------ */
/* Encoders (return bytes written, 0 on error).                        */
/* BARE names return the bare message body (no varint frame) for       */
/* streams that add msgio framing themselves; *_frame names return the */
/* varint-length-delimited frame for RAW streams.                      */
/* ------------------------------------------------------------------ */
size_t dcutr_encode(const struct dcutr_message *msg, uint8_t *out, size_t out_cap);
size_t dcutr_encode_frame(const struct dcutr_message *msg, uint8_t *out, size_t out_cap);

/* Convenience builders (bare = body). addrs is an array of addr_count binary
 * multiaddr byte strings; pass addr_count 0 for a bare CONNECT. */
size_t dcutr_encode_connect(const uint8_t *const *addrs, const size_t *addr_lens,
                            size_t addr_count, uint8_t *out, size_t out_cap);
size_t dcutr_encode_sync(uint8_t *out, size_t out_cap);

/* Framed convenience builders (varint-delimited) for raw streams. */
size_t dcutr_encode_connect_frame(const uint8_t *const *addrs, const size_t *addr_lens,
                                  size_t addr_count, uint8_t *out, size_t out_cap);
size_t dcutr_encode_sync_frame(uint8_t *out, size_t out_cap);

/* ------------------------------------------------------------------ */
/* Decoder (returns 1 on success, 0 on malformed input).               */
/* ------------------------------------------------------------------ */
int dcutr_decode(const uint8_t *buf, size_t buf_len, struct dcutr_message *out);

#ifdef __cplusplus
}
#endif

#endif /* LIBP2P_RELAY_DCUTR_H */
