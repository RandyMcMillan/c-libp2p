/* Circuit relay v2 message codec tests. */

#ifndef TEST_RELAY_H
#define TEST_RELAY_H

#include <string.h>

#include "libp2p/relay/relay.h"

/* Golden vector: RESERVE frame.
 * HopMessage{type:RESERVE=0} encodes to {0x08, 0x00}; the msgio varint frame
 * prefixes the 2-byte body length. */
int test_relay_hop_reserve_golden(void) {
    uint8_t buf[64];
    size_t n = relay_encode_hop_reserve_frame(buf, sizeof(buf));
    if (n != 3)
        return 0;
    uint8_t expected[] = { 0x02, 0x08, 0x00 };
    return memcmp(buf, expected, 3) == 0;
}

int test_relay_hop_reserve_roundtrip(void) {
    uint8_t buf[64];
    size_t n = relay_encode_hop_reserve_frame(buf, sizeof(buf));
    if (n < 2)
        return 0;
    /* strip the varint frame prefix */
    size_t prefix = 1; /* body length 2 encodes as one varint byte here */
    struct relay_hop_message msg;
    if (!relay_decode_hop(buf + prefix, n - prefix, &msg))
        return 0;
    return msg.has_type && msg.type == RELAY_HOP_RESERVE;
}

int test_relay_hop_connect_roundtrip(void) {
    const char *dst = "12D3KooWHnrGURZT9SEhH8jkkNsrpQpvrhZBqo22cAbrtebRhWeT";
    uint8_t buf[256];
    size_t n = relay_encode_hop_connect_frame((const uint8_t *)dst, strlen(dst), buf, sizeof(buf));
    if (n == 0)
        return 0;
    /* decode frame: read varint prefix */
    uint64_t body_len = 0;
    size_t consumed = 0;
    for (size_t i = 0; i < n && i < 10; i++) {
        uint8_t b = buf[i];
        body_len |= (uint64_t)(b & 0x7F) << (7 * i);
        consumed = i + 1;
        if (!(b & 0x80))
            break;
    }
    if (consumed + body_len != n)
        return 0;
    struct relay_hop_message msg;
    if (!relay_decode_hop(buf + consumed, (size_t)body_len, &msg))
        return 0;
    return msg.has_type && msg.type == RELAY_HOP_CONNECT &&
           msg.has_peer && msg.peer.id_len == strlen(dst) &&
           memcmp(msg.peer.id, dst, strlen(dst)) == 0;
}

int test_relay_hop_status_reservation_roundtrip(void) {
    struct relay_reservation res;
    memset(&res, 0, sizeof(res));
    res.expire = 1893456000; /* 2030-01-01 UTC */
    const char *a1 = "/ip4/203.0.113.7/tcp/4001/p2p/QmRelay/p2p-circuit";
    memcpy(res.addrs[0], a1, strlen(a1));
    res.addr_lens[0] = strlen(a1);
    res.addr_count = 1;

    uint8_t buf[512];
    size_t n = relay_encode_hop_status_frame(RELAY_STATUS_OK, &res, buf, sizeof(buf));
    if (n == 0)
        return 0;
    uint64_t body_len = 0;
    size_t consumed = 0;
    for (size_t i = 0; i < n && i < 10; i++) {
        uint8_t b = buf[i];
        body_len |= (uint64_t)(b & 0x7F) << (7 * i);
        consumed = i + 1;
        if (!(b & 0x80))
            break;
    }
    struct relay_hop_message msg;
    if (!relay_decode_hop(buf + consumed, (size_t)body_len, &msg))
        return 0;
    return msg.has_type && msg.type == RELAY_HOP_STATUS &&
           msg.has_status && msg.status == RELAY_STATUS_OK &&
           msg.has_reservation && msg.reservation.expire == res.expire &&
           msg.reservation.addr_count == 1 &&
           msg.reservation.addr_lens[0] == strlen(a1) &&
           memcmp(msg.reservation.addrs[0], a1, strlen(a1)) == 0;
}

int test_relay_stop_connect_roundtrip(void) {
    const char *src = "12D3KooWNu3bMsDbFoWTWboAfBTmT81ENz1NrB8b9CKyw1Xs2RVk";
    uint8_t buf[256];
    size_t n = relay_encode_stop_connect_frame((const uint8_t *)src, strlen(src), buf, sizeof(buf));
    if (n == 0)
        return 0;
    uint64_t body_len = 0;
    size_t consumed = 0;
    for (size_t i = 0; i < n && i < 10; i++) {
        uint8_t b = buf[i];
        body_len |= (uint64_t)(b & 0x7F) << (7 * i);
        consumed = i + 1;
        if (!(b & 0x80))
            break;
    }
    struct relay_stop_message msg;
    if (!relay_decode_stop(buf + consumed, (size_t)body_len, &msg))
        return 0;
    return msg.has_type && msg.type == RELAY_STOP_CONNECT &&
           msg.has_peer && msg.peer.id_len == strlen(src) &&
           memcmp(msg.peer.id, src, strlen(src)) == 0;
}

int test_relay_stop_status_golden(void) {
    uint8_t buf[64];
    size_t n = relay_encode_stop_status_frame(RELAY_STATUS_OK, buf, sizeof(buf));
    /* StopMessage{type:STATUS=1, status:OK=100} -> {0x08,0x01,0x20,0x64}
     * framed with a 4-byte length varint. */
    if (n != 5)
        return 0;
    uint8_t expected[] = { 0x04, 0x08, 0x01, 0x20, 0x64 };
    return memcmp(buf, expected, 5) == 0;
}

#endif /* TEST_RELAY_H */
