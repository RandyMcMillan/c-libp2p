#include "libp2p/relay/relay.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Low-level protobuf primitives (wire-format compatible with the       */
/* circuitv2 .proto; lengths are varints, not single bytes — see        */
/* PROTOCOL_GAPS #13 for the AutoNAT 1-byte-length bug this avoids).    */
/* ------------------------------------------------------------------ */

static size_t uvarint_encode(uint64_t value, uint8_t *out) {
    size_t n = 0;
    do {
        uint8_t b = (uint8_t)(value & 0x7F);
        value >>= 7;
        if (value)
            b |= 0x80;
        out[n++] = b;
    } while (value);
    return n;
}

static int uvarint_decode(const uint8_t *buf, size_t buf_len, uint64_t *out, size_t *consumed) {
    uint64_t result = 0;
    int shift = 0;
    for (size_t i = 0; i < buf_len && i < 10; i++) {
        uint8_t b = buf[i];
        result |= (uint64_t)(b & 0x7F) << shift;
        if (!(b & 0x80)) {
            *out = result;
            *consumed = i + 1;
            return 1;
        }
        shift += 7;
    }
    return 0;
}

/* Write field header: (field_number << 3) | wire_type */
static size_t write_tag(uint8_t *out, size_t cap, size_t *off, uint32_t field, uint32_t wire_type) {
    if (*off >= cap)
        return 0;
    *off += uvarint_encode(((uint64_t)field << 3) | wire_type, out + *off);
    return 1;
}

static size_t write_varint_field(uint8_t *out, size_t cap, size_t *off, uint32_t field, uint64_t value) {
    if (!write_tag(out, cap, off, field, 0))
        return 0;
    if (*off >= cap)
        return 0;
    *off += uvarint_encode(value, out + *off);
    return 1;
}

static size_t write_bytes_field(uint8_t *out, size_t cap, size_t *off, uint32_t field,
                                const uint8_t *data, size_t data_len) {
    if (!write_tag(out, cap, off, field, 2))
        return 0;
    if (*off >= cap)
        return 0;
    *off += uvarint_encode(data_len, out + *off);
    if (*off + data_len > cap)
        return 0;
    memcpy(out + *off, data, data_len);
    *off += data_len;
    return 1;
}

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} relay_reader;

/* Returns field tag (field<<3|wire) or 0 at end/invalid. */
static uint64_t read_tag(relay_reader *r, uint32_t *field, uint32_t *wire) {
    if (r->pos >= r->len)
        return 0;
    uint64_t tag;
    size_t used;
    if (!uvarint_decode(r->buf + r->pos, r->len - r->pos, &tag, &used))
        return 0;
    r->pos += used;
    *field = (uint32_t)(tag >> 3);
    *wire = (uint32_t)(tag & 7);
    return tag;
}

static int read_varint_value(relay_reader *r, uint64_t *out) {
    size_t used;
    if (!uvarint_decode(r->buf + r->pos, r->len - r->pos, out, &used))
        return 0;
    r->pos += used;
    return 1;
}

static int read_bytes_value(relay_reader *r, const uint8_t **data, size_t *data_len) {
    uint64_t len;
    if (!read_varint_value(r, &len))
        return 0;
    if (r->pos + len > r->len || len > (1u << 20))
        return 0;
    *data = r->buf + r->pos;
    *data_len = (size_t)len;
    r->pos += (size_t)len;
    return 1;
}

static int skip_field(relay_reader *r, uint32_t wire) {
    uint64_t v;
    switch (wire) {
    case 0:
        return read_varint_value(r, &v);
    case 2: {
        const uint8_t *d;
        size_t dl;
        return read_bytes_value(r, &d, &dl);
    }
    case 5:
        if (r->pos + 4 > r->len) return 0;
        r->pos += 4;
        return 1;
    case 1:
        if (r->pos + 8 > r->len) return 0;
        r->pos += 8;
        return 1;
    default:
        return 0;
    }
}

/* ------------------------------------------------------------------ */
/* Nested message codecs                                               */
/* ------------------------------------------------------------------ */

static size_t encode_limit(const struct relay_limit *limit, uint8_t *out, size_t cap) {
    size_t off = 0;
    if (limit->has_duration)
        write_varint_field(out, cap, &off, 1, limit->duration);
    if (limit->has_data)
        write_varint_field(out, cap, &off, 2, limit->data);
    return off;
}

static int decode_limit(const uint8_t *buf, size_t len, struct relay_limit *out) {
    memset(out, 0, sizeof(*out));
    relay_reader r = { buf, len, 0 };
    uint32_t field, wire;
    while (r.pos < r.len) {
        uint64_t tag = read_tag(&r, &field, &wire);
        if (!tag)
            return 0;
        if (field == 1 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_duration = 1;
            out->duration = (uint32_t)v;
        } else if (field == 2 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_data = 1;
            out->data = v;
        } else {
            if (!skip_field(&r, wire)) return 0;
        }
    }
    return 1;
}

static size_t encode_peer(const struct relay_peer *peer, uint8_t *out, size_t cap) {
    size_t off = 0;
    if (peer->id_len > 0)
        write_bytes_field(out, cap, &off, 1, peer->id, peer->id_len);
    for (size_t i = 0; i < peer->addr_count; i++)
        write_bytes_field(out, cap, &off, 2, peer->addrs[i], peer->addr_lens[i]);
    return off;
}

static int decode_peer(const uint8_t *buf, size_t len, struct relay_peer *out) {
    memset(out, 0, sizeof(*out));
    relay_reader r = { buf, len, 0 };
    uint32_t field, wire;
    while (r.pos < r.len) {
        uint64_t tag = read_tag(&r, &field, &wire);
        if (!tag)
            return 0;
        if (field == 1 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (dl > sizeof(out->id)) return 0;
            memcpy(out->id, d, dl);
            out->id_len = dl;
        } else if (field == 2 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (out->addr_count < RELAY_MAX_ADDRS && dl <= RELAY_MAX_ADDR_LEN) {
                memcpy(out->addrs[out->addr_count], d, dl);
                out->addr_lens[out->addr_count] = dl;
                out->addr_count++;
            }
        } else {
            if (!skip_field(&r, wire)) return 0;
        }
    }
    return 1;
}

static size_t encode_reservation(const struct relay_reservation *res, uint8_t *out, size_t cap) {
    size_t off = 0;
    write_varint_field(out, cap, &off, 1, res->expire);
    for (size_t i = 0; i < res->addr_count; i++)
        write_bytes_field(out, cap, &off, 2, res->addrs[i], res->addr_lens[i]);
    return off;
}

static int decode_reservation(const uint8_t *buf, size_t len, struct relay_reservation *out) {
    memset(out, 0, sizeof(*out));
    relay_reader r = { buf, len, 0 };
    uint32_t field, wire;
    while (r.pos < r.len) {
        uint64_t tag = read_tag(&r, &field, &wire);
        if (!tag)
            return 0;
        if (field == 1 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->expire = v;
        } else if (field == 2 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (out->addr_count < RELAY_MAX_ADDRS && dl <= RELAY_MAX_ADDR_LEN) {
                memcpy(out->addrs[out->addr_count], d, dl);
                out->addr_lens[out->addr_count] = dl;
                out->addr_count++;
            }
        } else {
            if (!skip_field(&r, wire)) return 0;
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Hop / Stop message codecs                                           */
/* ------------------------------------------------------------------ */

size_t relay_encode_hop(const struct relay_hop_message *msg, uint8_t *out, size_t out_cap) {
    if (!msg || !out)
        return 0;
    size_t off = 0;
    uint8_t scratch[512];

    if (msg->has_type)
        write_varint_field(out, out_cap, &off, 1, (uint64_t)msg->type);
    if (msg->has_peer) {
        size_t n = encode_peer(&msg->peer, scratch, sizeof(scratch));
        write_bytes_field(out, out_cap, &off, 2, scratch, n);
    }
    if (msg->has_reservation) {
        size_t n = encode_reservation(&msg->reservation, scratch, sizeof(scratch));
        write_bytes_field(out, out_cap, &off, 3, scratch, n);
    }
    if (msg->has_limit) {
        size_t n = encode_limit(&msg->limit, scratch, sizeof(scratch));
        write_bytes_field(out, out_cap, &off, 4, scratch, n);
    }
    if (msg->has_status)
        write_varint_field(out, out_cap, &off, 5, (uint64_t)msg->status);
    return off;
}

size_t relay_encode_stop(const struct relay_stop_message *msg, uint8_t *out, size_t out_cap) {
    if (!msg || !out)
        return 0;
    size_t off = 0;
    uint8_t scratch[512];

    if (msg->has_type)
        write_varint_field(out, out_cap, &off, 1, (uint64_t)msg->type);
    if (msg->has_peer) {
        size_t n = encode_peer(&msg->peer, scratch, sizeof(scratch));
        write_bytes_field(out, out_cap, &off, 2, scratch, n);
    }
    if (msg->has_limit) {
        size_t n = encode_limit(&msg->limit, scratch, sizeof(scratch));
        write_bytes_field(out, out_cap, &off, 3, scratch, n);
    }
    if (msg->has_status)
        write_varint_field(out, out_cap, &off, 4, (uint64_t)msg->status);
    return off;
}

int relay_decode_hop(const uint8_t *buf, size_t buf_len, struct relay_hop_message *out) {
    if (!buf || !out)
        return 0;
    memset(out, 0, sizeof(*out));
    relay_reader r = { buf, buf_len, 0 };
    uint32_t field, wire;
    while (r.pos < r.len) {
        uint64_t tag = read_tag(&r, &field, &wire);
        if (!tag)
            return 0;
        if (field == 1 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_type = 1;
            out->type = (enum relay_hop_type)v;
        } else if (field == 2 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (!decode_peer(d, dl, &out->peer)) return 0;
            out->has_peer = 1;
        } else if (field == 3 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (!decode_reservation(d, dl, &out->reservation)) return 0;
            out->has_reservation = 1;
        } else if (field == 4 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (!decode_limit(d, dl, &out->limit)) return 0;
            out->has_limit = 1;
        } else if (field == 5 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_status = 1;
            out->status = (enum relay_status)v;
        } else {
            if (!skip_field(&r, wire)) return 0;
        }
    }
    return 1;
}

int relay_decode_stop(const uint8_t *buf, size_t buf_len, struct relay_stop_message *out) {
    if (!buf || !out)
        return 0;
    memset(out, 0, sizeof(*out));
    relay_reader r = { buf, buf_len, 0 };
    uint32_t field, wire;
    while (r.pos < r.len) {
        uint64_t tag = read_tag(&r, &field, &wire);
        if (!tag)
            return 0;
        if (field == 1 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_type = 1;
            out->type = (enum relay_stop_type)v;
        } else if (field == 2 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (!decode_peer(d, dl, &out->peer)) return 0;
            out->has_peer = 1;
        } else if (field == 3 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (!decode_limit(d, dl, &out->limit)) return 0;
            out->has_limit = 1;
        } else if (field == 4 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_status = 1;
            out->status = (enum relay_status)v;
        } else {
            if (!skip_field(&r, wire)) return 0;
        }
    }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Framed (varint-delimited) variants + convenience builders           */
/*                                                                     */
/* Naming mirrors the autonat codec: a BARE name returns the bare       */
/* message body (no varint frame) for streams that add msgio framing    */
/* themselves (e.g. the v2 dispatch adapter); the *_frame variant       */
/* returns the varint-length-delimited frame for RAW streams.  Picking  */
/* the wrong one double-frames or under-frames the message.             */
/* ------------------------------------------------------------------ */

/* Prepend a msgio varint length to an already-encoded body. */
static size_t frame_body(const uint8_t *body, size_t body_len, uint8_t *out, size_t out_cap) {
    if (!body || body_len == 0 || !out)
        return 0;
    size_t prefix = uvarint_encode(body_len, out);
    if (prefix + body_len > out_cap)
        return 0;
    memcpy(out + prefix, body, body_len);
    return prefix + body_len;
}

size_t relay_encode_hop_frame(const struct relay_hop_message *msg, uint8_t *out, size_t out_cap) {
    if (!msg || !out || out_cap < 2)
        return 0;
    uint8_t body[768];
    size_t body_len = relay_encode_hop(msg, body, sizeof(body));
    return frame_body(body, body_len, out, out_cap);
}

size_t relay_encode_stop_frame(const struct relay_stop_message *msg, uint8_t *out, size_t out_cap) {
    if (!msg || !out || out_cap < 2)
        return 0;
    uint8_t body[768];
    size_t body_len = relay_encode_stop(msg, body, sizeof(body));
    return frame_body(body, body_len, out, out_cap);
}

size_t relay_encode_hop_reserve(uint8_t *out, size_t out_cap) {
    struct relay_hop_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_type = 1;
    msg.type = RELAY_HOP_RESERVE;
    return relay_encode_hop(&msg, out, out_cap);
}

size_t relay_encode_hop_reserve_frame(uint8_t *out, size_t out_cap) {
    uint8_t body[16];
    return frame_body(body, relay_encode_hop_reserve(body, sizeof(body)), out, out_cap);
}

size_t relay_encode_hop_connect(const uint8_t *dst_id, size_t dst_id_len,
                                uint8_t *out, size_t out_cap) {
    if (!dst_id || dst_id_len == 0 || dst_id_len > 64)
        return 0;
    struct relay_hop_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_type = 1;
    msg.type = RELAY_HOP_CONNECT;
    msg.has_peer = 1;
    memcpy(msg.peer.id, dst_id, dst_id_len);
    msg.peer.id_len = dst_id_len;
    return relay_encode_hop(&msg, out, out_cap);
}

size_t relay_encode_hop_connect_frame(const uint8_t *dst_id, size_t dst_id_len,
                                      uint8_t *out, size_t out_cap) {
    uint8_t body[128];
    return frame_body(body, relay_encode_hop_connect(dst_id, dst_id_len, body, sizeof(body)),
                      out, out_cap);
}

size_t relay_encode_hop_status(enum relay_status status,
                               const struct relay_reservation *reservation,
                               uint8_t *out, size_t out_cap) {
    struct relay_hop_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_type = 1;
    msg.type = RELAY_HOP_STATUS;
    msg.has_status = 1;
    msg.status = status;
    if (reservation) {
        msg.has_reservation = 1;
        msg.reservation = *reservation;
    }
    return relay_encode_hop(&msg, out, out_cap);
}

size_t relay_encode_hop_status_frame(enum relay_status status,
                                     const struct relay_reservation *reservation,
                                     uint8_t *out, size_t out_cap) {
    uint8_t body[768];
    return frame_body(body, relay_encode_hop_status(status, reservation, body, sizeof(body)),
                      out, out_cap);
}

size_t relay_encode_stop_connect(const uint8_t *src_id, size_t src_id_len,
                                 uint8_t *out, size_t out_cap) {
    if (!src_id || src_id_len == 0 || src_id_len > 64)
        return 0;
    struct relay_stop_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_type = 1;
    msg.type = RELAY_STOP_CONNECT;
    msg.has_peer = 1;
    memcpy(msg.peer.id, src_id, src_id_len);
    msg.peer.id_len = src_id_len;
    return relay_encode_stop(&msg, out, out_cap);
}

size_t relay_encode_stop_connect_frame(const uint8_t *src_id, size_t src_id_len,
                                       uint8_t *out, size_t out_cap) {
    uint8_t body[128];
    return frame_body(body, relay_encode_stop_connect(src_id, src_id_len, body, sizeof(body)),
                      out, out_cap);
}

size_t relay_encode_stop_status(enum relay_status status, uint8_t *out, size_t out_cap) {
    struct relay_stop_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_type = 1;
    msg.type = RELAY_STOP_STATUS;
    msg.has_status = 1;
    msg.status = status;
    return relay_encode_stop(&msg, out, out_cap);
}

size_t relay_encode_stop_status_frame(enum relay_status status, uint8_t *out, size_t out_cap) {
    uint8_t body[64];
    return frame_body(body, relay_encode_stop_status(status, body, sizeof(body)), out, out_cap);
}
