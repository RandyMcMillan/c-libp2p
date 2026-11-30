#include "libp2p/relay/dcutr.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Low-level protobuf primitives (proto2 wire format; varint lengths).  */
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

static int write_tag(uint8_t *out, size_t cap, size_t *off, uint32_t field, uint32_t wire_type) {
    if (*off >= cap)
        return 0;
    *off += uvarint_encode(((uint64_t)field << 3) | wire_type, out + *off);
    return 1;
}

static int write_varint_field(uint8_t *out, size_t cap, size_t *off, uint32_t field, uint64_t value) {
    if (!write_tag(out, cap, off, field, 0))
        return 0;
    if (*off >= cap)
        return 0;
    *off += uvarint_encode(value, out + *off);
    return 1;
}

static int write_bytes_field(uint8_t *out, size_t cap, size_t *off, uint32_t field,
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
} dcutr_reader;

static uint64_t read_tag(dcutr_reader *r, uint32_t *field, uint32_t *wire) {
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

static int read_varint_value(dcutr_reader *r, uint64_t *out) {
    size_t used;
    if (!uvarint_decode(r->buf + r->pos, r->len - r->pos, out, &used))
        return 0;
    r->pos += used;
    return 1;
}

static int read_bytes_value(dcutr_reader *r, const uint8_t **data, size_t *data_len) {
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

static int skip_field(dcutr_reader *r, uint32_t wire) {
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
/* HolePunch codec                                                     */
/* ------------------------------------------------------------------ */

size_t dcutr_encode(const struct dcutr_message *msg, uint8_t *out, size_t out_cap) {
    if (!msg || !out)
        return 0;
    size_t off = 0;
    if (msg->has_type) {
        if (!write_varint_field(out, out_cap, &off, 1, (uint64_t)msg->type))
            return 0;
    }
    for (size_t i = 0; i < msg->addr_count; i++) {
        if (!write_bytes_field(out, out_cap, &off, 2, msg->addrs[i], msg->addr_lens[i]))
            return 0;
    }
    return off;
}

size_t dcutr_encode_frame(const struct dcutr_message *msg, uint8_t *out, size_t out_cap) {
    if (!msg || !out)
        return 0;
    uint8_t body[8192];
    size_t body_len = dcutr_encode(msg, body, sizeof(body));
    if (body_len == 0)
        return 0;
    size_t prefix = uvarint_encode(body_len, out);
    if (prefix + body_len > out_cap)
        return 0;
    memcpy(out + prefix, body, body_len);
    return prefix + body_len;
}

static size_t dcutr_build(enum dcutr_type type, const uint8_t *const *addrs,
                          const size_t *addr_lens, size_t addr_count, int frame,
                          uint8_t *out, size_t out_cap) {
    struct dcutr_message msg;
    memset(&msg, 0, sizeof(msg));
    msg.has_type = 1;
    msg.type = type;
    if (addr_count > DCUTR_MAX_ADDRS)
        addr_count = DCUTR_MAX_ADDRS;
    for (size_t i = 0; i < addr_count; i++) {
        size_t l = addr_lens[i] < DCUTR_MAX_ADDR_LEN ? addr_lens[i] : DCUTR_MAX_ADDR_LEN;
        memcpy(msg.addrs[i], addrs[i], l);
        msg.addr_lens[i] = l;
        msg.addr_count++;
    }
    return frame ? dcutr_encode_frame(&msg, out, out_cap) : dcutr_encode(&msg, out, out_cap);
}

size_t dcutr_encode_connect(const uint8_t *const *addrs, const size_t *addr_lens,
                            size_t addr_count, uint8_t *out, size_t out_cap) {
    return dcutr_build(DCUTR_CONNECT, addrs, addr_lens, addr_count, 0, out, out_cap);
}

size_t dcutr_encode_sync(uint8_t *out, size_t out_cap) {
    return dcutr_build(DCUTR_SYNC, NULL, NULL, 0, 0, out, out_cap);
}

size_t dcutr_encode_connect_frame(const uint8_t *const *addrs, const size_t *addr_lens,
                                  size_t addr_count, uint8_t *out, size_t out_cap) {
    return dcutr_build(DCUTR_CONNECT, addrs, addr_lens, addr_count, 1, out, out_cap);
}

size_t dcutr_encode_sync_frame(uint8_t *out, size_t out_cap) {
    return dcutr_build(DCUTR_SYNC, NULL, NULL, 0, 1, out, out_cap);
}

int dcutr_decode(const uint8_t *buf, size_t buf_len, struct dcutr_message *out) {
    if (!buf || !out)
        return 0;
    memset(out, 0, sizeof(*out));
    dcutr_reader r = { buf, buf_len, 0 };
    uint32_t field, wire;
    while (r.pos < r.len) {
        uint64_t tag = read_tag(&r, &field, &wire);
        if (!tag)
            return 0;
        if (field == 1 && wire == 0) {
            uint64_t v;
            if (!read_varint_value(&r, &v)) return 0;
            out->has_type = 1;
            out->type = (enum dcutr_type)v;
        } else if (field == 2 && wire == 2) {
            const uint8_t *d;
            size_t dl;
            if (!read_bytes_value(&r, &d, &dl)) return 0;
            if (out->addr_count < DCUTR_MAX_ADDRS && dl <= DCUTR_MAX_ADDR_LEN) {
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
