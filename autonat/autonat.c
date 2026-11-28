#include "libp2p/autonat/autonat.h"

#include <stdlib.h>
#include <string.h>

/* ------------------------------------------------------------------ */
/* Protobuf primitives (varint lengths throughout).                     */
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
} autonat_reader;

static uint64_t read_tag(autonat_reader *r, uint32_t *field, uint32_t *wire) {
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

static int read_varint_value(autonat_reader *r, uint64_t *out) {
	size_t used;
	if (!uvarint_decode(r->buf + r->pos, r->len - r->pos, out, &used))
		return 0;
	r->pos += used;
	return 1;
}

static int read_bytes_value(autonat_reader *r, const uint8_t **data, size_t *data_len) {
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

static int skip_field(autonat_reader *r, uint32_t wire) {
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
/* Nested message codecs                                                */
/* ------------------------------------------------------------------ */

static size_t encode_peer_info(const autonat_peer_info_t *peer, uint8_t *out, size_t cap) {
	size_t off = 0;
	if (peer->id_len > 0)
		write_bytes_field(out, cap, &off, 1, peer->id, peer->id_len);
	for (size_t i = 0; i < peer->addr_count; i++)
		write_bytes_field(out, cap, &off, 2, peer->addrs[i], peer->addr_lens[i]);
	return off;
}

static int decode_peer_info(const uint8_t *buf, size_t len, autonat_peer_info_t *out) {
	memset(out, 0, sizeof(*out));
	autonat_reader r = { buf, len, 0 };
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
			if (out->addr_count < AUTONAT_MAX_ADDRS && dl <= AUTONAT_MAX_ADDR_LEN) {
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
/* Message codecs                                                       */
/* ------------------------------------------------------------------ */

size_t autonat_encode_dial(const autonat_peer_info_t *peer, uint8_t *out_buf, size_t max_buf_len) {
	if (!peer || !out_buf)
		return 0;
	size_t off = 0;
	uint8_t scratch[512];
	size_t peer_len = encode_peer_info(peer, scratch, sizeof(scratch));
	if (peer_len == 0)
		return 0;
	/* type = DIAL(0) */
	write_varint_field(out_buf, max_buf_len, &off, 1, 0);
	write_bytes_field(out_buf, max_buf_len, &off, 2, scratch, peer_len);
	return off;
}

size_t autonat_encode_dial_response(autonat_status_t status,
				    const char *status_text,
				    const uint8_t *addr, size_t addr_len,
				    uint8_t *out_buf, size_t max_buf_len) {
	if (!out_buf)
		return 0;
	size_t off = 0;
	uint8_t scratch[512];
	size_t body_off = 0;
	write_varint_field(scratch, sizeof(scratch), &body_off, 1, (uint64_t)status);
	if (status_text != NULL && status_text[0] != 0)
		write_bytes_field(scratch, sizeof(scratch), &body_off, 2,
				  (const uint8_t *)status_text, strlen(status_text));
	if (addr != NULL && addr_len > 0)
		write_bytes_field(scratch, sizeof(scratch), &body_off, 3, addr, addr_len);

	/* type = DIAL_RESPONSE(1) */
	write_varint_field(out_buf, max_buf_len, &off, 1, 1);
	write_bytes_field(out_buf, max_buf_len, &off, 3, scratch, body_off);
	return off;
}

size_t autonat_encode_dial_frame(const autonat_peer_info_t *peer, uint8_t *out_buf, size_t max_buf_len) {
	if (!out_buf || max_buf_len < 2)
		return 0;
	uint8_t body[512];
	size_t body_len = autonat_encode_dial(peer, body, sizeof(body));
	if (body_len == 0)
		return 0;
	size_t prefix = uvarint_encode(body_len, out_buf);
	if (prefix + body_len > max_buf_len)
		return 0;
	memcpy(out_buf + prefix, body, body_len);
	return prefix + body_len;
}

size_t autonat_encode_dial_response_frame(autonat_status_t status,
					  const char *status_text,
					  const uint8_t *addr, size_t addr_len,
					  uint8_t *out_buf, size_t max_buf_len) {
	if (!out_buf || max_buf_len < 2)
		return 0;
	uint8_t body[512];
	size_t body_len = autonat_encode_dial_response(status, status_text, addr, addr_len,
						       body, sizeof(body));
	if (body_len == 0)
		return 0;
	size_t prefix = uvarint_encode(body_len, out_buf);
	if (prefix + body_len > max_buf_len)
		return 0;
	memcpy(out_buf + prefix, body, body_len);
	return prefix + body_len;
}

int autonat_decode_message(const uint8_t *buf, size_t buf_len, autonat_message_t *out) {
	if (!buf || !out)
		return 0;
	memset(out, 0, sizeof(*out));
	autonat_reader r = { buf, buf_len, 0 };
	uint32_t field, wire;
	while (r.pos < r.len) {
		uint64_t tag = read_tag(&r, &field, &wire);
		if (!tag)
			return 0;
		if (field == 1 && wire == 0) {
			uint64_t v;
			if (!read_varint_value(&r, &v)) return 0;
			out->has_type = 1;
			out->is_dial_response = (v != 0);
		} else if (field == 2 && wire == 2) {
			const uint8_t *d;
			size_t dl;
			if (!read_bytes_value(&r, &d, &dl)) return 0;
			if (!decode_peer_info(d, dl, &out->peer)) return 0;
			out->has_peer = 1;
		} else if (field == 3 && wire == 2) {
			const uint8_t *d;
			size_t dl;
			if (!read_bytes_value(&r, &d, &dl)) return 0;
			autonat_reader rr = { d, dl, 0 };
			uint32_t f2, w2;
			while (rr.pos < rr.len) {
				uint64_t t2 = read_tag(&rr, &f2, &w2);
				if (!t2) return 0;
				if (f2 == 1 && w2 == 0) {
					uint64_t v;
					if (!read_varint_value(&rr, &v)) return 0;
					out->has_status = 1;
					out->status = (autonat_status_t)v;
				} else if (f2 == 2 && w2 == 2) {
					const uint8_t *sd;
					size_t sdl;
					if (!read_bytes_value(&rr, &sd, &sdl)) return 0;
					if (sdl >= sizeof(out->status_text)) sdl = sizeof(out->status_text) - 1;
					memcpy(out->status_text, sd, sdl);
					out->status_text[sdl] = 0;
					out->has_status_text = 1;
				} else if (f2 == 3 && w2 == 2) {
					const uint8_t *ad;
					size_t adl;
					if (!read_bytes_value(&rr, &ad, &adl)) return 0;
					if (adl > sizeof(out->addr)) return 0;
					memcpy(out->addr, ad, adl);
					out->addr_len = adl;
					out->has_addr = 1;
				} else {
					if (!skip_field(&rr, w2)) return 0;
				}
			}
		} else {
			if (!skip_field(&r, wire)) return 0;
		}
	}
	return 1;
}
