#pragma once

#include <stddef.h>
#include <stdint.h>

/* AutoNAT v1 wire format (go-libp2p p2p/host/autonat/pb/autonat.proto,
 * proto2).  All message bodies are varint-length-delimited on the wire
 * (msgio varint framing), matching go's delimited reader/writer.  Nested
 * message lengths are varints — NOT single bytes (the previous encoder
 * reserved one byte and would corrupt any body over 127 bytes).
 *
 *   Message {
 *     type = 1;                    // DIAL=0, DIAL_RESPONSE=1
 *     dial = 2 { peer = 1 { id = 1 bytes, addrs = 2 repeated bytes } }
 *     dialResponse = 3 { status = 1 enum, statusText = 2 string, addr = 3 bytes }
 *   }
 */

typedef enum {
	AUTONAT_STATUS_OK = 0,
	AUTONAT_STATUS_E_DIAL_ERROR = 100,
	AUTONAT_STATUS_E_DIAL_REFUSED = 101,
	AUTONAT_STATUS_E_BAD_REQUEST = 200,
	AUTONAT_STATUS_E_INTERNAL_ERROR = 300
} autonat_status_t;

#define AUTONAT_MAX_ADDRS 8
#define AUTONAT_MAX_ADDR_LEN 300
#define AUTONAT_MAX_TEXT_LEN 128

typedef struct {
	uint8_t id[64];
	size_t id_len;
	uint8_t addrs[AUTONAT_MAX_ADDRS][AUTONAT_MAX_ADDR_LEN];
	size_t addr_lens[AUTONAT_MAX_ADDRS];
	size_t addr_count;
} autonat_peer_info_t;

typedef struct {
	int has_type;
	int is_dial_response; /* 0 = DIAL, 1 = DIAL_RESPONSE */

	int has_peer;                    /* DIAL */
	autonat_peer_info_t peer;

	int has_status;                  /* DIAL_RESPONSE */
	autonat_status_t status;
	int has_status_text;
	char status_text[AUTONAT_MAX_TEXT_LEN];
	int has_addr;
	uint8_t addr[AUTONAT_MAX_ADDR_LEN];
	size_t addr_len;
} autonat_message_t;

/* Encoders return bytes written (body only, no varint frame prefix), 0 on error. */
size_t autonat_encode_dial(const autonat_peer_info_t *peer, uint8_t *out_buf, size_t max_buf_len);
size_t autonat_encode_dial_response(autonat_status_t status,
                                    const char *status_text,
                                    const uint8_t *addr, size_t addr_len,
                                    uint8_t *out_buf, size_t max_buf_len);

/* Framed (varint-length-delimited) variants for raw-stream use. */
size_t autonat_encode_dial_frame(const autonat_peer_info_t *peer, uint8_t *out_buf, size_t max_buf_len);
size_t autonat_encode_dial_response_frame(autonat_status_t status,
                                          const char *status_text,
                                          const uint8_t *addr, size_t addr_len,
                                          uint8_t *out_buf, size_t max_buf_len);

/* Decoder: returns 1 on success, 0 on malformed input. */
int autonat_decode_message(const uint8_t *buf, size_t buf_len, autonat_message_t *out);
