#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "libp2p/identify/identify_v2.h"
#include "libp2p/crypto/key.h"
#include "libp2p/crypto/peerutils.h"
#include "libp2p/utils/logger.h"
#include "multiaddr/protoutils.h"
#include "protobuf.h"
#include <time.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include "varint.h"

IdentifyInfo* libp2p_identify_info_new(void) {
    IdentifyInfo* info = (IdentifyInfo*)calloc(1, sizeof(IdentifyInfo));
    return info;
}

void libp2p_identify_info_free(IdentifyInfo* info) {
    if (!info) return;
    if (info->public_key) free(info->public_key);
    if (info->listen_addrs) {
        for (size_t i = 0; i < info->listen_addrs_count; i++)
            free(info->listen_addrs[i]);
        free(info->listen_addrs);
    }
    if (info->protocols) {
        for (size_t i = 0; i < info->protocols_count; i++)
            free(info->protocols[i]);
        free(info->protocols);
    }
    if (info->observed_addr) free(info->observed_addr);
    if (info->protocol_version) free(info->protocol_version);
    if (info->agent_version) free(info->agent_version);
    free(info);
}

static int add_string_to_array(char*** array, size_t* count, char* item) {
    char** new_arr = realloc(*array, (*count + 1) * sizeof(char*));
    if (!new_arr) return 0;
    new_arr[*count] = item;
    *array = new_arr;
    (*count)++;
    return 1;
}

static int identify_read_full(struct Libp2pV2Stream* stream, unsigned char* buf, size_t len)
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

static int identify_read_varint_length(struct Libp2pV2Stream* stream, size_t* out_len)
{
    unsigned char prefix[16];
    size_t pos = 0;

    for (;;) {
        if (pos >= sizeof(prefix))
            return 0;
        ssize_t ret = stream->read(stream, &prefix[pos], 1);
        if (ret <= 0)
            return 0;
        if ((prefix[pos] & 0x80) == 0)
            break;
        pos++;
    }
    pos++;

    size_t bytes = 0;
    unsigned long long val = varint_decode(prefix, (int)pos, &bytes);
    if (bytes != pos || val > (size_t)-1)
        return 0;
    *out_len = (size_t)val;
    return 1;
}

static int identify_write_all(struct Libp2pV2Stream* stream, const unsigned char* buf, size_t len)
{
    size_t total = 0;
    while (total < len) {
        ssize_t ret = stream->write(stream, buf + total, len - total);
        if (ret <= 0)
            return 0;
        total += (size_t)ret;
    }
    return 1;
}


/* ---- signed peer record (identify field 8, #32) ------------------------ */

/* binary multiaddr for "/ip4/<a>/tcp/<p>[/...]" or "/ip6/<a>/tcp/<p>[/...]";
 * returns 0 for anything else (dns/ws-only forms are skipped in records) */
static size_t identify_multiaddr_to_binary(const char* str, unsigned char* out, size_t cap) {
    char ip[64];
    unsigned int port = 0;
    size_t off = 0;
    if (sscanf(str, "/ip4/%63[^/]/tcp/%u", ip, &port) == 2) {
        struct in_addr a;
        if (inet_pton(AF_INET, ip, &a) != 1 || cap < 7)
            return 0;
        /* wildcard and loopback addrs are never signed: undialable for
         * remote peers, and js-libp2p rejects identifies whose signed
         * record carries them */
        if (a.s_addr == 0 || (ntohl(a.s_addr) >> 24) == 127)
            return 0;
        out[0] = 0x04; /* ip4 */
        memcpy(out + 1, &a, 4);
        off = 5;
    } else if (sscanf(str, "/ip6/%63[^/]/tcp/%u", ip, &port) == 2) {
        struct in6_addr a6;
        if (inet_pton(AF_INET6, ip, &a6) != 1 || cap < 19)
            return 0;
        if (IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6))
            return 0;
        out[0] = 0x29; /* ip6 */
        memcpy(out + 1, &a6, 16);
        off = 17;
    } else {
        return 0;
    }
    if (off + 3 > cap)
        return 0;
    out[off++] = 0x06; /* tcp */
    out[off++] = (unsigned char)((port >> 8) & 0xff);
    out[off++] = (unsigned char)(port & 0xff);
    return off;
}

/* PeerRecord{peerID=1, seq=2, addrs=3*} wrapped in Envelope{payloadType=1,
 * payload=2, publicKey=3, signature=4}; signature over
 * "libp2p-envelope:" + payloadType + payload with the identity key. */
static int identify_build_signed_peer_record(struct Libp2pV2Peerstore* peerstore,
                                             unsigned char* out, size_t cap, size_t* out_len) {
    if (peerstore->record_sign == NULL || peerstore->local_peer_id_bytes == NULL ||
        peerstore->public_key == NULL)
        return 0;

    unsigned char record[2048];
    size_t written = 0, bytes = 0;
    if (!protobuf_encode_length_delimited(1, WIRETYPE_LENGTH_DELIMITED,
                                          (const char*)peerstore->local_peer_id_bytes,
                                          peerstore->local_peer_id_bytes_len,
                                          record, sizeof(record), &bytes))
        return 0;
    written += bytes;
    unsigned long long seq = (unsigned long long)time(NULL) * 1000000000ULL;
    if (!protobuf_encode_varint(2, WIRETYPE_VARINT, seq, record + written, sizeof(record) - written, &bytes))
        return 0;
    written += bytes;
    if (peerstore->listen_addrs) {
        for (size_t i = 0; i < peerstore->listen_addrs_count; i++) {
            unsigned char ma[64];
            size_t ma_len = identify_multiaddr_to_binary(peerstore->listen_addrs[i], ma, sizeof(ma));
            if (ma_len == 0)
                continue;
            if (!protobuf_encode_length_delimited(3, WIRETYPE_LENGTH_DELIMITED,
                                                  (const char*)ma, ma_len,
                                                  record + written, sizeof(record) - written, &bytes))
                return 0;
            written += bytes;
        }
    }

    /* envelope payloadType = multicodec varint for libp2p-peer-record
     * (0x0301 -> bytes 03 01, per the multicodec table); the signed bytes
     * are varint(len)+part for domain "libp2p-peer-record", payloadType,
     * and payload (go/js envelope formatSignaturePayload). */
    static const char domain[] = "libp2p-peer-record";
    static const unsigned char payload_type[2] = { 0x03, 0x01 };
    unsigned char signable[sizeof(record) + 64];
    size_t sp = 0;
    size_t vb = 0;
    varint_encode(sizeof(domain) - 1, signable + sp, sizeof(signable) - sp, &vb); sp += vb;
    memcpy(signable + sp, domain, sizeof(domain) - 1); sp += sizeof(domain) - 1;
    varint_encode(sizeof(payload_type), signable + sp, sizeof(signable) - sp, &vb); sp += vb;
    memcpy(signable + sp, payload_type, sizeof(payload_type)); sp += sizeof(payload_type);
    varint_encode(written, signable + sp, sizeof(signable) - sp, &vb); sp += vb;
    memcpy(signable + sp, record, written); sp += written;

    unsigned char* sig = NULL;
    size_t sig_len = 0;
    if (!peerstore->record_sign(peerstore->record_sign_ctx, signable, sp, &sig, &sig_len) || sig == NULL)
        return 0;

    /* envelope.proto: publicKey=1, payloadType=2, payload=3, signature=5
     * (field 4 is unused) */
    size_t w = 0;
    int ok = protobuf_encode_length_delimited(1, WIRETYPE_LENGTH_DELIMITED,
                                              (const char*)peerstore->public_key,
                                              peerstore->public_key_len,
                                              out, cap, &bytes);
    w += bytes;
    ok = ok && protobuf_encode_length_delimited(2, WIRETYPE_LENGTH_DELIMITED,
                                                (const char*)payload_type, sizeof(payload_type),
                                                out + w, cap - w, &bytes);
    w += bytes;
    ok = ok && protobuf_encode_length_delimited(3, WIRETYPE_LENGTH_DELIMITED,
                                                (const char*)record, written,
                                                out + w, cap - w, &bytes);
    w += bytes;
    ok = ok && protobuf_encode_length_delimited(5, WIRETYPE_LENGTH_DELIMITED,
                                                (const char*)sig, sig_len,
                                                out + w, cap - w, &bytes);
    w += bytes;
    free(sig);
    if (!ok)
        return 0;
    *out_len = w;
    return 1;
}

int libp2p_identify_send_response(struct Libp2pV2Stream* stream, struct Libp2pV2Peerstore* peerstore) {
    if (!stream || !peerstore) return 0;

    unsigned char buf[8192];
    size_t written = 0;
    size_t bytes = 0;

    /* Field 5: protocolVersion */
    if (!protobuf_encode_string(5, WIRETYPE_LENGTH_DELIMITED, IDENTIFY_PROTOCOL_VERSION,
                                buf + written, sizeof(buf) - written, &bytes))
        return 0;
    written += bytes;

    /* Field 6: agentVersion */
    if (!protobuf_encode_string(6, WIRETYPE_LENGTH_DELIMITED, IDENTIFY_AGENT_VERSION,
                                buf + written, sizeof(buf) - written, &bytes))
        return 0;
    written += bytes;

    /* Field 1: publicKey */
    if (peerstore->public_key && peerstore->public_key_len > 0) {
        if (!protobuf_encode_length_delimited(1, WIRETYPE_LENGTH_DELIMITED,
                                              (const char*)peerstore->public_key, peerstore->public_key_len,
                                              buf + written, sizeof(buf) - written, &bytes))
            return 0;
        written += bytes;
    }

    /* Field 2: listenAddrs — repeated bytes of BINARY multiaddrs
     * (rust-libp2p strictly parses binary multiaddrs and drops the whole
     * Identify message if given ASCII "/ip4/..." strings). */
    if (peerstore->listen_addrs) {
        for (size_t i = 0; i < peerstore->listen_addrs_count; i++) {
            const char* s = peerstore->listen_addrs[i];
            uint8_t* ma_bytes = NULL;
            size_t ma_len = 0;
            if (!string_to_bytes(&ma_bytes, &ma_len, s, strlen(s)) || ma_bytes == NULL || ma_len == 0) {
                free(ma_bytes);
                continue;
            }
            int enc_ok = protobuf_encode_length_delimited(2, WIRETYPE_LENGTH_DELIMITED,
                                                          (const char*)ma_bytes, ma_len,
                                                          buf + written, sizeof(buf) - written, &bytes);
            free(ma_bytes);
            if (!enc_ok)
                return 0;
            written += bytes;
        }
    }

    /* Field 3: protocols (repeated string). Peers use this to decide whether
     * we are worth querying (e.g. kad-dht only queries peers advertising
     * /ipfs/kad/1.0.0). */
    if (peerstore->protocols) {
        for (size_t i = 0; i < peerstore->protocols_count; i++) {
            if (!protobuf_encode_string(3, WIRETYPE_LENGTH_DELIMITED, peerstore->protocols[i],
                                        buf + written, sizeof(buf) - written, &bytes))
                return 0;
            written += bytes;
        }
    }

    /* Field 4: observedAddr (bytes, binary multiaddr) — the address we observe
     * the peer at. Lets a NAT'd peer learn its public address (and is what DCUtR
     * uses to know what to dial). */
    if (peerstore->observed_addr && peerstore->observed_addr_len > 0) {
        if (!protobuf_encode_length_delimited(4, WIRETYPE_LENGTH_DELIMITED,
                                              peerstore->observed_addr, peerstore->observed_addr_len,
                                              buf + written, sizeof(buf) - written, &bytes))
            return 0;
        written += bytes;
    }

    /* Field 8: signedPeerRecord (libp2p envelope) — go/js peers treat
     * announced addrs as unverified without it. */
    if (peerstore->record_sign != NULL) {
        unsigned char record[4096];
        size_t record_len = 0;
        if (identify_build_signed_peer_record(peerstore, record, sizeof(record), &record_len)) {
            if (!protobuf_encode_length_delimited(8, WIRETYPE_LENGTH_DELIMITED,
                                                  (const char*)record, record_len,
                                                  buf + written, sizeof(buf) - written, &bytes))
                return 0;
            written += bytes;
        }
    }

    /* go-libp2p sends Identify as a length-delimited (msgio) protobuf. */
    unsigned char len_buf[16];
    size_t len_bytes = 0;
    varint_encode((unsigned long long)written, len_buf, sizeof(len_buf), &len_bytes);
    if (!identify_write_all(stream, len_buf, len_bytes) ||
        !identify_write_all(stream, buf, written)) {
        libp2p_v2_logger_error("identify", "Failed to write Identify response\n");
        return 0;
    }

    return 1;
}

#define IDENTIFY_MAX_MESSAGE_SIZE (1024 * 1024)

int libp2p_identify_receive(struct Libp2pV2Stream* stream, struct Libp2pPeer* peer) {
    if (!stream || !peer) return 0;

    /* go-libp2p sends Identify as a length-delimited (msgio) protobuf. */
    size_t msg_len = 0;
    if (!identify_read_varint_length(stream, &msg_len) || msg_len == 0 ||
        msg_len > IDENTIFY_MAX_MESSAGE_SIZE) {
        libp2p_v2_logger_error("identify", "Invalid Identify message length %zu\n", msg_len);
        return 0;
    }

    unsigned char stack_buf[4096];
    unsigned char* buf = stack_buf;
    if (msg_len > sizeof(stack_buf)) {
        buf = (unsigned char*)malloc(msg_len);
        if (!buf) return 0;
    }

    int ok = identify_read_full(stream, buf, msg_len);
    if (!ok) {
        libp2p_v2_logger_error("identify", "Failed to read Identify message body\n");
        if (buf != stack_buf) free(buf);
        return 0;
    }

    IdentifyInfo* info = libp2p_identify_info_new();
    if (!info) {
        if (buf != stack_buf) free(buf);
        return 0;
    }

    size_t pos = 0;
    int success = 1;

    while (pos < msg_len) {
        int field_no = 0;
        enum WireType field_type = 0;
        size_t field_bytes = 0;

        if (!protobuf_decode_field_and_type(buf + pos, (int)(msg_len - pos), &field_no, &field_type, &field_bytes)) {
            success = 0;
            break;
        }
        pos += field_bytes;

        if (field_no >= 1 && field_no <= 6) {
            if (field_type != WIRETYPE_LENGTH_DELIMITED) {
                success = 0;
                break;
            }
            char* str_val = NULL;
            size_t str_len = 0;
            size_t consumed = 0;
            if (!protobuf_decode_length_delimited(buf + pos, msg_len - pos, &str_val, &str_len, &consumed)) {
                success = 0;
                break;
            }
            pos += consumed;

            switch (field_no) {
                case 1: /* publicKey */
                    free(info->public_key);
                    info->public_key = str_val;
                    info->public_key_len = str_len;
                    break;

                case 2: { /* listenAddrs (binary multiaddr bytes on the wire) */
                    char* ma_str = NULL;
                    if (str_len > 0 && str_len <= INT32_MAX &&
                        bytes_to_string(&ma_str, (const uint8_t*)str_val, (int)str_len) && ma_str != NULL && ma_str[0] == '/') {
                        /* c-multiaddr bytes_to_string appends a trailing '/' */
                        size_t ml = strlen(ma_str);
                        while (ml > 1 && ma_str[ml - 1] == '/')
                            ma_str[--ml] = '\0';
                        if (!add_string_to_array(&info->listen_addrs, &info->listen_addrs_count, ma_str)) {
                            free(ma_str);
                            free(str_val);
                            success = 0;
                        } else {
                            free(str_val);
                        }
                    } else {
                        free(ma_str);
                        /* lenient fallback for peers sending ASCII strings */
                        if (!add_string_to_array(&info->listen_addrs, &info->listen_addrs_count, str_val)) {
                            free(str_val);
                            success = 0;
                        }
                    }
                    break;
                }

                case 3: /* protocols */
                    if (!add_string_to_array(&info->protocols, &info->protocols_count, str_val)) {
                        free(str_val);
                        success = 0;
                    }
                    break;

                case 4: /* observedAddr */
                    free(info->observed_addr);
                    info->observed_addr = str_val;
                    info->observed_addr_len = str_len;
                    break;

                case 5: /* protocolVersion */
                    free(info->protocol_version);
                    info->protocol_version = str_val;
                    break;

                case 6: /* agentVersion */
                    free(info->agent_version);
                    info->agent_version = str_val;
                    break;
            }
            if (!success) break;
            continue;
        }

        /* Skip unknown fields by wire type (varint, bytes, 64-bit, 32-bit). */
        if (field_type == WIRETYPE_VARINT) {
            unsigned long long dummy = 0;
            if (!protobuf_decode_varint(buf + pos, msg_len - pos, &dummy, &field_bytes)) {
                success = 0;
                break;
            }
        } else if (field_type == WIRETYPE_LENGTH_DELIMITED) {
            size_t skip_len = 0;
            char* skip = NULL;
            if (!protobuf_decode_length_delimited(buf + pos, msg_len - pos, &skip, &skip_len, &field_bytes)) {
                success = 0;
                break;
            }
            free(skip);
        } else if (field_type == WIRETYPE_64BIT && msg_len - pos >= 8) {
            field_bytes = 8;
        } else if (field_type == WIRETYPE_32BIT && msg_len - pos >= 4) {
            field_bytes = 4;
        } else {
            success = 0;
            break;
        }
        pos += field_bytes;
    }

    if (success) {
        libp2p_v2_logger_info("identify", "Received identify from peer: agent=%s proto=%s\n",
                           info->agent_version ? info->agent_version : "?",
                           info->protocol_version ? info->protocol_version : "?");
        if (info->public_key != NULL && info->public_key_len > 0) {
            struct PublicKey* pubkey = NULL;
            if (libp2p_crypto_public_key_protobuf_decode((unsigned char*)info->public_key, info->public_key_len, &pubkey)) {
                char* peer_id = NULL;
                if (libp2p_crypto_public_key_to_peer_id(pubkey, &peer_id) && peer_id != NULL) {
                    free(peer->peer_id);
                    peer->peer_id = peer_id;
                }
                libp2p_crypto_public_key_free(pubkey);
            }
        }
        if (info->listen_addrs != NULL && info->listen_addrs_count > 0) {
            struct Libp2pLinkedList* tail = peer->addr_head;
            while (tail != NULL && tail->next != NULL)
                tail = tail->next;
            for (size_t i = 0; i < info->listen_addrs_count; i++) {
                struct MultiAddress* ma = libp2p_multiaddr_new_from_string(info->listen_addrs[i]);
                if (ma == NULL)
                    continue;
                struct Libp2pLinkedList* node = (struct Libp2pLinkedList*)calloc(1, sizeof(struct Libp2pLinkedList));
                if (node == NULL) {
                    libp2p_multiaddr_free(ma);
                    continue;
                }
                node->item = ma;
                if (tail == NULL)
                    peer->addr_head = node;
                else
                    tail->next = node;
                tail = node;
            }
        }
    }

    if (buf != stack_buf) free(buf);
    libp2p_identify_info_free(info);
    return success;
}
