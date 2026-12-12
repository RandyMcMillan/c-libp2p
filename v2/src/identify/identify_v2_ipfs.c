#include <stdlib.h>
#include <string.h>

#include "libp2p/identify/identify_v2.h"
#include "libp2p/identify/identify_v2_ipfs.h"
#include "libp2p/peer/peerstore.h"
#include "libp2p/crypto/key.h"

int libp2p_identify_send_response_ipfs_ex(struct Libp2pV2Stream* stream,
                                           const char* peer_id,
                                           int key_type,
                                           const unsigned char* public_key,
                                           size_t public_key_len,
                                           char** listen_addrs,
                                           size_t listen_addrs_count,
                                           const unsigned char* observed_addr,
                                           size_t observed_addr_len,
                                           const unsigned char* peer_id_bytes,
                                           size_t peer_id_bytes_len,
                                           libp2p_identify_record_sign_fn record_sign,
                                           void* record_sign_ctx) {
    if (!stream)
        return 0;

    struct Libp2pV2Peerstore* v2_ps = libp2p_v2_peerstore_new(peer_id);
    if (!v2_ps)
        return 0;

    /* Observed address (field 4): the binary multiaddr we see the peer at.
     * Lets a NAT'd peer learn its public address (and what DCUtR dials). */
    if (observed_addr && observed_addr_len > 0) {
        v2_ps->observed_addr = (char*)malloc(observed_addr_len);
        if (v2_ps->observed_addr) {
            memcpy(v2_ps->observed_addr, observed_addr, observed_addr_len);
            v2_ps->observed_addr_len = observed_addr_len;
        }
    }

    /* Public key (protobuf PublicKey: RSA DER or raw 32-byte Ed25519) */
    if (public_key && public_key_len > 0) {
        struct PublicKey pubkey;
        memset(&pubkey, 0, sizeof(pubkey));
        pubkey.type = key_type;
        pubkey.data = (unsigned char*)public_key;
        pubkey.data_size = public_key_len;

        size_t pb_len = libp2p_crypto_public_key_protobuf_encode_size(&pubkey);
        v2_ps->public_key = (unsigned char*)malloc(pb_len);
        if (v2_ps->public_key) {
            size_t written = 0;
            if (libp2p_crypto_public_key_protobuf_encode(&pubkey, v2_ps->public_key, pb_len, &written)) {
                v2_ps->public_key_len = written;
            } else {
                free(v2_ps->public_key);
                v2_ps->public_key = NULL;
            }
        }
    }

    /* Signed peer record material (#32) */
    if (peer_id_bytes && peer_id_bytes_len > 0) {
        v2_ps->local_peer_id_bytes = (unsigned char*)malloc(peer_id_bytes_len);
        if (v2_ps->local_peer_id_bytes) {
            memcpy(v2_ps->local_peer_id_bytes, peer_id_bytes, peer_id_bytes_len);
            v2_ps->local_peer_id_bytes_len = peer_id_bytes_len;
        }
    }
    v2_ps->record_sign = record_sign;
    v2_ps->record_sign_ctx = record_sign_ctx;

    /* Listen addresses */
    if (listen_addrs && listen_addrs_count > 0) {
        v2_ps->listen_addrs = (char**)calloc(listen_addrs_count, sizeof(char*));
        v2_ps->listen_addrs_count = 0;
        for (size_t i = 0; i < listen_addrs_count; i++) {
            if (listen_addrs[i]) {
                v2_ps->listen_addrs[v2_ps->listen_addrs_count++] = strdup(listen_addrs[i]);
            }
        }
    }

    /* Application protocols we serve inbound (announced via Identify).
     * Relay hop/stop and AutoNAT are listed so peers discover the services
     * (kubo's AutoNAT client only probes servers advertised here, and its
     * relay client learns hop support the same way). meshsub MUST be listed:
     * go-pubsub only registers a peer for pubsub when identify completes
     * with a pubsub protocol in the list (peer_notify.go), so without it
     * kubo never meshes with us and pubsub delivery silently never happens. */
    static const char* served_protocols[] = {
        "/ipfs/id/1.0.0",
        "/ipfs/id/push/1.0.0",
        "/ipfs/ping/1.0.0",
        "/ipfs/kad/1.0.0",
        "/ipfs/lan/kad/1.0.0",
        "/ipfs/bitswap/1.2.0",
        "/ipfs/bitswap/1.1.0",
        "/ipfs/bitswap/1.0.0",
        "/meshsub/1.1.0",
        "/libp2p/circuit/relay/0.2.0/hop",
        "/libp2p/circuit/relay/0.2.0/stop",
        "/libp2p/autonat/1.0.0",
        "/libp2p/dcutr",
    };
    v2_ps->protocols_count = sizeof(served_protocols) / sizeof(served_protocols[0]);
    v2_ps->protocols = (char**)calloc(v2_ps->protocols_count, sizeof(char*));
    if (v2_ps->protocols) {
        for (size_t i = 0; i < v2_ps->protocols_count; i++)
            v2_ps->protocols[i] = strdup(served_protocols[i]);
    }

    int ret = libp2p_identify_send_response(stream, v2_ps);
    libp2p_v2_peerstore_free(v2_ps);
    return ret;
}

int libp2p_identify_send_response_ipfs(struct Libp2pV2Stream* stream,
                                        const char* peer_id,
                                        const unsigned char* public_key_der,
                                        size_t public_key_len,
                                        char** listen_addrs,
                                        size_t listen_addrs_count,
                                        const unsigned char* observed_addr,
                                        size_t observed_addr_len,
                                        const unsigned char* peer_id_bytes,
                                        size_t peer_id_bytes_len,
                                        libp2p_identify_record_sign_fn record_sign,
                                        void* record_sign_ctx) {
    return libp2p_identify_send_response_ipfs_ex(
        stream, peer_id, KEYTYPE_RSA, public_key_der, public_key_len,
        listen_addrs, listen_addrs_count, observed_addr, observed_addr_len,
        peer_id_bytes, peer_id_bytes_len, record_sign, record_sign_ctx);
}
