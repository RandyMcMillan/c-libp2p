#ifndef LIBP2P_IDENTIFY_V2_IPFS_H
#define LIBP2P_IDENTIFY_V2_IPFS_H

#include <stddef.h>

struct Libp2pV2Stream;

/**
 * Send an Identify response over a v2 stream using raw identity data.
 * This helper avoids header collisions between v1 and v2 Peerstore structs.
 *
 * @param stream            The Yamux sub-stream to send on.
 * @param peer_id           Local peer ID string (may be NULL).
 * @param public_key_der    Raw RSA public key DER bytes (may be NULL).
 * @param public_key_len    Length of public_key_der.
 * @param listen_addrs      Array of listen multiaddr strings (may be NULL).
 * @param listen_addrs_count Number of entries in listen_addrs.
 * @return 1 on success, 0 on failure.
 */
typedef int (*libp2p_identify_record_sign_fn)(void* ctx, const unsigned char* data, size_t len,
                                              unsigned char** sig, size_t* sig_len);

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
                                        void* record_sign_ctx);

/* Typed variant: key_type is KEYTYPE_RSA (DER bytes) or KEYTYPE_ED25519
 * (raw 32-byte public key). rust-libp2p requires Identify.public_key to
 * match the Noise-authenticated PeerId. */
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
                                           void* record_sign_ctx);

#endif
