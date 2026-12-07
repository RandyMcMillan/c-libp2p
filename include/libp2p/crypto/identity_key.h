#ifndef LIBP2P_CRYPTO_IDENTITY_KEY_H
#define LIBP2P_CRYPTO_IDENTITY_KEY_H

#include <stdint.h>
#include <stddef.h>

#include "libp2p/crypto/rsa.h"

/* Ed25519 private key in the form kubo stores it: the 32-byte seed is the
 * stored key material; the public key is derived at load. */
struct Ed25519PrivateKey {
    uint8_t seed[32];
    uint8_t pub[32];
};

/* Type-tagged identity key — the object the noise/v2 identity callbacks
 * receive (as void*). key_type mirrors the KEYTYPE_* enum in key.h.
 *
 * Legacy RSA-only consumers (secio, v1 dialer, v1 routing) take
 * &box.rsa explicitly; v2/noise consumers take &box and dispatch on
 * key_type. An Ed25519 node has the rsa member zeroed. */
struct Libp2pIdentityKey {
    int key_type; /* KEYTYPE_RSA or KEYTYPE_ED25519 */
    struct RsaPrivateKey rsa;
    struct Ed25519PrivateKey ed25519;
};

/* Generate a fresh ed25519 keypair (EVP — works against OpenSSL 1.1.1+ and
 * the merged BoringSSL; the v2 layer already relies on that EVP surface
 * for verification). Fills seed (stored form) and pub. Returns 1/0. */
int libp2p_crypto_ed25519_keypair(uint8_t *seed_out32, uint8_t *pub_out32);

/* Derive the public key from a 32-byte seed (load path). Returns 1/0. */
int libp2p_crypto_ed25519_pubkey_from_seed(const uint8_t *seed32, uint8_t *pub_out32);

/* Pure ed25519 sign over msg (no prefix — the noise callback prepends the
 * domain separation; the nostr stack does its own hashing). sig_out is 64
 * bytes. Returns 1/0. */
int libp2p_crypto_sign_ed25519(const uint8_t *seed32, const uint8_t *msg, size_t msg_len,
                               uint8_t *sig_out64);

#endif /* LIBP2P_CRYPTO_IDENTITY_KEY_H */
