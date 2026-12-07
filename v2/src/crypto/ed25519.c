#include <stdint.h>
#include <stddef.h>

#include <openssl/evp.h>

#include "libp2p/crypto/identity_key.h"

/* Ed25519 keygen/sign over the EVP raw-key API — the same surface the v2
 * verify path already uses, so this compiles and links under both the
 * OpenSSL flavor and the merged-BoringSSL flavor. */

static int ed25519_ctx_from_seed(const uint8_t *seed32, EVP_PKEY **out) {
    if (!seed32 || !out)
        return 0;
    EVP_PKEY *pkey = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed32, 32);
    if (!pkey)
        return 0;
    *out = pkey;
    return 1;
}

int libp2p_crypto_ed25519_keypair(uint8_t *seed_out32, uint8_t *pub_out32) {
    if (!seed_out32 || !pub_out32)
        return 0;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    if (!ctx)
        return 0;
    EVP_PKEY *pkey = NULL;
    int ok = 0;
    if (EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_keygen(ctx, &pkey) == 1) {
        size_t n = 32;
        if (EVP_PKEY_get_raw_private_key(pkey, seed_out32, &n) == 1 && n == 32) {
            n = 32;
            if (EVP_PKEY_get_raw_public_key(pkey, pub_out32, &n) == 1 && n == 32)
                ok = 1;
        }
    }
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(ctx);
    return ok;
}

int libp2p_crypto_ed25519_pubkey_from_seed(const uint8_t *seed32, uint8_t *pub_out32) {
    if (!seed32 || !pub_out32)
        return 0;
    EVP_PKEY *pkey = NULL;
    if (!ed25519_ctx_from_seed(seed32, &pkey))
        return 0;
    size_t n = 32;
    int ok = (EVP_PKEY_get_raw_public_key(pkey, pub_out32, &n) == 1 && n == 32);
    EVP_PKEY_free(pkey);
    return ok;
}

int libp2p_crypto_sign_ed25519(const uint8_t *seed32, const uint8_t *msg, size_t msg_len,
                               uint8_t *sig_out64) {
    if (!seed32 || (!msg && msg_len > 0) || !sig_out64)
        return 0;
    EVP_PKEY *pkey = NULL;
    if (!ed25519_ctx_from_seed(seed32, &pkey))
        return 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return 0;
    }
    int ok = 0;
    size_t sig_len = 64;
    if (EVP_DigestSignInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
        EVP_DigestSign(ctx, sig_out64, &sig_len, msg, msg_len) == 1 && sig_len == 64)
        ok = 1;
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return ok;
}
