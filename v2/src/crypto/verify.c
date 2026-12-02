#include <stdint.h>
#include <stddef.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/obj_mac.h>

#include "libp2p/crypto/verify.h"

int libp2p_crypto_verify_ed25519(const uint8_t *pubkey, size_t pubkey_len,
                                 const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len) {
    if (!pubkey || !msg || !sig) return 0;
    if (pubkey_len != 32) return 0;

    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pubkey, pubkey_len);
    if (!pkey) return 0;

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        EVP_PKEY_free(pkey);
        return 0;
    }

    int status = 0;
    if (EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1) {
        if (EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1) {
            status = 1;
        }
    }

    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return status;
}

/* ECDSA over an arbitrary curve (libp2p key types secp256k1 and ecdsa/P-256):
 * the signature is ASN.1 DER over SHA-256(message); the public key is the
 * SEC octet form (33-byte compressed or 65-byte uncompressed point). */
static int verify_ecdsa_curve(int curve_nid,
                              const uint8_t *pubkey, size_t pubkey_len,
                              const uint8_t *msg, size_t msg_len,
                              const uint8_t *sig, size_t sig_len) {
    if (!pubkey || !msg || !sig) return 0;

    int status = 0;
    EC_GROUP *group = EC_GROUP_new_by_curve_name(curve_nid);
    EC_POINT *point = NULL;
    EC_KEY *ec = NULL;
    EVP_PKEY *pkey = NULL;
    EVP_MD_CTX *ctx = NULL;
    if (group == NULL)
        goto out;
    point = EC_POINT_new(group);
    if (point == NULL ||
        EC_POINT_oct2point(group, point, pubkey, pubkey_len, NULL) != 1)
        goto out;
    ec = EC_KEY_new();
    if (ec == NULL ||
        EC_KEY_set_group(ec, group) != 1 ||
        EC_KEY_set_public_key(ec, point) != 1)
        goto out;
    pkey = EVP_PKEY_new();
    if (pkey == NULL || EVP_PKEY_set1_EC_KEY(pkey, ec) != 1)
        goto out;
    ctx = EVP_MD_CTX_new();
    if (ctx == NULL)
        goto out;
    if (EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, pkey) == 1 &&
        EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len) == 1)
        status = 1;
out:
    if (ctx) EVP_MD_CTX_free(ctx);
    if (pkey) EVP_PKEY_free(pkey);
    if (ec) EC_KEY_free(ec);
    if (point) EC_POINT_free(point);
    if (group) EC_GROUP_free(group);
    return status;
}

int libp2p_crypto_verify_secp256k1(const uint8_t *pubkey, size_t pubkey_len,
                                   const uint8_t *msg, size_t msg_len,
                                   const uint8_t *sig, size_t sig_len) {
    return verify_ecdsa_curve(NID_secp256k1, pubkey, pubkey_len, msg, msg_len, sig, sig_len);
}

int libp2p_crypto_verify_ecdsa_p256(const uint8_t *pubkey, size_t pubkey_len,
                                    const uint8_t *msg, size_t msg_len,
                                    const uint8_t *sig, size_t sig_len) {
    return verify_ecdsa_curve(NID_X9_62_prime256v1, pubkey, pubkey_len, msg, msg_len, sig, sig_len);
}
