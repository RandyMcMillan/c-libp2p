/* v2 noise + yamux server-push test: full secure-channel composition of
 * test_yamux_v2_server_push.  socketpair -> Noise XX both directions ->
 * yamux server session pushes a stream and writes HELLO/WORLD; the yamux
 * client accepts and must receive both messages intact.
 *
 * Runs BOTH key flavors: RSA (legacy repos) and ed25519 (the init default
 * since v0.3.5 — the flavor rust-libp2p can actually decode; see the
 * identity_key.h box comment). Same body, keygen differs.
 */

#ifndef TEST_YAMUX_V2_PUSH_NOISE_H
#define TEST_YAMUX_V2_PUSH_NOISE_H

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "libp2p/crypto/rsa.h"
#include "libp2p/crypto/identity_key.h"
#include "../v2/include/libp2p/conn/yamux.h"
#include "../v2/include/libp2p/conn/noise.h"
#include "../v2/include/libp2p/net/tcp.h"

struct push_noise_server_args {
    struct Libp2pV2Stream *raw;
    struct Libp2pIdentityKey *key;
    int result;
};

static void *test_push_noise_server_thread(void *arg)
{
    struct push_noise_server_args *a = (struct push_noise_server_args *)arg;
    noise_identity_callbacks_t cbs;
    libp2p_noise_identity_callbacks_init(&cbs);
    struct Libp2pV2Stream *secure = libp2p_noise_handshake_responder_raw(a->raw, a->key, NULL, &cbs);
    if (secure == NULL) {
        a->result = -1;
        return NULL;
    }
    struct YamuxSession *session = libp2p_yamux_session_new(secure, 1);
    if (session == NULL) {
        a->result = -2;
        secure->close(secure);
        return NULL;
    }
    struct Libp2pV2Stream *stream = libp2p_yamux_stream_open(session);
    if (stream == NULL) {
        a->result = -3;
        libp2p_yamux_session_free(session);
        return NULL;
    }
    if (stream->write(stream, (const unsigned char *)"HELLO", 5) != 5) {
        a->result = -4;
        stream->close(stream);
        libp2p_yamux_session_free(session);
        return NULL;
    }
    if (stream->write(stream, (const unsigned char *)"WORLD", 5) != 5) {
        a->result = -5;
        stream->close(stream);
        libp2p_yamux_session_free(session);
        return NULL;
    }
    stream->close(stream);
    /* give the peer a moment to read before tearing the session down */
    sleep(1);
    libp2p_yamux_session_free(session);
    a->result = 1;
    return NULL;
}

static int push_noise_run(int key_type)
{
    struct Libp2pIdentityKey *server_key = (struct Libp2pIdentityKey *)malloc(sizeof(struct Libp2pIdentityKey));
    struct Libp2pIdentityKey *client_key = (struct Libp2pIdentityKey *)malloc(sizeof(struct Libp2pIdentityKey));
    if (server_key == NULL || client_key == NULL)
        return 0;
    memset(server_key, 0, sizeof(*server_key));
    memset(client_key, 0, sizeof(*client_key));

    int keys_ok;
    if (key_type == KEYTYPE_ED25519) {
        server_key->key_type = KEYTYPE_ED25519;
        client_key->key_type = KEYTYPE_ED25519;
        keys_ok = libp2p_crypto_ed25519_keypair(server_key->ed25519.seed, server_key->ed25519.pub) &&
                  libp2p_crypto_ed25519_keypair(client_key->ed25519.seed, client_key->ed25519.pub);
    } else {
        keys_ok = libp2p_crypto_rsa_generate_keypair(&server_key->rsa, 2048) &&
                  libp2p_crypto_rsa_generate_keypair(&client_key->rsa, 2048);
    }
    if (!keys_ok) {
        free(server_key);
        free(client_key);
        return 0;
    }

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        free(server_key);
        free(client_key);
        return 0;
    }

    struct push_noise_server_args args;
    args.raw = libp2p_net_tcp_wrap_fd(sv[0]);
    args.key = server_key;
    args.result = 0;
    if (args.raw == NULL) {
        free(server_key);
        free(client_key);
        return 0;
    }

    pthread_t tid;
    if (pthread_create(&tid, NULL, test_push_noise_server_thread, &args) != 0) {
        free(server_key);
        free(client_key);
        return 0;
    }

    struct Libp2pV2Stream *client_raw = libp2p_net_tcp_wrap_fd(sv[1]);
    if (client_raw == NULL) {
        free(server_key);
        free(client_key);
        return 0;
    }
    noise_identity_callbacks_t cbs;
    libp2p_noise_identity_callbacks_init(&cbs);
    struct Libp2pV2Stream *client_secure = libp2p_noise_handshake_raw(client_raw, client_key, NULL, &cbs);
    if (client_secure == NULL) {
        free(server_key);
        free(client_key);
        return 0;
    }
    struct YamuxSession *client = libp2p_yamux_session_new(client_secure, 0);
    if (client == NULL) {
        free(server_key);
        free(client_key);
        return 0;
    }

    struct Libp2pV2Stream *inbound = libp2p_yamux_stream_accept(client);
    if (inbound == NULL) {
        free(server_key);
        free(client_key);
        return 0;
    }

    char buf[16];
    ssize_t n1 = inbound->read(inbound, (unsigned char *)buf, 5);
    ssize_t n2 = inbound->read(inbound, (unsigned char *)buf + 5, 5);
    inbound->close(inbound);

    pthread_join(tid, NULL);

    if (key_type == KEYTYPE_ED25519) {
        /* ed25519 box holds no heap internals */
    } else {
        libp2p_crypto_rsa_rsa_private_key_free(&server_key->rsa);
        libp2p_crypto_rsa_rsa_private_key_free(&client_key->rsa);
    }
    free(server_key);
    free(client_key);

    return args.result == 1 &&
           n1 == 5 && n2 == 5 &&
           memcmp(buf, "HELLOWORLD", 10) == 0;
}

int test_yamux_v2_server_push_noise(void)
{
    return push_noise_run(KEYTYPE_RSA);
}

int test_yamux_v2_server_push_noise_ed25519(void)
{
    return push_noise_run(KEYTYPE_ED25519);
}

#endif /* TEST_YAMUX_V2_PUSH_NOISE_H */
