/* v2 noise + yamux server-push test: full secure-channel composition of
 * test_yamux_v2_server_push.  socketpair -> Noise XX both directions ->
 * yamux server session pushes a stream and writes HELLO/WORLD; the yamux
 * client accepts and must receive both messages intact.
 */

#ifndef TEST_YAMUX_V2_PUSH_NOISE_H
#define TEST_YAMUX_V2_PUSH_NOISE_H

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "libp2p/crypto/rsa.h"
#include "../v2/include/libp2p/conn/yamux.h"
#include "../v2/include/libp2p/conn/noise.h"
#include "../v2/include/libp2p/net/tcp.h"

struct push_noise_server_args {
    struct Libp2pV2Stream *raw;
    struct RsaPrivateKey *key;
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

int test_yamux_v2_server_push_noise(void)
{
    struct RsaPrivateKey *server_key = (struct RsaPrivateKey *)malloc(sizeof(struct RsaPrivateKey));
    struct RsaPrivateKey *client_key = (struct RsaPrivateKey *)malloc(sizeof(struct RsaPrivateKey));
    if (server_key == NULL || client_key == NULL)
        return 0;
    if (!libp2p_crypto_rsa_generate_keypair(server_key, 2048) ||
        !libp2p_crypto_rsa_generate_keypair(client_key, 2048))
        return 0;

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return 0;

    struct push_noise_server_args args;
    args.raw = libp2p_net_tcp_wrap_fd(sv[0]);
    args.key = server_key;
    args.result = 0;
    if (args.raw == NULL)
        return 0;

    pthread_t tid;
    if (pthread_create(&tid, NULL, test_push_noise_server_thread, &args) != 0)
        return 0;

    struct Libp2pV2Stream *client_raw = libp2p_net_tcp_wrap_fd(sv[1]);
    if (client_raw == NULL)
        return 0;
    noise_identity_callbacks_t cbs;
    libp2p_noise_identity_callbacks_init(&cbs);
    struct Libp2pV2Stream *client_secure = libp2p_noise_handshake_raw(client_raw, client_key, NULL, &cbs);
    if (client_secure == NULL)
        return 0;
    struct YamuxSession *client = libp2p_yamux_session_new(client_secure, 0);
    if (client == NULL)
        return 0;

    struct Libp2pV2Stream *inbound = libp2p_yamux_stream_accept(client);
    if (inbound == NULL)
        return 0;

    char buf[16];
    ssize_t n1 = inbound->read(inbound, (unsigned char *)buf, 5);
    ssize_t n2 = inbound->read(inbound, (unsigned char *)buf + 5, 5);
    inbound->close(inbound);

    pthread_join(tid, NULL);

    libp2p_crypto_rsa_rsa_private_key_free(server_key);
    libp2p_crypto_rsa_rsa_private_key_free(client_key);

    return args.result == 1 &&
           n1 == 5 && n2 == 5 &&
           memcmp(buf, "HELLOWORLD", 10) == 0;
}

#endif /* TEST_YAMUX_V2_PUSH_NOISE_H */
