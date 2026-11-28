/* v2 yamux server-push test: a listener-side session opens a stream and
 * writes two small messages; the client accepts and must receive both.
 *
 * This is the minimal reproduction of the relay/identify-push path that
 * stalled end-to-end: server stream_open -> write -> write -> close,
 * client accept -> read -> read.
 */

#ifndef TEST_YAMUX_V2_PUSH_H
#define TEST_YAMUX_V2_PUSH_H

#include <pthread.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../v2/include/libp2p/conn/yamux.h"
#include "../v2/include/libp2p/net/tcp.h"

static int push_thread_result = 0;

static void* test_yamux_v2_push_thread(void *arg)
{
    struct YamuxSession *session = (struct YamuxSession *)arg;
    struct Libp2pV2Stream *stream = libp2p_yamux_stream_open(session);
    if (stream == NULL) {
        push_thread_result = -1;
        return NULL;
    }
    if (stream->write(stream, (const unsigned char *)"HELLO", 5) != 5) {
        push_thread_result = -2;
        stream->close(stream);
        return NULL;
    }
    if (stream->write(stream, (const unsigned char *)"WORLD", 5) != 5) {
        push_thread_result = -3;
        stream->close(stream);
        return NULL;
    }
    stream->close(stream);
    push_thread_result = 1;
    return NULL;
}

int test_yamux_v2_server_push(void)
{
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0)
        return 0;

    struct Libp2pV2Stream *server_side = libp2p_net_tcp_wrap_fd(sv[0]);
    struct Libp2pV2Stream *client_side = libp2p_net_tcp_wrap_fd(sv[1]);
    if (server_side == NULL || client_side == NULL)
        return 0;

    struct YamuxSession *server = libp2p_yamux_session_new(server_side, 1);
    struct YamuxSession *client = libp2p_yamux_session_new(client_side, 0);
    if (server == NULL || client == NULL)
        return 0;

    push_thread_result = 0;
    pthread_t tid;
    if (pthread_create(&tid, NULL, test_yamux_v2_push_thread, server) != 0)
        return 0;

    struct Libp2pV2Stream *inbound = libp2p_yamux_stream_accept(client);
    if (inbound == NULL)
        return 0;

    char buf[16];
    ssize_t n1 = inbound->read(inbound, (unsigned char *)buf, 5);
    ssize_t n2 = inbound->read(inbound, (unsigned char *)buf + 5, 5);
    inbound->close(inbound);

    pthread_join(tid, NULL);

    libp2p_yamux_session_free(client);
    libp2p_yamux_session_free(server);

    return push_thread_result == 1 &&
           n1 == 5 && n2 == 5 &&
           memcmp(buf, "HELLOWORLD", 10) == 0;
}

#endif /* TEST_YAMUX_V2_PUSH_H */
