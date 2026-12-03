#ifndef LIBP2P_NET_WS_H
#define LIBP2P_NET_WS_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "libp2p/net/tcp.h"

struct Libp2pV2Stream* libp2p_net_ws_dial(const char* ip_address, uint16_t port);

/* Extended dial: accepts dns4 hostnames (lws resolves them) and TLS (wss,
 * SNI from the host). use_tls=0 is plain ws. */
struct Libp2pV2Stream* libp2p_net_ws_dial_ex(const char* host, uint16_t port, int use_tls);
/* switch a dialed stream to TEXT frames (default binary; nostr needs text) */
void libp2p_net_ws_stream_set_text(struct Libp2pV2Stream* stream, int text_mode);
/* same for an accepted (listener-side) stream */
void libp2p_net_ws_listener_stream_set_text(struct Libp2pV2Stream* stream, int text_mode);

/* WebSocket listener: one lws context + service thread; accept() blocks and
 * returns a Libp2pV2Stream per inbound connection (same shape as an accepted
 * TCP fd, for the daemon's inbound pipeline). */
struct WsListener;
struct WsListener* libp2p_net_ws_listener_new(const char* ip_address, uint16_t port);
struct Libp2pV2Stream* libp2p_net_ws_listener_accept(struct WsListener* listener);
void libp2p_net_ws_listener_free(struct WsListener* listener);

#endif /* LIBP2P_NET_WS_H */
