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

/* NIP-11-style HTTP metadata hook: invoked on the service thread when a
 * plain HTTP request (no WebSocket upgrade) arrives whose Accept header
 * contains "application/nostr+json". cb fills buf (cap bytes) with the
 * response body and returns the body length, or <= 0 to decline (the
 * request then falls through to lws' default empty reply). */
typedef int (*libp2p_ws_http_info_cb)(char* buf, int cap, void* ctx);
void libp2p_net_ws_listener_set_http_info_cb(struct WsListener* listener, libp2p_ws_http_info_cb cb, void* ctx);

/* Browser landing-page hook: same shape as the info hook, invoked when a
 * plain HTTP request's Accept header contains "text/html" (checked BEFORE
 * the NIP-11 probe — browsers list html first, NIP-11 probes never carry
 * it). The listener serves the body with Content-Type: text/html. When no
 * page hook is registered, browser requests get the same empty 404 as any
 * other non-probe plain HTTP request. */
typedef int (*libp2p_ws_http_page_cb)(char* buf, int cap, void* ctx);
void libp2p_net_ws_listener_set_http_page_cb(struct WsListener* listener, libp2p_ws_http_page_cb cb, void* ctx);

#endif /* LIBP2P_NET_WS_H */
