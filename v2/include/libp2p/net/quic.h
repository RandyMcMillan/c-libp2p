#ifndef LIBP2P_NET_QUIC_H
#define LIBP2P_NET_QUIC_H

#include <stdint.h>
#include "libp2p/conn/noise.h"
#include "libp2p/net/tcp.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Dial a remote peer over QUIC (RFC 9000) using the libp2p TLS 1.3
 * handshake and ALPN "libp2p".
 *
 * @param ip_address        Remote IP address (IPv4 or IPv6).
 * @param port              Remote UDP port.
 * @param private_key       Node identity private key (e.g. struct RsaPrivateKey*).
 * @param expected_peer_id  Expected libp2p peer ID, or NULL to accept any.
 * @param callbacks         Identity callbacks used to sign/verify the TLS
 *                          extension and derive peer IDs.
 * @return A Libp2pV2Stream for the first QUIC stream, or NULL on error.
 */
struct Libp2pV2Stream* libp2p_net_quic_dial(const char *ip_address, uint16_t port,
                                            void *private_key,
                                            const char *expected_peer_id,
                                            const noise_identity_callbacks_t *callbacks);

/**
 * Accept the next remotely-opened QUIC stream on the same connection as the
 * given outbound stream.  This blocks until a stream arrives or the timeout
 * expires.
 */
struct Libp2pV2Stream* libp2p_net_quic_accept_stream(struct Libp2pV2Stream *outbound_stream);

/**
 * Open an additional locally-initiated stream on the connection of an
 * existing dial stream.  The returned stream does NOT own the dial context:
 * the original dial stream keeps ownership, so keep it alive until the
 * connection is no longer needed (its close tears down connection + engine).
 */
struct Libp2pV2Stream* libp2p_net_quic_dial_open_stream(struct Libp2pV2Stream *existing_stream);

/**
 * Opaque QUIC server listener.  Created by libp2p_net_quic_listener_new()
 * and destroyed by libp2p_net_quic_listener_free().
 */
struct Libp2pQuicListener;

/**
 * Create a QUIC listener on the given IP address and UDP port.
 *
 * @param ip_address  Local IP address (IPv4 or IPv6).
 * @param port        Local UDP port.
 * @param private_key Node identity private key.
 * @param callbacks   Identity callbacks for signing/verifying the TLS
 *                    extension and deriving peer IDs.
 * @return A listener handle, or NULL on error.
 */
struct Libp2pQuicListener* libp2p_net_quic_listener_new(const char *ip_address, uint16_t port,
                                                        void *private_key,
                                                        const noise_identity_callbacks_t *callbacks);

/**
 * Accept the next inbound QUIC stream from a remote peer.  This blocks until
 * a stream is available or the internal timeout expires.
 *
 * @return A Libp2pV2Stream for the accepted stream, or NULL on timeout/error.
 */
struct Libp2pV2Stream* libp2p_net_quic_listener_accept(struct Libp2pQuicListener *listener);

/**
 * Return the local UDP port bound by the listener (useful with port 0).
 */
uint16_t libp2p_net_quic_listener_port(const struct Libp2pQuicListener *listener);

/**
 * Signal a QUIC listener to stop accepting and wake blocked accept/read
 * loops. Idempotent and safe to call from another thread. The listener is
 * not freed until libp2p_net_quic_listener_free(); accepted streams hold a
 * reference and become inert once the engine is torn down.
 */
void libp2p_net_quic_listener_stop(struct Libp2pQuicListener *listener);

/**
 * Return non-zero once libp2p_net_quic_listener_stop() has been called.
 */
int libp2p_net_quic_listener_is_shutting_down(const struct Libp2pQuicListener *listener);

/**
 * Stop the listener, tear down its lsquic engine, and release the owner's
 * reference. Safe even while accepted streams are still open on other
 * threads (their read/write/close calls fail cleanly and free on close).
 */
void libp2p_net_quic_listener_free(struct Libp2pQuicListener *listener);

/**
 * Open a new outbound stream on the same QUIC connection as an accepted
 * inbound stream.  Blocks until the stream is ready or the timeout expires.
 *
 * @param accepted_stream A stream previously returned by
 *                        libp2p_net_quic_listener_accept().
 * @return A new outbound Libp2pV2Stream, or NULL on error/timeout.
 */
struct Libp2pV2Stream* libp2p_net_quic_conn_open_stream(struct Libp2pV2Stream *accepted_stream);

/**
 * Associate a peer ID with the QUIC connection backing a listener-accepted
 * stream (e.g. learned from the peer's Identify response).  Call before
 * dispatching protocol streams so handlers can attribute traffic.
 */
void libp2p_net_quic_conn_set_peer_id(struct Libp2pV2Stream *stream, const char *peer_id);

/**
 * Return the peer ID previously set with libp2p_net_quic_conn_set_peer_id()
 * for the connection backing this stream, or NULL if unknown.  The pointer
 * is owned by the connection and must not be freed by the caller.
 */
const char* libp2p_net_quic_conn_peer_id(struct Libp2pV2Stream *stream);

/**
 * Format the remote address of the connection backing this stream as a
 * multiaddr ("/ip4/<ip>/udp/<port>/quic-v1" or the ip6 form).  Returns the
 * written length (excluding NUL) or -1 on error/overflow.  Call before
 * closing the stream.
 */
int libp2p_net_quic_conn_remote_multiaddr(struct Libp2pV2Stream *stream,
                                          char *buf, size_t buflen);

#ifdef __cplusplus
}
#endif

#endif /* LIBP2P_NET_QUIC_H */
