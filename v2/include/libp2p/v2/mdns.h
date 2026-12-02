/**
 * mDNS / DNS-SD local network discovery (libp2p `_ipfs-discovery._udp.local`).
 *
 * One thread per service: joins 224.0.0.251:5353, answers PTR questions for
 * the libp2p discovery service with PTR+SRV+TXT+A records (instance name =
 * base58 peer id), periodically multicasts its own PTR question, and parses
 * answers/additionals into {peer id, /ip4/.../tcp/.../p2p/...} callbacks.
 * Interoperates with kubo (go-libp2p zeroconf) and js-libp2p mdns.
 */
#ifndef LIBP2P_V2_MDNS_H
#define LIBP2P_V2_MDNS_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*libp2p_v2_mdns_peer_cb)(const char* peer_id,
                                       const char** addrs, size_t addr_count,
                                       void* user_data);

typedef struct libp2p_v2_mdns libp2p_v2_mdns_t;

/**
 * @param our_peer_id base58 peer id we announce (instance name)
 * @param tcp_port our swarm TCP port (SRV record)
 * @param cb invoked once per discovered peer per response (never for ourselves)
 * @param user_data passed through to cb
 */
libp2p_v2_mdns_t* libp2p_v2_mdns_new(const char* our_peer_id, uint16_t tcp_port,
                                     libp2p_v2_mdns_peer_cb cb, void* user_data);

/** Bind, join the multicast group, and spawn the service thread. 1 on success. */
int libp2p_v2_mdns_start(libp2p_v2_mdns_t* m);

/** Signal the thread and join it. Safe to call once. */
void libp2p_v2_mdns_stop(libp2p_v2_mdns_t* m);

void libp2p_v2_mdns_free(libp2p_v2_mdns_t* m);

#ifdef __cplusplus
}
#endif

#endif
