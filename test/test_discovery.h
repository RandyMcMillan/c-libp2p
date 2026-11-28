#pragma once

#include <stdlib.h>
#include <string.h>

#include "libp2p/discovery/discovery.h"
#include "libp2p/autonat/autonat.h"
#include "libp2p/net/mdns.h"

int test_discovery_new_free(void) {
	struct Libp2pDiscovery* discovery = libp2p_discovery_new();
	if (discovery == NULL) {
		return 0;
	}
	libp2p_discovery_free(discovery);
	return 1;
}

int test_discovery_private_address_classification(void) {
	if (!libp2p_discovery_is_private_address("/ip4/10.1.2.3/tcp/4001")) {
		return 0;
	}
	if (!libp2p_discovery_is_private_address("/ip4/192.168.1.2/tcp/4001")) {
		return 0;
	}
	if (libp2p_discovery_is_private_address("/ip4/8.8.8.8/tcp/4001")) {
		return 0;
	}
	return 1;
}

int test_discovery_hole_punch_hint(void) {
	struct Libp2pDiscovery* discovery = libp2p_discovery_new();
	if (discovery == NULL) {
		return 0;
	}
	libp2p_discovery_config_t config = {
		.mdns_enabled = 1,
		.mdns_interval = 1,
		.relay_enabled = 1,
		.relay_hop = 1,
		.autonat_enabled = 1,
		.hole_punch_enabled = 1
	};
	libp2p_discovery_configure(discovery, &config);
	libp2p_discovery_add_relay_hint(discovery, "/ip4/127.0.0.1/tcp/4001/p2p/QmRelay");
	libp2p_discovery_record_observed_address(discovery, "/ip4/10.0.0.5/tcp/4001");
	if (!libp2p_discovery_should_hole_punch(discovery, "/ip4/10.0.0.5/tcp/4001")) {
		libp2p_discovery_free(discovery);
		return 0;
	}
	libp2p_discovery_free(discovery);
	return 1;
}

static void test_mdns_peer_found_cb(const char *peer_id, const char *multiaddr, void *user_data) {
	(void)peer_id;
	(void)multiaddr;
	int *called = (int*)user_data;
	if (called != NULL) {
		*called = 1;
	}
}

int test_mdns_service_new(void) {
	int called = 0;
	mdns_service_t *service = mdns_service_new("QmTestPeer", "/ip4/127.0.0.1/tcp/4001", test_mdns_peer_found_cb, &called);
	if (service == NULL) {
		return 0;
	}
	mdns_service_free(service);
	return 1;
}

int test_autonat_encode_dial_response(void) {
	uint8_t buffer[16];
	size_t encoded_len = autonat_encode_dial_response(AUTONAT_STATUS_OK, NULL, NULL, 0,
							   buffer, sizeof(buffer));
	if (encoded_len != 6) {
		return 0;
	}
	/* Message{type:DIAL_RESPONSE(1), dialResponse:{status:OK(0)}} */
	uint8_t expected[] = { 0x08, 0x01, 0x1A, 0x02, 0x08, 0x00 };
	if (memcmp(buffer, expected, sizeof(expected)) != 0)
		return 0;

	/* Roundtrip: DIAL with peer id + two addrs, then decode. */
	autonat_peer_info_t peer;
	memset(&peer, 0, sizeof(peer));
	const char *pid = "QmRelayPeerID0000000000000000000000000000";
	memcpy(peer.id, pid, strlen(pid));
	peer.id_len = strlen(pid);
	const char *a1 = "/ip4/203.0.113.7/tcp/4001";
	const char *a2 = "/ip4/203.0.113.7/udp/4001/quic-v1";
	memcpy(peer.addrs[0], a1, strlen(a1)); peer.addr_lens[0] = strlen(a1);
	memcpy(peer.addrs[1], a2, strlen(a2)); peer.addr_lens[1] = strlen(a2);
	peer.addr_count = 2;

	uint8_t dial_buf[512];
	size_t dial_len = autonat_encode_dial(&peer, dial_buf, sizeof(dial_buf));
	if (dial_len == 0)
		return 0;

	autonat_message_t msg;
	if (!autonat_decode_message(dial_buf, dial_len, &msg))
		return 0;
	if (!msg.has_type || msg.is_dial_response != 0)
		return 0;
	if (!msg.has_peer || msg.peer.id_len != peer.id_len ||
	    memcmp(msg.peer.id, peer.id, peer.id_len) != 0)
		return 0;
	if (msg.peer.addr_count != 2 ||
	    msg.peer.addr_lens[0] != strlen(a1) ||
	    memcmp(msg.peer.addrs[0], a1, strlen(a1)) != 0 ||
	    memcmp(msg.peer.addrs[1], a2, strlen(a2)) != 0)
		return 0;

	/* Response roundtrip with status text and addr. */
	uint8_t resp_buf[512];
	const char *dialed = "/ip4/203.0.113.7/tcp/4001";
	size_t resp_len = autonat_encode_dial_response(AUTONAT_STATUS_E_DIAL_ERROR,
						       "dial failed",
						       (const uint8_t *)dialed, strlen(dialed),
						       resp_buf, sizeof(resp_buf));
	if (resp_len == 0)
		return 0;
	autonat_message_t rmsg;
	if (!autonat_decode_message(resp_buf, resp_len, &rmsg))
		return 0;
	return rmsg.has_type && rmsg.is_dial_response == 1 &&
	       rmsg.has_status && rmsg.status == AUTONAT_STATUS_E_DIAL_ERROR &&
	       rmsg.has_status_text && strcmp(rmsg.status_text, "dial failed") == 0 &&
	       rmsg.has_addr && rmsg.addr_len == strlen(dialed) &&
	       memcmp(rmsg.addr, dialed, strlen(dialed)) == 0;
}
