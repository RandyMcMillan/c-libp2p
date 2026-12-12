#pragma once

#include <stdlib.h>
#include <string.h>

#include "libp2p/net/connectionstream.h"
#include "libp2p/peer/peer.h"
#include "libp2p/peer/providerstore.h"
#include "libp2p/record/message.h"
#include "libp2p/record/record.h"
#include "libp2p/routing/dht_protocol.h"
#include "libp2p/utils/logger.h"
#include "libp2p/utils/vector.h"
#include "multiaddr/multiaddr.h"
#include "protobuf.h"

int test_protobuf_bounds_and_wire_types(void) {
	size_t bytes_read = 99;
	size_t out_len = 99;
	char* out = NULL;
	unsigned long long v = 0;
	int field_no = 0;
	enum WireType wt = 0;
	unsigned char buf[16];
	size_t written = 0;

	const unsigned char short_ld[] = { 0x7f };
	if (protobuf_decode_length_delimited(short_ld, sizeof(short_ld), &out, &out_len, &bytes_read) != 0)
		return 0;
	const unsigned char huge_ld[] = { 0xff, 0xff, 0xff, 0xff, 0x0f };
	if (protobuf_decode_length_delimited(huge_ld, sizeof(huge_ld), &out, &out_len, &bytes_read) != 0)
		return 0;
	const unsigned char trunc_len[] = { 0x80 };
	if (protobuf_decode_length_delimited(trunc_len, sizeof(trunc_len), &out, &out_len, &bytes_read) != 0)
		return 0;
	if (protobuf_decode_length_delimited(NULL, 0, &out, &out_len, &bytes_read) != 0)
		return 0;
	const unsigned char empty_ld[] = { 0x00 };
	if (!protobuf_decode_length_delimited(empty_ld, sizeof(empty_ld), &out, &out_len, &bytes_read))
		return 0;
	if (out == NULL || out_len != 0 || bytes_read != 1)
		return 0;
	free(out);
	out = NULL;

	const unsigned char trunc_varint[] = { 0x80 };
	if (protobuf_decode_varint(trunc_varint, sizeof(trunc_varint), &v, &bytes_read) != 0)
		return 0;
	const unsigned char zero_tag[] = { 0x00 };
	if (protobuf_decode_field_and_type(zero_tag, sizeof(zero_tag), &field_no, &wt, &bytes_read) != 0)
		return 0;
	const unsigned char group_tag[] = { 0x0b };
	if (protobuf_decode_field_and_type(group_tag, sizeof(group_tag), &field_no, &wt, &bytes_read) != 0)
		return 0;

	if (protobuf_encode_varint(1, WIRETYPE_VARINT, 300, buf, 2, &written) != 0)
		return 0;
	if (protobuf_encode_length_delimited(1, WIRETYPE_LENGTH_DELIMITED, "abcd", 4, buf, 5, &written) != 0)
		return 0;
	if (!protobuf_encode_length_delimited(1, WIRETYPE_LENGTH_DELIMITED, "abcd", 4, buf, 6, &written) || written != 6)
		return 0;
	return 1;
}

int test_kad_decode_unknown_fields_and_malformed(void) {
	struct Libp2pPeer* peer = NULL;
	struct KademliaMessage* msg = NULL;
	struct Libp2pRecord* rec = NULL;

	const unsigned char peer_unknown[] = { 0x78, 0x01, 0x0a, 0x03, 'a', 'b', 'c' };
	if (!libp2p_peer_protobuf_decode((unsigned char*)peer_unknown, sizeof(peer_unknown), &peer))
		return 0;
	if (peer->id == NULL || peer->id_size != 3 || memcmp(peer->id, "abc", 3) != 0)
		return 0;
	libp2p_peer_free(peer);
	peer = NULL;

	const unsigned char peer_trunc_ma[] = { 0x12, 0x05, 0x04, 0x7f };
	if (libp2p_peer_protobuf_decode((unsigned char*)peer_trunc_ma, sizeof(peer_trunc_ma), &peer) != 0)
		return 0;

	const unsigned char msg_bad_wire[] = { 0x0a, 0x01, 0x00 };
	if (libp2p_message_protobuf_decode((unsigned char*)msg_bad_wire, sizeof(msg_bad_wire), &msg) != 0)
		return 0;

	const unsigned char msg_dup_key[] = { 0x08, 0x02, 0x12, 0x01, 'a', 0x12, 0x01, 'b' };
	if (!libp2p_message_protobuf_decode((unsigned char*)msg_dup_key, sizeof(msg_dup_key), &msg))
		return 0;
	if (msg->key == NULL || msg->key_size != 1 || msg->key[0] != 'b')
		return 0;
	libp2p_message_free(msg);
	msg = NULL;

	const unsigned char msg_trunc_peer[] = { 0x08, 0x02, 0x4a, 0x05, 0x0a, 0x03, 'a' };
	if (libp2p_message_protobuf_decode((unsigned char*)msg_trunc_peer, sizeof(msg_trunc_peer), &msg) != 0)
		return 0;

	const unsigned char rec_bin_key[] = { 0x0a, 0x03, 'a', 0x00, 'b', 0x48, 0x01 };
	if (!libp2p_record_protobuf_decode(rec_bin_key, sizeof(rec_bin_key), &rec))
		return 0;
	if (rec->key == NULL || rec->key_size != 3 || memcmp(rec->key, "a\0b", 3) != 0 || rec->key[3] != 0)
		return 0;
	libp2p_record_free(rec);
	return 1;
}

static int kad_peer_id_roundtrip_one(const char* b58, size_t mh_len, const unsigned char* mh_prefix, size_t prefix_len) {
	struct Libp2pPeer* peer = libp2p_peer_new();
	peer->id = strdup(b58);
	peer->id_size = strlen(b58);
	unsigned char* wire = NULL;
	size_t wire_len = 0;
	int ok = libp2p_peer_protobuf_encode_with_alloc(peer, &wire, &wire_len);
	if (ok)
		ok = wire_len == 2 + mh_len + 2 && wire[0] == 0x0a && wire[1] == mh_len &&
		     memcmp(wire + 2, mh_prefix, prefix_len) == 0 &&
		     wire[2 + mh_len] == 0x18 && wire[3 + mh_len] == 0x00;
	free(wire);
	wire = NULL;
	if (ok)
		ok = libp2p_peer_protobuf_encode_with_alloc(peer, &wire, &wire_len);
	struct Libp2pPeer* decoded = NULL;
	if (ok)
		ok = libp2p_peer_protobuf_decode(wire, wire_len, &decoded);
	if (ok)
		ok = decoded->id != NULL && strcmp(decoded->id, b58) == 0;
	free(wire);
	libp2p_peer_free(peer);
	libp2p_peer_free(decoded);
	return ok;
}

int test_kad_peer_id_base58_wire_roundtrip(void) {
	/* Ed25519: identity multihash 0x00 0x24 wrapping pubkey protobuf 08 01 12 20 <32B> (38 bytes) */
	const unsigned char ed_prefix[] = { 0x00, 0x24, 0x08, 0x01, 0x12, 0x20 };
	/* RSA: sha2-256 multihash 0x12 0x20 <32-byte digest> (34 bytes) */
	const unsigned char rsa_prefix[] = { 0x12, 0x20 };
	if (!kad_peer_id_roundtrip_one("12D3KooWHnrGURZT9SEhH8jkkNsrpQpvrhZBqo22cAbrtebRhWeT",
	                               38, ed_prefix, sizeof(ed_prefix)))
		return 0;
	if (!kad_peer_id_roundtrip_one("QmW8CYQuoJhgfxTeNVFWktGFnTRzdUAimerSsHaE4rUXk8",
	                               34, rsa_prefix, sizeof(rsa_prefix)))
		return 0;
	return 1;
}

struct dht_test_wire {
	struct ConnectionContext cc;
	struct SessionContext sc;
	struct StreamMessage* inbound;
	struct StreamMessage* outbound;
};

static int dht_test_read(void* ctx, struct StreamMessage** out, int timeout_secs) {
	(void)timeout_secs;
	struct dht_test_wire* w = (struct dht_test_wire*)ctx;
	if (w->inbound == NULL)
		return 0;
	*out = libp2p_stream_message_copy(w->inbound);
	libp2p_stream_message_free(w->inbound);
	w->inbound = NULL;
	return *out != NULL;
}

static int dht_test_write(void* ctx, struct StreamMessage* msg) {
	struct dht_test_wire* w = (struct dht_test_wire*)ctx;
	libp2p_stream_message_free(w->outbound);
	w->outbound = libp2p_stream_message_copy(msg);
	return w->outbound != NULL;
}

static struct Stream* dht_test_stream(const char* remote_id, struct dht_test_wire* w) {
	memset(w, 0, sizeof(*w));
	w->sc.remote_peer_id = remote_id != NULL ? strdup(remote_id) : NULL;
	w->cc.session_context = &w->sc;
	struct Stream* s = libp2p_stream_new();
	if (s == NULL)
		return NULL;
	s->stream_context = &w->cc;
	s->read = dht_test_read;
	s->write = dht_test_write;
	return s;
}

static void dht_test_stream_free(struct Stream* s, struct dht_test_wire* w) {
	free(s);
	free(w->sc.remote_peer_id);
	libp2p_stream_message_free(w->inbound);
	libp2p_stream_message_free(w->outbound);
}

static int dht_test_feed(struct Stream* s, struct dht_test_wire* w, struct DhtContext* ctx,
                         struct KademliaMessage* m, struct KademliaMessage** reply) {
	libp2p_stream_message_free(w->outbound);
	w->outbound = NULL;
	unsigned char* wire = NULL;
	size_t wire_len = 0;
	if (!libp2p_message_protobuf_allocate_and_encode(m, &wire, &wire_len))
		return 0;
	w->inbound = libp2p_stream_message_new();
	if (w->inbound == NULL) {
		free(wire);
		return 0;
	}
	w->inbound->data = wire;
	w->inbound->data_size = wire_len;
	int ok = libp2p_routing_dht_handle_message(s, ctx);
	if (ok && w->outbound != NULL && reply != NULL)
		ok = libp2p_message_protobuf_decode(w->outbound->data, w->outbound->data_size, reply);
	return ok;
}

static int dht_test_add_one(struct Stream* s, struct dht_test_wire* w, struct DhtContext* ctx,
                            const char* claimed_id, const char* addr_str, const char* key,
                            struct KademliaMessage** reply) {
	struct KademliaMessage* m = libp2p_message_new();
	m->message_type = MESSAGE_TYPE_ADD_PROVIDER;
	m->key = strdup(key);
	m->key_size = strlen(key);
	m->provider_peer_head = libp2p_utils_linked_list_new();
	struct Libp2pPeer* p = libp2p_peer_new();
	p->id = strdup(claimed_id);
	p->id_size = strlen(claimed_id);
	if (addr_str != NULL) {
		p->addr_head = libp2p_utils_linked_list_new();
		p->addr_head->item = multiaddress_new_from_string(addr_str);
	}
	m->provider_peer_head->item = p;
	int ok = dht_test_feed(s, w, ctx, m, reply);
	libp2p_message_free(m);
	return ok;
}

int test_dht_add_provider_requires_authenticated_self(void) {
	const char* self_id = "12D3KooWHhvzawQ4ciAAHH4UBojBsm6KBfrSAgEz3hmYvEMF8Mea";
	const char* remote_id = "12D3KooWHnrGURZT9SEhH8jkkNsrpQpvrhZBqo22cAbrtebRhWeT";
	const char* other_id = "12D3KooWNu3bMsDbFoWTWboAfBTmT81ENz1NrB8b9CKyw1Xs2RVk";
	struct Libp2pPeer* local = libp2p_peer_new();
	local->id = strdup(self_id);
	local->id_size = strlen(self_id);
	struct Peerstore* ps = libp2p_peerstore_new(local);
	struct ProviderStore* prov = libp2p_providerstore_new(NULL, local);
	struct DhtContext ctx = { ps, prov, NULL, NULL };
	libp2p_logger_add_class("dht_protocol");

	struct dht_test_wire w;
	struct Stream* s = dht_test_stream(remote_id, &w);
	struct KademliaMessage* reply = NULL;
	int ok = 0;
	if (s == NULL)
		goto exit;

	struct KademliaMessage* empty = libp2p_message_new();
	empty->message_type = MESSAGE_TYPE_ADD_PROVIDER;
	empty->key = strdup("k0");
	empty->key_size = 2;
	if (dht_test_feed(s, &w, &ctx, empty, NULL) != 0) {
		libp2p_message_free(empty);
		goto exit;
	}
	libp2p_message_free(empty);

	if (dht_test_add_one(s, &w, &ctx, other_id, "/ip4/127.0.0.1/tcp/4001", "k1", NULL) != 0)
		goto exit;
	if (libp2p_providerstore_count(prov) != 0 || w.outbound != NULL)
		goto exit;

	char bad_suffix[256];
	snprintf(bad_suffix, sizeof(bad_suffix), "/ip4/127.0.0.1/tcp/4001/p2p/%s", other_id);
	if (dht_test_add_one(s, &w, &ctx, remote_id, bad_suffix, "k2", NULL) != 0)
		goto exit;
	if (libp2p_providerstore_count(prov) != 0 || w.outbound != NULL)
		goto exit;

	char good_suffix[256];
	snprintf(good_suffix, sizeof(good_suffix), "/ip4/127.0.0.1/tcp/4001/p2p/%s", remote_id);
	if (!dht_test_add_one(s, &w, &ctx, remote_id, good_suffix, "k3", &reply))
		goto exit;
	if (reply == NULL || reply->message_type != MESSAGE_TYPE_ADD_PROVIDER || libp2p_providerstore_count(prov) != 1)
		goto exit;
	libp2p_message_free(reply);
	reply = NULL;

	if (!dht_test_add_one(s, &w, &ctx, remote_id, NULL, "k4", &reply))
		goto exit;
	if (libp2p_providerstore_count(prov) != 2)
		goto exit;
	libp2p_message_free(reply);
	reply = NULL;

	free(w.sc.remote_peer_id);
	w.sc.remote_peer_id = NULL;
	if (dht_test_add_one(s, &w, &ctx, remote_id, NULL, "k5", NULL) != 0)
		goto exit;
	if (libp2p_providerstore_count(prov) != 2 || w.outbound != NULL)
		goto exit;

	ok = 1;
exit:
	libp2p_message_free(reply);
	dht_test_stream_free(s, &w);
	libp2p_providerstore_free(prov);
	libp2p_peerstore_free(ps);
	libp2p_peer_free(local);
	return ok;
}
