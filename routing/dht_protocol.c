#include <stdlib.h>
#include <string.h>

#include "libp2p/crypto/encoding/base58.h"
#include "libp2p/conn/dialer.h"
#include "libp2p/net/connectionstream.h"
#include "libp2p/net/stream.h"
#include "libp2p/os/utils.h"
#include "libp2p/routing/dht_protocol.h"
#include "libp2p/routing/dht_utils.h"
#include "libp2p/record/message.h"
#include "libp2p/utils/debug.h"
#include "libp2p/utils/linked_list.h"
#include "libp2p/utils/logger.h"
#include "libp2p/conn/session.h"


/***
 * This is where kademlia and dht talk to the outside world
 */

int libp2p_routing_dht_can_handle(const struct StreamMessage* msg) {
	if (msg == NULL || msg->data_size == 0 || msg->data == NULL)
		return 0;
	if (msg->data_size < 8)
		return 0;
	char* result = strnstr((char*)msg->data, "/ipfs/kad", msg->data_size);
	if (result != NULL && result == (char*)msg->data)
		return 1;
	/* Kubo auto/LAN mode registers only /ipfs/lan/kad/1.0.0. */
	if (msg->data_size == strlen("/ipfs/lan/kad/1.0.0\n") &&
	    memcmp(msg->data, "/ipfs/lan/kad/1.0.0\n", msg->data_size) == 0)
		return 1;
	return 0;
}

int libp2p_routing_dht_shutdown(void* context) {
	free(context);
	return 1;
}

int libp2p_routing_dht_handle_msg(const struct StreamMessage* msg, struct Stream* stream, void* protocol_context) {
	struct DhtContext* ctx = (struct DhtContext*)protocol_context;
	if (!libp2p_routing_dht_handshake(stream))
		return -1;
	return (libp2p_routing_dht_handle_message(stream, ctx) == 0) ? -1 : 1;
}

struct Libp2pProtocolHandler* libp2p_routing_dht_build_protocol_handler(struct Peerstore* peer_store, struct ProviderStore* provider_store,
		struct Datastore* datastore, struct Filestore* filestore) {
	struct Libp2pProtocolHandler* handler = (struct Libp2pProtocolHandler*) malloc(sizeof(struct Libp2pProtocolHandler));
	if (handler != NULL) {
		struct DhtContext* ctx = (struct DhtContext*) malloc(sizeof(struct DhtContext));
		ctx->peer_store = peer_store;
		ctx->provider_store = provider_store;
		ctx->datastore = datastore;
		ctx->filestore = filestore;
		handler->context = ctx;
		handler->CanHandle = libp2p_routing_dht_can_handle;
		handler->HandleMessage = libp2p_routing_dht_handle_msg;
		handler->Shutdown = libp2p_routing_dht_shutdown;
	}
	return handler;
}

/***
 * Helper method to protobuf a message
 * @param message the message
 * @param buffer where to put the results
 * @param buffer_size the size of the results
 * @returns true(1) on success, false(0) otherwise
 */
int libp2p_routing_dht_protobuf_message(struct KademliaMessage* message, unsigned char** buffer, size_t *buffer_size) {
	*buffer_size = libp2p_message_protobuf_encode_size(message);
	*buffer = malloc(*buffer_size);
	if (!libp2p_message_protobuf_encode(message, *buffer, *buffer_size, buffer_size)) {
		free(*buffer);
		*buffer_size = 0;
		return 0;
	}
	return 1;
}

/**
 * Add up to N closest peers from the peerstore to the message's closer_peer_head.
 * @param message the message to populate
 * @param peerstore the peerstore to search
 * @param target_key the key to measure distance from
 * @param target_key_size the size of the key
 * @param num_results max number of closer peers to add
 */
static void libp2p_routing_dht_add_closer_peers(struct KademliaMessage* message, struct Peerstore* peerstore,
		const unsigned char* target_key, size_t target_key_size, int num_results) {
	struct Libp2pPeer** closest = (struct Libp2pPeer**)calloc(num_results, sizeof(struct Libp2pPeer*));
	if (closest == NULL)
		return;
	int found = libp2p_routing_dht_find_closest_peers(peerstore, target_key, target_key_size, num_results, closest);
	for (int i = 0; i < found; i++) {
		struct Libp2pLinkedList* new_node = libp2p_utils_linked_list_new();
		if (new_node != NULL) {
			new_node->item = libp2p_peer_copy(closest[i]);
			if (message->closer_peer_head == NULL) {
				message->closer_peer_head = new_node;
			} else {
				struct Libp2pLinkedList* current = message->closer_peer_head;
				while (current->next != NULL)
					current = current->next;
				current->next = new_node;
			}
		}
	}
	free(closest);
}

/**
 * Take existing stream and upgrade to the Kademlia / DHT protocol/codec
 * (legacy raw protocol-line exchange on the session default stream; kept for
 * the v1 swarm path and tests. New code should use
 * libp2p_routing_dht_upgrade_stream_with_dialer.)
 * @param context the context
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_upgrade_stream(struct SessionContext* context) {
	int retVal = 0;
	char* protocol = "/ipfs/kad/1.0.0\n";
	struct StreamMessage outgoing;
	outgoing.data = (uint8_t*)protocol;
	outgoing.data_size = strlen(protocol);
	struct StreamMessage* results = NULL;
	if (!context->default_stream->write(context, &outgoing)) {
		libp2p_logger_error("dht_protocol", "Unable to write to stream during upgrade attempt.\n");
		goto exit;
	}
	if (!context->default_stream->read(context, &results, 5)) {
		libp2p_logger_error("dht_protocol", "Unable to read from stream during upgrade attempt.\n");
		goto exit;
	}
	if (results == NULL || results->data_size != strlen(protocol)) {
		libp2p_logger_error("dht_protocol", "Expected response size incorrect during upgrade attempt.\n");
		goto exit;
	}
	if (strncmp((char*)results->data, protocol, results->data_size) != 0) {
		libp2p_logger_error("dht_protocol", "Expected %s but received %s.\n", protocol, results);
		goto exit;
	}
	retVal = 1;
	exit:
	libp2p_stream_message_free(results);
	results = NULL;
	return retVal;
}

/**
 * Open a spec-framed /ipfs/kad/1.0.0 stream on the peer's yamux session:
 * multistream-select per new stream, msgio varint framing afterwards.
 * Idempotent per session context.
 */
int libp2p_routing_dht_upgrade_stream_with_dialer(const struct Dialer* dialer, struct Libp2pPeer* peer) {
	if (peer == NULL || peer->sessionContext == NULL) {
		libp2p_logger_error("dht_protocol", "upgrade_with_dialer: peer has no session context.\n");
		return 0;
	}
	if (peer->sessionContext->kad_stream != NULL)
		return 1;
	struct Stream* kad_stream = libp2p_conn_dialer_get_stream(dialer, peer, "/ipfs/kad/1.0.0\n");
	if (kad_stream == NULL) {
		libp2p_logger_error("dht_protocol", "upgrade_with_dialer: could not open kad stream.\n");
		return 0;
	}
	peer->sessionContext->kad_stream = kad_stream;
	libp2p_logger_debug("dht_protocol", "kad stream negotiated with %s\n",
	                    peer->id != NULL ? (char*)peer->id : "(unknown)");
	return 1;
}

/**
 * Handle a client requesting an upgrade to the DHT protocol
 * @param stream the stream to the remote
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_handshake(struct Stream* stream) {
	char* protocol = "/ipfs/kad/1.0.0\n";
	struct StreamMessage outgoing;
	outgoing.data = (uint8_t*) protocol;
	outgoing.data_size = strlen(protocol);
	return stream->write(stream->stream_context, &outgoing);
}

/**
 * A remote client has requested a ping
 * @param message the message
 * @param buffer where to put the results
 * @param buffer_size the length of the results
 * @returns true(1) on success, false(0) otherwise
 */
int libp2p_routing_dht_handle_ping(struct KademliaMessage* message, unsigned char** buffer, size_t *buffer_size) {
	// just turn message back into a protobuf and send it back...
	return libp2p_routing_dht_protobuf_message(message, buffer, buffer_size);
}

/**
 * See if we have information as to who can provide this item
 * @param stream the incoming stream
 * @param message the message from the caller, contains a key
 * @param protocol_context the context
 * @param results where to put the results
 * @param results_size the size of the results
 * @returns true(1) on success, false(0) otherwise
 */
int libp2p_routing_dht_handle_get_providers(struct Stream* stream, struct KademliaMessage* message, struct DhtContext* protocol_context,
		unsigned char** results, size_t* results_size) {

	// This shouldn't be needed, but just in case:
	message->provider_peer_head = NULL;
	message->closer_peer_head = NULL;

	// Can I provide it locally?
	struct DatastoreRecord* datastore_record = NULL;
	if (protocol_context->datastore != NULL && protocol_context->datastore->datastore_get != NULL &&
	    protocol_context->datastore->datastore_get((unsigned char*)message->key, message->key_size, &datastore_record, protocol_context->datastore)) {
		// we can provide this hash from our datastore
		libp2p_datastore_record_free(datastore_record);
		libp2p_logger_debug("dht_protocol", "I can provide myself as a provider for this key.\n");
		message->provider_peer_head = libp2p_utils_linked_list_new();
		message->provider_peer_head->item = libp2p_peer_copy(libp2p_peerstore_get_local_peer(protocol_context->peer_store));
	} else {
		/* Return all unexpired announced providers for the key (up to 20,
		 * randomly sampled like Kubo so load spreads across providers).
		 * ProviderStore locks internally: DHT stream threads add and query
		 * concurrently. */
		unsigned char** provider_ids = NULL;
		int* provider_id_sizes = NULL;
		int found = libp2p_providerstore_get_providers(protocol_context->provider_store,
		                                               (unsigned char*)message->key, message->key_size,
		                                               LIBP2P_PROVIDER_MAX_RETURNED,
		                                               &provider_ids, &provider_id_sizes);
		int matched = 0;
		for (int i = 0; i < found; i++) {
			struct Libp2pPeer* peer =
				libp2p_peerstore_get_peer(protocol_context->peer_store, provider_ids[i], provider_id_sizes[i]);
			if (peer != NULL) {
				struct Libp2pLinkedList* node = libp2p_utils_linked_list_new();
				if (node != NULL) {
					node->item = libp2p_peer_copy(peer);
					if (message->provider_peer_head == NULL) {
						message->provider_peer_head = node;
					} else {
						struct Libp2pLinkedList* tail = message->provider_peer_head;
						while (tail->next != NULL)
							tail = tail->next;
						tail->next = node;
					}
					matched++;
				}
			}
			free(provider_ids[i]);
		}
		free(provider_ids);
		free(provider_id_sizes);
		if (matched > 0) {
			libp2p_logger_debug("dht_protocol", "I can provide %d provider(s) for this key.\n", matched);
		} else {
			size_t b58_size = 100;
			uint8_t *b58key = (uint8_t *) malloc(b58_size);
			if (!libp2p_crypto_encoding_base58_encode((unsigned char*)message->key, message->key_size, (unsigned char**)&b58key, &b58_size)) {
				libp2p_logger_debug("dht_protocol", "I cannot provide a provider for this key.\n");
			} else {
				libp2p_logger_debug("dht_protocol", "I cannot provide a provider for the key %s.\n", b58key);
			}
			free(b58key);
		}
	}

	// Always return closer peers so the caller can continue its iterative lookup
	libp2p_routing_dht_add_closer_peers(message, protocol_context->peer_store, (unsigned char*)message->key, message->key_size, 3);

	// protobuf it and send it back (even if empty, to complete the request)
	if (!libp2p_routing_dht_protobuf_message(message, results, results_size)) {
		libp2p_logger_error("dht_protocol", "GetProviders: Error protobufing results\n");
		return 0;
	}
	return 1;
}

/***
 * helper method to get ip multiaddress from peer's linked list
 * @param head linked list of multiaddresses
 * @returns the IP multiaddress in the list, or NULL if none found
 */
struct MultiAddress* libp2p_routing_dht_find_peer_ip_multiaddress(struct Libp2pLinkedList* head) {
	struct MultiAddress* out = NULL;
	struct Libp2pLinkedList* current = head;
	while (current != NULL) {
		out = (struct MultiAddress*)current->item;
		if (multiaddress_is_ip(out)) {
			//libp2p_logger_debug("dht_protocol", "Found MultiAddress %s\n", out->string);
			break;
		}
		current = current->next;
	}
	if (current == NULL)
		out = NULL;
	return out;
}

/***
 * Remote peer has announced that he can provide a key
 * @param stream the incoming stream
 * @param message the message
 * @param protocol_context the context
 * @param result_buffer where to put the result
 * @param result_buffer_size the size of the result buffer
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_handle_add_provider(struct Stream* stream, struct KademliaMessage* message,
			struct DhtContext* protocol_context, unsigned char** result_buffer, size_t* result_buffer_size) {
	int retVal = 0;
	struct Libp2pPeer* peer = NULL;

	if (message == NULL || protocol_context == NULL ||
	    protocol_context->peer_store == NULL || protocol_context->provider_store == NULL ||
	    message->key == NULL || message->key_size == 0)
		goto exit;

	struct Libp2pLinkedList* current = message->provider_peer_head;
	if (current == NULL || current->item == NULL || current->next != NULL) {
		libp2p_logger_error("dht_protocol", "ADD_PROVIDER rejected: expected exactly 1 provider peer\n");
		goto exit;
	}
	peer = (struct Libp2pPeer*)current->item;
	if (peer->id == NULL || peer->id_size == 0 || memchr(peer->id, '\0', peer->id_size) != NULL) {
		libp2p_logger_error("dht_protocol", "ADD_PROVIDER rejected: missing or invalid peer id\n");
		goto exit;
	}

	/* Provider records are unauthenticated hints in the kad spec, so the
	 * ONLY trust anchor is the Noise-authenticated stream peer: a peer may
	 * announce only itself, never a third party (DHT provider poisoning). */
	struct SessionContext* session = libp2p_net_connection_get_session_context(stream);
	if (session == NULL || session->remote_peer_id == NULL || session->remote_peer_id[0] == '\0') {
		DBG_SCOPE("dht_serve", "add_provider: rejecting unauthenticated stream\n");
		goto exit;
	}
	size_t remote_len = strlen(session->remote_peer_id);
	if (remote_len != peer->id_size || memcmp(session->remote_peer_id, peer->id, remote_len) != 0) {
		libp2p_logger_error("dht_protocol", "ADD_PROVIDER rejected: claimed provider %s does not match stream peer %s\n",
		                    libp2p_peer_id_to_string(peer), session->remote_peer_id);
		goto exit;
	}

	/* Empty or non-IP addr lists (DNS/WSS/circuit-only, or omitted addrs
	 * where the dialer learns the source IP) are valid in go-libp2p. Any
	 * /p2p/<id> suffix present must name the same authenticated peer. */
	size_t addr_count = 0;
	for (struct Libp2pLinkedList* cur = peer->addr_head; cur != NULL; cur = cur->next) {
		struct MultiAddress* ma = (struct MultiAddress*)cur->item;
		if (ma == NULL || ma->string == NULL)
			goto exit;
		char* addr_peer = multiaddress_get_peer_id(ma);
		if (addr_peer != NULL) {
			int match = strcmp(addr_peer, peer->id) == 0;
			free(addr_peer);
			if (!match) {
				libp2p_logger_error("dht_protocol", "ADD_PROVIDER rejected: addr %s names another peer\n", ma->string);
				goto exit;
			}
		}
		addr_count++;
	}

	DBG_SCOPE("dht_serve", "add_provider: authenticated peer %s announces key (%zu bytes, %zu addr(s))\n",
	          session->remote_peer_id, message->key_size, addr_count);
	if (!libp2p_peerstore_add_peer(protocol_context->peer_store, peer))
		goto exit;
	if (!libp2p_providerstore_add(protocol_context->provider_store, (unsigned char*)message->key, message->key_size,
	                              (unsigned char*)peer->id, peer->id_size))
		goto exit;

	if (!libp2p_routing_dht_protobuf_message(message, result_buffer, result_buffer_size))
		goto exit;

	retVal = 1;
exit:
	if (retVal != 1) {
		if (*result_buffer != NULL) {
			free(*result_buffer);
			*result_buffer_size = 0;
			*result_buffer = NULL;
		}
		DBG_SCOPE("dht_serve", "add_provider: rejected\n");
	}
	return retVal;
}

/**
 * Retrieve something from the dht datastore
 * @param session the session context
 * @param message the message
 * @param peerstore the peerstore
 * @param providerstore the providerstore
 * @param result_buffer the results, as a protobuf'd KademliaMessage
 * @param result_buffer_size the size of the results
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_handle_get_value(struct Stream* stream, struct KademliaMessage* message, struct DhtContext* dht_context,
		unsigned char** result_buffer, size_t *result_buffer_size) {

	struct Filestore* filestore = dht_context->filestore;
	size_t data_size = 0;
	unsigned char* data = NULL;

	/* Records (IPNS "/ipns/<b58>" string keys) live in the DATASTORE —
	 * handle_put_value stores them there — while content blocks live in the
	 * filestore. The old filestore-only lookup missed every record and
	 * returned SILENCE; kubo always answers (record or closerPeers), and a
	 * silent server hangs the requester (#48.1 kad reply-leg). */
	if (dht_context->datastore != NULL) {
		struct DatastoreRecord* drec = NULL;
		if (dht_context->datastore->datastore_get((unsigned char*)message->key, message->key_size, &drec, dht_context->datastore) &&
		    drec != NULL && drec->value != NULL && drec->value_size > 0) {
			data = (unsigned char*)malloc(drec->value_size);
			if (data != NULL) {
				memcpy(data, drec->value, drec->value_size);
				data_size = drec->value_size;
			}
		}
		if (drec != NULL)
			libp2p_datastore_record_free(drec);
	}
	if (data == NULL && !filestore->node_get((unsigned char*)message->key, message->key_size, (void**)&data, &data_size, filestore)) {
		size_t sz = 100;
		unsigned char key[sz];
		memset(key, 0, sz);
		unsigned char* ptr = &key[0];
		libp2p_crypto_encoding_base58_encode((unsigned char*)message->key, message->key_size, &ptr, &sz);
		DBG_SCOPE("dht_serve", "handle_get_value: no local value for key %s — replying with closer peers\n", key);
		libp2p_logger_debug("dht_protocol", "handle_get_value: Unable to get key %s from datastore/filestore.\n", key);
		/* kubo behavior: a miss still gets a reply (closer peers, no record)
		 * — silence hangs the requester */
		if (libp2p_routing_dht_protobuf_message(message, result_buffer, result_buffer_size))
			return 1;
		return 0;
	}

	DBG_SCOPE("dht_serve", "handle_get_value: serving %zu bytes for requested key\n", data_size);
	libp2p_logger_debug("dht_protocol", "handle_get_value: value retrieved from the datastore\n");

	struct Libp2pRecord *record = libp2p_record_new();
	record->key_size = message->key_size;
	record->key = malloc(record->key_size);
	memcpy(record->key, message->key, record->key_size);
	record->value_size = data_size;
	record->value = malloc(record->value_size);
	memcpy(record->value, data, record->value_size);
	message->record = record;
	free(data);

	if (!libp2p_routing_dht_protobuf_message(message, result_buffer, result_buffer_size)) {
		libp2p_record_free(record);
		message->record = NULL;
		return 0;
	}

	return 1;
}

/**
 * Put something in the dht datastore
 * @param stream the incoming stream
 * @param message the message
 * @param peerstore the peerstore
 * @param providerstore the providerstore
 * @param datastore the datastore
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_handle_put_value(struct Stream* stream, struct KademliaMessage* message,
		struct DhtContext* protocol_context) {

	if (message->record == NULL)
		return 0;

	struct DatastoreRecord* record = libp2p_datastore_record_new();
	if (record == NULL)
		return 0;

	// set the key from the message->record->key
	record->key_size = message->record->key_size;
	record->key = (uint8_t*) malloc(record->key_size);
	if (record->key == NULL) {
		libp2p_datastore_record_free(record);
		return 0;
	}
	memcpy(record->key, message->record->key, record->key_size);
	// set the value from the message->record->value
	record->value_size = message->record->value_size;
	record->value = (uint8_t*) malloc(record->value_size);
	if (record->value == NULL) {
		libp2p_datastore_record_free(record);
		return 0;
	}
	memcpy(record->value, message->record->value, record->value_size);

	int retVal = protocol_context->datastore->datastore_put(record, protocol_context->datastore);
	libp2p_datastore_record_free(record);
	return retVal;
}

/**
 * Find a node
 * @param session the session context
 * @param message the message
 * @param peerstore the peerstore
 * @param providerstore the providerstore
 * @param result_buffer the results
 * @param result_buffer_size the size of the results
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_handle_find_node(struct Stream* stream, struct KademliaMessage* message,
		struct DhtContext* protocol_context, unsigned char** result_buffer, size_t *result_buffer_size) {
	message->provider_peer_head = NULL;
	message->closer_peer_head = NULL;

	// look through peer store
	struct Libp2pPeer* peer = libp2p_peerstore_get_peer(protocol_context->peer_store, (unsigned char*)message->key, message->key_size);
	if (peer != NULL) {
		message->provider_peer_head = libp2p_utils_linked_list_new();
		message->provider_peer_head->item = libp2p_peer_copy(peer);
	} else {
		// return closer peers to help the caller continue its search
		libp2p_routing_dht_add_closer_peers(message, protocol_context->peer_store, (unsigned char*)message->key, message->key_size, 3);
	}
	if (!libp2p_routing_dht_protobuf_message(message, result_buffer, result_buffer_size)) {
		return 0;
	}
	return 1;
}

/***
 * Handle the incoming message. Handshake should have already
 * been done. We should expect  that the next read contains
 * a protobuf'd kademlia message.
 * @param session the context
 * @param peerstore a list of peers
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_routing_dht_handle_message(struct Stream* stream, struct DhtContext* protocol_context) {
	unsigned char *result_buffer = NULL;
	struct StreamMessage* buffer = NULL;
	size_t result_buffer_size = 0;
	int retVal = 0;
	struct KademliaMessage* message = NULL;

	// read from stream
	if (!stream->read(stream->stream_context, &buffer, 5))
		goto exit;
	// unprotobuf
	if (!libp2p_message_protobuf_decode(buffer->data, buffer->data_size, &message))
		goto exit;

	// handle message
	switch(message->message_type) {
		case(MESSAGE_TYPE_PUT_VALUE): // store a value in local storage
				if (!libp2p_routing_dht_handle_put_value(stream, message, protocol_context))
					goto exit;
				break;
		case(MESSAGE_TYPE_GET_VALUE): // get a value from local storage
				if (!libp2p_routing_dht_handle_get_value(stream, message, protocol_context, &result_buffer, &result_buffer_size))
					goto exit;
				break;
		case(MESSAGE_TYPE_ADD_PROVIDER): // client wants us to know he can provide something
				if (!libp2p_routing_dht_handle_add_provider(stream, message, protocol_context, &result_buffer, &result_buffer_size))
					goto exit;
				break;
		case(MESSAGE_TYPE_GET_PROVIDERS): // see if we can help, and send closer peers
				if (!libp2p_routing_dht_handle_get_providers(stream, message, protocol_context, &result_buffer, &result_buffer_size))
					goto exit;
				break;
		case(MESSAGE_TYPE_FIND_NODE): // find peers
				if (!libp2p_routing_dht_handle_find_node(stream, message, protocol_context, &result_buffer, &result_buffer_size))
					goto exit;
				break;
		case(MESSAGE_TYPE_PING):
				if (!libp2p_routing_dht_handle_ping(message, &result_buffer, &result_buffer_size))
					goto exit;
				break;
	}
	// if we have something to send, send it.
	if (result_buffer != NULL) {
		libp2p_logger_debug("dht_protocol", "Sending message back to caller. Message type: %d\n", message->message_type);
		struct StreamMessage outgoing;
		outgoing.data = result_buffer;
		outgoing.data_size = result_buffer_size;
		if (!stream->write(stream->stream_context, &outgoing))
			goto exit;
	} else {
		libp2p_logger_debug("dht_protocol", "DhtHandleMessage: Nothing to send back. Kademlia call has been handled. Message type: %d\n", message->message_type);
	}
	retVal = 1;
	exit:
	libp2p_stream_message_free(buffer);
	if (result_buffer != NULL)
		free(result_buffer);
	if (message != NULL)
		libp2p_message_free(message);
	return retVal;
}

/**
 * Attempt to receive a kademlia message
 * NOTE: This call assumes that a send_message was sent
 * @param sessionContext the context
 * @param result where to put the results
 * @returns true(1) on success, false(0) otherwise
 */
int libp2p_routing_dht_receive_message(struct SessionContext* sessionContext, struct KademliaMessage** result) {
	struct StreamMessage* results = NULL;
	struct Stream* stream = sessionContext->kad_stream != NULL
	                            ? sessionContext->kad_stream
	                            : sessionContext->default_stream;

	if (!stream->read(sessionContext->kad_stream != NULL ? stream->stream_context : sessionContext, &results, 5)) {
		libp2p_logger_error("online", "Attempted to read from Kademlia stream, but could not.\n");
		goto exit;
	}

	// see if we can unprotobuf
	if (!libp2p_message_protobuf_decode(results->data, results->data_size, result)) {
		libp2p_logger_error("online", "Received kademlia response, but cannot decode it.\n");
		goto exit;
	}
	exit:
	libp2p_stream_message_free(results);
	return result != NULL;
}

/***
 * Send a kademlia message
 * NOTE: this call upgrades the stream to /ipfs/kad/1.0.0
 * @param context the context
 * @param message the message
 * @returns true(1) on success, false(0) otherwise
 */
int libp2p_routing_dht_send_message(struct SessionContext* sessionContext, struct KademliaMessage* message) {
	size_t protobuf_size = 0, retVal = 0;
	unsigned char* protobuf = NULL;
	struct StreamMessage outgoing;

	protobuf_size = libp2p_message_protobuf_encode_size(message);
	protobuf = (unsigned char*)malloc(protobuf_size);
	libp2p_message_protobuf_encode(message, &protobuf[0], protobuf_size, &protobuf_size);

	if (sessionContext->kad_stream != NULL) {
		/* Spec path: the kad stream is multistream-negotiated and its write
		 * applies msgio varint framing. */
		outgoing.data = protobuf;
		outgoing.data_size = protobuf_size;
		if (!sessionContext->kad_stream->write(sessionContext->kad_stream->stream_context, &outgoing)) {
			libp2p_logger_error("dht_protocol", "send_message: Attempted to write to kad stream, but could not.\n");
			goto exit;
		}
		retVal = 1;
		goto exit;
	}

	// upgrade to kademlia protocol
	if (!libp2p_routing_dht_upgrade_stream(sessionContext)) {
		libp2p_logger_error("dht_protocol", "send_message: Unable to upgrade to kademlia stream.\n");
		goto exit;
	}

	// send the message
	outgoing.data = protobuf;
	outgoing.data_size = protobuf_size;
	if (!sessionContext->default_stream->write(sessionContext, &outgoing)) {
		libp2p_logger_error("dht_protocol", "send_message: Attempted to write to Kademlia stream, but could not.\n");
		goto exit;
	}
	retVal = 1;
	exit:
	if (protobuf != NULL)
		free(protobuf);
	return retVal;
}

/**
 * Used to send a message to the nearest x peers
 *
 * @param private_key the private key of the local peer
 * @param peerstore the collection of peers
 * @param datastore a connection to the datastore
 * @param msg the message to send
 * @returns true(1) if we sent to at least 1, false(0) otherwise
 */
int libp2p_routing_dht_send_message_nearest_x(const struct Dialer* dialer, struct Peerstore* peerstore,
		struct Datastore* datastore, struct KademliaMessage* msg, int numToSend) {
	struct Libp2pPeer** nearest = (struct Libp2pPeer**)calloc(numToSend, sizeof(struct Libp2pPeer*));
	if (nearest == NULL)
		return 0;
	int found = libp2p_routing_dht_find_closest_peers(peerstore, (unsigned char*)msg->key, msg->key_size, numToSend, nearest);
	int numSent = 0;
	for (int i = 0; i < found; i++) {
		struct Libp2pPeer* remote_peer = nearest[i];
		if (remote_peer == NULL || remote_peer->is_local)
			continue;
		/* Reuse the existing session when already connected; the legacy
		 * join_swarm dialer is not safe to re-run on a live connection. */
		if (remote_peer->connection_type != CONNECTION_TYPE_CONNECTED ||
			remote_peer->sessionContext == NULL) {
			if (!libp2p_peer_connect(dialer, remote_peer, peerstore, datastore, 5))
				continue;
		}
		// make sure the spec-framed kad stream is negotiated, then send
		if (libp2p_routing_dht_upgrade_stream_with_dialer(dialer, remote_peer) &&
			libp2p_routing_dht_send_message(remote_peer->sessionContext, msg))
			numSent++;
	}
	free(nearest);
	return numSent > 0;
}
