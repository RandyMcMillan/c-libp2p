#include <stdlib.h>

#include "libp2p/record/message.h"
#include "libp2p/peer/peer.h"
#include "libp2p/utils/linked_list.h"
#include "libp2p/utils/vector.h"
#include "protobuf.h"
#include "multiaddr/multiaddr.h"


/***
 * protobuf and other methods for Message
 */

/**
 * Allocate memory for a message
 * @returns a new, allocated Libp2pMessage struct
 */
struct KademliaMessage* libp2p_message_new() {
	struct KademliaMessage* out = (struct KademliaMessage*)malloc(sizeof(struct KademliaMessage));
	if (out != NULL) {
		out->closer_peer_head = NULL;
		out->cluster_level_raw = 0;
		out->key = NULL;
		out->key_size = 0;
		out->message_type = MESSAGE_TYPE_PING;
		out->provider_peer_head = NULL;
		out->record = NULL;
	}
	return out;
}

/**
 * Frees all resources related to a Libp2pMessage
 * @param in the incoming message
 */
void libp2p_message_free(struct KademliaMessage* in) {
	if (in != NULL) {
		/* Free node-by-node with plain free(): libp2p_utils_linked_list_free
		 * frees the WHOLE chain from the given node, so calling it per
		 * iteration turns the saved `next` into a use-after-free whenever a
		 * list has two or more entries (observed: heap abort in the kad
		 * responder once the closer-peer list held two peers). */
		struct Libp2pLinkedList* current = in->closer_peer_head;
		struct Libp2pLinkedList* next = NULL;
		while (current != NULL) {
			next = current->next;
			struct Libp2pPeer* peer = (struct Libp2pPeer*)current->item;
			/* peer_copy shares the sessionContext pointer; a message never
			 * owns a session. Freeing the copy with it attached destroys the
			 * LIVE session. The provider loop below does the same. */
			if (peer != NULL)
				peer->sessionContext = NULL;
			libp2p_peer_free(peer);
			free(current);
			current = next;
		}
		if (in->key != NULL)
			free(in->key);
		current = in->provider_peer_head;
		while (current != NULL) {
			next = current->next;
			struct Libp2pPeer* peer = (struct Libp2pPeer*)current->item;
			// don't delete the session context
			if (peer != NULL)
				peer->sessionContext = NULL;
			libp2p_peer_free(peer);
			free(current);
			current = next;
		}
		libp2p_record_free(in->record);
		free(in);
	}
}

size_t libp2p_message_protobuf_encode_size(const struct KademliaMessage* in) {
	// message type
	size_t retVal = 11;
	// clusterlevelraw
	retVal += 11;
	// key
	retVal += in->key_size + 11;
	// record
	retVal += 11 + libp2p_record_protobuf_encode_size(in->record);
	// closer peers
	struct Libp2pLinkedList* current = in->closer_peer_head;
	while (current != NULL) {
		retVal += 11 + libp2p_peer_protobuf_encode_size((struct Libp2pPeer*)current->item);
		current = current->next;
	}
	// provider peers
	current = in->provider_peer_head;
	while (current != NULL) {
		retVal += 11 + libp2p_peer_protobuf_encode_size((struct Libp2pPeer*)current->item);
		current = current->next;
	}
	return retVal;
}

/**
 * Convert a Libp2pMessage into protobuf format,
 * allocating memory as needed
 * @param in the Libp2pMessage to convert
 * @param buffer where to store the protobuf
 * @param buffer_size the size of the buffer
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_message_protobuf_allocate_and_encode(const struct KademliaMessage* in, unsigned char **buffer, size_t *buffer_size) {
	*buffer_size = libp2p_message_protobuf_encode_size(in);
	*buffer = malloc(*buffer_size);
	if (*buffer == NULL) {
		*buffer_size = 0;
		return 0;
	}
	int retVal = libp2p_message_protobuf_encode(in, *buffer, *buffer_size, buffer_size);
	if (retVal == 0) {
		free(*buffer);
		*buffer = NULL;
		*buffer_size = 0;
	}
	return retVal;
}

int libp2p_message_protobuf_encode(const struct KademliaMessage* in, unsigned char* buffer, size_t max_buffer_size, size_t* bytes_written) {
	// data & data_size
	size_t bytes_used = 0;
	*bytes_written = 0;
	int retVal = 0;
	size_t protobuf_size = 0;
	unsigned char* protobuf = NULL;
	// field 1
	retVal = protobuf_encode_varint(1, WIRETYPE_VARINT, in->message_type, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
	if (retVal == 0)
		return 0;
	*bytes_written += bytes_used;
	// field 2 (go kad pb v0.42: key = 2)
	if (in->key != NULL) {
		retVal = protobuf_encode_length_delimited(2, WIRETYPE_LENGTH_DELIMITED, in->key, in->key_size, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
		if (retVal == 0)
			return 0;
		*bytes_written += bytes_used;
	}
	// field 3 (go kad pb v0.42: record = 3)
	if (in->record != NULL) {
		protobuf_size = libp2p_record_protobuf_encode_size(in->record);
		protobuf = (unsigned char*) malloc(protobuf_size);
		if (!libp2p_record_protobuf_encode(in->record, protobuf, protobuf_size, &protobuf_size)) {
			free(protobuf);
			return 0;
		}
		retVal = protobuf_encode_length_delimited(3, WIRETYPE_LENGTH_DELIMITED, (char*)protobuf, protobuf_size, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
		free(protobuf);
		if (retVal == 0)
			return 0;
		*bytes_written += bytes_used;
	}
	// field 8 (repeated; go kad pb v0.42: closerPeers = 8)
	struct Libp2pLinkedList* current = in->closer_peer_head;
	while (current != NULL) {
		struct Libp2pPeer* peer = (struct Libp2pPeer*)current->item;
		protobuf_size = libp2p_peer_protobuf_encode_size(peer);
		unsigned char* peer_buffer = (unsigned char*)malloc(protobuf_size);
		if (peer_buffer == NULL)
			return 0;
		if (!libp2p_peer_protobuf_encode(peer, peer_buffer, protobuf_size, &protobuf_size)) {
			free(peer_buffer);
			return 0;
		}
		retVal = protobuf_encode_length_delimited(8, WIRETYPE_LENGTH_DELIMITED, (char*)peer_buffer, protobuf_size, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
		free(peer_buffer);
		if (retVal == 0)
			return 0;
		*bytes_written += bytes_used;
		current = current->next;
	}
	// field 9 (repeated; go kad pb v0.42: providerPeers = 9)
	current = in->provider_peer_head;
	while (current != NULL) {
		struct Libp2pPeer* peer = (struct Libp2pPeer*)current->item;
		protobuf_size = libp2p_peer_protobuf_encode_size(peer);
		unsigned char* peer_buffer = (unsigned char*)malloc(protobuf_size);
		if (peer_buffer == NULL)
			return 0;
		if (!libp2p_peer_protobuf_encode(peer, peer_buffer, protobuf_size, &protobuf_size)) {
			free(peer_buffer);
			return 0;
		}
		retVal = protobuf_encode_length_delimited(9, WIRETYPE_LENGTH_DELIMITED, (char*)peer_buffer, protobuf_size, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
		free(peer_buffer);
		if (retVal == 0)
			return 0;
		*bytes_written += bytes_used;
		current = current->next;
	}
	// field 10
	retVal = protobuf_encode_varint(10, WIRETYPE_VARINT, in->cluster_level_raw, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
	if (retVal == 0)
		return 0;
	*bytes_written += bytes_used;
	return 1;
}

static int kad_append_peer(struct Libp2pLinkedList** head, struct Libp2pLinkedList** tail,
                           const unsigned char* data, size_t data_size) {
	struct Libp2pPeer* peer = NULL;
	if (!libp2p_peer_protobuf_decode((unsigned char*)data, data_size, &peer))
		return 0;
	struct Libp2pLinkedList* item = libp2p_utils_linked_list_new();
	if (item == NULL) {
		libp2p_peer_free(peer);
		return 0;
	}
	item->item = peer;
	if (*head == NULL)
		*head = item;
	else
		(*tail)->next = item;
	*tail = item;
	return 1;
}

int libp2p_message_protobuf_decode(unsigned char* in, size_t in_size, struct KademliaMessage** out) {
	size_t pos = 0;
	int retVal = 0;
	size_t buffer_size = 0;
	size_t bytes_read = 0;
	int field_no = 0;
	enum WireType field_type = 0;
	unsigned char* buffer = NULL;
	struct Libp2pLinkedList* last_closer = NULL;
	struct Libp2pLinkedList* last_provider = NULL;
	struct KademliaMessage* ptr = NULL;

	if (out == NULL || (in == NULL && in_size > 0))
		return 0;
	*out = NULL;
	if ((ptr = libp2p_message_new()) == NULL)
		goto exit;
	*out = ptr;

	while (pos < in_size) {
		bytes_read = 0;
		field_no = 0;
		field_type = 0;
		if (!protobuf_decode_field_and_type(&in[pos], in_size - pos, &field_no, &field_type, &bytes_read))
			goto exit;
		pos += bytes_read;
		switch (field_no) {
			case (1): { // messageType
				unsigned long long v = 0;
				if (field_type != WIRETYPE_VARINT ||
				    !protobuf_decode_varint(&in[pos], in_size - pos, &v, &bytes_read) || v > MESSAGE_TYPE_PING)
					goto exit;
				ptr->message_type = (enum MessageType)v;
				pos += bytes_read;
				break;
			}
			case (2): { // key
				char* key = NULL;
				size_t key_size = 0;
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&in[pos], in_size - pos, &key, &key_size, &bytes_read))
					goto exit;
				free(ptr->key);
				ptr->key = key;
				ptr->key_size = key_size;
				pos += bytes_read;
				break;
			}
			case (3): { // record
				struct Libp2pRecord* rec = NULL;
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&in[pos], in_size - pos, (char**)&buffer, &buffer_size, &bytes_read))
					goto exit;
				int ok = libp2p_record_protobuf_decode(buffer, buffer_size, &rec);
				free(buffer);
				buffer = NULL;
				if (!ok)
					goto exit;
				libp2p_record_free(ptr->record);
				ptr->record = rec;
				pos += bytes_read;
				break;
			}
			case (8): // closerPeers
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&in[pos], in_size - pos, (char**)&buffer, &buffer_size, &bytes_read))
					goto exit;
				if (!kad_append_peer(&ptr->closer_peer_head, &last_closer, buffer, buffer_size)) {
					free(buffer);
					buffer = NULL;
					goto exit;
				}
				free(buffer);
				buffer = NULL;
				pos += bytes_read;
				break;
			case (9): // providerPeers
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&in[pos], in_size - pos, (char**)&buffer, &buffer_size, &bytes_read))
					goto exit;
				if (!kad_append_peer(&ptr->provider_peer_head, &last_provider, buffer, buffer_size)) {
					free(buffer);
					buffer = NULL;
					goto exit;
				}
				free(buffer);
				buffer = NULL;
				pos += bytes_read;
				break;
			case (10): { // clusterLevelRaw
				unsigned long long clDummy = 0;
				if (field_type != WIRETYPE_VARINT ||
				    !protobuf_decode_varint(&in[pos], in_size - pos, &clDummy, &bytes_read))
					goto exit;
				ptr->cluster_level_raw = (int32_t)clDummy;
				pos += bytes_read;
				break;
			}
			default:
				if (field_type == WIRETYPE_VARINT) {
					unsigned long long dummy = 0;
					if (!protobuf_decode_varint(&in[pos], in_size - pos, &dummy, &bytes_read))
						goto exit;
				} else if (field_type == WIRETYPE_LENGTH_DELIMITED) {
					if (!protobuf_decode_length_delimited(&in[pos], in_size - pos, (char**)&buffer, &buffer_size, &bytes_read))
						goto exit;
					free(buffer);
					buffer = NULL;
				} else if (field_type == WIRETYPE_64BIT) {
					bytes_read = 8;
				} else if (field_type == WIRETYPE_32BIT) {
					bytes_read = 4;
				} else {
					goto exit;
				}
				if (bytes_read > in_size - pos)
					goto exit;
				pos += bytes_read;
				break;
		}
	}

	retVal = 1;

exit:
	if (retVal == 0) {
		libp2p_message_free(ptr);
		*out = NULL;
	}
	free(buffer);
	return retVal;
}
