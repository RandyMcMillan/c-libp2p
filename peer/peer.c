#include <stdlib.h>
#include <time.h>

#include "multiaddr/multiaddr.h"
#include "multiaddr/base58.h"
#include "protobuf.h"
#include "libp2p/net/multistream.h"
#include "libp2p/peer/peer.h"
#include "libp2p/secio/secio.h"
#include "libp2p/utils/linked_list.h"
#include "libp2p/utils/logger.h"
#include "libp2p/yamux/yamux.h"
#include "libp2p/conn/dialer.h"

/**
 * create a new Peer struct
 * @returns a struct or NULL if there was a problem
 */
struct Libp2pPeer* libp2p_peer_new() {
	struct Libp2pPeer* out = (struct Libp2pPeer*)malloc(sizeof(struct Libp2pPeer));
	if (out != NULL) {
		out->id = NULL;
		out->id_size = 0;
		out->addr_head = NULL;
		out->connection_type = CONNECTION_TYPE_NOT_CONNECTED;
		out->sessionContext = NULL;
		out->is_local = 0;
	}
	return out;
}

/**
 * Create a new Peer based on a multiaddress
 * @param in the multiaddress
 * @returns a Peer initialized with the values from "in"
 */
struct Libp2pPeer* libp2p_peer_new_from_multiaddress(const struct MultiAddress* in) {
	struct Libp2pPeer* out = libp2p_peer_new();
	char* id = multiaddress_get_peer_id(in);
	if (id != NULL) {
		out->id_size = strlen(id);
		out->id = malloc(out->id_size);
		memcpy(out->id, id, out->id_size);
		free(id);
	}
	out->addr_head = libp2p_utils_linked_list_new();
	out->addr_head->item = multiaddress_copy(in);
	return out;
}

/***
 * Free resources of a Libp2pPeer
 * @param in the struct to free
 */
void libp2p_peer_free(struct Libp2pPeer* in) {
	if (in != NULL) {
		if (in->addr_head != NULL && in->addr_head->item != NULL) {
			//libp2p_logger_debug("peer", "Freeing peer %s\n", ((struct MultiAddress*)in->addr_head->item)->string);
		} else {
			//libp2p_logger_debug("peer", "Freeing peer with no multiaddress.\n");
		}
		if (in->id != NULL)
			free(in->id);
		if (in->sessionContext != NULL) {
			libp2p_session_context_free(in->sessionContext);
			//libp2p_net_multistream_stream_free(in->connection);
			in->sessionContext = NULL;
		}
		// free the memory in the linked list
		struct Libp2pLinkedList* current = in->addr_head;
		while (current != NULL) {
			struct Libp2pLinkedList* temp = current->next;
			multiaddress_free((struct MultiAddress*)current->item);
			free(current);
			current = temp;
		}
		free(in);
	}
}

/***
 * Clean up a bad connection
 * @param peer the peer to clean up
 * @returns true(1)
 */
int libp2p_peer_handle_connection_error(struct Libp2pPeer* peer) {
	peer->connection_type = CONNECTION_TYPE_NOT_CONNECTED;
	libp2p_session_context_free(peer->sessionContext);
	peer->sessionContext = NULL;
	return 1;
}

/**
 * Attempt to connect to the peer, setting connection_type correctly
 * NOTE: If successful, this will set peer->connection to the stream
 *
 * @param privateKey the local private key to use
 * @param peer the peer to connect to
 * @param peerstore if connection is successfull, will add peer to peerstore
 * @returns true(1) on success, false(0) if we could not connect
 */
int libp2p_peer_connect(const struct Dialer* dialer, struct Libp2pPeer* peer, struct Peerstore* peerstore, struct Datastore *datastore, int timeout) {
	// fix the connection type if in an invalid state
	if (peer->connection_type == CONNECTION_TYPE_CONNECTED && peer->sessionContext == NULL)
		peer->connection_type = CONNECTION_TYPE_NOT_CONNECTED;
	libp2p_logger_debug("peer", "Attemping to connect to %s.\n", libp2p_peer_id_to_string(peer));
	return libp2p_conn_dialer_join_swarm(dialer, peer, timeout);
}

/**
 * Make a copy of a peer
 *
 * NOTE: SessionContext is not copied.
 *
 * @param in what is to be copied
 * @returns a new struct, that does not rely on the old
 */
struct Libp2pPeer* libp2p_peer_copy(const struct Libp2pPeer* in) {
	struct Libp2pPeer* out = libp2p_peer_new();
	if (out != NULL) {
		out->is_local = in->is_local;
		out->id_size = in->id_size;
		/* +1 and terminate: consumers (libp2p_peer_protobuf_encode ->
		 * base58_decode -> strlen) treat id as a C string; the bare
		 * id_size copy left it unterminated and strlen ran off the
		 * allocation — ASan-caught heap overread on the provide path,
		 * and with scrambled heap bytes a huge strlen -> oversized
		 * base58 workspace -> the #50 corruption. */
		out->id = malloc(in->id_size + 1);
		if (out->id == NULL) {
			libp2p_peer_free(out);
			return NULL;
		}
		memcpy(out->id, in->id, in->id_size);
		out->id[in->id_size] = 0;
		out->connection_type = in->connection_type;
		// loop through the addresses
		struct Libp2pLinkedList* current_in = in->addr_head;
		struct Libp2pLinkedList* current_out = NULL;
		while (current_in != NULL) {
			struct MultiAddress* addr = (struct MultiAddress*)current_in->item;
			if (addr == NULL) {
				libp2p_logger_error("peer", "Attempted to copy MultiAddress, but current item is NULL.\n");
			} else {
				struct Libp2pLinkedList* copy_item = libp2p_utils_linked_list_new();
				copy_item->item = multiaddress_copy(addr);
				if (out->addr_head == NULL) {
					// first one
					out->addr_head = copy_item;
				} else {
					// not the first, tack it on the end
					current_out->next = copy_item;
				}
				current_out = copy_item;
			}
			current_in = current_in->next;
		}
		out->sessionContext = in->sessionContext;
	}
	return out;
}

/***
 * Determine if the passed in peer and id match
 * @param in the peer to check
 * @param peer_id peer id, zero terminated string
 * @returns true if peer matches
 */
int libp2p_peer_matches_id(struct Libp2pPeer* in, const unsigned char* peer_id, int peer_size) {
	if (peer_size == in->id_size) {
		if (strncmp(in->id, (char*)peer_id, in->id_size) == 0)
			return 1;
	}
	return 0;
}

static char string_retval[100];
/***
 * Convert peer id to null terminated string
 * @param in the peer object
 * @returns the peer id as a null terminated string
 */
char* libp2p_peer_id_to_string(const struct Libp2pPeer* in) {
	/* id_size comes off the wire (kad responses carry raw peer ids of any
	 * claimed length); an unbounded copy overflows this 100-byte static. */
	size_t n = 0;
	if (in != NULL && in->id != NULL) {
		n = in->id_size < sizeof(string_retval) - 1 ? in->id_size : sizeof(string_retval) - 1;
		memcpy(string_retval, in->id, n);
	}
	string_retval[n] = 0;
	return string_retval;
}

/***
 * Determine if we are currently connected to this peer
 * @param in the peer to check
 * @returns true(1) if connected
 */
int libp2p_peer_is_connected(struct Libp2pPeer* in) {
	if (in->connection_type == CONNECTION_TYPE_CONNECTED) {
		if (in->sessionContext == NULL || in->sessionContext->default_stream == NULL) {
			in->connection_type = CONNECTION_TYPE_NOT_CONNECTED;
		}
	}
	return in->connection_type == CONNECTION_TYPE_CONNECTED;
}

size_t libp2p_peer_protobuf_encode_size(struct Libp2pPeer* in) {
	int sz = 0;
	if (in != NULL) {
		// id + connection_type
		sz = 11 + in->id_size + 11;
		// loop through the multiaddresses
		struct Libp2pLinkedList* current = in->addr_head;
		while (current != NULL) {
			// find the length of the MultiAddress converted into bytes
			struct MultiAddress* data = (struct MultiAddress*)current->item;
			if (data == NULL) {
				libp2p_logger_error("peer", "encode_size: Attempted to get MultiAddress, but item was NULL.\n");
			} else {
				sz += 11 + data->bsize;
			}
			current = current->next;
		}
	}
	return sz;
}

int libp2p_peer_protobuf_encode(struct Libp2pPeer* in, unsigned char* buffer, size_t max_buffer_size, size_t* bytes_written) {
	// data & data_size
	size_t bytes_used = 0;
	*bytes_written = 0;
	int retVal = 0;
	/* The wire id field is the RAW multihash; the peerstore convention is
	 * the base58 string. Convert so kubo can read our peer records (our
	 * base58-string ids on the wire were unreadable to conforming peers).
	 * Raw ids (already multihash bytes) pass through. */
	const unsigned char* wire_id = (const unsigned char*)in->id;
	size_t wire_id_size = in->id_size;
	unsigned char raw_id[64];
	if (in->id != NULL && in->id_size > 0 && in->id_size < 120 &&
	    (in->id[0] == 'Q' || in->id[0] == '1') && memchr(in->id, 0, in->id_size) == NULL) {
		unsigned char* tmp = raw_id;
		size_t raw_len = sizeof(raw_id);
		if (multiaddr_encoding_base58_decode(in->id, in->id_size, &tmp, &raw_len) && raw_len > 0 && raw_len <= sizeof(raw_id)) {
			/* multiaddr_encoding_base58_decode left-aligns the canonical
			 * bytes at raw_id[0..raw_len). */
			wire_id = raw_id;
			wire_id_size = raw_len;
		}
	}
	// field 1 (id)
	retVal = protobuf_encode_length_delimited(1, WIRETYPE_LENGTH_DELIMITED, (char*)wire_id, wire_id_size, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
	if (retVal == 0)
		return 0;
	*bytes_written += bytes_used;
	// field 2 (repeated)
	struct Libp2pLinkedList* current = in->addr_head;
	while (current != NULL) {
		struct MultiAddress* data = (struct MultiAddress*)current->item;
		if (data == NULL) {
			libp2p_logger_error("peer", "encode: Attempted to get multiaddress, but item was NULL.\n");
		}  else {
			retVal = protobuf_encode_length_delimited(2, WIRETYPE_LENGTH_DELIMITED, (char*)data->bytes, data->bsize, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
			if (retVal == 0)
				return 0;
			*bytes_written += bytes_used;
		}
		current = current->next;
	}
	// field 3 (varint)
	retVal = protobuf_encode_varint(3, WIRETYPE_VARINT, in->connection_type, &buffer[*bytes_written], max_buffer_size - *bytes_written, &bytes_used);
	if (retVal == 0)
		return 0;
	*bytes_written += bytes_used;
	return 1;
}

int libp2p_peer_protobuf_encode_with_alloc(struct Libp2pPeer* in, unsigned char** buffer, size_t *buffer_size) {
	*buffer_size = libp2p_peer_protobuf_encode_size(in);
	*buffer = malloc(*buffer_size);
	return libp2p_peer_protobuf_encode(in, *buffer, *buffer_size, buffer_size);
}

int libp2p_peer_protobuf_decode(unsigned char* in, size_t in_size, struct Libp2pPeer** out) {
	size_t pos = 0;
	int retVal = 0;
	char* buffer = NULL;
	size_t buffer_size = 0;
	struct Libp2pLinkedList* last = NULL;
	struct Libp2pPeer* ptr = NULL;

	if (out == NULL || (in == NULL && in_size > 0))
		return 0;
	*out = NULL;
	if ((ptr = libp2p_peer_new()) == NULL)
		goto exit;
	*out = ptr;

	while (pos < in_size) {
		size_t bytes_read = 0;
		int field_no = 0;
		enum WireType field_type = 0;
		if (!protobuf_decode_field_and_type(&in[pos], in_size - pos, &field_no, &field_type, &bytes_read))
			goto exit;
		pos += bytes_read;
		switch (field_no) {
			case (1): { // id
				char* id = NULL;
				size_t id_size = 0;
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&in[pos], in_size - pos, &id, &id_size, &bytes_read))
					goto exit;
				pos += bytes_read;
				free(ptr->id);
				ptr->id = id;
				ptr->id_size = id_size;
				/* Wire ids are RAW multihash bytes; the peerstore convention
				 * is the base58 string (every string-based consumer —
				 * session registry, bitswap attribution, the findprovs API —
				 * keys on it). Normalize here; ids that are already
				 * printable base58 text (older c-ipfs peers) pass through. */
				if (ptr->id != NULL && ptr->id_size > 0) {
					int printable = 1;
					for (size_t ci = 0; ci < ptr->id_size; ci++) {
						unsigned char c = (unsigned char)ptr->id[ci];
						if (c < 0x21 || c > 0x7e) { printable = 0; break; }
					}
					if (!printable) {
						unsigned char b58buf[128];
						unsigned char* b58p = b58buf;
						size_t b58len = sizeof(b58buf);
						if (!multiaddr_encoding_base58_encode((const unsigned char*)ptr->id, ptr->id_size, &b58p, &b58len) ||
						    b58len == 0 || b58len >= sizeof(b58buf))
							goto exit;
						char* norm = malloc(b58len + 1);
						if (norm == NULL)
							goto exit;
						memcpy(norm, b58buf, b58len);
						norm[b58len] = 0;
						free(ptr->id);
						ptr->id = norm;
						ptr->id_size = b58len - 1;
					}
				}
				break;
			}
			case (2): { // multiaddress bytes
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&in[pos], in_size - pos, &buffer, &buffer_size, &bytes_read))
					goto exit;
				pos += bytes_read;
				struct MultiAddress* address = multiaddress_new_from_bytes((unsigned char*)buffer, buffer_size);
				free(buffer);
				buffer = NULL;
				if (address == NULL)
					goto exit;
				struct Libp2pLinkedList* current = libp2p_utils_linked_list_new();
				if (current == NULL) {
					multiaddress_free(address);
					goto exit;
				}
				current->item = (void*)address;
				if (ptr->addr_head == NULL)
					ptr->addr_head = current;
				else
					last->next = current;
				last = current;
				break;
			}
			case (3): { // connectionType enum as varint
				unsigned long long v = 0;
				if (field_type != WIRETYPE_VARINT ||
				    !protobuf_decode_varint(&in[pos], in_size - pos, &v, &bytes_read))
					goto exit;
				ptr->connection_type = (enum ConnectionType)v;
				pos += bytes_read;
				break;
			}
			default:
				if (field_type == WIRETYPE_VARINT) {
					unsigned long long dummy = 0;
					if (!protobuf_decode_varint(&in[pos], in_size - pos, &dummy, &bytes_read))
						goto exit;
				} else if (field_type == WIRETYPE_LENGTH_DELIMITED) {
					if (!protobuf_decode_length_delimited(&in[pos], in_size - pos, &buffer, &buffer_size, &bytes_read))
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
		if (ptr != NULL)
			ptr->sessionContext = NULL;
		libp2p_peer_free(ptr);
		*out = NULL;
	}
	free(buffer);
	return retVal;
}

/**
 * Compare 2 Libp2pPeers
 * @param a side A
 * @param b side B
 * @returns <0 if A wins, 0 if equal, or >0 if B wins
 */
int libp2p_peer_compare(const struct Libp2pPeer* a, const struct Libp2pPeer* b) {
	if (a == NULL && b == NULL)
		return 0;
	if (a == NULL && b != NULL)
		return -1;
	if (a != NULL && b == NULL)
		return 1;
	if (a->id_size != b->id_size)
		return b->id_size - a->id_size;
	for(int i = 0; i < a->id_size; i++) {
		if (a->id[i] != b->id[i])
			return b->id[i] - a->id[i];
	}
	return 0;
}

struct Stream* libp2p_peer_get_connection_stream(struct Stream* incoming_stream) {
	struct Stream* current_stream = incoming_stream;
	while (current_stream->parent_stream != NULL) {
		current_stream = current_stream->parent_stream;
	}
	if (current_stream != NULL && current_stream->stream_type == STREAM_TYPE_RAW)
		return current_stream;
	return NULL;
}

/***
 * Get the last time we communicated with this peer as an epoch
 * @param peer the peer to examine
 * @returns the last time we communicated with this peer (0 indicates never in this session, or disconnected)
 */
unsigned long long libp2p_peer_last_comm(const struct Libp2pPeer* peer) {
	unsigned long long retVal = 0;
	if (peer != NULL) {
		if (peer->sessionContext != NULL) {
			struct Stream* connectionStream = libp2p_peer_get_connection_stream(peer->sessionContext->default_stream);
			if (connectionStream != NULL) {
				struct ConnectionContext* ctx = (struct ConnectionContext*)connectionStream->stream_context;
				retVal = ctx->last_comm_epoch;
			}
		}
	}
	return retVal;
}
