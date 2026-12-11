#include <stdlib.h>
#include <string.h>

#include "libp2p/crypto/key.h"
#include "libp2p/crypto/sha256.h"
#include "libp2p/crypto/peerutils.h"
#include "libp2p/crypto/encoding/base58.h"
#include "mh/multihash.h"
#include "mh/hashes.h"
#include "protobuf.h"

/**
 * Utilities for public and private keys
 */

struct PublicKey* libp2p_crypto_public_key_new() {
	struct PublicKey* retVal = malloc(sizeof(struct PublicKey));
	if (retVal == NULL)
		return NULL;
	retVal->type = KEYTYPE_INVALID;
	retVal->data = NULL;
	retVal->data_size = 0;
	return retVal;
}

void libp2p_crypto_public_key_free(struct PublicKey* in) {
	if (in != NULL) {
		if (in->data != NULL)
			free(in->data);
		free(in);
		in = NULL;
	}
}

/***
 * Calculates an approximate required size of a buffer for protobuf encoding a public key
 * @param in the public key to examine
 * @returns the size in bytes
 */
size_t libp2p_crypto_public_key_protobuf_encode_size(const struct PublicKey* in) {
	return 11 + 11 + in->data_size;
}

/***
 * Encode a PublicKey into a protobuf
 * @param in the struct PublicKey
 * @param buffer where to put the results
 * @param max_buffer_length the size of the buffer
 * @param bytes_written how many bytes were used in the buffer
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_crypto_public_key_protobuf_encode(const struct PublicKey* in, unsigned char* buffer, size_t max_buffer_length, size_t* bytes_written) {
	// data & data_size
	size_t bytes_used = 0;
	*bytes_written = 0;
	int retVal = 0;
	// key type (RSA vs ...)
	retVal = protobuf_encode_varint(1, WIRETYPE_VARINT, in->type, &buffer[*bytes_written], max_buffer_length - *bytes_written, &bytes_used);
	*bytes_written += bytes_used;
	// public key
	retVal = protobuf_encode_length_delimited(2, WIRETYPE_LENGTH_DELIMITED, (char*)in->data, in->data_size, &buffer[*bytes_written], max_buffer_length - *bytes_written, &bytes_used);
	if (retVal == 0)
		return 0;
	*bytes_written += bytes_used;
	return 1;
}

/**
 * Unmarshal a public key from a protobuf
 * @param buffer the protobuf
 * @param buffer_length the length of the protobuf
 * @param out the pointer to the struct PublicKey that will be allocated
 * @returns true(1) on success, otherwise false(0)
 */
static int key_skip_unknown_field(const unsigned char* buf, size_t remaining, enum WireType field_type, size_t* consumed) {
	if (field_type == WIRETYPE_VARINT) {
		unsigned long long dummy = 0;
		return protobuf_decode_varint(buf, remaining, &dummy, consumed);
	}
	if (field_type == WIRETYPE_LENGTH_DELIMITED) {
		char* skip = NULL;
		size_t skip_len = 0;
		int ok = protobuf_decode_length_delimited(buf, remaining, &skip, &skip_len, consumed);
		free(skip);
		return ok;
	}
	if (field_type == WIRETYPE_64BIT && remaining >= 8) {
		*consumed = 8;
		return 1;
	}
	if (field_type == WIRETYPE_32BIT && remaining >= 4) {
		*consumed = 4;
		return 1;
	}
	return 0;
}

int libp2p_crypto_public_key_protobuf_decode(unsigned char* buffer, size_t buffer_length, struct PublicKey** out) {
	if (out == NULL || (buffer == NULL && buffer_length > 0))
		return 0;
	*out = NULL;
	struct PublicKey* key = libp2p_crypto_public_key_new();
	if (key == NULL)
		return 0;

	size_t pos = 0;
	while (pos < buffer_length) {
		size_t bytes_read = 0;
		int field_no = 0;
		enum WireType field_type = 0;
		if (!protobuf_decode_field_and_type(&buffer[pos], buffer_length - pos, &field_no, &field_type, &bytes_read))
			goto fail;
		pos += bytes_read;
		switch (field_no) {
			case (1): {
				unsigned long long t = 0;
				if (field_type != WIRETYPE_VARINT ||
				    !protobuf_decode_varint(&buffer[pos], buffer_length - pos, &t, &bytes_read) || t > KEYTYPE_ECDSA)
					goto fail;
				key->type = (enum KeyType)t;
				pos += bytes_read;
				break;
			}
			case (2): {
				unsigned char* data = NULL;
				size_t data_size = 0;
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&buffer[pos], buffer_length - pos, (char**)&data, &data_size, &bytes_read))
					goto fail;
				free(key->data);
				key->data = data;
				key->data_size = data_size;
				pos += bytes_read;
				break;
			}
			default:
				if (!key_skip_unknown_field(&buffer[pos], buffer_length - pos, field_type, &bytes_read))
					goto fail;
				pos += bytes_read;
				break;
		}
	}

	if (key->data == NULL || key->data_size == 0 || key->type > KEYTYPE_ECDSA)
		goto fail;
	*out = key;
	return 1;

fail:
	libp2p_crypto_public_key_free(key);
	return 0;
}

struct PrivateKey* libp2p_crypto_private_key_new() {
	struct PrivateKey* retVal = malloc(sizeof(struct PrivateKey));
	if (retVal == NULL)
		return NULL;
	retVal->type = KEYTYPE_INVALID;
	retVal->data = NULL;
	retVal->data_size = 0;
	return retVal;
}

void libp2p_crypto_private_key_free(struct PrivateKey* in) {
	if (in != NULL) {
		if (in->data != NULL)
			free(in->data);
		free(in);
		in = NULL;
	}
}

int libp2p_crypto_private_key_copy(const struct PrivateKey* source, struct PrivateKey* destination) {
	if (source != NULL && destination != NULL) {
		destination->type = source->type;
		destination->data = (unsigned char*)malloc(source->data_size);
		if (destination->data != NULL) {
			memcpy(destination->data, source->data, source->data_size);
			destination->data_size = source->data_size;
			return 1;
		}
		libp2p_crypto_private_key_free(destination);
	}
	return 0;
}

size_t libp2p_crypto_private_key_protobuf_encode_size(const struct PrivateKey* in) {
	return 22 + in->data_size;
}

int libp2p_crypto_private_key_protobuf_encode(const struct PrivateKey* in, unsigned char* buffer, size_t max_buffer_length, size_t* bytes_written) {
	*bytes_written = 0;
	size_t bytes_used;
	// type (RSA vs ED25519)
	if (!protobuf_encode_varint(1, WIRETYPE_VARINT, in->type, &buffer[*bytes_written], max_buffer_length - *bytes_written, &bytes_used))
		return 0;
	*bytes_written += bytes_used;
	// private key
	if (!protobuf_encode_length_delimited(2, WIRETYPE_LENGTH_DELIMITED, (char*)in->data, in->data_size, &buffer[*bytes_written], max_buffer_length - *bytes_written, &bytes_used))
		return 0;
	*bytes_written += bytes_used;
	return 1;
}

/**
 * Unmarshal a private key from a protobuf
 * @param buffer the protobuf
 * @param buffer_length the length of the protobuf
 * @param out the pointer to the struct PrivateKey that will be allocated
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_crypto_private_key_protobuf_decode(unsigned char* buffer, size_t buffer_length, struct PrivateKey** out) {
	if (out == NULL || (buffer == NULL && buffer_length > 0))
		return 0;
	*out = NULL;
	struct PrivateKey* key = libp2p_crypto_private_key_new();
	if (key == NULL)
		return 0;

	size_t pos = 0;
	while (pos < buffer_length) {
		size_t bytes_read = 0;
		int field_no = 0;
		enum WireType field_type = 0;
		if (!protobuf_decode_field_and_type(&buffer[pos], buffer_length - pos, &field_no, &field_type, &bytes_read))
			goto fail;
		pos += bytes_read;
		switch (field_no) {
			case (1): {
				unsigned long long t = 0;
				if (field_type != WIRETYPE_VARINT ||
				    !protobuf_decode_varint(&buffer[pos], buffer_length - pos, &t, &bytes_read) || t > KEYTYPE_ECDSA)
					goto fail;
				key->type = (enum KeyType)t;
				pos += bytes_read;
				break;
			}
			case (2): {
				unsigned char* data = NULL;
				size_t data_size = 0;
				if (field_type != WIRETYPE_LENGTH_DELIMITED ||
				    !protobuf_decode_length_delimited(&buffer[pos], buffer_length - pos, (char**)&data, &data_size, &bytes_read))
					goto fail;
				free(key->data);
				key->data = data;
				key->data_size = data_size;
				pos += bytes_read;
				break;
			}
			default:
				if (!key_skip_unknown_field(&buffer[pos], buffer_length - pos, field_type, &bytes_read))
					goto fail;
				pos += bytes_read;
				break;
		}
	}

	if (key->data == NULL || key->data_size == 0 || key->type > KEYTYPE_ECDSA)
		goto fail;
	*out = key;
	return 1;

fail:
	libp2p_crypto_private_key_free(key);
	return 0;
}

/**
 * convert a public key into a peer id
 * @param public_key the public key struct
 * @param peer_id the results, in a null-terminated string
 * @returns true(1) on success, otherwise false(0)
 */
int libp2p_crypto_public_key_to_peer_id(struct PublicKey* public_key, char** peer_id) {
	if (public_key == NULL || peer_id == NULL || public_key->data == NULL ||
	    public_key->data_size == 0 || public_key->type > KEYTYPE_ECDSA)
		return 0;

	/* Peer IDs are a base58-encoded multihash of the protobuf public key.
	 * Per the libp2p peer-id spec, keys whose protobuf encoding fits in one
	 * multihash digest (<= 42 bytes, e.g. Ed25519) use the identity hash so
	 * the key is recoverable from the ID ("12D3KooW..." form); larger keys
	 * (e.g. RSA) use SHA2-256 ("Qm..." form).  The previous implementation
	 * always used SHA2-256, producing wrong IDs for Ed25519 peers. */
	size_t protobuf_len = libp2p_crypto_public_key_protobuf_encode_size(public_key);
	unsigned char stack_protobuf[4096];
	unsigned char* protobuf = stack_protobuf;
	if (protobuf_len > sizeof(stack_protobuf)) {
		protobuf = (unsigned char*)malloc(protobuf_len);
		if (protobuf == NULL)
			return 0;
	}

	if (!libp2p_crypto_public_key_protobuf_encode(public_key, protobuf, protobuf_len, &protobuf_len)) {
		if (protobuf != stack_protobuf)
			free(protobuf);
		return 0;
	}
	if (protobuf != stack_protobuf)
		free(protobuf);

	unsigned char mhbuf[protobuf_len + 8];
	int mhlen;
	if (protobuf_len <= 42) {
		mhlen = mh_new_length(MH_H_IDENTITY, protobuf_len);
		if (mhlen < 0 || mh_new(mhbuf, MH_H_IDENTITY, protobuf, protobuf_len) != 0)
			return 0;
	} else {
		unsigned char hashed[32];
		libp2p_crypto_hashing_sha256(protobuf, protobuf_len, hashed);
		mhlen = mh_new_length(MH_H_SHA2_256, 32);
		if (mhlen < 0 || mh_new(mhbuf, MH_H_SHA2_256, hashed, 32) != 0)
			return 0;
	}

	/* The encoder writes into a caller-provided buffer whose capacity is
	 * passed in *id_cap; on overflow it returns 0 and sets *id_cap to the
	 * required size.  PrettyID relies on this two-pass contract too. */
	size_t id_cap = 100;
	unsigned char stack_id[100];
	unsigned char *id_buf = stack_id;
	if (libp2p_crypto_encoding_base58_encode(mhbuf, (size_t)mhlen, &id_buf, &id_cap) == 0) {
		id_buf = (unsigned char*)malloc(id_cap);
		if (id_buf == NULL)
			return 0;
		if (libp2p_crypto_encoding_base58_encode(mhbuf, (size_t)mhlen, &id_buf, &id_cap) == 0) {
			free(id_buf);
			return 0;
		}
	}
	*peer_id = (char*)malloc(id_cap);
	if (*peer_id == NULL) {
		if (id_buf != stack_id)
			free(id_buf);
		return 0;
	}
	memcpy(*peer_id, id_buf, id_cap);
	if (id_buf != stack_id)
		free(id_buf);
	return 1;
}

