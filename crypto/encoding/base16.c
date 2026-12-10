#include <limits.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

#include "libp2p/crypto/encoding/base16.h"

static int hex_nibble(unsigned char c) {
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/**
 * Encode in Base16 format
 * @param incoming the incoming bytes
 * @param incoming_length the length of the incoming bytes
 * @param results where to put the results
 * @param results_length the size of the buffer, and returns the actual length used
 * @returns true(1) on success
 */
int libp2p_crypto_encoding_base16_encode(const unsigned char* incoming, size_t incoming_length, unsigned char* results, size_t* results_length) {
	static const char hex[] = "0123456789abcdef";
	if (results == NULL || results_length == NULL || (incoming == NULL && incoming_length > 0))
		return 0;
	if (incoming_length > SIZE_MAX / 2 || *results_length < incoming_length * 2) {
		if (incoming_length <= SIZE_MAX / 2)
			*results_length = incoming_length * 2;
		return 0;
	}

	for (size_t i = 0; i < incoming_length; i++) {
		results[i * 2] = (unsigned char)hex[incoming[i] >> 4];
		results[i * 2 + 1] = (unsigned char)hex[incoming[i] & 0x0F];
	}
	if (*results_length > incoming_length * 2)
		results[incoming_length * 2] = '\0';
	*results_length = incoming_length * 2;
	return 1;
}

/**
 * Calculate the size of the buffer necessary to encode
 * @param incoming_length the length of the incoming value
 * @returns the size of the buffer necessary to hold the encoded bytes
 */
int libp2p_crypto_encoding_base16_encode_size(size_t incoming_length) {
	if (incoming_length > (size_t)INT_MAX / 2)
		return 0;
	return (int)(incoming_length * 2);
}

/**
 * Decode from Base16 format
 * @param incoming the incoming base16 encoded string
 * @param incoming_length the length of the incoming string (no need to include null)
 * @param results where to put the results
 * @param results_length the size of the buffer, and returns the actual length used
 * @returns true(1) on success
 */
int libp2p_crypto_encoding_base16_decode(const unsigned char* incoming, size_t incoming_length, unsigned char* results, size_t* results_length) {
	if (incoming == NULL || results == NULL || results_length == NULL)
		return 0;
	if ((incoming_length & 1) != 0)
		return 0;

	size_t needed = incoming_length / 2;
	if (*results_length < needed) {
		*results_length = needed;
		return 0;
	}

	for (size_t i = 0; i < needed; i++) {
		int hi = hex_nibble(incoming[i * 2]);
		int lo = hex_nibble(incoming[i * 2 + 1]);
		if (hi < 0 || lo < 0) {
			*results_length = 0;
			return 0;
		}
		results[i] = (unsigned char)((hi << 4) | lo);
	}
	*results_length = needed;
	return 1;
}

/**
 * Calculate the size of the buffer necessary to decode
 * @param incoming_length the length of the incoming value
 * @returns the size of the buffer necessary to hold the decoded bytes
 */
int libp2p_crypto_encoding_base16_decode_size(size_t incoming_length) {
	if (incoming_length / 2 > (size_t)INT_MAX)
		return 0;
	return (int)(incoming_length / 2);
}

