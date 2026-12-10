#pragma once

#include <string.h>

#include "libp2p/crypto/encoding/base16.h"

int test_base16_strict_decode_and_lengths(void) {
	const unsigned char raw[] = { 0x00, 0x12, 0xAB, 0xFF };
	unsigned char enc[16];
	size_t enc_len = sizeof(enc);
	if (!libp2p_crypto_encoding_base16_encode(raw, sizeof(raw), enc, &enc_len))
		return 0;
	if (enc_len != 8 || memcmp(enc, "0012abff", 8) != 0)
		return 0;

	unsigned char dec[8];
	size_t dec_len = sizeof(dec);
	if (!libp2p_crypto_encoding_base16_decode(enc, enc_len, dec, &dec_len))
		return 0;
	if (dec_len != sizeof(raw) || memcmp(dec, raw, sizeof(raw)) != 0)
		return 0;

	/* odd length, non-hex digits, and 0x-prefix must all be rejected */
	const char odd[] = "abc";
	dec_len = sizeof(dec);
	if (libp2p_crypto_encoding_base16_decode((const unsigned char*)odd, 3, dec, &dec_len) != 0)
		return 0;

	const char bad[] = "0x12";
	dec_len = sizeof(dec);
	if (libp2p_crypto_encoding_base16_decode((const unsigned char*)bad, 4, dec, &dec_len) != 0)
		return 0;

	const char bad2[] = "zz";
	dec_len = sizeof(dec);
	if (libp2p_crypto_encoding_base16_decode((const unsigned char*)bad2, 2, dec, &dec_len) != 0)
		return 0;

	if (libp2p_crypto_encoding_base16_encode_size((size_t)1 << 32) != 0)
		return 0;
	return 1;
}
