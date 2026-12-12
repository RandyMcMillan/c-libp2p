#include <stdlib.h>
#include <string.h>

#include "libp2p/crypto/sha256.h"
#include "libp2p/routing/kbucket.h"
#include "multiaddr/multiaddr.h"
#include "multiaddr/base58.h"

int libp2p_kbucket_node_key(const unsigned char* id, size_t id_size, int is_base58,
                            uint8_t out[LIBP2P_KBUCKET_KEY_SIZE]) {
	if (id == NULL || id_size == 0 || out == NULL)
		return 0;

	unsigned char raw[512];
	size_t raw_len = 0;
	if (is_base58 && id_size < 120 && memchr(id, 0, id_size) == NULL) {
		char idstr[128];
		memcpy(idstr, id, id_size);
		idstr[id_size] = '\0';
		size_t max = multiaddr_encoding_base58_decode_max_size((const unsigned char*)idstr);
		if (max > 0 && max <= sizeof(raw)) {
			unsigned char* dst = raw;
			size_t cap = sizeof(raw);
			if (multiaddr_encoding_base58_decode(idstr, id_size, &dst, &cap) && cap > 0)
				raw_len = cap;
		}
	}
	if (raw_len == 0) {
		if (id_size > sizeof(raw))
			return 0;
		memcpy(raw, id, id_size);
		raw_len = id_size;
	}

	/* Amino fast path: SHA2-256 multihash (0x12 0x20 || 32-byte digest). */
	if (raw_len == 34 && raw[0] == 0x12 && raw[1] == 0x20) {
		memcpy(out, raw + 2, LIBP2P_KBUCKET_KEY_SIZE);
		return 1;
	}
	if (raw_len == LIBP2P_KBUCKET_KEY_SIZE) {
		memcpy(out, raw, LIBP2P_KBUCKET_KEY_SIZE);
		return 1;
	}
	return libp2p_crypto_hashing_sha256(raw, raw_len, out) ? 1 : 0;
}

static struct KBucketEntry* kbucket_entry_new(const unsigned char* peer_id, size_t peer_id_size,
                                              const uint8_t key[LIBP2P_KBUCKET_KEY_SIZE], time_t now) {
	struct KBucketEntry* e = (struct KBucketEntry*)calloc(1, sizeof(*e));
	if (e == NULL)
		return NULL;
	e->peer_id = (char*)malloc(peer_id_size + 1);
	if (e->peer_id == NULL) {
		free(e);
		return NULL;
	}
	memcpy(e->peer_id, peer_id, peer_id_size);
	e->peer_id[peer_id_size] = '\0';
	e->peer_id_size = peer_id_size;
	memcpy(e->key, key, LIBP2P_KBUCKET_KEY_SIZE);
	e->last_seen = now;
	return e;
}

static void kbucket_entry_free(struct KBucketEntry* e) {
	if (e != NULL) {
		free(e->peer_id);
		free(e);
	}
}

static int kbucket_cpl(const uint8_t a[LIBP2P_KBUCKET_KEY_SIZE],
                       const uint8_t b[LIBP2P_KBUCKET_KEY_SIZE]) {
	for (int i = 0; i < LIBP2P_KBUCKET_KEY_SIZE; i++) {
		uint8_t x = (uint8_t)(a[i] ^ b[i]);
		if (x != 0) {
			int bits = 0;
			while ((x & 0x80) == 0) {
				bits++;
				x <<= 1;
			}
			return i * 8 + bits;
		}
	}
	return LIBP2P_KBUCKET_KEY_SIZE * 8;
}

/* Remove entry at pos (0 <= pos < count), shifting the tail left. */
static struct KBucketEntry* kbucket_take_at(struct KBucketEntry** arr, int* count, int pos) {
	struct KBucketEntry* e = arr[pos];
	for (int i = pos; i + 1 < *count; i++)
		arr[i] = arr[i + 1];
	(*count)--;
	arr[*count] = NULL;
	return e;
}

static void kbucket_insert_mru(struct KBucketEntry** arr, int* count, int max,
                               struct KBucketEntry* e) {
	for (int i = *count; i > 0; i--)
		arr[i] = arr[i - 1];
	arr[0] = e;
	(*count)++;
	if (*count > max) {
		kbucket_entry_free(arr[max]);
		arr[max] = NULL;
		*count = max;
	}
}

struct KBucketTable* libp2p_kbucket_table_new(const struct Libp2pPeer* local_peer) {
	if (local_peer == NULL || local_peer->id == NULL || local_peer->id_size == 0)
		return NULL;
	struct KBucketTable* t = (struct KBucketTable*)calloc(1, sizeof(*t));
	if (t == NULL)
		return NULL;
	if (!libp2p_kbucket_node_key((const unsigned char*)local_peer->id, local_peer->id_size, 1, t->self_key)) {
		free(t);
		return NULL;
	}
	t->self_id = (char*)malloc(local_peer->id_size + 1);
	if (t->self_id == NULL) {
		free(t);
		return NULL;
	}
	memcpy(t->self_id, local_peer->id, local_peer->id_size);
	t->self_id[local_peer->id_size] = '\0';
	t->self_id_size = local_peer->id_size;
	pthread_mutex_init(&t->lock, NULL);
	return t;
}

void libp2p_kbucket_table_free(struct KBucketTable* table) {
	if (table == NULL)
		return;
	pthread_mutex_lock(&table->lock);
	for (int b = 0; b < 256; b++) {
		struct KBucket* bk = &table->buckets[b];
		for (int i = 0; i < bk->count; i++)
			kbucket_entry_free(bk->entries[i]);
		for (int i = 0; i < bk->replacement_count; i++)
			kbucket_entry_free(bk->replacements[i]);
	}
	pthread_mutex_unlock(&table->lock);
	pthread_mutex_destroy(&table->lock);
	free(table->self_id);
	free(table);
}

int libp2p_kbucket_add(struct KBucketTable* table, const unsigned char* peer_id, size_t peer_id_size) {
	if (table == NULL || peer_id == NULL || peer_id_size == 0)
		return 0;
	if (peer_id_size == table->self_id_size && memcmp(peer_id, table->self_id, peer_id_size) == 0)
		return 0;

	uint8_t key[LIBP2P_KBUCKET_KEY_SIZE];
	if (!libp2p_kbucket_node_key(peer_id, peer_id_size, 1, key))
		return 0;
	if (memcmp(key, table->self_key, LIBP2P_KBUCKET_KEY_SIZE) == 0)
		return 0;

	int cpl = kbucket_cpl(table->self_key, key);
	if (cpl >= 256)
		return 0;

	time_t now = time(NULL);
	pthread_mutex_lock(&table->lock);
	struct KBucket* bk = &table->buckets[cpl];
	for (int i = 0; i < bk->count; i++) {
		if (bk->entries[i]->peer_id_size == peer_id_size &&
		    memcmp(bk->entries[i]->peer_id, peer_id, peer_id_size) == 0) {
			struct KBucketEntry* e = kbucket_take_at(bk->entries, &bk->count, i);
			e->last_seen = now;
			kbucket_insert_mru(bk->entries, &bk->count, LIBP2P_KBUCKET_BUCKET_SIZE, e);
			pthread_mutex_unlock(&table->lock);
			return 1;
		}
	}
	for (int i = 0; i < bk->replacement_count; i++) {
		if (bk->replacements[i]->peer_id_size == peer_id_size &&
		    memcmp(bk->replacements[i]->peer_id, peer_id, peer_id_size) == 0) {
			struct KBucketEntry* e = kbucket_take_at(bk->replacements, &bk->replacement_count, i);
			e->last_seen = now;
			kbucket_insert_mru(bk->replacements, &bk->replacement_count, LIBP2P_KBUCKET_REPLACEMENTS, e);
			pthread_mutex_unlock(&table->lock);
			return 1;
		}
	}

	struct KBucketEntry* e = kbucket_entry_new(peer_id, peer_id_size, key, now);
	if (e == NULL) {
		pthread_mutex_unlock(&table->lock);
		return 0;
	}
	if (bk->count < LIBP2P_KBUCKET_BUCKET_SIZE) {
		kbucket_insert_mru(bk->entries, &bk->count, LIBP2P_KBUCKET_BUCKET_SIZE, e);
		table->total_peers++;
	} else {
		kbucket_insert_mru(bk->replacements, &bk->replacement_count, LIBP2P_KBUCKET_REPLACEMENTS, e);
	}
	pthread_mutex_unlock(&table->lock);
	return 1;
}

int libp2p_kbucket_promote(struct KBucketTable* table, const unsigned char* peer_id, size_t peer_id_size) {
	if (table == NULL || peer_id == NULL || peer_id_size == 0)
		return 0;
	uint8_t key[LIBP2P_KBUCKET_KEY_SIZE];
	if (!libp2p_kbucket_node_key(peer_id, peer_id_size, 1, key))
		return 0;
	int cpl = kbucket_cpl(table->self_key, key);
	if (cpl >= 256)
		return 0;

	pthread_mutex_lock(&table->lock);
	struct KBucket* bk = &table->buckets[cpl];
	for (int i = 0; i < bk->count; i++) {
		if (bk->entries[i]->peer_id_size == peer_id_size &&
		    memcmp(bk->entries[i]->peer_id, peer_id, peer_id_size) == 0) {
			bk->entries[i]->last_seen = time(NULL);
			pthread_mutex_unlock(&table->lock);
			return 1;
		}
	}
	if (bk->count >= LIBP2P_KBUCKET_BUCKET_SIZE) {
		pthread_mutex_unlock(&table->lock);
		return 0;
	}
	for (int i = 0; i < bk->replacement_count; i++) {
		if (bk->replacements[i]->peer_id_size == peer_id_size &&
		    memcmp(bk->replacements[i]->peer_id, peer_id, peer_id_size) == 0) {
			struct KBucketEntry* e = kbucket_take_at(bk->replacements, &bk->replacement_count, i);
			e->last_seen = time(NULL);
			kbucket_insert_mru(bk->entries, &bk->count, LIBP2P_KBUCKET_BUCKET_SIZE, e);
			table->total_peers++;
			pthread_mutex_unlock(&table->lock);
			return 1;
		}
	}
	pthread_mutex_unlock(&table->lock);
	return 0;
}

int libp2p_kbucket_remove(struct KBucketTable* table, const unsigned char* peer_id, size_t peer_id_size) {
	if (table == NULL || peer_id == NULL || peer_id_size == 0)
		return 0;
	uint8_t key[LIBP2P_KBUCKET_KEY_SIZE];
	if (!libp2p_kbucket_node_key(peer_id, peer_id_size, 1, key))
		return 0;
	int cpl = kbucket_cpl(table->self_key, key);
	if (cpl >= 256)
		return 0;

	pthread_mutex_lock(&table->lock);
	struct KBucket* bk = &table->buckets[cpl];
	for (int i = 0; i < bk->count; i++) {
		if (bk->entries[i]->peer_id_size == peer_id_size &&
		    memcmp(bk->entries[i]->peer_id, peer_id, peer_id_size) == 0) {
			struct KBucketEntry* dead = kbucket_take_at(bk->entries, &bk->count, i);
			kbucket_entry_free(dead);
			table->total_peers--;
			if (bk->replacement_count > 0) {
				struct KBucketEntry* next = kbucket_take_at(bk->replacements, &bk->replacement_count, 0);
				next->last_seen = time(NULL);
				kbucket_insert_mru(bk->entries, &bk->count, LIBP2P_KBUCKET_BUCKET_SIZE, next);
				table->total_peers++;
			}
			pthread_mutex_unlock(&table->lock);
			return 1;
		}
	}
	for (int i = 0; i < bk->replacement_count; i++) {
		if (bk->replacements[i]->peer_id_size == peer_id_size &&
		    memcmp(bk->replacements[i]->peer_id, peer_id, peer_id_size) == 0) {
			struct KBucketEntry* dead = kbucket_take_at(bk->replacements, &bk->replacement_count, i);
			kbucket_entry_free(dead);
			pthread_mutex_unlock(&table->lock);
			return 1;
		}
	}
	pthread_mutex_unlock(&table->lock);
	return 0;
}

static int kbucket_xor_cmp(const uint8_t a[LIBP2P_KBUCKET_KEY_SIZE],
                           const uint8_t b[LIBP2P_KBUCKET_KEY_SIZE],
                           const uint8_t target[LIBP2P_KBUCKET_KEY_SIZE]) {
	for (int i = 0; i < LIBP2P_KBUCKET_KEY_SIZE; i++) {
		uint8_t da = (uint8_t)(a[i] ^ target[i]);
		uint8_t db = (uint8_t)(b[i] ^ target[i]);
		if (da != db)
			return da < db ? -1 : 1;
	}
	return 0;
}

int libp2p_kbucket_closest(struct KBucketTable* table, const unsigned char* target, size_t target_size,
                           int target_is_base58, int max_results, char*** out_peer_ids) {
	if (table == NULL || target == NULL || target_size == 0 || out_peer_ids == NULL)
		return -1;
	*out_peer_ids = NULL;
	if (max_results <= 0)
		return 0;

	uint8_t tkey[LIBP2P_KBUCKET_KEY_SIZE];
	if (!libp2p_kbucket_node_key(target, target_size, target_is_base58, tkey))
		return -1;

	pthread_mutex_lock(&table->lock);
	struct KBucketEntry** best = (struct KBucketEntry**)calloc((size_t)max_results, sizeof(*best));
	if (best == NULL) {
		pthread_mutex_unlock(&table->lock);
		return -1;
	}
	int found = 0;
	for (int b = 0; b < 256; b++) {
		struct KBucket* bk = &table->buckets[b];
		for (int i = 0; i < bk->count; i++) {
			struct KBucketEntry* e = bk->entries[i];
			if (found < max_results) {
				int pos = found;
				while (pos > 0 && kbucket_xor_cmp(best[pos - 1]->key, e->key, tkey) > 0) {
					best[pos] = best[pos - 1];
					pos--;
				}
				best[pos] = e;
				found++;
			} else if (kbucket_xor_cmp(e->key, best[max_results - 1]->key, tkey) < 0) {
				int pos = max_results - 1;
				while (pos > 0 && kbucket_xor_cmp(best[pos - 1]->key, e->key, tkey) > 0) {
					best[pos] = best[pos - 1];
					pos--;
				}
				best[pos] = e;
			}
		}
	}

	char** ids = NULL;
	if (found > 0) {
		ids = (char**)calloc((size_t)found, sizeof(char*));
		if (ids == NULL) {
			free(best);
			pthread_mutex_unlock(&table->lock);
			return -1;
		}
		for (int i = 0; i < found; i++) {
			ids[i] = strdup(best[i]->peer_id);
			if (ids[i] == NULL) {
				for (int k = 0; k < i; k++)
					free(ids[k]);
				free(ids);
				free(best);
				pthread_mutex_unlock(&table->lock);
				return -1;
			}
		}
	}
	free(best);
	pthread_mutex_unlock(&table->lock);
	*out_peer_ids = ids;
	return found;
}

size_t libp2p_kbucket_count(struct KBucketTable* table) {
	if (table == NULL)
		return 0;
	pthread_mutex_lock(&table->lock);
	size_t n = table->total_peers;
	pthread_mutex_unlock(&table->lock);
	return n;
}
