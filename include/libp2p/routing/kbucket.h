#pragma once

#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "libp2p/peer/peer.h"

/* Amino DHT routing table parameters (go-libp2p-kad-dht/amino/defaults.go). */
#define LIBP2P_KBUCKET_KEY_SIZE 32
#define LIBP2P_KBUCKET_BUCKET_SIZE 20
#define LIBP2P_KBUCKET_REPLACEMENTS 20

struct KBucketEntry {
	char* peer_id; /* NUL-terminated base58 copy owned by the entry */
	size_t peer_id_size;
	uint8_t key[LIBP2P_KBUCKET_KEY_SIZE];
	time_t last_seen;
};

struct KBucket {
	/* MRU at index 0, LRU at count - 1. */
	struct KBucketEntry* entries[LIBP2P_KBUCKET_BUCKET_SIZE];
	int count;
	/* Spillover candidates when the bucket is full (MRU -> LRU). */
	struct KBucketEntry* replacements[LIBP2P_KBUCKET_REPLACEMENTS];
	int replacement_count;
};

/**
 * Thread-safe Kademlia routing table: 256 buckets by common-prefix-length
 * to the local node's 32-byte key, K=20 live entries + K=20 replacements
 * per bucket. Node keys follow go-libp2p-kad-dht: the 32-byte digest of a
 * SHA2-256 multihash directly, or SHA-256 of any other multihash.
 */
struct KBucketTable {
	uint8_t self_key[LIBP2P_KBUCKET_KEY_SIZE];
	char* self_id;
	size_t self_id_size;
	struct KBucket buckets[256];
	size_t total_peers;
	pthread_mutex_t lock;
};

/* Derive the 32-byte routing key from a peer ID (is_base58 != 0) or a raw
 * multihash/wire key (is_base58 == 0). Returns 1 on success, 0 on bad input. */
int libp2p_kbucket_node_key(const unsigned char* id, size_t id_size, int is_base58,
                            uint8_t out[LIBP2P_KBUCKET_KEY_SIZE]);

struct KBucketTable* libp2p_kbucket_table_new(const struct Libp2pPeer* local_peer);
void libp2p_kbucket_table_free(struct KBucketTable* table);

/* Insert or refresh a remote peer (base58 peer_id). Self-inserts are ignored. */
int libp2p_kbucket_add(struct KBucketTable* table, const unsigned char* peer_id, size_t peer_id_size);

/* Promote a replacement candidate into its bucket (e.g. after a successful
 * ping/dial when the bucket was full). */
int libp2p_kbucket_promote(struct KBucketTable* table, const unsigned char* peer_id, size_t peer_id_size);

/* Remove a dead peer; promotes the bucket's MRU replacement if present. */
int libp2p_kbucket_remove(struct KBucketTable* table, const unsigned char* peer_id, size_t peer_id_size);

/* Copy up to max_results peer IDs closest to target (base58 peer ID when
 * target_is_base58 != 0, else raw multihash/wire key), ordered nearest
 * first. Caller frees each (*out_peer_ids)[i] and the array. Returns count
 * >= 0, or -1 on bad args/OOM. */
int libp2p_kbucket_closest(struct KBucketTable* table, const unsigned char* target, size_t target_size,
                           int target_is_base58, int max_results, char*** out_peer_ids);

size_t libp2p_kbucket_count(struct KBucketTable* table);
