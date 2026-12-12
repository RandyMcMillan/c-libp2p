#pragma once

#include <pthread.h>
#include <stddef.h>
#include <time.h>

#include "libp2p/db/datastore.h"
#include "libp2p/peer/peer.h"
#include "libp2p/utils/vector.h"

/* Amino DHT defaults (go-libp2p-kad-dht/amino/defaults.go). */
#define LIBP2P_PROVIDER_DEFAULT_TTL_SECONDS ((time_t)(48 * 3600))
#define LIBP2P_PROVIDER_DEFAULT_MAX_ENTRIES ((size_t)4096)
#define LIBP2P_PROVIDER_MAX_RETURNED 20

/**
 * Contains a hash and the peer id of who can provide it, plus the last
 * announce time used for TTL expiration and refresh.
 */
struct ProviderEntry {
	unsigned char* hash;
	int hash_size;
	unsigned char* peer_id;
	int peer_id_size;
	time_t last_seen;
};

/**
 * Thread-safe bounded provider store. Remote ADD_PROVIDER announcements and
 * GET_PROVIDERS lookups arrive on concurrent DHT stream threads; all vector
 * access is serialized by lock.
 */
struct ProviderStore {
	struct Libp2pVector* provider_entries;
	// this is requred so we can look locally for requests
	const struct Datastore* datastore;
	const struct Libp2pPeer* local_peer;
	pthread_mutex_t lock;
	time_t ttl_seconds;
	size_t max_entries;
	unsigned int rand_seed;
};

struct ProviderStore* libp2p_providerstore_new(const struct Datastore* datastore, const struct Libp2pPeer* local_peer);

void libp2p_providerstore_free(struct ProviderStore* in);

/* Operator/test tuning. ttl_seconds <= 0 or max_entries == 0 restores defaults. */
void libp2p_providerstore_set_ttl(struct ProviderStore* store, time_t ttl_seconds);
void libp2p_providerstore_set_max_entries(struct ProviderStore* store, size_t max_entries);

/* Insert or refresh (deduplicated by hash + peer_id) a provider record. */
int libp2p_providerstore_add(struct ProviderStore* store, const unsigned char* hash, int hash_size, const unsigned char* peer_id, int peer_id_size);

/* Look up a non-expired provider (local datastore first, then remote entries). */
int libp2p_providerstore_get(struct ProviderStore* store, const unsigned char* hash, int hash_size, unsigned char** peer_id, int *peer_id_size);

/* Prune expired entries and return the remaining count. */
size_t libp2p_providerstore_count(struct ProviderStore* store);

/* Return up to max_results uniformly sampled non-expired provider peer IDs
 * for hash (Kubo shuffles providers to spread load). Caller frees each
 * (*peer_ids)[i] plus both arrays. Returns count >= 0, or -1 on bad args/OOM. */
int libp2p_providerstore_get_providers(struct ProviderStore* store, const unsigned char* hash, int hash_size,
                                       int max_results, unsigned char*** peer_ids, int** peer_id_sizes);

/* Snapshot the distinct hashes announced by self_id (for reprovide) without
 * exposing the unlocked vector. Caller frees each (*hashes)[i] and both
 * arrays. Returns count >= 0, or -1 on bad args/OOM. */
int libp2p_providerstore_own_hashes(struct ProviderStore* store, const unsigned char* self_id, int self_id_size,
                                    unsigned char*** hashes, int** hash_sizes);
