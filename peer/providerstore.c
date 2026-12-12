#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "libp2p/peer/providerstore.h"
#include "libp2p/utils/vector.h"
#include "libp2p/utils/logger.h"

/***
 * Stores hashes, and peers where you can possibly get them.
 * Mirrors go-libp2p-kad-dht's ProviderManager semantics: records expire
 * after ProvideValidity (48h), repeat ADD_PROVIDERs refresh in place, and
 * reads return a random sample so load spreads across providers.
 */

struct ProviderStore* libp2p_providerstore_new(const struct Datastore* datastore, const struct Libp2pPeer* local_peer) {
	struct ProviderStore* out = (struct ProviderStore*)calloc(1, sizeof(struct ProviderStore));
	if (out != NULL) {
		out->datastore = datastore;
		out->local_peer = local_peer;
		out->provider_entries = libp2p_utils_vector_new(4);
		if (out->provider_entries == NULL) {
			free(out);
			return NULL;
		}
		pthread_mutex_init(&out->lock, NULL);
		out->ttl_seconds = LIBP2P_PROVIDER_DEFAULT_TTL_SECONDS;
		out->max_entries = LIBP2P_PROVIDER_DEFAULT_MAX_ENTRIES;
		out->rand_seed = (unsigned int)(time(NULL) ^ (uintptr_t)out ^ (unsigned int)getpid());
	}
	return out;
}

void libp2p_providerstore_entry_free(struct ProviderEntry* in) {
	if (in != NULL) {
		if (in->hash != NULL) {
			free(in->hash);
			in->hash_size = 0;
		}
		if (in->peer_id != NULL) {
			free(in->peer_id);
			in->peer_id_size = 0;
		}
		free(in);
	}
}

void libp2p_providerstore_free(struct ProviderStore* in) {
	if (in != NULL) {
		pthread_mutex_lock(&in->lock);
		for (int i = 0; i < in->provider_entries->total; i++) {
			struct ProviderEntry* entry = (struct ProviderEntry*)libp2p_utils_vector_get(in->provider_entries, i);
			libp2p_providerstore_entry_free(entry);
		}
		libp2p_utils_vector_free(in->provider_entries);
		in->provider_entries = NULL;
		pthread_mutex_unlock(&in->lock);
		pthread_mutex_destroy(&in->lock);
		free(in);
	}
}

void libp2p_providerstore_set_ttl(struct ProviderStore* store, time_t ttl_seconds) {
	if (store == NULL)
		return;
	pthread_mutex_lock(&store->lock);
	store->ttl_seconds = ttl_seconds > 0 ? ttl_seconds : LIBP2P_PROVIDER_DEFAULT_TTL_SECONDS;
	pthread_mutex_unlock(&store->lock);
}

void libp2p_providerstore_set_max_entries(struct ProviderStore* store, size_t max_entries) {
	if (store == NULL)
		return;
	pthread_mutex_lock(&store->lock);
	store->max_entries = max_entries > 0 ? max_entries : LIBP2P_PROVIDER_DEFAULT_MAX_ENTRIES;
	pthread_mutex_unlock(&store->lock);
}

/* Caller holds store->lock. */
static void providerstore_prune_expired_locked(struct ProviderStore* store, time_t now) {
	if (store->provider_entries == NULL)
		return;
	for (int i = 0; i < store->provider_entries->total;) {
		struct ProviderEntry* e = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, i);
		/* A backward clock step must not expire fresh records. */
		if (e != NULL && now >= e->last_seen && (now - e->last_seen) > store->ttl_seconds) {
			libp2p_utils_vector_delete(store->provider_entries, i);
			libp2p_providerstore_entry_free(e);
			continue;
		}
		i++;
	}
}

/* Caller holds store->lock. Evicts the oldest record when at capacity. */
static void providerstore_evict_oldest_locked(struct ProviderStore* store) {
	int oldest_idx = -1;
	time_t oldest_seen = 0;
	for (int i = 0; i < store->provider_entries->total; i++) {
		struct ProviderEntry* e = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, i);
		if (e != NULL && (oldest_idx < 0 || e->last_seen < oldest_seen)) {
			oldest_idx = i;
			oldest_seen = e->last_seen;
		}
	}
	if (oldest_idx >= 0) {
		struct ProviderEntry* e = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, oldest_idx);
		libp2p_utils_vector_delete(store->provider_entries, oldest_idx);
		libp2p_providerstore_entry_free(e);
	}
}

int libp2p_providerstore_add(struct ProviderStore* store, const unsigned char* hash, int hash_size, const unsigned char* peer_id, int peer_id_size) {
	if (store == NULL || hash == NULL || peer_id == NULL || hash_size <= 0 || peer_id_size <= 0)
		return 0;
	if (libp2p_logger_watching_class("providerstore")) {
		char peer_str[128];
		size_t n = (size_t)peer_id_size < sizeof(peer_str) - 1 ? (size_t)peer_id_size : sizeof(peer_str) - 1;
		memcpy(peer_str, peer_id, n);
		peer_str[n] = 0;
		libp2p_logger_debug("providerstore", "Adding hash (%d bytes) to providerstore for %s\n", hash_size, peer_str);
	}

	time_t now = time(NULL);
	pthread_mutex_lock(&store->lock);
	if (store->provider_entries == NULL) {
		pthread_mutex_unlock(&store->lock);
		return 0;
	}
	providerstore_prune_expired_locked(store, now);

	/* Repeat announces (reprovide / rendezvous) refresh in place rather than
	 * appending duplicates on every pass. */
	for (int i = 0; i < store->provider_entries->total; i++) {
		struct ProviderEntry* e = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, i);
		if (e != NULL && e->hash_size == hash_size && e->peer_id_size == peer_id_size &&
		    memcmp(e->hash, hash, (size_t)hash_size) == 0 &&
		    memcmp(e->peer_id, peer_id, (size_t)peer_id_size) == 0) {
			e->last_seen = now;
			pthread_mutex_unlock(&store->lock);
			return 1;
		}
	}

	if ((size_t)store->provider_entries->total >= store->max_entries)
		providerstore_evict_oldest_locked(store);

	struct ProviderEntry* entry = (struct ProviderEntry*)calloc(1, sizeof(struct ProviderEntry));
	if (entry == NULL) {
		pthread_mutex_unlock(&store->lock);
		return 0;
	}
	entry->hash = malloc((size_t)hash_size);
	entry->peer_id = malloc((size_t)peer_id_size);
	if (entry->hash == NULL || entry->peer_id == NULL) {
		libp2p_providerstore_entry_free(entry);
		pthread_mutex_unlock(&store->lock);
		return 0;
	}
	memcpy(entry->hash, hash, (size_t)hash_size);
	entry->hash_size = hash_size;
	memcpy(entry->peer_id, peer_id, (size_t)peer_id_size);
	entry->peer_id_size = peer_id_size;
	entry->last_seen = now;
	libp2p_utils_vector_add(store->provider_entries, entry);
	pthread_mutex_unlock(&store->lock);
	return 1;
}

int libp2p_providerstore_get(struct ProviderStore* store, const unsigned char* hash, int hash_size, unsigned char** peer_id, int *peer_id_size) {
	if (store == NULL || hash == NULL || peer_id == NULL || peer_id_size == NULL || hash_size <= 0)
		return 0;
	/* can I provide it locally? */
	if (store->datastore != NULL && store->datastore->datastore_get != NULL && store->local_peer != NULL) {
		struct DatastoreRecord* datastore_record = NULL;
		if (store->datastore->datastore_get((unsigned char*)hash, hash_size, &datastore_record, store->datastore)) {
			*peer_id = malloc(store->local_peer->id_size);
			if (*peer_id == NULL)
				return 0;
			*peer_id_size = store->local_peer->id_size;
			memcpy(*peer_id, store->local_peer->id, *peer_id_size);
			libp2p_datastore_record_free(datastore_record);
			return 1;
		}
	}

	pthread_mutex_lock(&store->lock);
	providerstore_prune_expired_locked(store, time(NULL));
	for (int i = 0; store->provider_entries != NULL && i < store->provider_entries->total; i++) {
		struct ProviderEntry* current = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, i);
		if (current != NULL && current->hash_size == hash_size && memcmp(current->hash, hash, (size_t)hash_size) == 0) {
			unsigned char* copy = malloc((size_t)current->peer_id_size);
			if (copy == NULL)
				break;
			memcpy(copy, current->peer_id, (size_t)current->peer_id_size);
			*peer_id = copy;
			*peer_id_size = current->peer_id_size;
			pthread_mutex_unlock(&store->lock);
			return 1;
		}
	}
	pthread_mutex_unlock(&store->lock);
	return 0;
}

size_t libp2p_providerstore_count(struct ProviderStore* store) {
	if (store == NULL)
		return 0;
	pthread_mutex_lock(&store->lock);
	providerstore_prune_expired_locked(store, time(NULL));
	size_t n = store->provider_entries != NULL ? (size_t)store->provider_entries->total : 0;
	pthread_mutex_unlock(&store->lock);
	return n;
}

int libp2p_providerstore_get_providers(struct ProviderStore* store, const unsigned char* hash, int hash_size,
                                       int max_results, unsigned char*** peer_ids, int** peer_id_sizes) {
	if (store == NULL || hash == NULL || hash_size <= 0 || peer_ids == NULL || peer_id_sizes == NULL)
		return -1;
	*peer_ids = NULL;
	*peer_id_sizes = NULL;
	if (max_results <= 0)
		return 0;
	if (max_results > LIBP2P_PROVIDER_DEFAULT_MAX_ENTRIES)
		max_results = LIBP2P_PROVIDER_DEFAULT_MAX_ENTRIES;

	struct ProviderEntry** sampled = (struct ProviderEntry**)calloc((size_t)max_results, sizeof(struct ProviderEntry*));
	if (sampled == NULL)
		return -1;

	pthread_mutex_lock(&store->lock);
	providerstore_prune_expired_locked(store, time(NULL));
	/* Reservoir sampling: uniform random subset of up to max_results in one
	 * pass, matching Kubo's shuffle-before-truncate without O(N) scratch. */
	int seen = 0;
	for (int i = 0; store->provider_entries != NULL && i < store->provider_entries->total; i++) {
		struct ProviderEntry* cur = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, i);
		if (cur == NULL || cur->hash_size != hash_size || memcmp(cur->hash, hash, (size_t)hash_size) != 0)
			continue;
		if (seen < max_results) {
			sampled[seen] = cur;
		} else {
			unsigned int j = (unsigned int)rand_r(&store->rand_seed) % (unsigned int)(seen + 1);
			if (j < (unsigned int)max_results)
				sampled[j] = cur;
		}
		seen++;
	}

	int count = seen < max_results ? seen : max_results;
	unsigned char** ids = NULL;
	int* sizes = NULL;
	if (count > 0) {
		ids = (unsigned char**)calloc((size_t)count, sizeof(unsigned char*));
		sizes = (int*)calloc((size_t)count, sizeof(int));
		if (ids == NULL || sizes == NULL) {
			for (int i = 0; ids != NULL && i < count; i++)
				free(ids[i]);
			free(ids);
			free(sizes);
			free(sampled);
			pthread_mutex_unlock(&store->lock);
			return -1;
		}
		for (int i = 0; i < count; i++) {
			ids[i] = malloc((size_t)sampled[i]->peer_id_size);
			if (ids[i] == NULL) {
				for (int k = 0; k < i; k++)
					free(ids[k]);
				free(ids);
				free(sizes);
				free(sampled);
				pthread_mutex_unlock(&store->lock);
				return -1;
			}
			memcpy(ids[i], sampled[i]->peer_id, (size_t)sampled[i]->peer_id_size);
			sizes[i] = sampled[i]->peer_id_size;
		}
	}
	pthread_mutex_unlock(&store->lock);
	free(sampled);
	*peer_ids = ids;
	*peer_id_sizes = sizes;
	return count;
}

int libp2p_providerstore_own_hashes(struct ProviderStore* store, const unsigned char* self_id, int self_id_size,
                                    unsigned char*** hashes, int** hash_sizes) {
	if (store == NULL || self_id == NULL || self_id_size <= 0 || hashes == NULL || hash_sizes == NULL)
		return -1;
	*hashes = NULL;
	*hash_sizes = NULL;

	pthread_mutex_lock(&store->lock);
	providerstore_prune_expired_locked(store, time(NULL));
	int total = store->provider_entries != NULL ? store->provider_entries->total : 0;
	unsigned char** out_hashes = NULL;
	int* out_sizes = NULL;
	int count = 0;
	if (total > 0) {
		out_hashes = (unsigned char**)calloc((size_t)total, sizeof(unsigned char*));
		out_sizes = (int*)calloc((size_t)total, sizeof(int));
		if (out_hashes == NULL || out_sizes == NULL) {
			free(out_hashes);
			free(out_sizes);
			pthread_mutex_unlock(&store->lock);
			return -1;
		}
	}
	for (int i = 0; i < total; i++) {
		struct ProviderEntry* e = (struct ProviderEntry*)libp2p_utils_vector_get(store->provider_entries, i);
		if (e == NULL || e->hash == NULL || e->hash_size <= 0 ||
		    e->peer_id_size != self_id_size || memcmp(e->peer_id, self_id, (size_t)self_id_size) != 0)
			continue;
		out_hashes[count] = malloc((size_t)e->hash_size);
		if (out_hashes[count] == NULL) {
			for (int k = 0; k < count; k++)
				free(out_hashes[k]);
			free(out_hashes);
			free(out_sizes);
			pthread_mutex_unlock(&store->lock);
			return -1;
		}
		memcpy(out_hashes[count], e->hash, (size_t)e->hash_size);
		out_sizes[count] = e->hash_size;
		count++;
	}
	pthread_mutex_unlock(&store->lock);
	*hashes = out_hashes;
	*hash_sizes = out_sizes;
	return count;
}
