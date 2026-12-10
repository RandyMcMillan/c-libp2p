#pragma once

#include <pthread.h>

#include "libp2p/utils/thread_pool.h"

struct thpool_test_counter {
	pthread_mutex_t mtx;
	int count;
};

static void thpool_test_incr_counter(void* arg) {
	struct thpool_test_counter* c = (struct thpool_test_counter*)arg;
	pthread_mutex_lock(&c->mtx);
	c->count += 1;
	pthread_mutex_unlock(&c->mtx);
}

int test_thpool_runs_jobs_and_destroys(void) {
	threadpool tp = thpool_init(4);
	if (tp == NULL)
		return 0;
	struct thpool_test_counter c;
	pthread_mutex_init(&c.mtx, NULL);
	c.count = 0;
	for (int i = 0; i < 64; i++) {
		if (thpool_add_work(tp, thpool_test_incr_counter, &c) != 0) {
			thpool_destroy(tp);
			pthread_mutex_destroy(&c.mtx);
			return 0;
		}
	}
	thpool_wait(tp);
	int ok = (c.count == 64);
	thpool_destroy(tp);
	pthread_mutex_destroy(&c.mtx);
	return ok;
}
