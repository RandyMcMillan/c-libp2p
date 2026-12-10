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

int test_thpool_multi_pool_isolation(void) {
	threadpool p1 = thpool_init(2);
	threadpool p2 = thpool_init(2);
	if (p1 == NULL || p2 == NULL) {
		thpool_destroy(p1);
		thpool_destroy(p2);
		return 0;
	}
	struct thpool_test_counter c1 = { PTHREAD_MUTEX_INITIALIZER, 0 };
	struct thpool_test_counter c2 = { PTHREAD_MUTEX_INITIALIZER, 0 };
	for (int i = 0; i < 16; i++)
		thpool_add_work(p1, thpool_test_incr_counter, &c1);
	thpool_wait(p1);
	thpool_destroy(p1);
	for (int i = 0; i < 32; i++)
		thpool_add_work(p2, thpool_test_incr_counter, &c2);
	thpool_wait(p2);
	int ok = (c1.count == 16 && c2.count == 32);
	thpool_destroy(p2);
	pthread_mutex_destroy(&c1.mtx);
	pthread_mutex_destroy(&c2.mtx);
	return ok;
}
