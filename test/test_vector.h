#pragma once

#include "libp2p/utils/vector.h"

int test_vector_delete_preserves_other_elements(void) {
	struct Libp2pVector* v = libp2p_utils_vector_new(4);
	if (v == NULL)
		return 0;
	int a = 1, b = 2, c = 3, d = 4;
	libp2p_utils_vector_add(v, &a);
	libp2p_utils_vector_add(v, &b);
	libp2p_utils_vector_add(v, &c);
	libp2p_utils_vector_add(v, &d);

	/* Deleting the tail must leave earlier elements intact. */
	libp2p_utils_vector_delete(v, 3);
	if (v->total != 3 || libp2p_utils_vector_get(v, 0) != &a ||
	    libp2p_utils_vector_get(v, 1) != &b || libp2p_utils_vector_get(v, 2) != &c)
		goto fail;

	/* Deleting a middle element shifts only the tail down. */
	libp2p_utils_vector_delete(v, 1);
	if (v->total != 2 || libp2p_utils_vector_get(v, 0) != &a ||
	    libp2p_utils_vector_get(v, 1) != &c)
		goto fail;

	/* Deleting the head shifts the rest down. */
	libp2p_utils_vector_delete(v, 0);
	if (v->total != 1 || libp2p_utils_vector_get(v, 0) != &c)
		goto fail;

	/* Out-of-range indices are no-ops. */
	libp2p_utils_vector_delete(v, 5);
	libp2p_utils_vector_delete(v, -1);
	if (v->total != 1 || libp2p_utils_vector_get(v, 0) != &c)
		goto fail;

	libp2p_utils_vector_free(v);
	return 1;
fail:
	libp2p_utils_vector_free(v);
	return 0;
}
