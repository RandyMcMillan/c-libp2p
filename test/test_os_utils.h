#pragma once

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "libp2p/os/utils.h"

int test_os_utils_gmtime_utc(void) {
	const char* old_tz = getenv("TZ");
	char* saved_tz = old_tz != NULL ? strdup(old_tz) : NULL;
	setenv("TZ", "America/Los_Angeles", 1);
	tzset();

	time_t before = time(NULL);
	unsigned long long got = os_utils_gmtime();
	time_t after = time(NULL);

	if (saved_tz != NULL) {
		setenv("TZ", saved_tz, 1);
		free(saved_tz);
	} else {
		unsetenv("TZ");
	}
	tzset();

	long long diff1 = (long long)got - (long long)before;
	long long diff2 = (long long)got - (long long)after;
	if (diff1 < -1 || diff2 > 1) {
		fprintf(stderr, "os_utils_gmtime skewed under non-UTC TZ: got=%llu before=%lld after=%lld\n",
				got, (long long)before, (long long)after);
		return 0;
	}
	return 1;
}

int test_os_utils_filepath_join_bounds(void) {
	char buf[16];
	/* "ab" + "/" + "cd" + NUL = 6 bytes: 5 must fail, 6 must succeed */
	if (os_utils_filepath_join("ab", "cd", buf, 5) != 0)
		return 0;
	if (!os_utils_filepath_join("ab", "cd", buf, 6))
		return 0;
	if (strcmp(buf, "ab/cd") != 0)
		return 0;
	/* "ab/" + "/cd" + NUL = 7 bytes: 6 must fail, 7 must succeed */
	if (os_utils_filepath_join("ab/", "/cd", buf, 6) != 0)
		return 0;
	if (!os_utils_filepath_join("ab/", "/cd", buf, 7))
		return 0;
	if (strcmp(buf, "ab//cd") != 0)
		return 0;
	if (!os_utils_filepath_join("", "cd", buf, 3))
		return 0;
	if (strcmp(buf, "cd") != 0)
		return 0;
	if (os_utils_filepath_join(NULL, "cd", buf, sizeof(buf)) != 0)
		return 0;
	return 1;
}

int test_os_utils_strnstr_bounded(void) {
	const char wire[] = { '/','i','p','f','s','\0','x','/','k','a','d' };
	if (strnstr("abc", "abcdef", 3) != NULL)
		return 0;
	if (strnstr(wire, "/kad", sizeof(wire)) != wire + 7)
		return 0;
	if (strnstr(wire, "/ipfs", 5) != wire)
		return 0;
	if (strnstr(wire, "", sizeof(wire)) != wire)
		return 0;
	if (strnstr(wire, "/ipfs", 4) != NULL)
		return 0;
	return 1;
}

int test_os_utils_mkdir_and_is_directory(void) {
	if (os_utils_is_directory("./tmp/definitely_missing_dir_9f3a") != 0)
		return 0;
	if (os_mkdir("") != 0)
		return 0;
	if (!os_mkdir("./tmp/os_utils_nested/a/b/"))
		return 0;
	if (!os_utils_is_directory("./tmp/os_utils_nested/a/b"))
		return 0;
	/* idempotent */
	if (!os_mkdir("./tmp/os_utils_nested/a/b"))
		return 0;
	return 1;
}
