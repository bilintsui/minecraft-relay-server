/*
 * worker_trim_hooks.c: Control allocator observations in the worker trim test daemon
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <malloc.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/* section: headers (project) */
#include "listener/workers.h"
#include "protocol/handshake.h"

/* section: functions (local) */
static void observe(const char *action, size_t value) {
	int fd = open("worker-trim.trace", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0 || dprintf(fd, "%jd %s %zu\n", (intmax_t)getpid(), action, value) < 0 || close(fd) != 0) {
		_exit(EXIT_FAILURE);
	}
}

/* Report the effective build settings even when the Worker has no allocator references. */
__attribute__((constructor)) static void trim_limits(void) {
	if (getenv("MCRELAY_TEST_TRIM_LIMITS") != NULL) {
		int result = dprintf(STDOUT_FILENO, "%zu %zu\n", LISTENER_WORKER_TRIM_ENABLED ? (size_t)LISTENER_WORKER_TRIM_THRESHOLD_BYTES : 0, SIZE_MAX);
		_exit(result < 0 ? EXIT_FAILURE : EXIT_SUCCESS);
	}
}

/* section: functions (exported) */
size_t __real_packet_write(void *dst, size_t capacity, const p_handshake src);

#ifdef __GLIBC_PREREQ
#if __GLIBC_PREREQ(2, 33)
struct mallinfo2 __wrap_mallinfo2(void) {
	const char *value = getenv("MCRELAY_TEST_TRIM_FREE");
	size_t available = value != NULL ? (size_t)strtoumax(value, NULL, 10) : 0;
	observe("check", available);
	errno = ENOMEM;
	return (struct mallinfo2){ .fordblks = available };
}
#endif
#endif

int __wrap_malloc_trim(size_t pad) {
	observe("trim", pad);
	errno = EIO;
	return getenv("MCRELAY_TEST_TRIM_NO_PAGES") == NULL;
}

size_t __wrap_packet_write(void *dst, size_t capacity, const p_handshake src) {
	return getenv("MCRELAY_TEST_TRIM_REWRITE_FAILURE") != NULL ? 0 : __real_packet_write(dst, capacity, src);
}
