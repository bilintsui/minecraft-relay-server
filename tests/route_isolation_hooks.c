/*
 * route_isolation_hooks.c: Observe route mappings and inject one-shot failures in the test daemon
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <unistd.h>

/* section: headers (project) */
#include "route/activity.h"

/* section: defines */
/* glibc redirects mmap to mmap64 in large-file builds, including armhf with 64-bit time. */
#if defined(_FILE_OFFSET_BITS) && _FILE_OFFSET_BITS == 64
#define __real_mmap __real_mmap64
#define __wrap_mmap __wrap_mmap64
#endif

/* section: types */
typedef struct {
	void *base;
	size_t length;
	route_storage_kind kind;
} route_range;

/* section: global variables */
static bool allocating;
static route_storage_kind current_kind;
static bool enabled;
static size_t page_size;
static size_t range_count;
static route_range ranges[256];

/* section: functions (local) */
static const char *kind_name(route_storage_kind kind) {
	return kind == ROUTE_STORAGE_TABLE ? "table" : "activity";
}

static bool inject(route_storage_kind kind, const char *operation) {
	int saved = errno;
	char path[64];
	snprintf(path, sizeof(path), "fail-%s-%s", kind_name(kind), operation);
	bool triggered = unlink(path) == 0;
	errno = saved;
	return triggered;
}

static void observe(const char *action, const char *target, size_t value) {
	int saved = errno;
	int fd = open("route.trace", O_WRONLY | O_APPEND | O_CLOEXEC);
	if (fd < 0 || dprintf(fd, "%s %s %zu\n", action, target, value) < 0 || close(fd) != 0) {
		_exit(EXIT_FAILURE);
	}
	errno = saved;
}

/* section: functions (exported) */
pid_t __real_fork(void);
int __real_madvise(void *address, size_t length, int advice);
void *__real_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset);
int __real_munmap(void *address, size_t length);
route_storage_status __real_route_activity_allocate(route_activity_pool *pool, route_activity **result);
route_storage_status __real_route_storage_allocate(route_storage *storage, route_storage_kind kind, size_t bytes, void **result);

pid_t __wrap_fork(void) {
	int previous_errno = errno;
	if (enabled && unlink("fail-fork") == 0) {
		errno = EAGAIN;
		return -1;
	}
	errno = previous_errno;
	pid_t child = __real_fork();
	if (child == 0 && enabled) {
		/* Check every tracked page before helper or worker initialization can reuse the holes. */
		int saved = errno;
		size_t tables = 0;
		for (size_t i = 0; i < range_count; i++) {
			tables += ranges[i].kind == ROUTE_STORAGE_TABLE;
			for (size_t offset = 0; offset < ranges[i].length; offset += page_size) {
				unsigned char resident;
				if (mincore((unsigned char *)ranges[i].base + offset, page_size, &resident) != -1 || errno != ENOMEM) {
					observe("inherited", kind_name(ranges[i].kind), offset);
					_exit(EXIT_FAILURE);
				}
			}
		}
		char counts[48];
		snprintf(counts, sizeof(counts), "%zu/%zu", tables, range_count - tables);
		observe("fork", counts, (size_t)getpid());
		errno = saved;
	}
	return child;
}

int __wrap_madvise(void *address, size_t length, int advice) {
	if (allocating && advice == MADV_DONTFORK && inject(current_kind, "advice")) {
		errno = EACCES;
		return -1;
	}
	return __real_madvise(address, length, advice);
}

void *__wrap_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset) {
	if (allocating && inject(current_kind, "map")) {
		errno = ENOMEM;
		return MAP_FAILED;
	}
	return __real_mmap(address, length, protection, flags, fd, offset);
}

int __wrap_munmap(void *address, size_t length) {
	if (allocating && inject(current_kind, "rollback")) {
		errno = EBUSY;
		return -1;
	}
	for (size_t i = 0; i < range_count; i++) {
		if (ranges[i].base != address || ranges[i].length != length) {
			continue;
		}
		if (inject(ranges[i].kind, "release")) {
			errno = EBUSY;
			return -1;
		}
		int result = __real_munmap(address, length);
		if (result == 0) {
			observe("release", kind_name(ranges[i].kind), length);
			ranges[i] = ranges[--range_count];
		}
		return result;
	}
	return __real_munmap(address, length);
}

route_storage_status __wrap_route_activity_allocate(route_activity_pool *pool, route_activity **result) {
	if (enabled && inject(ROUTE_STORAGE_ACTIVITY, "allocate")) {
		errno = ENOMEM;
		return ROUTE_STORAGE_MEMORY;
	}
	return __real_route_activity_allocate(pool, result);
}

route_storage_status __wrap_route_storage_allocate(route_storage *storage, route_storage_kind kind, size_t bytes, void **result) {
	enabled = getenv("MCRELAY_TEST_ROUTE_ISOLATION") != NULL;
	allocating = enabled;
	current_kind = kind;
	route_storage_status status = __real_route_storage_allocate(storage, kind, bytes, result);
	allocating = false;
	if (enabled && status == ROUTE_STORAGE_OK) {
		if (range_count == sizeof(ranges) / sizeof(ranges[0])) {
			_exit(EXIT_FAILURE);
		}
		route_storage_mapping *mapping = *result;
		page_size = storage->page_size;
		ranges[range_count++] = (route_range){ mapping, mapping->length, kind };
		observe("allocate", kind_name(kind), mapping->length);
	}
	return status;
}
