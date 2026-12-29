/*
 * resolver_cache_fork.c: Cache mapping lifetime and exclusion at real fork boundaries
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <errno.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* section: headers (project) */
#include "resolver/cache.h"
#include "resolver/helper.h"

/* section: defines */
#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #condition, errno); \
			return false; \
		} \
	} while (0)

/* section: types */
typedef struct {
	void *base;
	size_t length;
	void *entry_page;
	size_t page_size;
	unsigned maps;
	unsigned exclusions;
	unsigned unmaps;
	unsigned forks;
	bool fail_map;
	bool fail_exclusion;
	bool fail_unmap;
	bool wrong_range;
} mapping_probe;

/* section: global variables */
static mapping_probe probe;

/* section: functions (local) */
static bool child_wait(pid_t child) {
	int status;
	pid_t result;
	do {
		result = waitpid(child, &status, 0);
	} while (result == -1 && errno == EINTR);
	return result == child && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
}

static bool fork_exclusion(void) {
	probe = (mapping_probe){ 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	CHECK(cache != NULL && probe.maps == 1 && probe.exclusions == 1 && !probe.wrong_range);
	long page_size = sysconf(_SC_PAGESIZE);
	CHECK(page_size > 0);
	probe.page_size = (size_t)page_size;
	CHECK(probe.length >= probe.page_size && probe.length % probe.page_size == 0);
	resolver_cache_entry *entry = NULL;
	CHECK(resolver_cache_entry_acquire(cache, "fork.test", ns_t_a, &entry) == RESOLVER_CACHE_ACQUIRE_OK);
	CHECK((uintptr_t)entry >= (uintptr_t)probe.base && (uintptr_t)entry - (uintptr_t)probe.base < probe.length);
	probe.entry_page = (void *)((uintptr_t)entry - (uintptr_t)entry % probe.page_size);
	unsigned char resident;
	CHECK(mincore(probe.entry_page, probe.page_size, &resident) == 0 && (resident & 1) != 0);
	uint64_t id = resolver_cache_entry_id(entry);
	CHECK(id != 0 && resolver_cache_entry_retain(entry));

	/* Exercise both helper generations. Shutting down the parent channel makes the real helper exit cleanly. */
	sigset_t mask;
	CHECK(sigemptyset(&mask) == 0);
	for (unsigned generation = 0; generation < 2; generation++) {
		pid_t helper;
		int fd;
		CHECK(resolver_helper_process_start(&mask, "mrs-fork-test", &helper, &fd) == 0);
		close(fd);
		CHECK(child_wait(helper) && probe.forks == generation + 1);
	}
	pid_t worker = fork();
	CHECK(worker != -1);
	if (worker == 0) {
		_exit(EXIT_SUCCESS);
	}
	CHECK(child_wait(worker) && probe.forks == 3);
	CHECK(mincore(probe.entry_page, probe.page_size, &resident) == 0);
	resolver_cache_entry_release(entry);
	CHECK(resolver_cache_entry_id(entry) == id && strcmp(resolver_cache_entry_name(entry), "fork.test") == 0);
	resolver_cache_entry_release(entry);
	resolver_cache_metrics_snapshot metrics;
	CHECK(resolver_cache_metrics_get(cache, &metrics) && metrics.entries_current == 0);
	CHECK(resolver_cache_destroy(cache) && probe.unmaps == 1 && !probe.wrong_range);
	return true;
}

static bool mapping_failures(void) {
	resolver_cache_diagnostics diagnostics = { 0 };
	probe = (mapping_probe){ .fail_map = true };
	CHECK(resolver_cache_create(&diagnostics) == NULL && errno == ENOMEM);
	CHECK(probe.maps == 1 && probe.exclusions == 0 && probe.unmaps == 0 && probe.forks == 0);
	for (unsigned fail_rollback = 0; fail_rollback < 2; fail_rollback++) {
		probe = (mapping_probe){ .fail_exclusion = true, .fail_unmap = fail_rollback != 0 };
		diagnostics = (resolver_cache_diagnostics){ 0 };
		CHECK(resolver_cache_create(&diagnostics) == NULL && errno == EINVAL);
		CHECK(probe.maps == 1 && probe.exclusions == 1 && probe.unmaps == 1 && !probe.wrong_range && probe.forks == 0);
		CHECK(diagnostics.exclusion_failed && diagnostics.rollback_errno == (fail_rollback ? EBUSY : 0));
		if (fail_rollback) {
			probe.fail_unmap = false;
			CHECK(munmap(probe.base, probe.length) == 0);
		}
	}
	probe = (mapping_probe){ .fail_unmap = true };
	resolver_cache *cache = resolver_cache_create(NULL);
	CHECK(cache != NULL && !resolver_cache_destroy(cache) && errno == EBUSY);
	CHECK(probe.unmaps == 1 && !probe.wrong_range);
	probe.fail_unmap = false;
	CHECK(munmap(probe.base, probe.length) == 0);
	return true;
}

static bool page_absent(void *page) {
	unsigned char resident;
	return mincore(page, probe.page_size, &resident) == -1 && errno == ENOMEM;
}

/* section: functions (exported) */
pid_t __real_fork(void);
int __real_madvise(void *address, size_t length, int advice);
void *__real_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset);
int __real_munmap(void *address, size_t length);

pid_t __wrap_fork(void) {
	probe.forks++;
	pid_t child = __real_fork();
	/* Probe before any helper or worker initialization can reuse a hole in the address space. */
	if (child == 0 && probe.entry_page != NULL) {
		int saved_errno = errno;
		void *last = (void *)((uintptr_t)probe.base + probe.length - probe.page_size);
		if (!page_absent(probe.base) || !page_absent(probe.entry_page) || !page_absent(last)) {
			_exit(EXIT_FAILURE);
		}
		errno = saved_errno;
	}
	return child;
}

int __wrap_madvise(void *address, size_t length, int advice) {
	if (advice == MADV_DONTFORK) {
		probe.exclusions++;
		if (address != probe.base || length != probe.length) {
			probe.wrong_range = true;
		}
		if (probe.fail_exclusion) {
			errno = EINVAL;
			return -1;
		}
	}
	return __real_madvise(address, length, advice);
}

void *__wrap_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset) {
	probe.maps++;
	if (probe.fail_map) {
		errno = ENOMEM;
		return MAP_FAILED;
	}
	probe.base = __real_mmap(address, length, protection, flags, fd, offset);
	probe.length = length;
	return probe.base;
}

int __wrap_munmap(void *address, size_t length) {
	probe.unmaps++;
	if (address != probe.base || length != probe.length) {
		probe.wrong_range = true;
	}
	if (probe.fail_unmap) {
		errno = EBUSY;
		return -1;
	}
	return __real_munmap(address, length);
}

/* section: functions (entry point) */
int main(void) {
	return mapping_failures() && fork_exclusion() ? EXIT_SUCCESS : EXIT_FAILURE;
}
