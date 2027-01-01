/*
 * route_storage.c: Route mappings, activity page ownership and fork exclusion
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

/* section: headers (project) */
#include "route/activity.h"
#include "route/pool.h"

/* section: defines */
/* glibc redirects mmap to mmap64 in large-file builds, including armhf with 64-bit time. */
#if defined(_FILE_OFFSET_BITS) && _FILE_OFFSET_BITS == 64
#define __real_mmap __real_mmap64
#define __wrap_mmap __wrap_mmap64
#endif

#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #condition, errno); \
			return false; \
		} \
	} while (0)

/* section: types */
typedef struct {
	char prefix;
	route_activity value;
} activity_alignment;
typedef struct {
	void *base;
	size_t length;
	bool excluded;
} mapping;
typedef struct {
	mapping ranges[8];
	size_t count;
	unsigned maps;
	unsigned exclusions;
	unsigned unmaps;
	bool fail_map;
	bool fail_advice;
	bool fail_unmap;
	bool invalid;
} mapping_probe;

typedef struct {
	uint64_t value;
	route_pool_link link;
} pool_slot;
typedef struct {
	route_pool_block block;
	pool_slot slots[];
} pool_layout;

/* section: global variables */
static mapping_probe probe;

/* section: functions (local) */
static bool allocation_failures(route_storage_kind kind) {
	route_activity_pool pool;
	CHECK(route_activity_pool_init(&pool));
	route_storage *storage = &pool.storage;
	route_storage_diagnostics *diag = &storage->diagnostics;
	route_activity *activity = NULL;
	void *table = NULL;
	probe = (mapping_probe){ 0 };
	CHECK(route_storage_allocate(storage, kind, SIZE_MAX, &table) == ROUTE_STORAGE_MEMORY && errno == EOVERFLOW);
	CHECK(route_storage_allocate(storage, kind, 0, &table) == ROUTE_STORAGE_MEMORY && errno == EINVAL && probe.maps == 0);
	for (unsigned stage = 0; stage < 3; stage++) {
		probe = (mapping_probe){ .fail_map = stage == 0, .fail_advice = stage > 0, .fail_unmap = stage == 2 };
		route_storage_status status = kind != ROUTE_STORAGE_ACTIVITY ? route_storage_allocate(storage, kind, storage->page_size + 1, &table) : route_activity_allocate(&pool, &activity);
		CHECK(status == (stage == 2 ? ROUTE_STORAGE_FATAL : ROUTE_STORAGE_MEMORY));
		CHECK(table == NULL && activity == NULL && pool.available == NULL);
		CHECK(probe.maps == 1 && probe.exclusions == (stage != 0) && probe.unmaps == (stage != 0) && !probe.invalid);
		CHECK(errno == (stage == 0 ? ENOMEM : EINVAL) && diag->kind == kind);
		CHECK(diag->allocation_errno == (stage == 0 ? ENOMEM : 0) && diag->advice_errno == (stage == 0 ? 0 : EINVAL));
		CHECK(diag->rollback_errno == (stage == 2 ? EBUSY : 0) && diag->release_failures == 0);
		CHECK(probe.count == (stage == 2));
	}
	CHECK(!route_storage_fork_allowed(storage));
	CHECK(storage->unprotected == probe.ranges[0].base && storage->unprotected_length == probe.ranges[0].length);
	CHECK(storage->unprotected_length == storage->page_size * (kind != ROUTE_STORAGE_ACTIVITY ? 2 : 1));
	CHECK(route_storage_allocate(storage, ROUTE_STORAGE_TABLE, storage->page_size, &table) == ROUTE_STORAGE_FATAL);
	CHECK(route_activity_allocate(&pool, &activity) == ROUTE_STORAGE_FATAL && probe.maps == 1 && diag->kind == kind);
	probe.fail_unmap = false;
	route_activity_pool_destroy(&pool);
	CHECK(probe.unmaps == 2 && probe.count == 0 && !probe.invalid && route_storage_fork_allowed(storage));
	CHECK(diag->advice_errno == EINVAL && diag->rollback_errno == EBUSY);
	return true;
}

static bool fork_exclusion(size_t page_size) {
	pid_t pid = fork();
	CHECK(pid != -1);
	bool valid = true;
	for (size_t i = 0; i < probe.count; i++) {
		const mapping *range = &probe.ranges[i];
		valid = valid && range->excluded && range->length % page_size == 0;
		for (size_t offset = 0; offset < range->length; offset += page_size) {
			unsigned char resident;
			int result = mincore((unsigned char *)range->base + offset, 1, &resident);
			valid = valid && (pid == 0 ? result == -1 && errno == ENOMEM : result == 0);
		}
	}
	if (pid == 0) {
		_exit(valid ? EXIT_SUCCESS : EXIT_FAILURE);
	}
	int status;
	pid_t waited;
	do {
		waited = waitpid(pid, &status, 0);
	} while (waited == -1 && errno == EINTR);
	CHECK(valid && waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
	return true;
}

static bool page_geometry(void) {
	static const size_t sizes[] = { 4096, 16384, 65536 };
	probe = (mapping_probe){ 0 };
	route_activity_pool pool;
	CHECK(route_activity_pool_init(&pool));
	route_activity *first = NULL;
	route_activity *second = NULL;
	CHECK(route_activity_allocate(&pool, &first) == ROUTE_STORAGE_OK);
	CHECK(route_activity_allocate(&pool, &second) == ROUTE_STORAGE_OK && probe.count == 1);
	size_t header = (uintptr_t)first - (uintptr_t)probe.ranges[0].base;
	size_t stride = (uintptr_t)second - (uintptr_t)first;
	CHECK(header > 0 && stride >= sizeof(route_activity) + sizeof(void *));
	CHECK(header % offsetof(activity_alignment, value) == 0 && stride % offsetof(activity_alignment, value) == 0);
	CHECK(route_activity_page_capacity(0) == 0 && route_activity_page_capacity(header + stride - 1) == 0 && route_activity_page_capacity(header + stride) == 1);
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		CHECK(route_activity_page_capacity(sizes[i]) == (sizes[i] - header) / stride);
	}
	if (sizeof(void *) == 8 && sizeof(route_activity) == 40) {
		CHECK(route_activity_page_capacity(4096) == 84);
	}
	first->tables = second->tables = 0;
	route_activity_release(first);
	route_activity_release(second);
	route_activity_pool_destroy(&pool);
	CHECK(probe.count == 0 && probe.unmaps == 1 && !probe.invalid);
	return true;
}

static bool page_lifetime(void) {
	probe = (mapping_probe){ 0 };
	route_activity_pool pool;
	CHECK(route_activity_pool_init(&pool));
	size_t capacity = pool.capacity;
	size_t count = capacity * 3 + 1;
	route_activity **slots = calloc(count, sizeof(*slots));
	CHECK(slots != NULL);
	for (size_t i = 0; i < count; i++) {
		CHECK(route_activity_allocate(&pool, &slots[i]) == ROUTE_STORAGE_OK);
		CHECK(slots[i]->tables == 1 && slots[i]->workers == 0 && probe.count == i / capacity + 1);
		slots[i]->last_active_at = (struct timespec){ .tv_sec = (time_t)(i + 1), .tv_nsec = 1 };
	}
	void *table = NULL;
	CHECK(route_storage_allocate(&pool.storage, ROUTE_STORAGE_TABLE, 2 * pool.storage.page_size + 1, &table) == ROUTE_STORAGE_OK);
	route_storage_mapping *header = table;
	CHECK(header->length == 3 * pool.storage.page_size && header->owner == &pool.storage && probe.count == 5 && probe.exclusions == 5);
	route_activity *old = slots[capacity];
	old->observed = old->refresh_active = old->tracks_activity = true;
	old->tables = 0;
	route_activity_release(old);
	slots[capacity] = NULL;
	CHECK(route_activity_allocate(&pool, &slots[capacity]) == ROUTE_STORAGE_OK && slots[capacity] == old && probe.maps == 5);
	CHECK(old->last_active_at.tv_sec == 0 && old->last_active_at.tv_nsec == 0 && !old->observed && !old->refresh_active && !old->tracks_activity);

	/* Keep one record through a worker alone and another through a table alone. */
	slots[0]->workers = 1;
	slots[capacity]->tables++;
	for (size_t i = 0; i < count; i++) {
		slots[i]->tables--;
		route_activity_release(slots[i]);
	}
	CHECK(probe.count == 3 && probe.unmaps == 2 && !probe.invalid);
	route_activity_pool_destroy(&pool);
	CHECK(probe.count == 3 && fork_exclusion(pool.storage.page_size));
	CHECK(slots[0]->workers == 1 && slots[0]->last_active_at.tv_sec == 1 && slots[capacity]->tables == 1);
	slots[capacity]->tables--;
	route_activity_release(slots[capacity]);
	route_storage_release(header, ROUTE_STORAGE_TABLE);
	CHECK(probe.count == 1 && fork_exclusion(pool.storage.page_size));
	slots[0]->workers--;
	route_activity_release(slots[0]);
	free(slots);
	route_activity_pool_destroy(&pool);
	CHECK(pool.available == NULL && probe.count == 0 && probe.unmaps == 5 && !probe.invalid);
	return true;
}

static bool pool_lifetime(route_storage_kind kind) {
	probe = (mapping_probe){ 0 };
	route_storage storage = { .page_size = 4096 };
	route_pool pool = { .storage = &storage, .kind = kind, .offset = offsetof(pool_layout, slots), .stride = sizeof(pool_slot), .link_offset = offsetof(pool_slot, link) };
	const size_t sizes[] = { 4096, 16384, 65536 };
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		storage.page_size = sizes[i];
		pool_slot *first = route_pool_allocate(&pool);
		CHECK(first && first->value == 0 && pool.last_size == sizes[i]);
		route_pool_block *block = first->link.block;
		CHECK(block->capacity == (sizes[i] - pool.offset) / pool.stride);
		first->value = UINT64_MAX;
		while (pool.available != NULL) {
			CHECK(route_pool_allocate(&pool));
		}
		CHECK(pool.full == block && block->initialized == block->capacity);
		pool_slot *next = route_pool_allocate(&pool);
		CHECK(next && next->link.block != block && pool.last_size == sizes[i == 2 ? i : i + 1]);
		route_pool_release(&pool, first);
		CHECK(pool.available == block && route_pool_allocate(&pool) == first && first->value == 0 && block->initialized == block->capacity);
		route_pool_release(&pool, next);
		CHECK(pool.available == NULL && pool.full == block);
		route_pool_destroy(&pool);
		CHECK(!pool.full && !pool.available && pool.last_size == 0);
	}
	pool.stride = storage.page_size - pool.offset;
	pool_slot *only = route_pool_allocate(&pool);
	CHECK(only && pool.full && !pool.available);
	route_pool_release(&pool, only);
	CHECK(!pool.full && !pool.available && !pool.last_size && !probe.count && !probe.invalid);
	only = route_pool_allocate(&pool);
	CHECK(only && fork_exclusion((size_t)sysconf(_SC_PAGESIZE)));
	probe.fail_unmap = true;
	errno = ERANGE;
	route_pool_release(&pool, only);
	CHECK(errno == ERANGE && pool.available && !pool.full && !pool.available->live && !storage.retired[kind]);
	unsigned maps = probe.maps;
	CHECK(storage.diagnostics.release_kind == kind && route_pool_allocate(&pool) == only && maps == probe.maps);
	route_pool_release(&pool, only);
	probe.fail_advice = true;
	void *bad = NULL;
	CHECK(route_storage_allocate(&storage, kind, storage.page_size, &bad) == ROUTE_STORAGE_FATAL);
	CHECK(!route_pool_allocate(&pool) && errno == EINVAL && probe.maps == maps + 1);
	route_pool_destroy(&pool);
	CHECK(storage.retired[kind] && !pool.available && !pool.full && probe.count == 2);
	probe.fail_unmap = false;
	route_storage_destroy(&storage);
	CHECK(!probe.count && !probe.invalid && !storage.retired[kind] && route_storage_fork_allowed(&storage));
	pool.stride = SIZE_MAX;
	CHECK(!route_pool_allocate(&pool));
	pool.offset = SIZE_MAX;
	pool.stride = sizeof(pool_slot);
	CHECK(!route_pool_allocate(&pool));
	return true;
}

static bool pool_mapping(route_storage_kind kind) {
	route_activity_pool pool;
	CHECK(allocation_failures(kind) && route_activity_pool_init(&pool));
	probe = (mapping_probe){ 0 };
	route_storage *storage = &pool.storage;
	void *block = NULL;
	CHECK(route_storage_allocate(storage, kind, storage->page_size + 1, &block) == ROUTE_STORAGE_OK && probe.count == 1);
	CHECK(probe.ranges[0].length == 2 * storage->page_size && fork_exclusion(storage->page_size));
	probe.fail_unmap = true;
	errno = ERANGE;
	CHECK(!route_storage_try_release(block, kind) && !storage->retired[kind] && errno == ERANGE);
	route_storage_release(block, kind);
	CHECK(storage->retired[kind] == block && storage->diagnostics.release_kind == kind && storage->diagnostics.release_failures == 2);
	storage->diagnostics.release_kind = ROUTE_STORAGE_TABLE;
	route_storage_destroy(storage);
	CHECK(storage->retired[kind] == block && storage->diagnostics.release_kind == kind && storage->diagnostics.release_failures == 3 && errno == ERANGE);
	probe.fail_unmap = false;
	route_storage_destroy(storage);
	CHECK(!storage->retired[kind] && !probe.count && probe.unmaps == 4 && !probe.invalid);
	return true;
}

static bool release_failures(void) {
	probe = (mapping_probe){ 0 };
	route_activity_pool pool;
	CHECK(route_activity_pool_init(&pool));
	route_storage_diagnostics *diag = &pool.storage.diagnostics;
	void *first = NULL;
	void *second = NULL;
	route_activity *slot = NULL;
	CHECK(route_storage_allocate(&pool.storage, ROUTE_STORAGE_TABLE, sizeof(route_storage_mapping), &first) == ROUTE_STORAGE_OK);
	CHECK(route_storage_allocate(&pool.storage, ROUTE_STORAGE_TABLE, pool.storage.page_size, &second) == ROUTE_STORAGE_OK);
	CHECK(route_activity_allocate(&pool, &slot) == ROUTE_STORAGE_OK && probe.count == 3);
	probe.fail_unmap = true;
	errno = EDOM;
	route_storage_release(first, ROUTE_STORAGE_TABLE);
	route_storage_release(second, ROUTE_STORAGE_TABLE);
	CHECK(errno == EDOM && diag->release_failures == 2 && diag->release_kind == ROUTE_STORAGE_TABLE && diag->release_errno == EBUSY);
	slot->tables = 0;
	route_activity_release(slot);
	CHECK(errno == EDOM && diag->release_failures == 3 && diag->release_kind == ROUTE_STORAGE_ACTIVITY && diag->release_errno == EBUSY);
	route_activity *reused = NULL;
	CHECK(route_activity_allocate(&pool, &reused) == ROUTE_STORAGE_OK && reused == slot && reused->tables == 1 && probe.maps == 3);
	reused->tables = 0;
	route_activity_release(reused);
	CHECK(probe.unmaps == 4 && probe.count == 3 && fork_exclusion(pool.storage.page_size));
	diag->release_failures = UINT64_MAX - 1;
	route_activity_pool_destroy(&pool);
	CHECK(probe.unmaps == 7 && probe.count == 3 && diag->release_failures == UINT64_MAX);
	probe.fail_unmap = false;
	route_activity_pool_destroy(&pool);
	CHECK(probe.unmaps == 10 && probe.count == 0 && !probe.invalid && pool.storage.retired[ROUTE_STORAGE_TABLE] == NULL && pool.available == NULL);
	return true;
}

/* section: functions (exported) */
int __real_madvise(void *address, size_t length, int advice);
void *__real_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset);
int __real_munmap(void *address, size_t length);

int __wrap_madvise(void *address, size_t length, int advice) {
	probe.exclusions++;
	mapping *range = probe.count == 0 ? NULL : &probe.ranges[probe.count - 1];
	unsigned char resident;
	if (range == NULL || range->base != address || range->length != length || range->excluded || advice != MADV_DONTFORK || mincore(address, 1, &resident) != 0 || (resident & 1) != 0) {
		probe.invalid = true;
	}
	if (probe.fail_advice) {
		errno = EINVAL;
		return -1;
	}
	int result = __real_madvise(address, length, advice);
	if (range != NULL && result == 0) {
		range->excluded = true;
	}
	return result;
}

void *__wrap_mmap(void *address, size_t length, int protection, int flags, int fd, off_t offset) {
	probe.maps++;
	if (address != NULL || protection != (PROT_READ | PROT_WRITE) || flags != (MAP_PRIVATE | MAP_ANONYMOUS) || fd != -1 || offset != 0) {
		probe.invalid = true;
	}
	if (probe.fail_map || probe.count == sizeof(probe.ranges) / sizeof(probe.ranges[0])) {
		errno = ENOMEM;
		return MAP_FAILED;
	}
	void *base = __real_mmap(address, length, protection, flags, fd, offset);
	if (base != MAP_FAILED) {
		probe.ranges[probe.count++] = (mapping){ .base = base, .length = length };
	}
	return base;
}

int __wrap_munmap(void *address, size_t length) {
	probe.unmaps++;
	for (size_t i = 0; i < probe.count; i++) {
		if (address != probe.ranges[i].base || length != probe.ranges[i].length) {
			continue;
		}
		if (probe.fail_unmap) {
			errno = EBUSY;
			return -1;
		}
		probe.ranges[i] = probe.ranges[--probe.count];
		return __real_munmap(address, length);
	}
	probe.invalid = true;
	errno = EINVAL;
	return -1;
}

/* section: functions (entry point) */
int main(void) {
	return allocation_failures(ROUTE_STORAGE_TABLE) && allocation_failures(ROUTE_STORAGE_ACTIVITY) && page_geometry() && page_lifetime()
		&& pool_lifetime(ROUTE_STORAGE_SRV_TARGET) && pool_lifetime(ROUTE_STORAGE_SRV_ENTRY) && pool_mapping(ROUTE_STORAGE_SRV_TARGET) && pool_mapping(ROUTE_STORAGE_SRV_ENTRY)
		&& release_failures() ? EXIT_SUCCESS : EXIT_FAILURE;
}
