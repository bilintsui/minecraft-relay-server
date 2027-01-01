/*
 * route/storage.c: Storage excluded from listener forks
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdint.h>
#include <sys/mman.h>

/* section: headers (self) */
#include "storage.h"

/* section: functions (local) */
static bool storage_unmap(route_storage *storage, route_storage_kind kind, void *base, size_t length) {
	int saved_errno = errno;
	bool released = munmap(base, length) == 0;
	if (!released) {
		route_storage_diagnostics *diag = &storage->diagnostics;
		diag->release_errno = errno;
		diag->release_kind = kind;
		if (diag->release_failures != UINT64_MAX) {
			diag->release_failures++;
		}
	}
	errno = saved_errno;
	return released;
}

/* section: functions (exported) */
route_storage_status route_storage_allocate(route_storage *storage, route_storage_kind kind, size_t bytes, void **result) {
	if (storage == NULL || result == NULL || *result != NULL || storage->page_size == 0 || (unsigned)kind >= ROUTE_STORAGE_KIND_COUNT) {
		errno = EINVAL;
		return ROUTE_STORAGE_MEMORY;
	}
	route_storage_diagnostics *diag = &storage->diagnostics;
	if (!route_storage_fork_allowed(storage)) {
		errno = diag->advice_errno;
		return ROUTE_STORAGE_FATAL;
	}
	diag->kind = kind;
	diag->allocation_errno = 0;
	diag->advice_errno = 0;
	diag->rollback_errno = 0;
	size_t tail = bytes % storage->page_size;
	size_t padding = tail == 0 ? 0 : storage->page_size - tail;
	if (bytes < sizeof(route_storage_mapping) || padding > SIZE_MAX - bytes) {
		errno = bytes < sizeof(route_storage_mapping) ? EINVAL : EOVERFLOW;
		diag->allocation_errno = errno;
		return ROUTE_STORAGE_MEMORY;
	}
	size_t length = bytes + padding;
	route_storage_mapping *mapping = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (mapping == MAP_FAILED) {
		diag->allocation_errno = errno;
		return ROUTE_STORAGE_MEMORY;
	}
	/* All failure state lives outside the range. Touch its header only after exclusion succeeds. */
	if (madvise(mapping, length, MADV_DONTFORK) == -1) {
		diag->advice_errno = errno;
		if (munmap(mapping, length) == -1) {
			diag->rollback_errno = errno;
			storage->unprotected = mapping;
			storage->unprotected_length = length;
		}
		errno = diag->advice_errno;
		return storage->unprotected_length == 0 ? ROUTE_STORAGE_MEMORY : ROUTE_STORAGE_FATAL;
	}
	mapping->owner = storage;
	mapping->length = length;
	*result = mapping;
	return ROUTE_STORAGE_OK;
}

void route_storage_destroy(route_storage *storage) {
	/* Retry only the mapping. All references have already been dropped. */
	for (size_t i = 0; i < ROUTE_STORAGE_KIND_COUNT; i++) {
		route_storage_mapping *mapping = storage->retired[i];
		storage->retired[i] = NULL;
		while (mapping != NULL) {
			route_storage_mapping *next = mapping->next;
			route_storage_release(mapping, (route_storage_kind)i);
			mapping = next;
		}
	}
	if (storage->unprotected_length != 0 && storage_unmap(storage, storage->diagnostics.kind, storage->unprotected, storage->unprotected_length)) {
		storage->unprotected = NULL;
		storage->unprotected_length = 0;
	}
}

bool route_storage_fork_allowed(const route_storage *storage) {
	return storage != NULL && storage->unprotected_length == 0;
}

void route_storage_release(route_storage_mapping *mapping, route_storage_kind kind) {
	route_storage *storage = mapping->owner;
	if (!route_storage_try_release(mapping, kind)) {
		mapping->next = storage->retired[kind];
		storage->retired[kind] = mapping;
	}
}

bool route_storage_try_release(route_storage_mapping *mapping, route_storage_kind kind) {
	return storage_unmap(mapping->owner, kind, mapping, mapping->length);
}
