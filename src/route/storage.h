/*
 * route/storage.h: Storage excluded from listener forks
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_STORAGE_H_INCLUDED_

#define _MRS_ROUTE_STORAGE_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* section: types */
typedef struct route_storage route_storage;
typedef enum {
	ROUTE_STORAGE_TABLE,
	ROUTE_STORAGE_ACTIVITY
} route_storage_kind;
typedef struct {
	route_storage_kind kind;
	int allocation_errno;
	int advice_errno;
	int rollback_errno;
	uint64_t release_failures;
	int release_errno;
	route_storage_kind release_kind;
} route_storage_diagnostics;
/* Both the table and the activity page start with this header. */
typedef struct route_storage_mapping {
	route_storage *owner;
	size_t length;
	struct route_storage_mapping *next;
} route_storage_mapping;
struct route_storage {
	size_t page_size;
	route_storage_diagnostics diagnostics;
	route_storage_mapping *retired;
	void *unprotected;
	size_t unprotected_length;
};
typedef enum {
	ROUTE_STORAGE_OK,
	ROUTE_STORAGE_MEMORY,
	ROUTE_STORAGE_FATAL
} route_storage_status;

/* section: functions (exported) */
/* The requested size includes the header. A fatal result forbids any further fork. */
route_storage_status route_storage_allocate(route_storage *storage, route_storage_kind kind, size_t bytes, void **result);
void route_storage_destroy(route_storage *storage);
/* Failed table releases stay on the retired list. Failed activity releases return to the pool. */
void route_storage_release(route_storage_mapping *mapping);
bool route_storage_release_activity(route_storage_mapping *mapping);

#endif
