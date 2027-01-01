/*
 * route/pool.h: Stable slots for dynamic objects in one route generation
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2027 Bilin Tsui
 */

#ifndef _MRS_ROUTE_POOL_H_INCLUDED_

#define _MRS_ROUTE_POOL_H_INCLUDED_

/* section: headers (library) */
#include <stddef.h>

/* section: headers (project) */
#include "storage.h"

/* section: types */
typedef struct route_pool_block {
	route_storage_mapping mapping;
	struct route_pool_block *next;
	struct route_pool_block *previous;
	void *returned;
	size_t capacity;
	size_t initialized;
	size_t live;
} route_pool_block;
typedef struct {
	route_pool_block *available;
	route_pool_block *full;
	route_storage *storage;
	route_storage_kind kind;
	size_t offset;
	size_t stride;
	size_t link_offset;
	size_t last_size;
} route_pool;
typedef union {
	route_pool_block *block;
	void *next;
} route_pool_link;

/* section: functions (exported) */
void *route_pool_allocate(route_pool *pool);
void route_pool_destroy(route_pool *pool);
/* The object is the first member of its slot. The trailing link belongs to the pool. */
void route_pool_release(route_pool *pool, void *object);

#endif
