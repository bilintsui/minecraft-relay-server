/*
 * route/activity.h: Listener-owned pool for stable route activity
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_ACTIVITY_H_INCLUDED_

#define _MRS_ROUTE_ACTIVITY_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>

/* section: headers (project) */
#include "storage.h"
#include "table.h"

/* section: types */
typedef struct route_activity_page route_activity_page;
typedef struct route_activity_pool {
	route_storage storage;
	route_activity_page *available;
	size_t capacity;
} route_activity_pool;

/* section: functions (exported) */
/* A new slot starts with one table reference and no worker references. */
route_storage_status route_activity_allocate(route_activity_pool *pool, route_activity **result);
size_t route_activity_page_capacity(size_t page_size);
void route_activity_pool_destroy(route_activity_pool *pool);
/* Keep the initialized pool at a stable address until all tables and worker slots have been released. */
bool route_activity_pool_init(route_activity_pool *pool);
void route_activity_release(route_activity *activity);

#endif
