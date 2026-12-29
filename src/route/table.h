/*
 * route/table.h: Header file of route/table.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_TABLE_H_INCLUDED_

#define _MRS_ROUTE_TABLE_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <time.h>

/* section: headers (project) */
#include "../config.h"
#include "../network.h"

/* section: types */
/* Listener-only activity is shared by unchanged routes and worker slots. It owns no generation references. */
typedef struct {
	struct timespec last_active_at;
	size_t tables;
	size_t workers;
	bool observed;
	bool refresh_active;
	bool tracks_activity; /* Effective mode in the published generation, including for workers attached before a reload. */
} route_activity;
typedef struct route_activity_pool route_activity_pool;
typedef struct {
	bool needs_srv_order;
	bool numeric;
	net_addr numeric_address;
	in_port_t port;
	const char *query_name;
	bool srv;
} route_destination_view;
typedef struct route_table route_table;
typedef enum {
	ROUTE_TABLE_BUILD_OK,
	ROUTE_TABLE_BUILD_BAD_ARGUMENT,
	ROUTE_TABLE_BUILD_INVALID,
	ROUTE_TABLE_BUILD_MEMORY,
	ROUTE_TABLE_BUILD_FATAL
} route_table_build_status;
typedef struct {
	route_activity *activity;
	const char *configured_address;
	size_t destination_index;
	conf_refresh_mode dns_refresh;
	bool happy_eyeballs;
	proxy_prefix pheader_version;
	bool rewrite;
	bool srv_failover;
	const char *vhost;
} route_view;

/* section: functions (exported) */
void route_activity_worker_add(route_activity *activity);
void route_activity_worker_remove(route_activity *activity, const struct timespec *now);
route_table_build_status route_table_build(const conf *source, route_activity_pool *pool, const route_table *active, route_table **result);
size_t route_table_destination_count(const route_table *table);
bool route_table_destination_get(const route_table *table, size_t destination_index, route_destination_view *result);
/* Each owning generation releases one table reference. Only the last release drops its activity references. */
void route_table_destroy(route_table *table);
bool route_table_find(const route_table *table, const char *vhost, route_view *result);
bool route_table_retain(route_table *table);
bool route_table_route_get(const route_table *table, size_t route_index, route_view *result);

#endif
