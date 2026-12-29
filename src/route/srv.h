/*
 * route/srv.h: Header file of srv.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_SRV_H_INCLUDED_

#define _MRS_ROUTE_SRV_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* section: headers (project) */
#include "../resolver/cache.h"
#include "../resolver/dns.h"

/* section: defines */
#if DNS_SRV_RECORD_LIMIT > UINT8_MAX
#error "SRV positions and the missing target sentinel must fit in one byte"
#endif

/* section: types */
typedef struct {
	uint8_t record_index;
	uint8_t name_position;
	uint8_t target_index;
} route_srv_item;
typedef struct {
	uint64_t identity;
	size_t count;
	route_srv_item items[DNS_SRV_RECORD_LIMIT];
} route_srv_order;
typedef struct {
	uint64_t identity;
	size_t count;
	const route_srv_item *items;
} route_srv_order_view;

/* section: functions (exported) */
/* A NULL mapping leaves target_index unbound for an event-local answer. */
bool route_srv_order_build(const resolver_cache_view *view, const uint8_t *mapping, route_srv_order *order);
bool route_srv_precedes(const dns_srv_record *candidate, const dns_srv_record *current);

#endif
