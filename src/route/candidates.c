/*
 * route/candidates.c: Preserve address order within each family
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <netinet/in.h>
#include <stddef.h>
#include <string.h>

/* section: headers (project) */
#include "../network.h"

/* section: headers (self) */
#include "candidates.h"

/* section: functions (exported) */
void route_candidates_add(route_candidates *list, const net_addr *address) {
	if (list->count == ROUTE_CANDIDATE_LIMIT || address->err != NET_OK || (address->family != AF_INET && address->family != AF_INET6)) {
		return;
	}
	for (size_t i = 0; i < list->count; i++) {
		const net_addr *item = &list->items[i];
		if (item->family == address->family && (address->family == AF_INET ? item->addr.v4 == address->addr.v4 : memcmp(item->addr.v6, address->addr.v6, sizeof(item->addr.v6)) == 0)) {
			return;
		}
	}
	list->items[list->count++] = *address;
}

void route_candidates_interleave(route_candidates *result, const route_candidates *first, const route_candidates *second) {
	result->count = 0;
	for (size_t i = 0; i < first->count || i < second->count; i++) {
		if (i < first->count && result->count < ROUTE_CANDIDATE_LIMIT) {
			result->items[result->count++] = first->items[i];
		}
		if (i < second->count && result->count < ROUTE_CANDIDATE_LIMIT) {
			result->items[result->count++] = second->items[i];
		}
	}
}
