/*
 * route/srv.c: Stable ordering of SRV records and name/port deduplication
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* section: headers (project) */
#include "../resolver/cache.h"
#include "../resolver/dns.h"
#include "../resolver/util.h"

/* section: headers (self) */
#include "srv.h"

/* section: defines */
#define ROUTE_SRV_FNV_OFFSET	UINT64_C(14695981039346656037)
#define ROUTE_SRV_FNV_PRIME	UINT64_C(1099511628211)

/* section: functions (exported) */
/* Preserve wire order for equal ranks. The identity covers ordered, unique name/port pairs independently of TTLs and target storage order. */
bool route_srv_order_build(const resolver_cache_view *view, const uint8_t *mapping, route_srv_order *order) {
	if (view == NULL || order == NULL || view->srv_record_count == 0 || view->srv_record_count > DNS_SRV_RECORD_LIMIT) {
		return false;
	}
	/* Resolve each record once. Only indices move during the stable sort. */
	const dns_srv_record *records[DNS_SRV_RECORD_LIMIT];
	uint8_t indices[DNS_SRV_RECORD_LIMIT];
	for (size_t i = 0; i < view->srv_record_count; i++) {
		records[i] = resolver_cache_view_srv(view, i);
		if (records[i] == NULL) {
			return false;
		}
		size_t position = i;
		while (position > 0) {
			const dns_srv_record *previous = records[indices[position - 1]];
			if (!route_srv_precedes(records[i], previous)) {
				break;
			}
			indices[position] = indices[position - 1];
			position--;
		}
		indices[position] = (uint8_t)i;
	}
	uint64_t hashes[DNS_SRV_RECORD_LIMIT];
	order->count = 0;
	order->identity = ROUTE_SRV_FNV_OFFSET;
	for (size_t i = 0; i < view->srv_record_count; i++) {
		const dns_srv_record *record = records[indices[i]];
		char name[NS_MAXDNAME];
		if (!resolver_name_normalize(record->target, name) || strcmp(name, ".") == 0) {
			return false;
		}
		uint64_t hash = ROUTE_SRV_FNV_OFFSET;
		for (size_t j = 0; name[j] != '\0'; j++) {
			hash = (hash ^ (uint8_t)name[j]) * ROUTE_SRV_FNV_PRIME;
		}
		bool duplicate = false;
		route_srv_item item = { indices[i], (uint8_t)order->count, mapping == NULL ? DNS_SRV_RECORD_LIMIT : mapping[indices[i]] };
		for (size_t j = 0; j < order->count; j++) {
			const dns_srv_record *previous = records[order->items[j].record_index];
			char other[NS_MAXDNAME];
			if (hashes[j] != hash || !resolver_name_normalize(previous->target, other) || strcmp(name, other) != 0) {
				continue;
			}
			item.name_position = order->items[j].name_position;
			if (previous->port == record->port) {
				duplicate = true;
				break;
			}
		}
		if (!duplicate) {
			order->identity = ((order->identity ^ hash) * ROUTE_SRV_FNV_PRIME ^ record->port) * ROUTE_SRV_FNV_PRIME;
			hashes[order->count] = hash;
			order->items[order->count++] = item;
		}
	}
	return true;
}

bool route_srv_precedes(const dns_srv_record *candidate, const dns_srv_record *current) {
	return candidate->priority < current->priority || (candidate->priority == current->priority && candidate->weight > current->weight);
}
