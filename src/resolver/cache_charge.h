/*
 * resolver/cache_charge.h: ABI layouts for the original DNS cache admission charges
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_RESOLVER_CACHE_CHARGE_H_INCLUDED_

#define _MRS_RESOLVER_CACHE_CHARGE_H_INCLUDED_

/* section: headers (library) */
#include <arpa/nameser.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "../metrics.h"
#include "cache.h"

/* section: types */
typedef struct {
	uint64_t entries_high_water;
	uint64_t owned_bytes_high_water;
	resolver_cache_metrics_query query[METRICS_QUERY_TYPE_COUNT];
	uint64_t saturation_total;
	metrics_histogram ttl[METRICS_RESOLVER_QUERY_TYPE_COUNT][METRICS_PAYLOAD_KIND_COUNT];
} resolver_cache_metrics_state;
/* Only sizeof these layouts participates in admission. Keep the original native pointer, enum, time and alignment costs. */
typedef enum {
	CACHE_CHARGE_ADDRESS,
	CACHE_CHARGE_SRV
} cache_charge_kind;
typedef struct {
	struct timespec completed_at;
	struct timespec expires_at;
	size_t owned_bytes;
	union {
		dns_address_result address;
		dns_srv_result srv;
	} result;
	resolver_cache_view_status status;
	cache_charge_kind type;
} cache_charge_payload;
typedef struct {
	resolver_cache *cache;
	uint64_t hash;
	uint64_t id;
	char name[NS_MAXDNAME];
	struct resolver_cache_entry *next;
	cache_charge_payload *payload;
	uint16_t query_type;
	size_t reference_count;
} cache_charge_entry;
typedef struct {
	resolver_cache_entry **buckets;
	size_t bucket_count;
	size_t entry_count;
	resolver_cache_metrics_state metrics;
	uint64_t next_entry_id;
	size_t owned_bytes;
} cache_charge_control;

#endif
