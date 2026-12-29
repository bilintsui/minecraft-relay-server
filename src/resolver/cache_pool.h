/*
 * resolver/cache_pool.h: Private storage for the listener-owned DNS cache
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_RESOLVER_CACHE_POOL_H_INCLUDED_

#define _MRS_RESOLVER_CACHE_POOL_H_INCLUDED_

/* section: headers (library) */
#include <arpa/nameser.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "cache.h"
#include "cache_charge.h"

/* section: defines */
/* A slot holds an entire entry, one header, one SRV record or 33 addresses. */
#define CACHE_POOL_STRIDE	1056U
#define CACHE_POOL_ADDRESSES	33U
#define CACHE_POOL_KEY_SLOTS	(2U + DNS_SRV_RECORD_LIMIT)

/* section: types */
typedef struct {
	struct timespec completed_at;
	struct timespec expires_at;
	size_t owned_bytes;
	size_t count;
	resolver_cache_view_status status;
	uint32_t slots[DNS_SRV_RECORD_LIMIT];
} cache_pool_payload;
struct resolver_cache_entry {
	uint64_t id;
	size_t reference_count;
	uint32_t self;
	uint32_t next;
	uint32_t payload;
	uint16_t query_type;
	char name[NS_MAXDNAME];
};
typedef union {
	resolver_cache_entry entry;
	cache_pool_payload payload;
	dns_srv_record srv;
	dns_address_record addresses[CACHE_POOL_ADDRESSES];
	unsigned char bytes[CACHE_POOL_STRIDE];
} cache_pool_slot;
struct resolver_cache {
	resolver_cache_diagnostics *diagnostics;
	uint32_t free_word_hint;
	uint32_t page_size;
	size_t entry_count;
	resolver_cache_metrics_state metrics;
	uint64_t next_entry_id;
	size_t owned_bytes;
	cache_pool_slot slots[];
};

/* section: functions (exported) */
uint32_t *cache_pool_buckets(resolver_cache *cache);
bool cache_pool_capacity(size_t entries, size_t budget, size_t result_limit, size_t *capacity);
resolver_cache *cache_pool_create(resolver_cache_diagnostics *diagnostics);
bool cache_pool_destroy(resolver_cache *cache);
resolver_cache *cache_pool_owner(const resolver_cache_entry *entry);
void cache_pool_release(resolver_cache *cache, const uint32_t *slots, size_t count);
bool cache_pool_reserve(resolver_cache *cache, uint32_t *slots, size_t count);

#endif
