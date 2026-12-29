/*
 * resolver_cache_pool.c: Layout, admission parity and fixed-slot reservations
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

/* section: headers (project) */
#include "resolver/cache_pool.h"

/* section: defines */
#define CHECK(expression) do { if (!(expression)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expression); return false; } } while (0)

/* section: functions (local) */
static bool check_charges(void) {
	size_t capacity;
	size_t base = sizeof(cache_charge_control) + sizeof(void *);
	CHECK(!cache_pool_capacity(0, base, 1, &capacity));
	CHECK(!cache_pool_capacity(1, base, 0, &capacity));
	CHECK(!cache_pool_capacity(1, base - 1, 1, &capacity));
	CHECK(!cache_pool_capacity(SIZE_MAX, SIZE_MAX, 1, &capacity));
	CHECK(cache_pool_capacity(1, base, 1, &capacity) && capacity == 0);
	CHECK(cache_pool_capacity(1, base + sizeof(cache_charge_entry), 1, &capacity) && capacity == 1);
	CHECK(cache_pool_capacity(1, SIZE_MAX, sizeof(cache_charge_payload) - 1, &capacity) && capacity == 1);
	CHECK(cache_pool_capacity(1, SIZE_MAX, sizeof(cache_charge_payload), &capacity) && capacity == 2);
	CHECK(cache_pool_capacity(1, SIZE_MAX, 5500, &capacity) && capacity == 5);
	CHECK(cache_pool_capacity(8, 65536, 49152, &capacity) && capacity == (sizeof(void *) == 4 ? 60 : 59));
	CHECK(cache_pool_capacity(16384, 67108864, 262144, &capacity) && capacity == (sizeof(void *) == 4 ? 63478 : 63416));
	CHECK(cache_pool_capacity(1024, SIZE_MAX, 262144, &capacity) && capacity == 1024 * 130);
#if SIZE_MAX > UINT32_MAX
	CHECK(!cache_pool_capacity(UINT32_MAX, SIZE_MAX, SIZE_MAX, &capacity));
#endif
	for (size_t count = 0; count <= 128; count++) {
		size_t address = sizeof(cache_charge_payload) + count * sizeof(dns_address_record);
		size_t srv = sizeof(cache_charge_payload) + count * sizeof(dns_srv_record);
		size_t groups = (count + 32) / 33;
		CHECK(cache_pool_capacity(1, base + sizeof(cache_charge_entry) + address, address, &capacity) && capacity >= 2 + groups);
		CHECK(cache_pool_capacity(1, base + sizeof(cache_charge_entry) + srv, srv, &capacity) && capacity >= 2 + count);
	}
	for (size_t count = 1; count <= 131; count++) {
		size_t bytes = sizeof(cache_charge_control) + 2 * sizeof(void *) + count * CACHE_POOL_STRIDE + (count + 63) / 64 * sizeof(uint64_t);
		CHECK(cache_pool_capacity(2, bytes, SIZE_MAX, &capacity) && capacity == count);
		CHECK(cache_pool_capacity(2, bytes - 1, SIZE_MAX, &capacity) && capacity == count - 1);
	}
	return true;
}

static bool check_pool(resolver_cache *cache) {
	size_t count;
	CHECK(cache_pool_capacity(RESOLVER_CACHE_ENTRY_LIMIT, RESOLVER_CACHE_OWNED_BYTE_LIMIT, RESOLVER_CACHE_RESULT_BYTE_LIMIT, &count));
	CHECK(count == 130);
	uint32_t *buckets = cache_pool_buckets(cache);
	CHECK(buckets[0] == 0);
	buckets[0] = 17;
	uint32_t all[130];
	CHECK(cache_pool_reserve(cache, all, count));
	for (size_t i = 0; i < count; i++) {
		CHECK(all[i] == i + 1);
		resolver_cache_entry *entry = &cache->slots[i].entry;
		entry->self = all[i];
		entry->id = i + 11;
		CHECK(cache_pool_owner(entry) == cache);
	}
	resolver_cache_entry invalid = { 0 };
	CHECK(cache_pool_owner(NULL) == NULL && cache_pool_owner(&invalid) == NULL);
	invalid.self = 131;
	CHECK(cache_pool_owner(&invalid) == NULL);
	uint32_t slots[6];
	const uint32_t freed[] = { 130, 64, 1, 65, 63 };
	const uint32_t expected[] = { 1, 63, 64, 65, 130 };
	CHECK(!cache_pool_reserve(cache, slots, 1));
	cache_pool_release(cache, freed, 5);
	CHECK(!cache_pool_reserve(cache, slots, 6));
	CHECK(cache_pool_reserve(cache, slots, 5));
	for (size_t i = 0; i < 5; i++) {
		CHECK(slots[i] == expected[i]);
	}
	CHECK(!cache_pool_reserve(cache, slots, 1));
	CHECK(buckets[0] == 17 && cache->slots[65].entry.id == 76);
	cache_pool_release(cache, all, count);
	CHECK(cache_pool_reserve(cache, all, count) && all[0] == 1 && all[129] == 130);
	return true;
}

/* section: functions (entry point) */
int main(void) {
	if (!check_charges()) {
		return EXIT_FAILURE;
	}
	resolver_cache *cache = cache_pool_create(NULL);
	bool ok = cache != NULL && check_pool(cache);
	return cache_pool_destroy(cache) && ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
