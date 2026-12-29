/*
 * resolver_cache_model.c: Compare cache operations against the original logical admission model
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* section: headers (project) */
#include "resolver/cache_charge.h"

/* section: defines */
#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "cache model step %u, line %d: %s\n", step, __LINE__, #condition); \
			exit(EXIT_FAILURE); \
		} \
	} while (0)

/* section: types */
typedef struct {
	resolver_cache_entry *entry;
	uint64_t id;
	size_t references;
	size_t charge;
	size_t count;
	uint32_t stamp;
} model_key;

/* section: global variables */
static resolver_cache *cache;
static model_key keys[RESOLVER_CACHE_ENTRY_LIMIT + 1];
static size_t live;
static uint64_t next_id = 1;
static size_t owned = sizeof(cache_charge_control) + RESOLVER_CACHE_ENTRY_LIMIT * sizeof(resolver_cache_entry *);
static unsigned step;
static const uint16_t types[] = { ns_t_srv, ns_t_a, ns_t_aaaa };

/* section: functions (local) */
static void acquire(size_t index) {
	model_key *key = &keys[index];
	char name[48];
	CHECK(snprintf(name, sizeof(name), "key%zu.cache.test", index / 3) > 0);
	resolver_cache_entry *entry = NULL;
	bool fits = key->references || (live < RESOLVER_CACHE_ENTRY_LIMIT && owned + sizeof(cache_charge_entry) <= RESOLVER_CACHE_OWNED_BYTE_LIMIT);
	resolver_cache_acquire_status status = resolver_cache_entry_acquire(cache, name, types[index % 3], &entry);
	if (!fits) {
		CHECK(status == RESOLVER_CACHE_ACQUIRE_LIMIT && entry == NULL);
		return;
	}
	CHECK(status == RESOLVER_CACHE_ACQUIRE_OK && entry != NULL);
	if (key->references++ == 0) {
		key->entry = entry;
		key->id = next_id++;
		owned += sizeof(cache_charge_entry);
		live++;
	}
	CHECK(entry == key->entry && resolver_cache_entry_id(entry) == key->id);
	CHECK(strcmp(resolver_cache_entry_name(entry), name) == 0 && resolver_cache_entry_query_type(entry) == types[index % 3]);
}

static void audit(void) {
	static size_t peak_bytes, peak_live;
	resolver_cache_metrics_snapshot metrics;
	CHECK(resolver_cache_metrics_get(cache, &metrics));
	if (owned > peak_bytes) {
		peak_bytes = owned;
	}
	if (live > peak_live) {
		peak_live = live;
	}
	CHECK(metrics.entries_current == live && metrics.entries_high_water == peak_live);
	CHECK(metrics.owned_bytes_current == owned && metrics.owned_bytes_high_water == peak_bytes);
	size_t resident = 0;
	for (size_t i = 0; i <= RESOLVER_CACHE_ENTRY_LIMIT; i++) {
		resident += keys[i].charge != 0;
	}
	uint64_t actual = 0;
	for (size_t i = 0; i < METRICS_RESOLVER_QUERY_TYPE_COUNT; i++) {
		const resolver_cache_metrics_query *query = &metrics.query[i];
		CHECK(!query->publish_memory && !query->acquire_memory && query->publish_limit == query->publish_limit_result_bytes + query->publish_limit_owned_bytes);
		actual += query->resident_positive + query->resident_nodata + query->resident_nxdomain;
	}
	CHECK(resident == actual);
	step++;
}

static void inspect(size_t index, bool expire) {
	model_key *key = &keys[index];
	resolver_cache_view view;
	struct timespec now = { .tv_sec = expire ? 17 : 16 };
	struct timespec completed, deadline;
	CHECK(resolver_cache_entry_id(key->entry) == key->id);
	CHECK(resolver_cache_entry_deadlines(key->entry, &completed, &deadline) == (key->charge != 0));
	if (key->charge) {
		CHECK(completed.tv_sec == 10 && deadline.tv_sec == 17);
		if (expire) {
			CHECK(resolver_cache_entry_fresh_status(key->entry, &now) == RESOLVER_CACHE_VIEW_EMPTY);
			CHECK(resolver_cache_entry_deadlines(key->entry, &completed, &deadline));
			owned -= key->charge;
			key->charge = key->count = 0;
		}
	}
	CHECK(resolver_cache_entry_view(key->entry, &now, &view));
	CHECK(view.status == (!key->charge ? RESOLVER_CACHE_VIEW_EMPTY : key->count ? RESOLVER_CACHE_VIEW_FRESH_POSITIVE : RESOLVER_CACHE_VIEW_FRESH_NODATA));
	CHECK(view.address_count + view.srv_record_count == key->count);
	for (size_t i = 0; i < key->count; i++) {
		if (types[index % 3] == ns_t_srv) {
			const dns_srv_record *r = resolver_cache_view_srv(&view, i);
			CHECK(r && r->priority == i && r->port == 25565 + i && r->record_ttl == key->stamp + i && r->effective_ttl == 7);
		} else {
			const dns_address_record *r = resolver_cache_view_address(&view, i);
			CHECK(r && r->record_ttl == key->stamp + i && r->effective_ttl == 7);
			CHECK(types[index % 3] == ns_t_a ? r->address.family == AF_INET && r->address.addr.v4 == i : r->address.family == AF_INET6 && r->address.addr.v6[15] == i);
		}
	}
	CHECK(!resolver_cache_view_srv(&view, key->count) && !resolver_cache_view_address(&view, key->count));
}

static void publish(size_t index, size_t count, bool alias, uint32_t ttl) {
	model_key *key = &keys[index];
	uint16_t type = types[index % 3];
	size_t charge = sizeof(cache_charge_payload) + count * (type == ns_t_srv ? sizeof(dns_srv_record) : sizeof(dns_address_record));
	dns_cname_record *chain = NULL;
	const char *name = resolver_cache_entry_name(key->entry);
	const char *canonical = alias ? "target.cache.test" : name;
	if (alias) {
		charge += DNS_CNAME_DEPTH_LIMIT * sizeof(*chain);
		chain = calloc(DNS_CNAME_DEPTH_LIMIT, sizeof(*chain));
		CHECK(chain);
		strcpy(chain->owner, name);
		strcpy(chain->target, canonical);
		chain->ttl = ttl;
	}
	bool fits = charge <= RESOLVER_CACHE_RESULT_BYTE_LIMIT;
	CHECK(resolver_cache_result_classify(type, alias, count) == (fits ? RESOLVER_CACHE_RESULT_FIT_OK : RESOLVER_CACHE_RESULT_FIT_BYTES));
	resolver_cache_publish_status expected = RESOLVER_CACHE_PUBLISH_LIMIT;
	if (fits && (!ttl || owned - key->charge + charge <= RESOLVER_CACHE_OWNED_BYTE_LIMIT)) {
		expected = ttl ? RESOLVER_CACHE_PUBLISH_STORED : RESOLVER_CACHE_PUBLISH_TRANSIENT;
		owned -= key->charge;
		key->charge = ttl ? charge : 0;
		key->count = ttl ? count : 0;
		key->stamp = step + 10;
		owned += key->charge;
	}
	const struct timespec now = { .tv_sec = 10 };
	dns_negative_record negative = { 0 };
	if (!count) {
		negative = (dns_negative_record){ .effective_ttl = ttl, .minimum = ttl, .owner = "cache.test", .record_ttl = ttl, .valid = true };
	}
	if (type == ns_t_srv) {
		dns_srv_record *records = count ? calloc(count, sizeof(*records)) : NULL;
		CHECK(!count || records);
		for (size_t i = 0; i < count; i++) {
			records[i] = (dns_srv_record){ .priority = (uint16_t)i, .port = (uint16_t)(25565 + i), .target = "srv.cache.test", .record_ttl = step + 10 + (uint32_t)i, .effective_ttl = ttl };
		}
		dns_srv_result result = { .cnames = chain, .cname_count = alias, .negative = negative, .record_count = count, .records = records };
		strcpy(result.question_name, name);
		strcpy(result.canonical_name, canonical);
		CHECK(resolver_cache_entry_publish_srv(key->entry, count ? DNS_SRV_LOOKUP_OK : DNS_SRV_LOOKUP_NODATA, &now, &result) == expected);
		CHECK(expected == RESOLVER_CACHE_PUBLISH_STORED ? !result.records && !result.cnames && !result.question_name[0] : result.records == records && result.cnames == chain);
		dns_srv_result_destroy(&result);
	} else {
		dns_address_record *addresses = count ? calloc(count, sizeof(*addresses)) : NULL;
		CHECK(!count || addresses);
		for (size_t i = 0; i < count; i++) {
			addresses[i].effective_ttl = ttl;
			addresses[i].record_ttl = step + 10 + (uint32_t)i;
			addresses[i].address.family = type == ns_t_a ? AF_INET : AF_INET6;
			if (type == ns_t_a) {
				addresses[i].address.addr.v4 = (uint32_t)i;
			} else {
				addresses[i].address.addr.v6[15] = (uint8_t)i;
			}
		}
		dns_address_result result = { .addresses = addresses, .address_count = count, .cnames = chain, .cname_count = alias, .negative = negative };
		strcpy(result.question_name, name);
		strcpy(result.canonical_name, canonical);
		CHECK(resolver_cache_entry_publish_address(key->entry, count ? DNS_ADDRESS_LOOKUP_OK : DNS_ADDRESS_LOOKUP_NODATA, &now, &result) == expected);
		CHECK(expected == RESOLVER_CACHE_PUBLISH_STORED ? !result.addresses && !result.cnames && !result.question_name[0] : result.addresses == addresses && result.cnames == chain);
		dns_address_result_destroy(&result);
	}
	inspect(index, false);
	audit();
}

static uint32_t random_step(void) {
	static uint32_t seed = UINT32_C(0x2a4f19b7);
	seed ^= seed << 13;
	seed ^= seed >> 17;
	seed ^= seed << 5;
	return seed;
}

static void release(size_t index) {
	model_key *key = &keys[index];
	resolver_cache_entry_release(key->entry);
	if (--key->references == 0) {
		owned -= key->charge + sizeof(cache_charge_entry);
		live--;
		*key = (model_key){ 0 };
	}
}

/* section: functions (entry point) */
int main(void) {
	cache = resolver_cache_create(NULL);
	CHECK(cache);
	audit();
	for (size_t i = 0; i <= RESOLVER_CACHE_ENTRY_LIMIT; i++) {
		acquire(i);
		audit();
	}
	CHECK(!keys[RESOLVER_CACHE_ENTRY_LIMIT].references);
	for (size_t i = 10; i < RESOLVER_CACHE_ENTRY_LIMIT; i++) {
		release(i);
		audit();
	}
	for (size_t i = 1; i <= 128; i++) {
		publish(0, i, false, 7);
		publish(1, i, false, 7);
		publish(2, i, false, 7);
	}
	publish(3, 15, false, 7);
	resolver_cache_view peer;
	const struct timespec now = { .tv_sec = 16 };
	CHECK(resolver_cache_entry_view(keys[3].entry, &now, &peer));
	const dns_srv_record *borrowed = resolver_cache_view_srv(&peer, 14);
	CHECK(borrowed && borrowed->port == 25579);
	/* The CNAME charge grows while slot demand falls, then falls while slot demand grows. */
	publish(0, 37, false, 7);
	publish(0, 10, true, 7);
	publish(0, 37, false, 7);
	CHECK(resolver_cache_view_srv(&peer, 14) == borrowed && borrowed->port == 25579);
	inspect(3, false);
	publish(1, 0, true, 7);
	inspect(1, true);
	audit();
	publish(2, 128, true, 0);
	publish(0, 128, true, 0);
	for (size_t i = 0; i < 10; i++) {
		if (i % 3) {
			release(i);
			audit();
		}
	}
	/* Almost all slots are occupied. An equal-size replacement cannot require a second copy. */
	for (size_t i = 0; i < 9; i += 3) {
		publish(i, 128, false, 7);
	}
	size_t remaining = (RESOLVER_CACHE_OWNED_BYTE_LIMIT - owned - sizeof(cache_charge_payload)) / sizeof(dns_srv_record);
	CHECK(remaining > 0 && remaining < DNS_SRV_RECORD_LIMIT);
	publish(9, remaining, false, 7);
	publish(0, 128, false, 7);
	publish(9, remaining + 1, false, 7);
	CHECK(keys[9].count == remaining);
	for (size_t i = 0; i < 8192; i++) {
		uint32_t draw = random_step();
		size_t index = draw % (RESOLVER_CACHE_ENTRY_LIMIT + 1);
		model_key *key = &keys[index];
		if (!key->references || draw % 11 == 0) {
			acquire(index);
		} else if (draw % 11 == 1) {
			CHECK(resolver_cache_entry_retain(key->entry));
			key->references++;
		} else if (draw % 11 <= 4) {
			release(index);
		} else if (draw % 11 == 5) {
			inspect(index, true);
		} else {
			publish(index, (draw >> 8) % 129, (draw & 1) != 0, draw % 13 ? 7 : 0);
			continue;
		}
		audit();
	}
	resolver_cache_metrics_snapshot metrics;
	CHECK(resolver_cache_metrics_get(cache, &metrics));
	CHECK(metrics.query[METRICS_QUERY_TYPE_SRV].publish_limit_result_bytes && metrics.query[METRICS_QUERY_TYPE_SRV].publish_limit_owned_bytes);
	for (size_t i = 0; i <= RESOLVER_CACHE_ENTRY_LIMIT; i++) {
		if (keys[i].references) {
			inspect(i, false);
		}
		while (keys[i].references) {
			release(i);
			audit();
		}
	}
	CHECK(resolver_cache_destroy(cache));
	return EXIT_SUCCESS;
}
