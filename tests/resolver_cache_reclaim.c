/*
 * resolver_cache_reclaim.c: Whole-page reclamation without disturbing live DNS records
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

/* section: headers (project) */
#include "resolver/cache_pool.h"

/* section: defines */
#define CHECK(condition) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "line %d: %s (errno=%d)\n", __LINE__, #condition, errno); \
			exit(EXIT_FAILURE); \
		} \
	} while (0)

#define KEY_COUNT	8192U
#define KEEP_INTERVAL	128U

/* section: types */
typedef struct {
	const resolver_cache *base;
	size_t mapping_length;
	size_t calls;
	size_t failures;
	size_t starts[2];
	size_t ends[2];
} discard_trace;

/* section: global variables */
static discard_trace trace;

/* section: functions (local) */
static void check_charge(resolver_cache *cache, size_t entries, size_t records) {
	size_t base = sizeof(cache_charge_control) + RESOLVER_CACHE_ENTRY_LIMIT * sizeof(resolver_cache_entry *);
	resolver_cache_metrics_snapshot metrics;
	CHECK(resolver_cache_metrics_get(cache, &metrics));
	CHECK(metrics.entries_current == entries && metrics.query[METRICS_QUERY_TYPE_SRV].resident_positive == entries);
	CHECK(metrics.owned_bytes_current == base + entries * (sizeof(cache_charge_entry) + sizeof(cache_charge_payload)) + records * sizeof(dns_srv_record));
}

static void check_discards(const resolver_cache_diagnostics *diagnostics, unsigned pass) {
	if (diagnostics->discard_failures != 0) {
		fprintf(stderr, "sparse pass %u: %" PRIu64 " MADV_DONTNEED failures (last errno=%d)\n", pass, diagnostics->discard_failures, diagnostics->discard_errno);
		exit(EXIT_FAILURE);
	}
}

static void check_geometry(uint32_t page_size, uint32_t survivor, size_t failures) {
	resolver_cache_diagnostics diagnostics;
	resolver_cache *cache = cache_pool_create(&diagnostics);
	CHECK(cache != NULL);
	uint32_t actual_size = cache->page_size;
	cache->page_size = page_size;
	uint32_t slots[CACHE_POOL_KEY_SLOTS];
	CHECK(cache_pool_reserve(cache, slots, CACHE_POOL_KEY_SLOTS));
	/* Shuffle the first 130 slots, leaving a single live slot between two disjoint free runs. */
	size_t count = 0;
	for (size_t i = 0; i < CACHE_POOL_KEY_SLOTS; i++) {
		uint32_t index = (uint32_t)(i * 31 % CACHE_POOL_KEY_SLOTS + 1);
		if (index != survivor) {
			slots[count++] = index;
		}
	}
	CHECK(count == CACHE_POOL_KEY_SLOTS - 1);
	for (unsigned pass = 0; pass < 2; pass++) {
		trace = (discard_trace){ .base = cache, .failures = pass == 0 ? failures : 0 };
		errno = EDOM;
		if (pass == 0) {
			cache_pool_release(cache, slots, count);
		} else {
			cache_pool_release(cache, &survivor, 1);
		}
		CHECK(errno == EDOM);
		/* Derive maximal runs from byte intersections only. Even a one-byte overlap protects the entire page. */
		size_t start = offsetof(resolver_cache, slots);
		size_t end = start + CACHE_POOL_KEY_SLOTS * CACHE_POOL_STRIDE;
		size_t edge = start + (survivor - 1) * CACHE_POOL_STRIDE;
		size_t runs = 0;
		size_t previous_end = 0;
		for (size_t p = start - start % page_size; p < end; p += page_size) {
			bool overlaps = p < edge + CACHE_POOL_STRIDE && p + page_size > edge;
			if (p < start || overlaps != (pass != 0)) {
				continue;
			}
			if (p != previous_end) {
				CHECK(runs == 0 || trace.ends[runs - 1] == previous_end);
				CHECK(runs < trace.calls && trace.starts[runs] == p);
				runs++;
			}
			previous_end = p + page_size;
			CHECK(trace.ends[runs - 1] >= previous_end);
		}
		CHECK(trace.calls == runs && (runs == 0 || trace.ends[runs - 1] == previous_end));
		CHECK(diagnostics.discard_failures == failures);
		CHECK(diagnostics.discard_errno == (failures == 2 ? EIO : failures == 1 ? ENOMEM : 0));
	}
	CHECK(cache_pool_reserve(cache, slots, CACHE_POOL_KEY_SLOTS));
	for (size_t i = 0; i < CACHE_POOL_KEY_SLOTS; i++) {
		CHECK(slots[i] == i + 1);
	}
	cache->page_size = actual_size;
	CHECK(cache_pool_destroy(cache));
	trace = (discard_trace){ 0 };
}

static void check_last_id(void) {
	resolver_cache *cache = resolver_cache_create(NULL);
	CHECK(cache != NULL);
	resolver_cache_entry *last;
	resolver_cache_entry *other;
	cache->next_entry_id = UINT64_MAX;
	CHECK(resolver_cache_entry_acquire(cache, "last.test", ns_t_srv, &last) == RESOLVER_CACHE_ACQUIRE_OK && resolver_cache_entry_id(last) == UINT64_MAX);
	last->reference_count = SIZE_MAX;
	CHECK(resolver_cache_entry_acquire(cache, "last.test", ns_t_srv, &other) == RESOLVER_CACHE_ACQUIRE_LIMIT && other == NULL && last->reference_count == SIZE_MAX);
	last->reference_count = 1;
	CHECK(resolver_cache_entry_acquire(cache, "last.test", ns_t_srv, &other) == RESOLVER_CACHE_ACQUIRE_OK && other == last);
	resolver_cache_entry_release(other);
	resolver_cache_entry_release(last);
	CHECK(resolver_cache_entry_acquire(cache, "new.test", ns_t_srv, &other) == RESOLVER_CACHE_ACQUIRE_LIMIT && other == NULL);
	resolver_cache_metrics_snapshot metrics;
	CHECK(resolver_cache_metrics_get(cache, &metrics));
	CHECK(metrics.query[METRICS_QUERY_TYPE_SRV].acquire_id_limit == 1 && metrics.query[METRICS_QUERY_TYPE_SRV].acquire_reference_limit == 1);
	check_charge(cache, 0, 0);
	CHECK(resolver_cache_destroy(cache));
}

static void check_mixed_tail(uint32_t page_size) {
	resolver_cache *cache = cache_pool_create(NULL);
	CHECK(cache != NULL);
	uint32_t actual_size = cache->page_size;
	cache->page_size = page_size;
	size_t capacity;
	CHECK(cache_pool_capacity(RESOLVER_CACHE_ENTRY_LIMIT, RESOLVER_CACHE_OWNED_BYTE_LIMIT, RESOLVER_CACHE_RESULT_BYTE_LIMIT, &capacity));
	uint32_t slots[CACHE_POOL_KEY_SLOTS];
	CHECK(capacity >= CACHE_POOL_KEY_SLOTS);
	for (size_t left = capacity; left > 0;) {
		size_t count = left % CACHE_POOL_KEY_SLOTS ? left % CACHE_POOL_KEY_SLOTS : CACHE_POOL_KEY_SLOTS;
		CHECK(cache_pool_reserve(cache, slots, count));
		left -= count;
	}
	CHECK(slots[CACHE_POOL_KEY_SLOTS - 1] == capacity);
	trace = (discard_trace){ .base = cache };
	cache_pool_release(cache, slots, CACHE_POOL_KEY_SLOTS);
	size_t end = offsetof(resolver_cache, slots) + capacity * CACHE_POOL_STRIDE;
	size_t start = end - CACHE_POOL_KEY_SLOTS * CACHE_POOL_STRIDE;
	CHECK(trace.calls == 1 && trace.starts[0] == (start + page_size - 1) / page_size * page_size && trace.ends[0] == end - end % page_size);
	cache->page_size = actual_size;
	CHECK(cache_pool_destroy(cache));
	trace = (discard_trace){ 0 };
}

static const dns_srv_record *check_record(resolver_cache_entry *entry, size_t index, size_t count) {
	resolver_cache_view view;
	CHECK(resolver_cache_entry_view(entry, &(struct timespec){ .tv_sec = 19 }, &view));
	CHECK(view.status == RESOLVER_CACHE_VIEW_FRESH_POSITIVE && view.srv_record_count == count && view.completed_at.tv_sec == 10 && view.expires_at.tv_sec == 20);
	for (size_t i = 0; i < count; i++) {
		const dns_srv_record *record = resolver_cache_view_srv(&view, i);
		CHECK(record != NULL && record->priority == index && record->port == 25565 + i && record->effective_ttl == 10 && !strcmp(record->target, "upstream.test"));
	}
	return resolver_cache_view_srv(&view, 0);
}

static void check_residency(void *page, size_t page_size, unsigned pass, bool expected) {
	unsigned char resident;
	if (mincore(page, page_size, &resident) != 0) {
		fprintf(stderr, "sparse pass %u: mincore(%p, %zu) failed (errno=%d)\n", pass, page, page_size, errno);
		exit(EXIT_FAILURE);
	}
	if ((resident & 1) != expected) {
		fprintf(stderr, "sparse pass %u: page=%p page_size=%zu resident=%d expected=%d\n", pass, page, page_size, resident & 1, expected);
		exit(EXIT_FAILURE);
	}
}

static const dns_srv_record *publish(resolver_cache_entry *entry, size_t index, size_t count) {
	dns_srv_result result = { .records = calloc(count, sizeof(*result.records)), .record_count = count };
	CHECK(result.records != NULL);
	strcpy(result.question_name, resolver_cache_entry_name(entry));
	strcpy(result.canonical_name, result.question_name);
	for (size_t i = 0; i < count; i++) {
		result.records[i] = (dns_srv_record){ .priority = (uint16_t)index, .port = (uint16_t)(25565 + i), .target = "upstream.test", .effective_ttl = 10, .record_ttl = 10 };
	}
	CHECK(resolver_cache_entry_publish_srv(entry, DNS_SRV_LOOKUP_OK, &(struct timespec){ .tv_sec = 10 }, &result) == RESOLVER_CACHE_PUBLISH_STORED);
	return check_record(entry, index, count);
}

static void check_shrink(void) {
	resolver_cache_diagnostics diagnostics;
	resolver_cache *cache = resolver_cache_create(&diagnostics);
	resolver_cache_entry *large;
	resolver_cache_entry *peer;
	CHECK(cache != NULL && resolver_cache_entry_acquire(cache, "large.test", ns_t_srv, &large) == RESOLVER_CACHE_ACQUIRE_OK);
	publish(large, 1, 128);
	CHECK(resolver_cache_entry_acquire(cache, "peer.test", ns_t_srv, &peer) == RESOLVER_CACHE_ACQUIRE_OK);
	const dns_srv_record *borrowed = publish(peer, 2, 15);
	trace.calls = 0;
	publish(large, 1, 37);
	CHECK(check_record(peer, 2, 15) == borrowed);
	publish(large, 1, 10);
	CHECK(trace.calls > 0 && check_record(peer, 2, 15) == borrowed);
	check_charge(cache, 2, 25);
	publish(large, 1, 128);
	CHECK(check_record(peer, 2, 15) == borrowed);
	check_charge(cache, 2, 143);
	trace = (discard_trace){ .base = cache, .failures = 1 };
	publish(large, 1, 1);
	CHECK(trace.calls == 1 && diagnostics.discard_failures == 1 && diagnostics.discard_errno == ENOMEM);
	check_charge(cache, 2, 16);
	trace = (discard_trace){ 0 };
	publish(large, 1, 128);
	resolver_cache_entry_release(large);
	CHECK(check_record(peer, 2, 15) == borrowed);
	resolver_cache_entry_release(peer);
	CHECK(resolver_cache_destroy(cache));
}

static void check_sparse(void) {
	resolver_cache_diagnostics diagnostics;
	trace = (discard_trace){ 0 };
	resolver_cache *cache = resolver_cache_create(&diagnostics);
	CHECK(cache != NULL && trace.mapping_length != 0);
	/* A huge page collapse can repopulate discarded holes before mincore samples them. */
	if (madvise(NULL, 0, MADV_NOHUGEPAGE) == 0) {
		CHECK(madvise(cache, trace.mapping_length, MADV_NOHUGEPAGE) == 0);
	} else {
		CHECK(errno == EINVAL);
	}
	resolver_cache_entry *entries[KEY_COUNT];
	const dns_srv_record *records[KEY_COUNT];
	for (unsigned pass = 0; pass < 2; pass++) {
		for (size_t i = 0; i < KEY_COUNT; i++) {
			char name[48];
			CHECK(snprintf(name, sizeof(name), "sparse%zu.test", i) > 0);
			CHECK(resolver_cache_entry_acquire(cache, name, ns_t_srv, &entries[i]) == RESOLVER_CACHE_ACQUIRE_OK);
			records[i] = publish(entries[i], i, 1);
		}
		check_charge(cache, KEY_COUNT, KEY_COUNT);
		/* A page in the middle of a hole stays mapped but loses its backing until the next fill. */
		uintptr_t address = (uintptr_t)entries[KEEP_INTERVAL / 2];
		void *page = (void *)(address - address % cache->page_size);
		check_residency(page, cache->page_size, pass + 1, true);
		for (size_t i = 0; i < KEY_COUNT; i++) {
			if (i % KEEP_INTERVAL != 0) {
				resolver_cache_entry_release(entries[i]);
			}
		}
		check_discards(&diagnostics, pass + 1);
		check_residency(page, cache->page_size, pass + 1, false);
		check_charge(cache, KEY_COUNT / KEEP_INTERVAL, KEY_COUNT / KEEP_INTERVAL);
		for (size_t i = 0; i < KEY_COUNT; i += KEEP_INTERVAL) {
			CHECK(resolver_cache_entry_id(entries[i]) == pass * KEY_COUNT + i + 1);
			CHECK(check_record(entries[i], i, 1) == records[i]);
			resolver_cache_entry_release(entries[i]);
		}
		check_discards(&diagnostics, pass + 1);
		check_charge(cache, 0, 0);
	}
	CHECK(resolver_cache_destroy(cache));
}

/* section: functions (exported) */
int __real_madvise(void *address, size_t length, int advice);

int __wrap_madvise(void *address, size_t length, int advice) {
	if (advice == MADV_DONTFORK) {
		trace.mapping_length = length;
	}
	if (advice != MADV_DONTNEED) {
		return __real_madvise(address, length, advice);
	}
	size_t index = trace.calls++;
	if (trace.base == NULL) {
		return __real_madvise(address, length, advice);
	}
	CHECK(index < 2 && (uintptr_t)address >= (uintptr_t)trace.base);
	trace.starts[index] = (uintptr_t)address - (uintptr_t)trace.base;
	trace.ends[index] = trace.starts[index] + length;
	if (index < trace.failures) {
		errno = index == 0 ? ENOMEM : EIO;
		return -1;
	}
	return 0;
}

/* section: functions (entry point) */
int main(void) {
	const uint32_t sizes[] = { 4096, 16384, 65536 };
	for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); i++) {
		uint32_t size = sizes[i];
		size_t boundary = (offsetof(resolver_cache, slots) / size + 2) * size;
		uint32_t split = (uint32_t)((boundary - offsetof(resolver_cache, slots)) / CACHE_POOL_STRIDE + 1);
		check_geometry(size, split, 0);
		check_geometry(size, 64, size == 4096 ? 1 : 0);
		check_geometry(size, 65, size == 4096 ? 2 : 0);
		check_mixed_tail(size);
	}
	check_geometry(128U * 1024U * 1024U, 1, 0);
	check_last_id();
	check_shrink();
	check_sparse();
	return EXIT_SUCCESS;
}
