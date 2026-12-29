/*
 * resolver/cache_pool.c: Single-mapping fixed-slot DNS cache allocator
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/mman.h>
#include <unistd.h>

/* section: headers (project) */
#include "util.h"

/* section: headers (self) */
#include "cache_pool.h"

/* section: defines */
#define POOL_WORD_SLOTS	64U
#define POOL_WORD_BYTES	(POOL_WORD_SLOTS * CACHE_POOL_STRIDE + sizeof(uint64_t))

/* section: types */
/* Keep the layout and the capacity proof in sync, including on 32-bit time64 builds. */
typedef char cache_pool_abi_check[sizeof(cache_pool_slot) == CACHE_POOL_STRIDE && sizeof(dns_address_record) == 32 && sizeof(dns_srv_record) == 1040
	&& sizeof(cache_charge_entry) >= 1072 && sizeof(cache_charge_payload) >= 3144 && DNS_SRV_RECORD_LIMIT == 128 && DNS_ADDRESS_RECORD_LIMIT == 128 ? 1 : -1];
typedef char cache_pool_alignment_check[offsetof(resolver_cache, slots) % sizeof(uint64_t) == 0 && sizeof(resolver_cache) == offsetof(resolver_cache, slots)
	&& sizeof(resolver_cache) == sizeof(cache_charge_control) ? 1 : -1];

/* section: functions (local) */
static size_t pool_ceil(size_t n, size_t divisor) {
	return n / divisor + (n % divisor != 0);
}

/* One whole word covers 64 slots. Pay for the last bitmap word before counting its partial group. */
static size_t pool_count(size_t entries, size_t available, size_t result_limit) {
	size_t remainder = available % POOL_WORD_BYTES;
	size_t capacity = available / POOL_WORD_BYTES * POOL_WORD_SLOTS;
	if (remainder >= sizeof(uint64_t)) {
		capacity += (remainder - sizeof(uint64_t)) / CACHE_POOL_STRIDE;
	}
	size_t per_entry = 1;
	if (result_limit >= sizeof(cache_charge_payload)) {
		size_t bytes = result_limit - sizeof(cache_charge_payload);
		size_t addresses = bytes / sizeof(dns_address_record);
		size_t records = bytes / sizeof(dns_srv_record);
		size_t groups = pool_ceil(addresses < DNS_ADDRESS_RECORD_LIMIT ? addresses : DNS_ADDRESS_RECORD_LIMIT, CACHE_POOL_ADDRESSES);
		if (records > DNS_SRV_RECORD_LIMIT) {
			records = DNS_SRV_RECORD_LIMIT;
		}
		per_entry = 2 + (records > groups ? records : groups);
	}
	return entries > capacity / per_entry ? capacity : entries * per_entry;
}

/* All operands here are build constants. Creation validates the budgets before any slot access. */
static size_t pool_slots(void) {
	size_t base = sizeof(cache_charge_control) + (size_t)RESOLVER_CACHE_ENTRY_LIMIT * sizeof(resolver_cache_entry *);
	return pool_count(RESOLVER_CACHE_ENTRY_LIMIT, RESOLVER_CACHE_OWNED_BYTE_LIMIT - base, RESOLVER_CACHE_RESULT_BYTE_LIMIT);
}

static uint64_t *pool_bitmap(resolver_cache *cache) {
	return (uint64_t *)(void *)(cache->slots + pool_slots());
}

static void pool_discard(resolver_cache *cache, size_t begin, size_t end) {
	int saved_errno = errno;
	if (madvise((unsigned char *)cache + begin * cache->page_size, (end - begin) * cache->page_size, MADV_DONTNEED) == -1 && cache->diagnostics != NULL) {
		cache->diagnostics->discard_errno = errno;
		if (cache->diagnostics->discard_failures != UINT64_MAX) {
			cache->diagnostics->discard_failures++;
		}
	}
	errno = saved_errno;
}

static size_t pool_length(size_t page_size) {
	size_t length = offsetof(resolver_cache, slots);
	size_t bytes;
	size_t count;
	if (!cache_pool_capacity(RESOLVER_CACHE_ENTRY_LIMIT, RESOLVER_CACHE_OWNED_BYTE_LIMIT, RESOLVER_CACHE_RESULT_BYTE_LIMIT, &count)
		|| !resolver_size_multiply(count, CACHE_POOL_STRIDE, &bytes) || !resolver_size_add(&length, bytes)
		|| !resolver_size_multiply(pool_ceil(count, POOL_WORD_SLOTS), sizeof(uint64_t), &bytes) || !resolver_size_add(&length, bytes)
		|| !resolver_size_multiply(RESOLVER_CACHE_ENTRY_LIMIT, sizeof(uint32_t), &bytes) || !resolver_size_add(&length, bytes)) {
		return 0;
	}
	size_t tail = length % page_size;
	return !tail || resolver_size_add(&length, page_size - tail) ? length : 0;
}

/* Both edge slots count, even if just one byte of a live slot lies on this page. */
static bool pool_page_empty(const uint64_t *bitmap, size_t page, size_t page_size) {
	size_t offset = page * page_size - offsetof(resolver_cache, slots);
	size_t first = offset / CACHE_POOL_STRIDE;
	size_t last = (offset + page_size - 1) / CACHE_POOL_STRIDE;
	size_t word = first / POOL_WORD_SLOTS;
	uint64_t mask = UINT64_MAX << (first % POOL_WORD_SLOTS);
	while (word < last / POOL_WORD_SLOTS) {
		if ((bitmap[word++] & mask) != 0) {
			return false;
		}
		mask = UINT64_MAX;
	}
	return (bitmap[word] & mask & (UINT64_MAX >> (POOL_WORD_SLOTS - 1 - last % POOL_WORD_SLOTS))) == 0;
}

static void pool_reclaim(resolver_cache *cache, const uint32_t *slots, size_t count) {
	size_t page_size = cache->page_size;
	size_t first_page = pool_ceil(offsetof(resolver_cache, slots), page_size);
	size_t limit = (offsetof(resolver_cache, slots) + pool_slots() * CACHE_POOL_STRIDE) / page_size;
	if (first_page >= limit) {
		return;
	}
	/* Order the bounded release set, never the intervening slots. Most payloads are already in order. */
	uint32_t ordered[CACHE_POOL_KEY_SLOTS];
	for (size_t i = 0; i < count; i++) {
		size_t j = i;
		while (j > 0 && ordered[j - 1] > slots[i]) {
			ordered[j] = ordered[j - 1];
			j--;
		}
		ordered[j] = slots[i];
	}
	const uint64_t *bitmap = pool_bitmap(cache);
	size_t begin = 0;
	size_t end = 0;
	for (size_t i = 0; i < count; i++) {
		size_t offset = offsetof(resolver_cache, slots) + (size_t)(ordered[i] - 1) * CACHE_POOL_STRIDE;
		size_t last = (offset + CACHE_POOL_STRIDE - 1) / page_size;
		size_t page = offset / page_size;
		if (page < first_page) {
			page = first_page;
		}
		for (; page <= last && page < limit; page++) {
			first_page = page + 1;
			if (!pool_page_empty(bitmap, page, page_size)) {
				continue;
			}
			if (page != end) {
				if (end != 0) {
					pool_discard(cache, begin, end);
				}
				begin = page;
			}
			end = page + 1;
		}
	}
	if (end != 0) {
		pool_discard(cache, begin, end);
	}
}

/* section: functions (exported) */
uint32_t *cache_pool_buckets(resolver_cache *cache) {
	return (uint32_t *)(void *)(pool_bitmap(cache) + pool_ceil(pool_slots(), POOL_WORD_SLOTS));
}

bool cache_pool_capacity(size_t entries, size_t budget, size_t result_limit, size_t *capacity) {
	size_t bytes;
	if (entries == 0 || result_limit == 0 || !resolver_size_multiply(entries, sizeof(resolver_cache_entry *), &bytes)
		|| !resolver_size_add(&bytes, sizeof(cache_charge_control)) || bytes > budget) {
		return false;
	}
	*capacity = pool_count(entries, budget - bytes, result_limit);
	return *capacity <= UINT32_MAX;
}

resolver_cache *cache_pool_create(resolver_cache_diagnostics *diagnostics) {
	if (diagnostics != NULL) {
		*diagnostics = (resolver_cache_diagnostics){ 0 };
	}
	long page_size = sysconf(_SC_PAGESIZE);
	if (page_size < (long)CACHE_POOL_STRIDE || (uintmax_t)page_size > UINT32_MAX) {
		errno = EINVAL;
		return NULL;
	}
	size_t length = pool_length((size_t)page_size);
	if (length == 0) {
		errno = EOVERFLOW;
		return NULL;
	}
	resolver_cache *cache = mmap(NULL, length, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (cache == MAP_FAILED) {
		return NULL;
	}
	/* Do not publish or touch the mapping until fork exclusion covers the entire range. */
	if (madvise(cache, length, MADV_DONTFORK) == -1) {
		int failure = errno;
		if (diagnostics != NULL) {
			diagnostics->exclusion_failed = true;
		}
		if (munmap(cache, length) == -1 && diagnostics != NULL) {
			diagnostics->rollback_errno = errno;
		}
		errno = failure;
		return NULL;
	}
	cache->diagnostics = diagnostics;
	cache->page_size = (uint32_t)page_size;
	cache->next_entry_id = 1;
	cache->owned_bytes = sizeof(cache_charge_control) + (size_t)RESOLVER_CACHE_ENTRY_LIMIT * sizeof(resolver_cache_entry *);
	cache->metrics.owned_bytes_high_water = cache->owned_bytes;
	return cache;
}

bool cache_pool_destroy(resolver_cache *cache) {
	return cache == NULL || munmap(cache, pool_length(cache->page_size)) == 0;
}

resolver_cache *cache_pool_owner(const resolver_cache_entry *entry) {
	if (entry == NULL || entry->self == 0 || entry->self > pool_slots()) {
		return NULL;
	}
	size_t offset = offsetof(resolver_cache, slots) + (size_t)(entry->self - 1) * CACHE_POOL_STRIDE;
	return (resolver_cache *)((const unsigned char *)entry - offset);
}

void cache_pool_release(resolver_cache *cache, const uint32_t *slots, size_t count) {
	uint64_t *bitmap = pool_bitmap(cache);
	for (size_t i = 0; i < count; i++) {
		uint32_t index = slots[i] - 1;
		uint32_t word = index / POOL_WORD_SLOTS;
		bitmap[word] &= ~(UINT64_C(1) << (index % POOL_WORD_SLOTS));
		if (word < cache->free_word_hint) {
			cache->free_word_hint = word;
		}
	}
	/* Clear the entire set first so a page shared by several released slots is considered only once. */
	while (count > 0) {
		size_t batch = count < CACHE_POOL_KEY_SLOTS ? count : CACHE_POOL_KEY_SLOTS;
		pool_reclaim(cache, slots, batch);
		slots += batch;
		count -= batch;
	}
}

bool cache_pool_reserve(resolver_cache *cache, uint32_t *slots, size_t count) {
	uint64_t *bitmap = pool_bitmap(cache);
	size_t word = cache->free_word_hint;
	size_t used = 0;
	while (used < count && word < pool_ceil(pool_slots(), POOL_WORD_SLOTS)) {
		uint64_t available = ~bitmap[word];
		if (available == 0) {
			word++;
			continue;
		}
		unsigned bit = (unsigned)__builtin_ctzll(available);
		size_t index = word * POOL_WORD_SLOTS + bit;
		if (index >= pool_slots()) {
			break;
		}
		bitmap[word] |= UINT64_C(1) << bit;
		slots[used++] = (uint32_t)(index + 1);
	}
	if (used != count) {
		cache_pool_release(cache, slots, used);
		return false;
	}
	cache->free_word_hint = (uint32_t)word;
	return true;
}
