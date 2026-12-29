/*
 * resolver/cache.c: Listener-owned DNS result cache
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
#include <time.h>

/* section: headers (project) */
#include "../metrics.h"
#include "../timeutil.h"
#include "cache_charge.h"
#include "cache_pool.h"
#include "util.h"

/* section: headers (self) */
#include "cache.h"

/* section: defines */
/* hash */
#define RESOLVER_CACHE_HASH_OFFSET	UINT64_C(14695981039346656037)
#define RESOLVER_CACHE_HASH_PRIME	UINT64_C(1099511628211)

/* section: functions (local) */
static size_t resolver_cache_data_slots(uint16_t query_type, size_t count) {
	return query_type == ns_t_srv ? count : (count + CACHE_POOL_ADDRESSES - 1) / CACHE_POOL_ADDRESSES;
}

/* Save all indices before releasing any page containing them. The first slot is always the header. */
static size_t resolver_cache_payload_slots(const resolver_cache *cache, const resolver_cache_entry *entry, uint32_t *slots) {
	if (entry->payload == 0) {
		return 0;
	}
	const cache_pool_payload *payload = &cache->slots[entry->payload - 1].payload;
	size_t count = resolver_cache_data_slots(entry->query_type, payload->count);
	slots[0] = entry->payload;
	memcpy(slots + 1, payload->slots, count * sizeof(*slots));
	return 1 + count;
}

static void resolver_cache_entry_clear(resolver_cache *cache, resolver_cache_entry *entry, bool release_entry) {
	uint32_t slots[CACHE_POOL_KEY_SLOTS];
	size_t count = resolver_cache_payload_slots(cache, entry, slots);
	if (entry->payload != 0) {
		cache->owned_bytes -= cache->slots[entry->payload - 1].payload.owned_bytes;
		entry->payload = 0;
	}
	if (release_entry) {
		cache->owned_bytes -= sizeof(cache_charge_entry);
		cache->entry_count--;
		slots[count++] = entry->self;
		entry->self = 0;
	}
	if (count > 0) {
		cache_pool_release(cache, slots, count);
	}
}

static resolver_cache_entry *resolver_cache_entry_find(resolver_cache *cache, const char *name, uint16_t query_type, uint64_t hash) {
	uint32_t index = cache_pool_buckets(cache)[hash % RESOLVER_CACHE_ENTRY_LIMIT];
	while (index != 0) {
		resolver_cache_entry *entry = &cache->slots[index - 1].entry;
		if (entry->query_type == query_type && strcmp(entry->name, name) == 0) {
			return entry;
		}
		index = entry->next;
	}
	return NULL;
}

static bool resolver_cache_expiry_calculate(const struct timespec *completed_at, uint32_t ttl, struct timespec *expires_at) {
	if (!timeutil_valid(completed_at) || expires_at == NULL) {
		return false;
	}
	uintmax_t completed_seconds = (uintmax_t)completed_at->tv_sec;
	if (completed_seconds > UINTMAX_MAX - ttl) {
		return false;
	}
	uintmax_t expiry_seconds = completed_seconds + ttl;
	time_t converted_seconds = (time_t)expiry_seconds;
	if (converted_seconds < 0 || (uintmax_t)converted_seconds != expiry_seconds) {
		return false;
	}
	*expires_at = *completed_at;
	expires_at->tv_sec = converted_seconds;
	return true;
}

static uint64_t resolver_cache_hash(const char *name, uint16_t query_type) {
	uint64_t result = RESOLVER_CACHE_HASH_OFFSET;
	for (size_t index = 0; name[index] != '\0'; index++) {
		result ^= (uint8_t)name[index];
		result *= RESOLVER_CACHE_HASH_PRIME;
	}
	result ^= (uint8_t)(query_type >> 8);
	result *= RESOLVER_CACHE_HASH_PRIME;
	result ^= (uint8_t)query_type;
	result *= RESOLVER_CACHE_HASH_PRIME;
	return result;
}

static void resolver_cache_metrics_increment(resolver_cache *cache, uint64_t *counter) {
	(void)metrics_counter_add(counter, 1, &cache->metrics.saturation_total);
}

static metrics_payload_kind resolver_cache_metrics_payload_kind(resolver_cache_view_status status) {
	switch (status) {
		case RESOLVER_CACHE_VIEW_FRESH_POSITIVE:
			return METRICS_PAYLOAD_KIND_POSITIVE;
		case RESOLVER_CACHE_VIEW_FRESH_NXDOMAIN:
			return METRICS_PAYLOAD_KIND_NXDOMAIN;
		case RESOLVER_CACHE_VIEW_FRESH_NODATA:
		default:
			return METRICS_PAYLOAD_KIND_NODATA;
	}
}

static void resolver_cache_metrics_publication_record(resolver_cache *cache, metrics_query_type query, resolver_cache_publish_status status) {
	resolver_cache_metrics_query *metrics = &cache->metrics.query[query];
	uint64_t *counter;
	switch (status) {
		case RESOLVER_CACHE_PUBLISH_STORED:
			counter = &metrics->publish_stored;
			break;
		case RESOLVER_CACHE_PUBLISH_TRANSIENT:
			counter = &metrics->publish_transient;
			break;
		case RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT:
			counter = &metrics->publish_bad_argument;
			break;
		case RESOLVER_CACHE_PUBLISH_INVALID:
			counter = &metrics->publish_invalid;
			break;
		case RESOLVER_CACHE_PUBLISH_LIMIT:
			counter = &metrics->publish_limit;
			break;
		case RESOLVER_CACHE_PUBLISH_MEMORY:
			counter = &metrics->publish_memory;
			break;
		case RESOLVER_CACHE_PUBLISH_TIME:
		default:
			counter = &metrics->publish_time;
			break;
	}
	resolver_cache_metrics_increment(cache, counter);
}

static metrics_query_type resolver_cache_metrics_query_type(uint16_t query_type) {
	switch (query_type) {
		case ns_t_a:
			return METRICS_QUERY_TYPE_A;
		case ns_t_aaaa:
			return METRICS_QUERY_TYPE_AAAA;
		case ns_t_srv:
			return METRICS_QUERY_TYPE_SRV;
		default:
			return METRICS_QUERY_TYPE_OTHER;
	}
}

static bool resolver_cache_reserve(resolver_cache *cache, uint32_t *slots, size_t count) {
	if (cache_pool_reserve(cache, slots, count)) {
		return true;
	}
	/* Admission already succeeded. A physical shortage is an internal error, never a configured limit. */
	if (cache->diagnostics != NULL && cache->diagnostics->reservation_failures != UINT64_MAX) {
		cache->diagnostics->reservation_failures++;
	}
	return false;
}

static resolver_cache_publish_status resolver_cache_entry_payload_publish(resolver_cache *cache, resolver_cache_entry *entry, resolver_cache_view_status view_status,
	const struct timespec *completed_at, uint32_t ttl, size_t result_size, void *result) {
	resolver_cache_metrics_query *metrics = &cache->metrics.query[resolver_cache_metrics_query_type(entry->query_type)];
	if (!timeutil_valid(completed_at)) {
		return RESOLVER_CACHE_PUBLISH_TIME;
	}
	if (result_size > (size_t)RESOLVER_CACHE_RESULT_BYTE_LIMIT) {
		resolver_cache_metrics_increment(cache, &metrics->publish_limit_result_bytes);
		return RESOLVER_CACHE_PUBLISH_LIMIT;
	}
	if (ttl == 0) {
		resolver_cache_entry_clear(cache, entry, false);
		return RESOLVER_CACHE_PUBLISH_TRANSIENT;
	}
	struct timespec expires_at;
	if (!resolver_cache_expiry_calculate(completed_at, ttl, &expires_at)) {
		return RESOLVER_CACHE_PUBLISH_TIME;
	}
	size_t old_payload_size = entry->payload == 0 ? 0 : cache->slots[entry->payload - 1].payload.owned_bytes;
	size_t retained_size = cache->owned_bytes - old_payload_size;
	if (result_size > (size_t)RESOLVER_CACHE_OWNED_BYTE_LIMIT || retained_size > (size_t)RESOLVER_CACHE_OWNED_BYTE_LIMIT - result_size) {
		resolver_cache_metrics_increment(cache, &metrics->publish_limit_owned_bytes);
		return RESOLVER_CACHE_PUBLISH_LIMIT;
	}
	dns_address_result *address = entry->query_type == ns_t_srv ? NULL : result;
	dns_srv_result *srv = entry->query_type == ns_t_srv ? result : NULL;
	size_t records = srv != NULL ? srv->record_count : address->address_count;
	uint32_t slots[CACHE_POOL_KEY_SLOTS];
	size_t old_count = resolver_cache_payload_slots(cache, entry, slots);
	size_t new_count = 1 + resolver_cache_data_slots(entry->query_type, records);
	if (new_count > old_count && !resolver_cache_reserve(cache, slots + old_count, new_count - old_count)) {
		return RESOLVER_CACHE_PUBLISH_MEMORY;
	}

	/* All fallible work is complete. Reuse the common prefix even when the logical charge shrinks but the slot count grows. */
	cache_pool_payload *payload = &cache->slots[slots[0] - 1].payload;
	payload->completed_at = *completed_at;
	payload->expires_at = expires_at;
	payload->owned_bytes = result_size;
	payload->count = records;
	payload->status = view_status;
	for (size_t i = 1; i < new_count; i++) {
		payload->slots[i - 1] = slots[i];
		cache_pool_slot *slot = &cache->slots[slots[i] - 1];
		if (srv != NULL) {
			slot->srv = srv->records[i - 1];
		} else {
			size_t offset = (i - 1) * CACHE_POOL_ADDRESSES;
			size_t n = records - offset;
			memcpy(slot->addresses, address->addresses + offset, (n < CACHE_POOL_ADDRESSES ? n : CACHE_POOL_ADDRESSES) * sizeof(dns_address_record));
		}
	}
	entry->payload = slots[0];
	cache->owned_bytes = retained_size + result_size;
	if (srv != NULL) {
		dns_srv_result_destroy(srv);
	} else {
		dns_address_result_destroy(address);
	}
	if (old_count > new_count) {
		cache_pool_release(cache, slots + new_count, old_count - new_count);
	}
	metrics_high_water_update(&cache->metrics.owned_bytes_high_water, cache->owned_bytes);
	return RESOLVER_CACHE_PUBLISH_STORED;
}

static void resolver_cache_metrics_value_record(resolver_cache *cache, metrics_query_type query, resolver_cache_view_status status, uint32_t ttl) {
	metrics_payload_kind kind = resolver_cache_metrics_payload_kind(status);
	resolver_cache_metrics_query *metrics = &cache->metrics.query[query];
	uint64_t *counter;
	switch (kind) {
		case METRICS_PAYLOAD_KIND_POSITIVE:
			counter = &metrics->value_positive;
			break;
		case METRICS_PAYLOAD_KIND_NXDOMAIN:
			counter = &metrics->value_nxdomain;
			break;
		case METRICS_PAYLOAD_KIND_NODATA:
		default:
			counter = &metrics->value_nodata;
			break;
	}
	resolver_cache_metrics_increment(cache, counter);
	metrics_ttl_histogram_observe(&cache->metrics.ttl[query][kind], ttl, &cache->metrics.saturation_total);
}

static bool resolver_cache_name_valid(const char *source) {
	char normalized[NS_MAXDNAME];
	return resolver_name_normalize(source, normalized);
}

static bool resolver_cache_cnames_valid(const dns_cname_record *cnames, size_t cname_count) {
	if (cname_count > DNS_CNAME_DEPTH_LIMIT || (cname_count == 0) != (cnames == NULL)) {
		return false;
	}
	for (size_t index = 0; index < cname_count; index++) {
		if (!resolver_cache_name_valid(cnames[index].owner) || !resolver_cache_name_valid(cnames[index].target)) {
			return false;
		}
	}
	return true;
}

static bool resolver_cache_negative_valid(const dns_negative_record *negative) {
	if (!negative->valid) {
		return negative->effective_ttl == 0 && negative->minimum == 0 && negative->owner[0] == '\0' && negative->record_ttl == 0;
	}
	return resolver_cache_name_valid(negative->owner) && negative->effective_ttl <= negative->minimum && negative->effective_ttl <= negative->record_ttl;
}

static bool resolver_cache_query_type_valid(uint16_t query_type) {
	return query_type == ns_t_a || query_type == ns_t_aaaa || query_type == ns_t_srv;
}

static bool resolver_cache_question_matches(const resolver_cache_entry *entry, const char *question_name) {
	char normalized[NS_MAXDNAME];
	return resolver_name_normalize(question_name, normalized) && strcmp(entry->name, normalized) == 0;
}

static bool resolver_cache_address_result_validate(const resolver_cache_entry *entry, dns_address_lookup_status lookup_status, const dns_address_result *result, uint32_t *ttl,
	resolver_cache_view_status *view_status) {
	if ((entry->query_type != ns_t_a && entry->query_type != ns_t_aaaa) || result == NULL || ttl == NULL || view_status == NULL
		|| !resolver_cache_question_matches(entry, result->question_name) || !resolver_cache_name_valid(result->canonical_name)
		|| !resolver_cache_cnames_valid(result->cnames, result->cname_count) || !resolver_cache_negative_valid(&result->negative)) {
		return false;
	}
	if (lookup_status == DNS_ADDRESS_LOOKUP_OK) {
		if (result->rcode != ns_r_noerror || result->addresses == NULL || result->address_count == 0 || result->address_count > DNS_ADDRESS_RECORD_LIMIT || result->negative.valid) {
			return false;
		}
		*ttl = UINT32_MAX;
		sa_family_t expected_family = entry->query_type == ns_t_a ? AF_INET : AF_INET6;
		for (size_t index = 0; index < result->address_count; index++) {
			if (result->addresses[index].address.family != expected_family || result->addresses[index].effective_ttl > result->addresses[index].record_ttl) {
				return false;
			}
			if (result->addresses[index].effective_ttl < *ttl) {
				*ttl = result->addresses[index].effective_ttl;
			}
		}
		*view_status = RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
		return true;
	}
	if (result->addresses != NULL || result->address_count != 0 || (lookup_status != DNS_ADDRESS_LOOKUP_NODATA && lookup_status != DNS_ADDRESS_LOOKUP_NOT_FOUND)) {
		return false;
	}
	if ((lookup_status == DNS_ADDRESS_LOOKUP_NODATA && result->rcode != ns_r_noerror) || (lookup_status == DNS_ADDRESS_LOOKUP_NOT_FOUND && result->rcode != ns_r_nxdomain)) {
		return false;
	}
	*ttl = result->negative.valid ? result->negative.effective_ttl : 0;
	*view_status = lookup_status == DNS_ADDRESS_LOOKUP_NODATA ? RESOLVER_CACHE_VIEW_FRESH_NODATA : RESOLVER_CACHE_VIEW_FRESH_NXDOMAIN;
	return true;
}

static bool resolver_cache_result_size(uint16_t query_type, size_t cname_count, size_t record_count, size_t *size) {
	size_t record_size = query_type == ns_t_srv ? sizeof(dns_srv_record) : sizeof(dns_address_record);
	size_t bytes;
	*size = sizeof(cache_charge_payload);
	if (cname_count > 0 && (!resolver_size_multiply(DNS_CNAME_DEPTH_LIMIT, sizeof(dns_cname_record), &bytes) || !resolver_size_add(size, bytes))) {
		return false;
	}
	return resolver_size_multiply(record_count, record_size, &bytes) && resolver_size_add(size, bytes);
}

static bool resolver_cache_srv_result_validate(const resolver_cache_entry *entry, dns_srv_lookup_status lookup_status, const dns_srv_result *result, uint32_t *ttl, resolver_cache_view_status *view_status) {
	if (entry->query_type != ns_t_srv || result == NULL || ttl == NULL || view_status == NULL || !resolver_cache_question_matches(entry, result->question_name)
		|| !resolver_cache_name_valid(result->canonical_name) || !resolver_cache_cnames_valid(result->cnames, result->cname_count) || !resolver_cache_negative_valid(&result->negative)) {
		return false;
	}
	if (lookup_status == DNS_SRV_LOOKUP_OK) {
		if (result->rcode != ns_r_noerror || result->records == NULL || result->record_count == 0 || result->record_count > DNS_SRV_RECORD_LIMIT || result->negative.valid) {
			return false;
		}
		*ttl = UINT32_MAX;
		for (size_t index = 0; index < result->record_count; index++) {
			if (!resolver_cache_name_valid(result->records[index].target) || result->records[index].effective_ttl > result->records[index].record_ttl) {
				return false;
			}
			if (result->records[index].effective_ttl < *ttl) {
				*ttl = result->records[index].effective_ttl;
			}
		}
		*view_status = RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
		return true;
	}
	if (result->records != NULL || result->record_count != 0 || (lookup_status != DNS_SRV_LOOKUP_NODATA && lookup_status != DNS_SRV_LOOKUP_NOT_FOUND)) {
		return false;
	}
	if ((lookup_status == DNS_SRV_LOOKUP_NODATA && result->rcode != ns_r_noerror) || (lookup_status == DNS_SRV_LOOKUP_NOT_FOUND && result->rcode != ns_r_nxdomain)) {
		return false;
	}
	*ttl = result->negative.valid ? result->negative.effective_ttl : 0;
	*view_status = lookup_status == DNS_SRV_LOOKUP_NODATA ? RESOLVER_CACHE_VIEW_FRESH_NODATA : RESOLVER_CACHE_VIEW_FRESH_NXDOMAIN;
	return true;
}

/* section: functions (exported) */
resolver_cache *resolver_cache_create(resolver_cache_diagnostics *diagnostics) {
	return cache_pool_create(diagnostics);
}

bool resolver_cache_destroy(resolver_cache *cache) {
	return cache_pool_destroy(cache);
}

resolver_cache_acquire_status resolver_cache_entry_acquire(resolver_cache *cache, const char *query_name, uint16_t query_type, resolver_cache_entry **result) {
	if (result != NULL) {
		*result = NULL;
	}
	metrics_query_type metrics_query = resolver_cache_metrics_query_type(query_type);
	char normalized[NS_MAXDNAME];
	if (cache == NULL || result == NULL || !resolver_cache_query_type_valid(query_type) || !resolver_name_normalize(query_name, normalized)) {
		if (cache != NULL) {
			resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_bad_argument);
		}
		return RESOLVER_CACHE_ACQUIRE_BAD_ARGUMENT;
	}
	uint64_t hash = resolver_cache_hash(normalized, query_type);
	resolver_cache_entry *entry = resolver_cache_entry_find(cache, normalized, query_type, hash);
	if (entry != NULL) {
		if (!resolver_cache_entry_retain(entry)) {
			resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_reference_limit);
			return RESOLVER_CACHE_ACQUIRE_LIMIT;
		}
		*result = entry;
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_reused);
		return RESOLVER_CACHE_ACQUIRE_OK;
	}
	if (cache->entry_count == (size_t)RESOLVER_CACHE_ENTRY_LIMIT) {
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_entry_limit);
		return RESOLVER_CACHE_ACQUIRE_LIMIT;
	}
	if (cache->next_entry_id == 0) {
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_id_limit);
		return RESOLVER_CACHE_ACQUIRE_LIMIT;
	}
	if (sizeof(cache_charge_entry) > (size_t)RESOLVER_CACHE_OWNED_BYTE_LIMIT || cache->owned_bytes > (size_t)RESOLVER_CACHE_OWNED_BYTE_LIMIT - sizeof(cache_charge_entry)) {
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_owned_byte_limit);
		return RESOLVER_CACHE_ACQUIRE_LIMIT;
	}
	uint32_t slot;
	if (!resolver_cache_reserve(cache, &slot, 1)) {
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_memory);
		return RESOLVER_CACHE_ACQUIRE_MEMORY;
	}
	uint32_t *bucket = &cache_pool_buckets(cache)[hash % RESOLVER_CACHE_ENTRY_LIMIT];
	entry = &cache->slots[slot - 1].entry;
	entry->id = cache->next_entry_id;
	entry->reference_count = 1;
	entry->self = slot;
	entry->next = *bucket;
	entry->payload = 0;
	entry->query_type = query_type;
	memcpy(entry->name, normalized, strlen(normalized) + 1);
	*bucket = slot;
	cache->entry_count++;
	cache->owned_bytes += sizeof(cache_charge_entry);
	metrics_high_water_update(&cache->metrics.entries_high_water, cache->entry_count);
	metrics_high_water_update(&cache->metrics.owned_bytes_high_water, cache->owned_bytes);
	cache->next_entry_id = cache->next_entry_id == UINT64_MAX ? 0 : cache->next_entry_id + 1;
	*result = entry;
	resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].acquire_created);
	return RESOLVER_CACHE_ACQUIRE_OK;
}

bool resolver_cache_entry_deadlines(const resolver_cache_entry *entry, struct timespec *completed_at, struct timespec *expires_at) {
	const resolver_cache *cache = cache_pool_owner(entry);
	if (cache == NULL || entry->payload == 0 || completed_at == NULL || expires_at == NULL) {
		return false;
	}
	const cache_pool_payload *payload = &cache->slots[entry->payload - 1].payload;
	*completed_at = payload->completed_at;
	*expires_at = payload->expires_at;
	return true;
}

resolver_cache_view_status resolver_cache_entry_fresh_status(const resolver_cache_entry *entry, const struct timespec *now) {
	const resolver_cache *cache = cache_pool_owner(entry);
	if (cache == NULL || entry->payload == 0 || !timeutil_valid(now)) {
		return RESOLVER_CACHE_VIEW_EMPTY;
	}
	const cache_pool_payload *payload = &cache->slots[entry->payload - 1].payload;
	return timeutil_compare(now, &payload->expires_at) < 0 ? payload->status : RESOLVER_CACHE_VIEW_EMPTY;
}

uint64_t resolver_cache_entry_id(const resolver_cache_entry *entry) {
	return entry == NULL ? 0 : entry->id;
}

const char *resolver_cache_entry_name(const resolver_cache_entry *entry) {
	return entry == NULL ? NULL : entry->name;
}

resolver_cache_publish_status resolver_cache_entry_publish_address(resolver_cache_entry *entry, dns_address_lookup_status lookup_status, const struct timespec *completed_at, dns_address_result *result) {
	resolver_cache *cache = cache_pool_owner(entry);
	if (cache == NULL) {
		return RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT;
	}
	metrics_query_type metrics_query = resolver_cache_metrics_query_type(entry->query_type);
	if (result == NULL || completed_at == NULL) {
		resolver_cache_metrics_publication_record(cache, metrics_query, RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT);
		return RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT;
	}
	uint32_t ttl;
	resolver_cache_view_status view_status;
	if (!resolver_cache_address_result_validate(entry, lookup_status, result, &ttl, &view_status)) {
		resolver_cache_metrics_publication_record(cache, metrics_query, RESOLVER_CACHE_PUBLISH_INVALID);
		return RESOLVER_CACHE_PUBLISH_INVALID;
	}
	resolver_cache_metrics_value_record(cache, metrics_query, view_status, ttl);
	size_t result_size;
	if (!resolver_cache_result_size(entry->query_type, result->cname_count, result->address_count, &result_size)) {
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].publish_limit_result_bytes);
		resolver_cache_metrics_publication_record(cache, metrics_query, RESOLVER_CACHE_PUBLISH_LIMIT);
		return RESOLVER_CACHE_PUBLISH_LIMIT;
	}
	resolver_cache_publish_status status = resolver_cache_entry_payload_publish(cache, entry, view_status, completed_at, ttl, result_size, result);
	resolver_cache_metrics_publication_record(cache, metrics_query, status);
	return status;
}

resolver_cache_publish_status resolver_cache_entry_publish_srv(resolver_cache_entry *entry, dns_srv_lookup_status lookup_status, const struct timespec *completed_at, dns_srv_result *result) {
	resolver_cache *cache = cache_pool_owner(entry);
	if (cache == NULL) {
		return RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT;
	}
	metrics_query_type metrics_query = resolver_cache_metrics_query_type(entry->query_type);
	if (result == NULL || completed_at == NULL) {
		resolver_cache_metrics_publication_record(cache, metrics_query, RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT);
		return RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT;
	}
	uint32_t ttl;
	resolver_cache_view_status view_status;
	if (!resolver_cache_srv_result_validate(entry, lookup_status, result, &ttl, &view_status)) {
		resolver_cache_metrics_publication_record(cache, metrics_query, RESOLVER_CACHE_PUBLISH_INVALID);
		return RESOLVER_CACHE_PUBLISH_INVALID;
	}
	resolver_cache_metrics_value_record(cache, metrics_query, view_status, ttl);
	size_t result_size;
	if (!resolver_cache_result_size(entry->query_type, result->cname_count, result->record_count, &result_size)) {
		resolver_cache_metrics_increment(cache, &cache->metrics.query[metrics_query].publish_limit_result_bytes);
		resolver_cache_metrics_publication_record(cache, metrics_query, RESOLVER_CACHE_PUBLISH_LIMIT);
		return RESOLVER_CACHE_PUBLISH_LIMIT;
	}
	resolver_cache_publish_status status = resolver_cache_entry_payload_publish(cache, entry, view_status, completed_at, ttl, result_size, result);
	resolver_cache_metrics_publication_record(cache, metrics_query, status);
	return status;
}

uint16_t resolver_cache_entry_query_type(const resolver_cache_entry *entry) {
	return entry == NULL ? 0 : entry->query_type;
}

void resolver_cache_entry_release(resolver_cache_entry *entry) {
	resolver_cache *cache = cache_pool_owner(entry);
	if (cache == NULL || entry->reference_count == 0 || --entry->reference_count != 0) {
		return;
	}
	size_t bucket = resolver_cache_hash(entry->name, entry->query_type) % RESOLVER_CACHE_ENTRY_LIMIT;
	uint32_t *link = &cache_pool_buckets(cache)[bucket];
	while (*link != 0 && *link != entry->self) {
		link = &cache->slots[*link - 1].entry.next;
	}
	if (*link == entry->self) {
		*link = entry->next;
		resolver_cache_entry_clear(cache, entry, true);
	}
}

bool resolver_cache_entry_retain(resolver_cache_entry *entry) {
	if (cache_pool_owner(entry) == NULL || entry->reference_count == 0 || entry->reference_count == SIZE_MAX) {
		return false;
	}
	entry->reference_count++;
	return true;
}

bool resolver_cache_entry_view(resolver_cache_entry *entry, const struct timespec *now, resolver_cache_view *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	resolver_cache *cache = cache_pool_owner(entry);
	if (cache == NULL || result == NULL || !timeutil_valid(now)) {
		return false;
	}
	if (entry->payload == 0) {
		return true;
	}
	const cache_pool_payload *payload = &cache->slots[entry->payload - 1].payload;
	if (timeutil_compare(now, &payload->expires_at) >= 0) {
		metrics_query_type query = resolver_cache_metrics_query_type(entry->query_type);
		resolver_cache_metrics_query *metrics = &cache->metrics.query[query];
		switch (resolver_cache_metrics_payload_kind(payload->status)) {
			case METRICS_PAYLOAD_KIND_POSITIVE:
				resolver_cache_metrics_increment(cache, &metrics->expiry_positive);
				break;
			case METRICS_PAYLOAD_KIND_NXDOMAIN:
				resolver_cache_metrics_increment(cache, &metrics->expiry_nxdomain);
				break;
			case METRICS_PAYLOAD_KIND_NODATA:
			default:
				resolver_cache_metrics_increment(cache, &metrics->expiry_nodata);
				break;
		}
		resolver_cache_entry_clear(cache, entry, false);
		return true;
	}
	result->completed_at = payload->completed_at;
	result->expires_at = payload->expires_at;
	result->status = payload->status;
	result->resident = entry;
	if (entry->query_type == ns_t_srv) {
		result->srv_record_count = payload->count;
	} else {
		result->address_count = payload->count;
	}
	return true;
}

bool resolver_cache_metrics_get(const resolver_cache *cache, resolver_cache_metrics_snapshot *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (cache == NULL || result == NULL) {
		return false;
	}
	result->entries_current = cache->entry_count;
	result->entries_high_water = cache->metrics.entries_high_water;
	result->owned_bytes_current = cache->owned_bytes;
	result->owned_bytes_high_water = cache->metrics.owned_bytes_high_water;
	memcpy(result->query, cache->metrics.query, sizeof(result->query));
	result->saturation_total = cache->metrics.saturation_total;
	for (size_t query = 0; query < METRICS_RESOLVER_QUERY_TYPE_COUNT; query++) {
		for (size_t kind = 0; kind < METRICS_PAYLOAD_KIND_COUNT; kind++) {
			metrics_ttl_histogram_get(&cache->metrics.ttl[query][kind], &result->ttl[query][kind]);
		}
	}
	const uint32_t *heads = cache_pool_buckets((resolver_cache *)cache);
	for (size_t bucket = 0; bucket < RESOLVER_CACHE_ENTRY_LIMIT; bucket++) {
		for (uint32_t i = heads[bucket]; i != 0; i = cache->slots[i - 1].entry.next) {
			const resolver_cache_entry *entry = &cache->slots[i - 1].entry;
			if (entry->payload == 0) {
				continue;
			}
			const cache_pool_payload *payload = &cache->slots[entry->payload - 1].payload;
			resolver_cache_metrics_query *metrics = &result->query[resolver_cache_metrics_query_type(entry->query_type)];
			switch (resolver_cache_metrics_payload_kind(payload->status)) {
				case METRICS_PAYLOAD_KIND_POSITIVE:
					metrics->resident_positive++;
					break;
				case METRICS_PAYLOAD_KIND_NXDOMAIN:
					metrics->resident_nxdomain++;
					break;
				case METRICS_PAYLOAD_KIND_NODATA:
				default:
					metrics->resident_nodata++;
					break;
			}
		}
	}
	return true;
}

resolver_cache_result_fit resolver_cache_result_classify(uint16_t query_type, size_t cname_count, size_t record_count) {
	if (cname_count > DNS_CNAME_DEPTH_LIMIT || (query_type != ns_t_a && query_type != ns_t_aaaa && query_type != ns_t_srv)
		|| ((query_type == ns_t_a || query_type == ns_t_aaaa) && record_count > DNS_ADDRESS_RECORD_LIMIT) || (query_type == ns_t_srv && record_count > DNS_SRV_RECORD_LIMIT)) {
		return RESOLVER_CACHE_RESULT_FIT_SHAPE;
	}
	size_t size;
	return resolver_cache_result_size(query_type, cname_count, record_count, &size) && size <= (size_t)RESOLVER_CACHE_RESULT_BYTE_LIMIT
		? RESOLVER_CACHE_RESULT_FIT_OK : RESOLVER_CACHE_RESULT_FIT_BYTES;
}

const dns_address_record *resolver_cache_view_address(const resolver_cache_view *view, size_t index) {
	if (view == NULL || view->status != RESOLVER_CACHE_VIEW_FRESH_POSITIVE || view->address_count > DNS_ADDRESS_RECORD_LIMIT || index >= view->address_count) {
		return NULL;
	}
	if (view->resident == NULL) {
		return view->addresses == NULL ? NULL : &view->addresses[index];
	}
	const resolver_cache *cache = cache_pool_owner(view->resident);
	if (cache == NULL || view->resident->query_type == ns_t_srv || view->resident->payload == 0) {
		return NULL;
	}
	const cache_pool_payload *payload = &cache->slots[view->resident->payload - 1].payload;
	if (index >= payload->count) {
		return NULL;
	}
	uint32_t slot = payload->slots[index / CACHE_POOL_ADDRESSES];
	return &cache->slots[slot - 1].addresses[index % CACHE_POOL_ADDRESSES];
}

const dns_srv_record *resolver_cache_view_srv(const resolver_cache_view *view, size_t index) {
	if (view == NULL || view->status != RESOLVER_CACHE_VIEW_FRESH_POSITIVE || view->srv_record_count > DNS_SRV_RECORD_LIMIT || index >= view->srv_record_count) {
		return NULL;
	}
	if (view->resident == NULL) {
		return view->srv_records == NULL ? NULL : &view->srv_records[index];
	}
	const resolver_cache *cache = cache_pool_owner(view->resident);
	if (cache == NULL || view->resident->query_type != ns_t_srv || view->resident->payload == 0) {
		return NULL;
	}
	const cache_pool_payload *payload = &cache->slots[view->resident->payload - 1].payload;
	return index < payload->count ? &cache->slots[payload->slots[index] - 1].srv : NULL;
}
