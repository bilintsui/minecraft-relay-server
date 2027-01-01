/*
 * route/resolution.c: Per-generation route DNS resolution coordination
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* section: headers (project) */
#include "../network.h"
#include "../resolver/cache.h"
#include "../resolver/dns.h"
#include "../resolver/hosts.h"
#include "../resolver/supervisor.h"
#include "../timeutil.h"
#include "bindings.h"
#include "pool.h"
#include "prewarmer.h"
#include "srv.h"

/* section: headers (self) */
#include "resolution.h"

/* section: defines */
/* hashing */
#define ROUTE_RESOLUTION_HASH_OFFSET	UINT64_C(14695981039346656037)
#define ROUTE_RESOLUTION_HASH_PRIME	UINT64_C(1099511628211)

/* section: types */
typedef struct route_resolution_dependency route_resolution_dependency;
typedef struct route_resolution_destination route_resolution_destination;
typedef struct route_resolution_entry route_resolution_entry;
struct route_resolution_dependency {
	bool address_source;
	route_resolution_destination *destination;
	route_resolution_entry *entry;
	route_resolution_dependency *entry_next;
	route_resolution_dependency *entry_previous;
	bool pending;
	bool positive;
};
struct route_resolution_entry {
	bool background_interest;
	resolver_cache_entry *cache_entry;
	route_resolution_dependency *dependencies;
	route_resolution_entry *hash_next;
	/* Only dynamically discovered entries own a cache reference and can be removed individually. */
	bool owned;
	bool positive;
	bool queued;
	bool srv_listed;
	bool srv_unobserved;
	bool terminal;
	route_resolution_entry *queue_next;
	route_resolution_entry *queue_previous;
	route_resolution_entry *srv_next;
	size_t use_count;
};
typedef struct {
	route_resolution_entry value;
	route_pool_link link;
} route_resolution_entry_slot;
typedef struct {
	route_pool_block block;
	route_resolution_entry_slot slots[];
} route_resolution_entry_block;
typedef struct {
	char prefix;
	route_resolution_entry_slot slot;
} route_resolution_entry_alignment;
typedef char route_resolution_entry_layout_check[offsetof(route_resolution_entry_slot, value) == 0
	&& offsetof(route_resolution_entry_block, slots) % offsetof(route_resolution_entry_alignment, slot) == 0
	&& sizeof(route_resolution_entry_slot) % offsetof(route_resolution_entry_alignment, slot) == 0 ? 1 : -1];
typedef struct route_resolution_hosts {
	hosts_address_result result;
	struct route_resolution_hosts *next;
	struct route_resolution_hosts *previous;
} route_resolution_hosts;
typedef struct {
	bool refresh_only;
	bool release_background;
	resolver_supervisor *supervisor;
	const struct timespec *now;
} route_resolution_operation_context;
typedef enum {
	ROUTE_RESOLUTION_OPERATION_OK,
	ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT,
	ROUTE_RESOLUTION_OPERATION_IO,
	ROUTE_RESOLUTION_OPERATION_TIME,
	ROUTE_RESOLUTION_OPERATION_FATAL
} route_resolution_operation_status;
typedef struct {
	uint64_t identity;
	size_t count;
	route_srv_item items[];
} route_resolution_srv_index;
typedef struct route_resolution_target {
	uint64_t hash;
	struct route_resolution_target *hash_next;
	route_resolution_hosts *hosts;
	route_resolution_entry *ipv4_entry;
	route_resolution_entry *ipv6_entry;
	char name[NS_MAXDNAME];
	net_addr numeric_address;
	route_resolution_target_source source;
	size_t use_count;
} route_resolution_target;
typedef struct {
	route_resolution_target value;
	route_pool_link link;
} route_resolution_target_slot;
typedef struct {
	route_pool_block block;
	route_resolution_target_slot slots[];
} route_resolution_target_block;
typedef struct {
	char prefix;
	route_resolution_target_slot slot;
} route_resolution_target_alignment;
typedef char route_resolution_target_layout_check[offsetof(route_resolution_target_slot, value) == 0
	&& offsetof(route_resolution_target_block, slots) % offsetof(route_resolution_target_alignment, slot) == 0
	&& sizeof(route_resolution_target_slot) % offsetof(route_resolution_target_alignment, slot) == 0 ? 1 : -1];
struct route_resolution {
	route_pool entry_pool;
	route_pool target_pool;
	route_resolution_hosts *hosts_results;
	size_t bucket_count;
	route_resolution_entry **buckets;
	resolver_cache *cache;
	route_resolution_destination *destinations;
	size_t destination_count;
	route_resolution_entry *dynamic_queue_head;
	route_resolution_entry *dynamic_queue_tail;
	const hosts_table *hosts;
	route_prewarmer prewarmer;
	const route_bindings *bindings;
	route_resolution_entry *srv_published;
	route_resolution_entry *static_entries;
	route_resolution_target **target_buckets;
	size_t terminal_destination_count;
};
typedef struct {
	route_resolution_dependency *dependencies;
	size_t dependency_count;
	size_t immediate_positive_count;
	size_t pending_count;
	size_t positive_count;
	dns_srv_record *records;
	size_t record_count;
	route_resolution_target **targets;
	size_t target_count;
} route_resolution_target_set;
struct route_resolution_destination {
	bool expanded;
	bool first_terminal;
	bool needs_srv_order;
	route_resolution_dependency owner_dependencies[2];
	size_t owner_dependency_count;
	size_t pending_entry_count;
	size_t positive_source_count;
	route_resolution_destination_result result;
	bool srv;
	route_resolution_target_set targets;
};

/* section: functions (local) */
static route_resolution_completion_status route_resolution_completion_from_operation(route_resolution_operation_status status) {
	switch (status) {
		case ROUTE_RESOLUTION_OPERATION_OK:
			return ROUTE_RESOLUTION_COMPLETION_OK;
		case ROUTE_RESOLUTION_OPERATION_IO:
			return ROUTE_RESOLUTION_COMPLETION_IO;
		case ROUTE_RESOLUTION_OPERATION_FATAL:
			return ROUTE_RESOLUTION_COMPLETION_FATAL;
		case ROUTE_RESOLUTION_OPERATION_TIME:
			return ROUTE_RESOLUTION_COMPLETION_TIME;
		case ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT:
		default:
			return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
	}
}

static void route_resolution_dependency_link(route_resolution_entry *entry, route_resolution_dependency *dependency) {
	dependency->entry = entry;
	dependency->entry_next = entry->dependencies;
	if (entry->dependencies != NULL) {
		entry->dependencies->entry_previous = dependency;
	}
	entry->dependencies = dependency;
	entry->use_count++;
	dependency->pending = !entry->terminal;
	dependency->positive = entry->terminal && entry->positive && dependency->address_source;
}

static void route_resolution_destination_update(route_resolution *resolution, route_resolution_destination *destination) {
	if (!destination->expanded || destination->pending_entry_count != 0) {
		return;
	}
	if (destination->result == ROUTE_RESOLUTION_DESTINATION_PENDING) {
		destination->result = destination->positive_source_count > 0 ? ROUTE_RESOLUTION_DESTINATION_AVAILABLE : ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
	}
	if (!destination->first_terminal) {
		destination->first_terminal = true;
		resolution->terminal_destination_count++;
	}
}

static size_t route_resolution_entry_bucket(const route_resolution *resolution, const resolver_cache_entry *entry) {
	return (size_t)(resolver_cache_entry_id(entry) % (uint64_t)resolution->bucket_count);
}

static route_resolution_entry *route_resolution_entry_find(const route_resolution *resolution, const resolver_cache_entry *entry) {
	if (resolution == NULL || entry == NULL) {
		return NULL;
	}
	for (route_resolution_entry *candidate = resolution->buckets[route_resolution_entry_bucket(resolution, entry)]; candidate != NULL; candidate = candidate->hash_next) {
		if (candidate->cache_entry == entry) {
			return candidate;
		}
	}
	return NULL;
}

static void route_resolution_entry_insert(route_resolution *resolution, route_resolution_entry *entry, resolver_cache_entry *cache_entry) {
	entry->cache_entry = cache_entry;
	size_t bucket = route_resolution_entry_bucket(resolution, cache_entry);
	entry->hash_next = resolution->buckets[bucket];
	resolution->buckets[bucket] = entry;
}

static route_resolution_entry *route_resolution_dynamic_entry_acquire(route_resolution *resolution, const char *name, uint16_t query_type, bool *created) {
	resolver_cache_entry *cache_entry = NULL;
	resolver_cache_acquire_status status = resolver_cache_entry_acquire(resolution->cache, name, query_type, &cache_entry);
	if (status != RESOLVER_CACHE_ACQUIRE_OK) {
		return NULL;
	}
	route_resolution_entry *entry = route_resolution_entry_find(resolution, cache_entry);
	if (entry != NULL) {
		resolver_cache_entry_release(cache_entry);
		*created = false;
		return entry;
	}
	entry = route_pool_allocate(&resolution->entry_pool);
	if (entry == NULL) {
		resolver_cache_entry_release(cache_entry);
		return NULL;
	}
	entry->owned = true;
	route_resolution_entry_insert(resolution, entry, cache_entry);
	*created = true;
	return entry;
}

static void route_resolution_entry_queue_append(route_resolution *resolution, route_resolution_entry *entry) {
	entry->queue_previous = resolution->dynamic_queue_tail;
	if (resolution->dynamic_queue_tail == NULL) {
		resolution->dynamic_queue_head = entry;
	} else {
		resolution->dynamic_queue_tail->queue_next = entry;
	}
	resolution->dynamic_queue_tail = entry;
	entry->queued = true;
}

static void route_resolution_entry_queue_remove(route_resolution *resolution, route_resolution_entry *entry) {
	if (!entry->queued) {
		return;
	}
	if (entry->queue_previous == NULL) {
		resolution->dynamic_queue_head = entry->queue_next;
	} else {
		entry->queue_previous->queue_next = entry->queue_next;
	}
	if (entry->queue_next == NULL) {
		resolution->dynamic_queue_tail = entry->queue_previous;
	} else {
		entry->queue_next->queue_previous = entry->queue_previous;
	}
	entry->queue_next = NULL;
	entry->queue_previous = NULL;
	entry->queued = false;
}

static uint64_t route_resolution_name_hash(const char *name) {
	uint64_t hash = ROUTE_RESOLUTION_HASH_OFFSET;
	for (const unsigned char *character = (const unsigned char *)name; *character != '\0'; character++) {
		hash ^= *character;
		hash *= ROUTE_RESOLUTION_HASH_PRIME;
	}
	return hash;
}

static route_resolution_operation_status route_resolution_operation_from_release(resolver_supervisor_release_status status) {
	switch (status) {
		case RESOLVER_SUPERVISOR_RELEASE_OK:
		case RESOLVER_SUPERVISOR_RELEASE_SATISFIED:
			return ROUTE_RESOLUTION_OPERATION_OK;
		case RESOLVER_SUPERVISOR_RELEASE_IO:
			return ROUTE_RESOLUTION_OPERATION_IO;
		case RESOLVER_SUPERVISOR_RELEASE_TIME:
			return ROUTE_RESOLUTION_OPERATION_TIME;
		case RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT:
		default:
			return ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT;
	}
}

static route_resolution_operation_status route_resolution_entry_background_release(route_resolution_entry *entry, const route_resolution_operation_context *context) {
	if (entry == NULL || !entry->background_interest) {
		return ROUTE_RESOLUTION_OPERATION_OK;
	}
	entry->background_interest = false;
	if (context == NULL || !context->release_background) {
		return ROUTE_RESOLUTION_OPERATION_OK;
	}
	if (context->supervisor == NULL || context->now == NULL) {
		return ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT;
	}
	return route_resolution_operation_from_release(resolver_supervisor_entry_background_release(context->supervisor, entry->cache_entry, context->now));
}

static route_resolution_operation_status route_resolution_entry_remove(route_resolution *resolution, route_resolution_entry *entry, const route_resolution_operation_context *context) {
	if (entry == NULL || !entry->owned || entry->use_count != 0 || entry->dependencies != NULL) {
		return ROUTE_RESOLUTION_OPERATION_OK;
	}
	route_resolution_operation_status status = route_resolution_entry_background_release(entry, context);
	size_t bucket = route_resolution_entry_bucket(resolution, entry->cache_entry);
	route_resolution_entry **cursor = &resolution->buckets[bucket];
	while (*cursor != NULL && *cursor != entry) {
		cursor = &(*cursor)->hash_next;
	}
	if (*cursor == entry) {
		*cursor = entry->hash_next;
	}
	route_resolution_entry_queue_remove(resolution, entry);
	resolver_cache_entry_release(entry->cache_entry);
	route_pool_release(&resolution->entry_pool, entry);
	return status;
}

static route_resolution_operation_status route_resolution_dependency_unlink(route_resolution *resolution, route_resolution_dependency *dependency, const route_resolution_operation_context *context) {
	route_resolution_entry *entry = dependency->entry;
	if (entry == NULL) {
		return ROUTE_RESOLUTION_OPERATION_OK;
	}
	if (dependency->entry_previous == NULL) {
		entry->dependencies = dependency->entry_next;
	} else {
		dependency->entry_previous->entry_next = dependency->entry_next;
	}
	if (dependency->entry_next != NULL) {
		dependency->entry_next->entry_previous = dependency->entry_previous;
	}
	if (entry->use_count > 0) {
		entry->use_count--;
	}
	memset(dependency, 0, sizeof(*dependency));
	return route_resolution_entry_remove(resolution, entry, context);
}

/* Hosts results have an independent heap list, so a child needs neither hash index. */
static void route_resolution_hosts_remove(route_resolution *resolution, route_resolution_hosts *node) {
	if (node == NULL) {
		return;
	}
	if (node->previous == NULL) {
		resolution->hosts_results = node->next;
	} else {
		node->previous->next = node->next;
	}
	if (node->next != NULL) {
		node->next->previous = node->previous;
	}
	hosts_address_result_destroy(&node->result);
	free(node);
}

static route_resolution_operation_status route_resolution_operation_merge(route_resolution_operation_status current, route_resolution_operation_status update) {
	return update == ROUTE_RESOLUTION_OPERATION_FATAL || current == ROUTE_RESOLUTION_OPERATION_OK ? update : current;
}

static route_prewarm_status route_resolution_prewarm_from_operation(route_resolution_operation_status status) {
	switch (status) {
		case ROUTE_RESOLUTION_OPERATION_OK:
			return ROUTE_PREWARM_MORE;
		case ROUTE_RESOLUTION_OPERATION_IO:
			return ROUTE_PREWARM_IO;
		case ROUTE_RESOLUTION_OPERATION_FATAL:
			return ROUTE_PREWARM_FATAL;
		case ROUTE_RESOLUTION_OPERATION_TIME:
			return ROUTE_PREWARM_TIME;
		case ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT:
		default:
			return ROUTE_PREWARM_BAD_ARGUMENT;
	}
}

static route_resolution_release_status route_resolution_release_from_operation(route_resolution_operation_status status) {
	switch (status) {
		case ROUTE_RESOLUTION_OPERATION_OK:
			return ROUTE_RESOLUTION_RELEASE_OK;
		case ROUTE_RESOLUTION_OPERATION_IO:
			return ROUTE_RESOLUTION_RELEASE_IO;
		case ROUTE_RESOLUTION_OPERATION_TIME:
			return ROUTE_RESOLUTION_RELEASE_TIME;
		case ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT:
		default:
			return ROUTE_RESOLUTION_RELEASE_BAD_ARGUMENT;
	}
}

static void route_resolution_release_target_arrays(route_resolution_target_set *targets) {
	free(targets->dependencies);
	free(targets->records);
	free(targets->targets);
}

static void route_resolution_resources_destroy(route_resolution *resolution) {
	if (resolution->destinations != NULL) {
		for (size_t i = 0; i < resolution->destination_count; i++) {
			route_resolution_release_target_arrays(&resolution->destinations[i].targets);
		}
	}
	while (resolution->hosts_results != NULL) {
		route_resolution_hosts_remove(resolution, resolution->hosts_results);
	}
	free(resolution->buckets);
	free(resolution->destinations);
	free(resolution->static_entries);
	free(resolution->target_buckets);
	free(resolution);
}

static route_prewarm_status route_resolution_schedule_status(resolver_supervisor_schedule_status status) {
	switch (status) {
		case RESOLVER_SUPERVISOR_SCHEDULE_STARTED:
		case RESOLVER_SUPERVISOR_SCHEDULE_COALESCED:
		case RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE:
		case RESOLVER_SUPERVISOR_SCHEDULE_FRESH:
			return ROUTE_PREWARM_MORE;
		case RESOLVER_SUPERVISOR_SCHEDULE_LIMIT:
			return ROUTE_PREWARM_CAPACITY;
		case RESOLVER_SUPERVISOR_SCHEDULE_IO:
			return ROUTE_PREWARM_IO;
		case RESOLVER_SUPERVISOR_SCHEDULE_MEMORY:
			return ROUTE_PREWARM_MEMORY;
		case RESOLVER_SUPERVISOR_SCHEDULE_TIME:
			return ROUTE_PREWARM_TIME;
		case RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT:
		default:
			return ROUTE_PREWARM_BAD_ARGUMENT;
	}
}

/* A multiple of the header size satisfies its alignment on every ABI. Both operations are checked before allocation. */
static size_t route_resolution_srv_index_offset(size_t count) {
	size_t alignment = sizeof(route_resolution_srv_index);
	size_t bytes = count * sizeof(dns_srv_record);
	return (bytes + alignment - 1) / alignment * alignment;
}

/* Cache replacement can occur before its observer runs. Compare order inputs, never borrowed pointers, timestamps or TTLs. */
static bool route_resolution_srv_matches(const route_resolution_target_set *targets, const resolver_cache_view *view) {
	if (targets->records == NULL || targets->record_count != view->srv_record_count) {
		return false;
	}
	for (size_t i = 0; i < targets->record_count; i++) {
		const dns_srv_record *saved = &targets->records[i];
		const dns_srv_record *record = resolver_cache_view_srv(view, i);
		if (record == NULL || saved->priority != record->priority || saved->weight != record->weight || saved->port != record->port || strcmp(saved->target, record->target) != 0) {
			return false;
		}
	}
	return true;
}

/* One allocation owns the raw wire order and, only for failover destinations, a compact aligned suffix. */
static bool route_resolution_srv_store(route_resolution_target_set *targets, const resolver_cache_view *view, const uint8_t *mapping) {
	route_srv_order scratch;
	size_t count = view->srv_record_count;
	size_t bytes = count * sizeof(dns_srv_record);
	size_t offset = 0;
	if (mapping != NULL) {
		if (!route_srv_order_build(view, mapping, &scratch)) {
			return false;
		}
		offset = route_resolution_srv_index_offset(count);
		if (offset > SIZE_MAX - sizeof(route_resolution_srv_index) || scratch.count > (SIZE_MAX - offset - sizeof(route_resolution_srv_index)) / sizeof(route_srv_item)) {
			return false;
		}
		bytes = offset + sizeof(route_resolution_srv_index) + scratch.count * sizeof(route_srv_item);
	}
	dns_srv_record *storage = calloc(1, bytes);
	if (storage == NULL) {
		return false;
	}
	for (size_t i = 0; i < count; i++) {
		const dns_srv_record *record = resolver_cache_view_srv(view, i);
		if (record == NULL) {
			free(storage);
			return false;
		}
		storage[i] = *record;
	}
	if (mapping != NULL) {
		route_resolution_srv_index *index = (void *)((unsigned char *)storage + offset);
		index->identity = scratch.identity;
		index->count = scratch.count;
		memcpy(index->items, scratch.items, scratch.count * sizeof(*index->items));
	}
	targets->records = storage;
	targets->record_count = count;
	return true;
}

static size_t route_resolution_target_bucket(const route_resolution *resolution, uint64_t hash) {
	return (size_t)(hash % (uint64_t)resolution->bucket_count);
}

static bool route_resolution_target_dns_prepare(route_resolution *resolution, route_resolution_target *target) {
	bool ipv4_created = false;
	target->ipv4_entry = route_resolution_dynamic_entry_acquire(resolution, target->name, ns_t_a, &ipv4_created);
	if (target->ipv4_entry == NULL) {
		return false;
	}
	bool ipv6_created = false;
	target->ipv6_entry = route_resolution_dynamic_entry_acquire(resolution, target->name, ns_t_aaaa, &ipv6_created);
	if (target->ipv6_entry == NULL) {
		if (ipv4_created) {
			route_resolution_entry_remove(resolution, target->ipv4_entry, NULL);
		}
		target->ipv4_entry = NULL;
		return false;
	}
	(void)ipv6_created;
	target->ipv4_entry->use_count++;
	target->ipv6_entry->use_count++;
	target->source = ROUTE_RESOLUTION_TARGET_DNS;
	return true;
}

static bool route_resolution_target_name_equal(const route_resolution_target *target, const char *name) {
	return strcmp(target->name, name) == 0;
}

static route_resolution_target *route_resolution_target_find(const route_resolution *resolution, const char *name, uint64_t hash) {
	for (route_resolution_target *target = resolution->target_buckets[route_resolution_target_bucket(resolution, hash)]; target != NULL; target = target->hash_next) {
		if (target->hash == hash && route_resolution_target_name_equal(target, name)) {
			return target;
		}
	}
	return NULL;
}

static bool route_resolution_target_prepare(route_resolution *resolution, route_resolution_target *target) {
	target->numeric_address = net_addr_parse(target->name);
	if (target->numeric_address.family != 0) {
		target->source = ROUTE_RESOLUTION_TARGET_NUMERIC;
		return true;
	}
	memset(&target->numeric_address, 0, sizeof(target->numeric_address));
	hosts_address_result result = { 0 };
	hosts_lookup_status hosts_status = hosts_table_lookup(resolution->hosts, target->name, &result);
	if (hosts_status == HOSTS_LOOKUP_OK) {
		route_resolution_hosts *node = calloc(1, sizeof(*node));
		if (node == NULL) {
			hosts_address_result_destroy(&result);
			return false;
		}
		node->result = result;
		node->next = resolution->hosts_results;
		if (node->next != NULL) {
			node->next->previous = node;
		}
		resolution->hosts_results = node;
		target->hosts = node;
		target->source = ROUTE_RESOLUTION_TARGET_HOSTS;
		return true;
	}
	hosts_address_result_destroy(&result);
	if (hosts_status != HOSTS_LOOKUP_NOT_FOUND) {
		return false;
	}
	return route_resolution_target_dns_prepare(resolution, target);
}

static route_resolution_target *route_resolution_target_create(route_resolution *resolution, const char *name, bool *created) {
	uint64_t hash = route_resolution_name_hash(name);
	route_resolution_target *target = route_resolution_target_find(resolution, name, hash);
	if (target != NULL) {
		*created = false;
		return target;
	}
	target = route_pool_allocate(&resolution->target_pool);
	if (target == NULL) {
		return NULL;
	}
	if (strlen(name) >= sizeof(target->name)) {
		route_pool_release(&resolution->target_pool, target);
		return NULL;
	}
	strcpy(target->name, name);
	target->hash = hash;
	if (!route_resolution_target_prepare(resolution, target)) {
		route_pool_release(&resolution->target_pool, target);
		return NULL;
	}
	size_t bucket = route_resolution_target_bucket(resolution, target->hash);
	target->hash_next = resolution->target_buckets[bucket];
	resolution->target_buckets[bucket] = target;
	*created = true;
	return target;
}

static route_resolution_operation_status route_resolution_target_remove(route_resolution *resolution, route_resolution_target *target, const route_resolution_operation_context *context) {
	if (target == NULL || target->use_count != 0) {
		return ROUTE_RESOLUTION_OPERATION_OK;
	}
	route_resolution_operation_status status = ROUTE_RESOLUTION_OPERATION_OK;
	size_t bucket = route_resolution_target_bucket(resolution, target->hash);
	route_resolution_target **cursor = &resolution->target_buckets[bucket];
	while (*cursor != NULL && *cursor != target) {
		cursor = &(*cursor)->hash_next;
	}
	if (*cursor == target) {
		*cursor = target->hash_next;
	}
	if (target->ipv4_entry != NULL) {
		if (target->ipv4_entry->use_count > 0) {
			target->ipv4_entry->use_count--;
		}
		status = route_resolution_operation_merge(status, route_resolution_entry_remove(resolution, target->ipv4_entry, context));
	}
	if (target->ipv6_entry != NULL) {
		if (target->ipv6_entry->use_count > 0) {
			target->ipv6_entry->use_count--;
		}
		status = route_resolution_operation_merge(status, route_resolution_entry_remove(resolution, target->ipv6_entry, context));
	}
	route_resolution_hosts_remove(resolution, target->hosts);
	route_pool_release(&resolution->target_pool, target);
	return status;
}

static void route_resolution_target_set_destroy_data(route_resolution_target_set *targets) {
	if (targets != NULL) {
		route_resolution_release_target_arrays(targets);
		memset(targets, 0, sizeof(*targets));
	}
}

static bool route_resolution_target_set_name_add(route_resolution *resolution, route_resolution_target_set *targets, const char *name, uint8_t *index, bool *created) {
	route_resolution_target *target = route_resolution_target_create(resolution, name, created);
	if (target == NULL) {
		return false;
	}
	for (size_t target_index = 0; target_index < targets->target_count; target_index++) {
		if (targets->targets[target_index] == target) {
			*index = (uint8_t)target_index;
			return true;
		}
	}
	*index = (uint8_t)targets->target_count;
	targets->targets[targets->target_count++] = target;
	if (target->source == ROUTE_RESOLUTION_TARGET_DNS) {
		route_resolution_dependency *ipv4_dependency = &targets->dependencies[targets->dependency_count++];
		ipv4_dependency->entry = target->ipv4_entry;
		route_resolution_dependency *ipv6_dependency = &targets->dependencies[targets->dependency_count++];
		ipv6_dependency->entry = target->ipv6_entry;
	} else {
		targets->immediate_positive_count++;
	}
	return true;
}

static bool route_resolution_target_set_build(route_resolution *resolution, const resolver_cache_view *view, bool retain_records, bool needs_srv_order,
	route_resolution_target_set *result, route_resolution_target ***new_targets_result, size_t *new_target_count_result, route_resolution_destination_result *failure_result) {
	size_t record_count = view->srv_record_count;
	bool root_target = false;
	bool ordinary_target = false;
	if (record_count == 0 || record_count > DNS_SRV_RECORD_LIMIT) {
		*failure_result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
		return false;
	}
	for (size_t record_index = 0; record_index < record_count; record_index++) {
		const dns_srv_record *record = resolver_cache_view_srv(view, record_index);
		if (record == NULL) {
			*failure_result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
			return false;
		}
		if (strcmp(record->target, ".") == 0) {
			root_target = true;
		} else {
			ordinary_target = true;
		}
	}
	if (root_target) {
		*failure_result = ordinary_target ? ROUTE_RESOLUTION_DESTINATION_CONTRADICTORY : ROUTE_RESOLUTION_DESTINATION_SERVICE_UNAVAILABLE;
		return false;
	}
	if (record_count > SIZE_MAX / sizeof(*result->targets)
		|| record_count > SIZE_MAX / 2U || record_count * 2U > SIZE_MAX / sizeof(*result->dependencies)
		|| record_count > (SIZE_MAX - (sizeof(route_resolution_srv_index) - 1)) / sizeof(dns_srv_record) || record_count > SIZE_MAX / sizeof(route_resolution_target *)) {
		*failure_result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
		return false;
	}
	result->targets = calloc(record_count, sizeof(*result->targets));
	result->dependencies = calloc(record_count * 2U, sizeof(*result->dependencies));
	route_resolution_target **new_targets = calloc(record_count, sizeof(*new_targets));
	if (result->targets == NULL || result->dependencies == NULL || new_targets == NULL) {
		free(new_targets);
		route_resolution_target_set_destroy_data(result);
		*failure_result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
		return false;
	}
	uint8_t mapping[DNS_SRV_RECORD_LIMIT];
	size_t new_target_count = 0;
	for (size_t record_index = 0; record_index < record_count; record_index++) {
		bool created = false;
		const dns_srv_record *record = resolver_cache_view_srv(view, record_index);
		if (record == NULL || !route_resolution_target_set_name_add(resolution, result, record->target, &mapping[record_index], &created)) {
			goto fail;
		}
		if (created) {
			new_targets[new_target_count++] = result->targets[mapping[record_index]];
		}
	}
	if (retain_records && !route_resolution_srv_store(result, view, needs_srv_order ? mapping : NULL)) {
		goto fail;
	}
	*new_targets_result = new_targets;
	*new_target_count_result = new_target_count;
	return true;

fail:
	for (size_t target_index = 0; target_index < new_target_count; target_index++) {
		route_resolution_target_remove(resolution, new_targets[target_index], NULL);
	}
	free(new_targets);
	route_resolution_target_set_destroy_data(result);
	*failure_result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
	return false;
}

static route_resolution_operation_status route_resolution_target_set_unlink(route_resolution *resolution, route_resolution_target_set *targets, const route_resolution_operation_context *context) {
	route_resolution_operation_status status = ROUTE_RESOLUTION_OPERATION_OK;
	if (targets == NULL) {
		return status;
	}
	for (size_t dependency_index = 0; dependency_index < targets->dependency_count; dependency_index++) {
		status = route_resolution_operation_merge(status, route_resolution_dependency_unlink(resolution, &targets->dependencies[dependency_index], context));
	}
	for (size_t target_index = 0; target_index < targets->target_count; target_index++) {
		route_resolution_target *target = targets->targets[target_index];
		if (target->use_count > 0) {
			target->use_count--;
		}
		status = route_resolution_operation_merge(status, route_resolution_target_remove(resolution, target, context));
	}
	route_resolution_target_set_destroy_data(targets);
	return status;
}

static route_resolution_operation_status route_resolution_destination_fail(route_resolution *resolution, route_resolution_destination *destination, route_resolution_destination_result result,
	const route_resolution_operation_context *context) {
	route_resolution_operation_status status = route_resolution_target_set_unlink(resolution, &destination->targets, context);
	destination->expanded = true;
	destination->pending_entry_count = 0;
	destination->positive_source_count = 0;
	destination->result = result;
	route_resolution_destination_update(resolution, destination);
	return status;
}

static route_resolution_operation_status route_resolution_destination_targets_replace(route_resolution *resolution, route_resolution_destination *destination, route_resolution_target_set *candidate,
	const route_resolution_operation_context *context) {
	/* Link the candidate first so shared cache entries cannot reach zero references during a generation-local SRV target-set replacement. */
	for (size_t target_index = 0; target_index < candidate->target_count; target_index++) {
		candidate->targets[target_index]->use_count++;
	}
	for (size_t dependency_index = 0; dependency_index < candidate->dependency_count; dependency_index++) {
		route_resolution_dependency *dependency = &candidate->dependencies[dependency_index];
		dependency->destination = destination;
		dependency->address_source = true;
		route_resolution_entry *entry = dependency->entry;
		/* A refresh may discover an entirely new target set. Let the refresh budget govern it unless independent warm-up or ordinary demand needs the same target. */
		bool prewarm = !destination->first_terminal || context == NULL || !context->refresh_only;
		if (prewarm && entry->owned && !entry->queued && !entry->background_interest && !entry->terminal) {
			route_resolution_entry_queue_append(resolution, entry);
		}
		route_resolution_dependency_link(entry, dependency);
		candidate->pending_count += dependency->pending ? 1U : 0U;
		candidate->positive_count += dependency->positive ? 1U : 0U;
	}
	route_resolution_operation_status status = route_resolution_target_set_unlink(resolution, &destination->targets, context);
	destination->targets = *candidate;
	memset(candidate, 0, sizeof(*candidate));
	destination->expanded = true;
	destination->pending_entry_count = (destination->owner_dependencies[0].pending ? 1U : 0U) + destination->targets.pending_count;
	destination->positive_source_count = destination->targets.immediate_positive_count + destination->targets.positive_count;
	destination->result = ROUTE_RESOLUTION_DESTINATION_PENDING;
	route_resolution_destination_update(resolution, destination);
	return status;
}

static route_resolution_operation_status route_resolution_destination_expand(route_resolution *resolution, route_resolution_destination *destination, const resolver_cache_view *view, bool retain_records,
	const route_resolution_operation_context *context) {
	route_resolution_target_set candidate;
	memset(&candidate, 0, sizeof(candidate));
	route_resolution_target **new_targets = NULL;
	size_t new_target_count = 0;
	route_resolution_destination_result failure_result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
	if (!route_resolution_target_set_build(resolution, view, retain_records, destination->needs_srv_order, &candidate, &new_targets, &new_target_count, &failure_result)) {
		/* Fatal cleanup must not release interests into a supervisor that could dispatch more work. */
		bool fatal = !route_storage_fork_allowed(resolution->target_pool.storage);
		route_resolution_operation_status failure = route_resolution_destination_fail(resolution, destination, failure_result, fatal ? NULL : context);
		return fatal ? ROUTE_RESOLUTION_OPERATION_FATAL : failure;
	}
	route_resolution_operation_status status = route_resolution_destination_targets_replace(resolution, destination, &candidate, context);
	free(new_targets);
	return status;
}

static route_resolution_operation_status route_resolution_entry_terminal_observe(route_resolution *resolution, route_resolution_entry *entry, const resolver_cache_view *view, bool retain_srv_records,
	const route_resolution_operation_context *context) {
	bool positive = view->status == RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
	route_resolution_operation_status status = ROUTE_RESOLUTION_OPERATION_OK;
	route_resolution_entry_queue_remove(resolution, entry);
	/* The first terminal observation satisfies every existing dependency once. Later SRV observations may still replace the current target set. */
	bool first_terminal = !entry->terminal;
	if (first_terminal) {
		entry->terminal = true;
		entry->positive = positive;
		for (route_resolution_dependency *dependency = entry->dependencies; dependency != NULL; dependency = dependency->entry_next) {
			if (dependency->pending) {
				dependency->pending = false;
				if (dependency->destination->pending_entry_count > 0) {
					dependency->destination->pending_entry_count--;
				}
			}
			if (positive && dependency->address_source && !dependency->positive) {
				dependency->positive = true;
				dependency->destination->positive_source_count++;
			}
		}
	}
	if (resolver_cache_entry_query_type(entry->cache_entry) == ns_t_srv) {
		entry->srv_unobserved = false;
		for (route_resolution_dependency *dependency = entry->dependencies; dependency != NULL;) {
			route_resolution_dependency *next = dependency->entry_next;
			if (dependency->destination->srv && !dependency->address_source) {
				if (positive && view->srv_record_count > 0) {
					status = route_resolution_operation_merge(status,
						route_resolution_destination_expand(resolution, dependency->destination, view, retain_srv_records, context));
				} else {
					status = route_resolution_operation_merge(status,
						route_resolution_destination_fail(resolution, dependency->destination, ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE, context));
				}
			}
			if (status == ROUTE_RESOLUTION_OPERATION_FATAL) {
				return status;
			}
			dependency = next;
		}
	}
	if (first_terminal) {
		for (route_resolution_dependency *dependency = entry->dependencies; dependency != NULL; dependency = dependency->entry_next) {
			route_resolution_destination_update(resolution, dependency->destination);
		}
	}
	return status;
}

static route_resolution_completion_status route_resolution_completion_observe_internal(route_resolution *resolution,
	const route_resolution_operation_context *context, const resolver_supervisor_completion *completion, const struct timespec *now) {
	if (resolution == NULL || completion == NULL || completion->entry == NULL || now == NULL) {
		return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
	}
	if (!timeutil_valid(now)) {
		return ROUTE_RESOLUTION_COMPLETION_TIME;
	}
	route_resolution_entry *entry = route_resolution_entry_find(resolution, completion->entry);
	if (entry == NULL) {
		return ROUTE_RESOLUTION_COMPLETION_IGNORED;
	}
	/* completion_take() has already removed the supervisor ownership; clear the local marker before inspecting any payload or SRV records. */
	entry->background_interest = false;
	if (completion->response.query_type != resolver_cache_entry_query_type(entry->cache_entry) || completion->response.status < RESOLVER_IPC_LOOKUP_OK
		|| completion->response.status > RESOLVER_IPC_LOOKUP_TRUNCATED || completion->response.status == RESOLVER_IPC_LOOKUP_TEMPORARY_ERROR) {
		return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
	}
	switch (completion->publication) {
		case RESOLVER_CACHE_PUBLISH_STORED:
		case RESOLVER_CACHE_PUBLISH_TRANSIENT:
		case RESOLVER_CACHE_PUBLISH_BAD_ARGUMENT:
		case RESOLVER_CACHE_PUBLISH_INVALID:
		case RESOLVER_CACHE_PUBLISH_LIMIT:
		case RESOLVER_CACHE_PUBLISH_MEMORY:
		case RESOLVER_CACHE_PUBLISH_TIME:
			break;
		default:
			return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
	}
	resolver_cache_view view = { 0 };
	bool stored = completion->publication == RESOLVER_CACHE_PUBLISH_STORED;
	if (stored) {
		if (!resolver_cache_entry_view(entry->cache_entry, now, &view)) {
			return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
		}
	} else if (completion->publication == RESOLVER_CACHE_PUBLISH_TRANSIENT && completion->response.status == RESOLVER_IPC_LOOKUP_OK) {
		view.status = RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
		if (completion->response.query_type == ns_t_srv) {
			view.srv_records = completion->response.payload.srv.records;
			view.srv_record_count = completion->response.payload.srv.record_count;
			if (view.srv_records == NULL && view.srv_record_count > 0) {
				return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
			}
		}
	}
	return route_resolution_completion_from_operation(route_resolution_entry_terminal_observe(resolution, entry, &view, stored, context));
}

static route_resolution_operation_status route_resolution_entry_fresh_observe(route_resolution *resolution, route_resolution_entry *entry, const struct timespec *now,
	const route_resolution_operation_context *context) {
	resolver_cache_view view;
	if (!resolver_cache_entry_view(entry->cache_entry, now, &view)) {
		return ROUTE_RESOLUTION_OPERATION_BAD_ARGUMENT;
	}
	if (view.status == RESOLVER_CACHE_VIEW_EMPTY) {
		return ROUTE_RESOLUTION_OPERATION_OK;
	}
	return route_resolution_entry_terminal_observe(resolution, entry, &view, true, context);
}

/* section: functions (exported) */
route_resolution_release_status route_resolution_background_release(route_resolution *resolution, resolver_supervisor *supervisor, const struct timespec *now) {
	if (resolution == NULL || supervisor == NULL || now == NULL) {
		return ROUTE_RESOLUTION_RELEASE_BAD_ARGUMENT;
	}
	if (!timeutil_valid(now)) {
		return ROUTE_RESOLUTION_RELEASE_TIME;
	}
	route_resolution_operation_context context = { .now = now, .release_background = true, .supervisor = supervisor };
	route_resolution_operation_status status = ROUTE_RESOLUTION_OPERATION_OK;
	for (size_t bucket = 0; bucket < resolution->bucket_count; bucket++) {
		for (route_resolution_entry *entry = resolution->buckets[bucket]; entry != NULL; entry = entry->hash_next) {
			status = route_resolution_operation_merge(status, route_resolution_entry_background_release(entry, &context));
		}
	}
	return route_resolution_release_from_operation(status);
}

route_resolution_build_status route_resolution_build(const route_bindings *bindings, const hosts_table *hosts, resolver_cache *cache, route_storage *storage,
	const struct timespec *now, route_resolution **result) {
	if (bindings == NULL || hosts == NULL || cache == NULL || storage == NULL || !timeutil_valid(now) || result == NULL || *result != NULL || RESOLVER_CACHE_ENTRY_LIMIT == 0) {
		return ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT;
	}
	if (!route_storage_fork_allowed(storage)) {
		return ROUTE_RESOLUTION_BUILD_FATAL;
	}
	size_t destination_count = route_bindings_destination_count(bindings);
	size_t entry_count = route_bindings_entry_count(bindings);
	if (destination_count > SIZE_MAX / sizeof(route_resolution_destination) || entry_count > SIZE_MAX / sizeof(route_resolution_entry)) {
		return ROUTE_RESOLUTION_BUILD_MEMORY;
	}
	route_resolution *resolution = calloc(1, sizeof(*resolution));
	if (resolution == NULL) {
		return ROUTE_RESOLUTION_BUILD_MEMORY;
	}
	resolution->bindings = bindings;
	resolution->bucket_count = (size_t)RESOLVER_CACHE_ENTRY_LIMIT;
	resolution->cache = cache;
	resolution->destination_count = destination_count;
	resolution->entry_pool = (route_pool){
		.kind = ROUTE_STORAGE_SRV_ENTRY,
		.storage = storage,
		.offset = offsetof(route_resolution_entry_block, slots),
		.stride = sizeof(route_resolution_entry_slot),
		.link_offset = offsetof(route_resolution_entry_slot, link)
	};
	resolution->target_pool = (route_pool){
		.kind = ROUTE_STORAGE_SRV_TARGET,
		.storage = storage,
		.offset = offsetof(route_resolution_target_block, slots),
		.stride = sizeof(route_resolution_target_slot),
		.link_offset = offsetof(route_resolution_target_slot, link)
	};
	resolution->hosts = hosts;
	resolution->buckets = calloc(resolution->bucket_count, sizeof(*resolution->buckets));
	resolution->destinations = calloc(destination_count == 0 ? 1U : destination_count, sizeof(*resolution->destinations));
	resolution->target_buckets = calloc(resolution->bucket_count, sizeof(*resolution->target_buckets));
	if (resolution->buckets == NULL || resolution->destinations == NULL || resolution->target_buckets == NULL) {
		route_resolution_destroy(resolution);
		return ROUTE_RESOLUTION_BUILD_MEMORY;
	}
	/* Bindings already deduplicate cache keys. Index every static slot before expanding any warm SRV answer. */
	if (entry_count > 0) {
		resolution->static_entries = calloc(entry_count, sizeof(*resolution->static_entries));
		if (resolution->static_entries == NULL) {
			route_resolution_destroy(resolution);
			return ROUTE_RESOLUTION_BUILD_MEMORY;
		}
	}
	for (size_t entry_index = 0; entry_index < entry_count; entry_index++) {
		resolver_cache_entry *cache_entry = NULL;
		if (!route_bindings_entry_get(bindings, entry_index, &cache_entry) || route_resolution_entry_find(resolution, cache_entry) != NULL) {
			route_resolution_destroy(resolution);
			return ROUTE_RESOLUTION_BUILD_MEMORY;
		}
		route_resolution_entry_insert(resolution, &resolution->static_entries[entry_index], cache_entry);
	}
	for (size_t destination_index = 0; destination_index < destination_count; destination_index++) {
		route_binding_view binding;
		if (!route_bindings_destination_get(bindings, destination_index, &binding)) {
			route_resolution_destroy(resolution);
			return ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT;
		}
		route_resolution_destination *destination = &resolution->destinations[destination_index];
		if (binding.source == ROUTE_BINDING_SOURCE_NUMERIC || binding.source == ROUTE_BINDING_SOURCE_HOSTS) {
			destination->expanded = true;
			destination->positive_source_count = 1;
			destination->result = ROUTE_RESOLUTION_DESTINATION_PENDING;
			route_resolution_destination_update(resolution, destination);
			continue;
		}
		if (binding.source == ROUTE_BINDING_SOURCE_UNAVAILABLE) {
			destination->expanded = true;
			destination->result = ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE;
			route_resolution_destination_update(resolution, destination);
			continue;
		}
		if (binding.source == ROUTE_BINDING_SOURCE_DNS_ADDRESS) {
			resolver_cache_entry *entries[] = { binding.ipv4_entry, binding.ipv6_entry };
			destination->expanded = true;
			destination->owner_dependency_count = 2;
			destination->pending_entry_count = 2;
			for (size_t dependency_index = 0; dependency_index < 2; dependency_index++) {
				route_resolution_entry *entry = route_resolution_entry_find(resolution, entries[dependency_index]);
				if (entry == NULL) {
					route_resolution_destroy(resolution);
					return ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT;
				}
				route_resolution_dependency *dependency = &destination->owner_dependencies[dependency_index];
				dependency->address_source = true;
				dependency->destination = destination;
				route_resolution_dependency_link(entry, dependency);
			}
			continue;
		}
		if (binding.source != ROUTE_BINDING_SOURCE_DNS_SRV) {
			route_resolution_destroy(resolution);
			return ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT;
		}
		route_resolution_entry *entry = route_resolution_entry_find(resolution, binding.srv_entry);
		if (entry == NULL) {
			route_resolution_destroy(resolution);
			return ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT;
		}
		destination->needs_srv_order = binding.needs_srv_order;
		destination->owner_dependency_count = 1;
		destination->pending_entry_count = 1;
		destination->srv = true;
		destination->owner_dependencies[0].destination = destination;
		route_resolution_dependency_link(entry, &destination->owner_dependencies[0]);
	}
	route_prewarmer_reset(&resolution->prewarmer, bindings);
	for (size_t entry_index = 0; entry_index < entry_count; entry_index++) {
		route_resolution_operation_status observed = route_resolution_entry_fresh_observe(resolution, &resolution->static_entries[entry_index], now, NULL);
		if (observed != ROUTE_RESOLUTION_OPERATION_OK) {
			route_resolution_destroy(resolution);
			return observed == ROUTE_RESOLUTION_OPERATION_FATAL ? ROUTE_RESOLUTION_BUILD_FATAL : ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT;
		}
	}
	*result = resolution;
	return ROUTE_RESOLUTION_BUILD_OK;
}

route_resolution_completion_status route_resolution_completion_observe_with_supervisor(route_resolution *resolution, resolver_supervisor *supervisor,
	const resolver_supervisor_completion *completion, const struct timespec *now) {
	if (supervisor == NULL) {
		return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
	}
	route_resolution_operation_context context = { .now = now, .release_background = true, .supervisor = supervisor };
	context.refresh_only = completion != NULL && completion->refresh_only;
	return route_resolution_completion_observe_internal(resolution, &context, completion, now);
}

size_t route_resolution_destination_count(const route_resolution *resolution) {
	return resolution == NULL ? 0 : resolution->destination_count;
}

bool route_resolution_destination_get(const route_resolution *resolution, size_t destination_index, route_resolution_destination_view *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (resolution == NULL || destination_index >= resolution->destination_count || result == NULL) {
		return false;
	}
	const route_resolution_destination *destination = &resolution->destinations[destination_index];
	result->first_terminal = destination->first_terminal;
	result->pending_entry_count = destination->pending_entry_count;
	result->result = destination->result;
	result->srv_records = destination->targets.records;
	result->srv_record_count = destination->targets.record_count;
	result->target_count = destination->targets.target_count;
	return true;
}

route_srv_order_view route_resolution_destination_srv_order(const route_resolution *resolution, size_t destination_index, const resolver_cache_view *view, route_srv_order *scratch) {
	if (resolution == NULL || destination_index >= resolution->destination_count || view == NULL || !resolution->destinations[destination_index].needs_srv_order) {
		return (route_srv_order_view){ 0 };
	}
	const route_resolution_target_set *targets = &resolution->destinations[destination_index].targets;
	if (route_resolution_srv_matches(targets, view)) {
		const route_resolution_srv_index *index = (const void *)((const unsigned char *)targets->records + route_resolution_srv_index_offset(targets->record_count));
		return (route_srv_order_view){ index->identity, index->count, index->items };
	}
	if (!route_srv_order_build(view, NULL, scratch)) {
		return (route_srv_order_view){ 0 };
	}
	/* An overlay may be older than the current target set. Only resolve names that still belong to this destination. */
	for (size_t i = 0; i < scratch->count; i++) {
		route_srv_item *item = &scratch->items[i];
		const dns_srv_record *record = resolver_cache_view_srv(view, item->record_index);
		if (record == NULL) {
			return (route_srv_order_view){ 0 };
		}
		for (size_t j = 0; j < targets->target_count; j++) {
			if (strcmp(targets->targets[j]->name, record->target) == 0) {
				item->target_index = (uint8_t)j;
				break;
			}
		}
	}
	return (route_srv_order_view){ scratch->identity, scratch->count, scratch->items };
}

bool route_resolution_destination_target_get(const route_resolution *resolution, size_t destination_index, size_t target_index, route_resolution_target_view *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (resolution == NULL || destination_index >= resolution->destination_count || result == NULL || target_index >= resolution->destinations[destination_index].targets.target_count) {
		return false;
	}
	const route_resolution_target *target = resolution->destinations[destination_index].targets.targets[target_index];
	result->addresses = target->hosts == NULL ? NULL : target->hosts->result.addresses;
	result->address_count = target->hosts == NULL ? 0 : target->hosts->result.address_count;
	result->ipv4_entry = target->ipv4_entry == NULL ? NULL : target->ipv4_entry->cache_entry;
	result->ipv6_entry = target->ipv6_entry == NULL ? NULL : target->ipv6_entry->cache_entry;
	result->name = target->name;
	result->numeric_address = target->numeric_address;
	result->source = target->source;
	return true;
}

void route_resolution_destroy(route_resolution *resolution) {
	if (resolution == NULL) {
		return;
	}
	if (resolution->buckets != NULL) {
		for (size_t bucket = 0; bucket < resolution->bucket_count; bucket++) {
			for (route_resolution_entry *entry = resolution->buckets[bucket]; entry != NULL; entry = entry->hash_next) {
				if (entry->owned) {
					resolver_cache_entry_release(entry->cache_entry);
				}
			}
		}
	}
	route_pool_destroy(&resolution->entry_pool);
	route_pool_destroy(&resolution->target_pool);
	route_resolution_resources_destroy(resolution);
}

void route_resolution_dispose_in_child(route_resolution *resolution) {
	/* Only the independent heap allocations survive fork. Even static hash links can point into excluded blocks. */
	if (resolution != NULL) {
		route_resolution_resources_destroy(resolution);
	}
}

route_prewarm_status route_resolution_schedule(route_resolution *resolution, resolver_supervisor *supervisor, const struct timespec *now, size_t batch_limit) {
	if (resolution == NULL || supervisor == NULL || !timeutil_valid(now) || batch_limit == 0) {
		return ROUTE_PREWARM_BAD_ARGUMENT;
	}
	if (!route_storage_fork_allowed(resolution->target_pool.storage)) {
		return ROUTE_PREWARM_FATAL;
	}
	route_resolution_operation_context context = { .now = now, .release_background = true, .supervisor = supervisor };
	size_t calls = 0;
	while (calls < batch_limit && !route_prewarmer_complete(&resolution->prewarmer)) {
		resolver_cache_entry *cache_entry = NULL;
		if (!route_prewarmer_entry_get(&resolution->prewarmer, &cache_entry)) {
			return ROUTE_PREWARM_BAD_ARGUMENT;
		}
		route_resolution_entry *entry = route_resolution_entry_find(resolution, cache_entry);
		if (entry == NULL) {
			return ROUTE_PREWARM_BAD_ARGUMENT;
		}
		if (entry->terminal) {
			if (!route_prewarmer_advance(&resolution->prewarmer)) {
				return ROUTE_PREWARM_BAD_ARGUMENT;
			}
			continue;
		}
		resolver_supervisor_schedule_status schedule_status = resolver_supervisor_entry_schedule(supervisor, cache_entry, now);
		route_prewarm_status status = route_resolution_schedule_status(schedule_status);
		calls++;
		if (status != ROUTE_PREWARM_COMPLETE && status != ROUTE_PREWARM_MORE) {
			return status;
		}
		if (schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED || schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED) {
			entry->background_interest = true;
		}
		if (!route_prewarmer_advance(&resolution->prewarmer)) {
			return ROUTE_PREWARM_BAD_ARGUMENT;
		}
		if (schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_FRESH) {
			route_resolution_operation_status observe_status = route_resolution_entry_fresh_observe(resolution, entry, now, &context);
			if (observe_status != ROUTE_RESOLUTION_OPERATION_OK) {
				return route_resolution_prewarm_from_operation(observe_status);
			}
		}
	}
	while (calls < batch_limit && resolution->dynamic_queue_head != NULL) {
		route_resolution_entry *entry = resolution->dynamic_queue_head;
		resolver_supervisor_schedule_status schedule_status = resolver_supervisor_entry_schedule(supervisor, entry->cache_entry, now);
		route_prewarm_status mapped = route_resolution_schedule_status(schedule_status);
		calls++;
		if (mapped != ROUTE_PREWARM_MORE) {
			return mapped;
		}
		if (schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED || schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED) {
			entry->background_interest = true;
		}
		route_resolution_entry_queue_remove(resolution, entry);
		if (schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_FRESH) {
			route_resolution_operation_status observe_status = route_resolution_entry_fresh_observe(resolution, entry, now, &context);
			if (observe_status != ROUTE_RESOLUTION_OPERATION_OK) {
				return route_resolution_prewarm_from_operation(observe_status);
			}
		}
	}
	return route_resolution_scheduling_complete(resolution) ? ROUTE_PREWARM_COMPLETE : ROUTE_PREWARM_MORE;
}

bool route_resolution_scheduling_complete(const route_resolution *resolution) {
	return resolution != NULL && route_prewarmer_complete(&resolution->prewarmer) && resolution->dynamic_queue_head == NULL;
}

void route_resolution_srv_published(route_resolution *resolution, const resolver_cache_entry *owner) {
	route_resolution_entry *entry = route_resolution_entry_find(resolution, owner);
	if (entry != NULL && resolver_cache_entry_query_type(owner) == ns_t_srv) {
		/* Only generation-owned SRV bindings are linked here. Replacing targets can free dynamic address entries. */
		if (!entry->srv_listed) {
			entry->srv_next = resolution->srv_published;
			resolution->srv_published = entry;
			entry->srv_listed = true;
		}
		entry->srv_unobserved = true;
	}
}

route_resolution_completion_status route_resolution_srv_reconcile(route_resolution *resolution, resolver_supervisor *supervisor, const struct timespec *now) {
	if (resolution == NULL || supervisor == NULL || !timeutil_valid(now)) {
		return ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT;
	}
	route_resolution_operation_context context = { .refresh_only = true, .release_background = true, .supervisor = supervisor, .now = now };
	route_resolution_completion_status result = ROUTE_RESOLUTION_COMPLETION_IGNORED;
	while (resolution->srv_published != NULL) {
		route_resolution_entry *entry = resolution->srv_published;
		resolution->srv_published = entry->srv_next;
		entry->srv_next = NULL;
		entry->srv_listed = false;
		/* Ordinary completions have already applied the RRset, including any prewarm obligations. */
		if (!entry->srv_unobserved) {
			continue;
		}
		entry->srv_unobserved = false;
		result = route_resolution_completion_from_operation(route_resolution_entry_fresh_observe(resolution, entry, now, &context));
		if (result != ROUTE_RESOLUTION_COMPLETION_OK) {
			return result;
		}
	}
	return result;
}

bool route_resolution_warmup_complete(const route_resolution *resolution) {
	return resolution != NULL && resolution->terminal_destination_count == resolution->destination_count;
}
