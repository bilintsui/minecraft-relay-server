/*
 * route/table.c: Immutable prepared proxy route table
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <cjson/cJSON.h>
#include <ctype.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* section: headers (project) */
#include "../config.h"
#include "../network.h"
#include "activity.h"
#include "layout.h"

/* section: headers (self) */
#include "table.h"

/* section: defines */
/* hash */
#define ROUTE_TABLE_FNV_OFFSET	UINT64_C(14695981039346656037)
#define ROUTE_TABLE_FNV_PRIME	UINT64_C(1099511628211)

/* service */
#define ROUTE_TABLE_SRV_PREFIX	"_minecraft._tcp."

/* section: types */
typedef struct {
	size_t hash_next;
	bool needs_srv_order;
	bool numeric;
	net_addr numeric_address;
	in_port_t port;
	char *query_name;
	bool srv;
} route_destination;
/* C99 equivalent of the alignment needed by each region. */
typedef struct {
	char prefix;
	route_destination value;
} route_destination_alignment;
typedef struct {
	route_activity *activity;
	size_t hash_next;
	char *configured_address;
	size_t destination_index;
	conf_refresh_mode dns_refresh;
	bool happy_eyeballs;
	proxy_prefix pheader_version;
	bool rewrite;
	bool srv_failover;
	char *vhost;
} route_entry;
typedef struct {
	char prefix;
	route_entry value;
} route_entry_alignment;
typedef struct {
	char prefix;
	size_t value;
} route_index_alignment;
typedef struct {
	size_t capacity;
	size_t count;
	size_t destinations;
	size_t entries;
	size_t buckets;
	size_t strings;
	size_t bytes;
} route_layout;
typedef struct {
	char *base;
	size_t used;
	size_t limit;
} route_strings;
struct route_table {
	route_storage_mapping mapping;
	size_t references;
	route_destination *destinations;
	size_t destination_count;
	size_t *vhost_buckets;
	route_entry *routes;
	size_t route_count;
};

/* section: functions (local) */
static void route_activity_table_remove(route_activity *activity) {
	if (--activity->tables == 0 && activity->workers == 0) {
		route_activity_release(activity);
	}
}

static bool route_bool_read(const cJSON *value) {
	if (cJSON_IsBool(value)) {
		return cJSON_IsTrue(value);
	}
	return cJSON_IsNumber(value) && value->valueint != 0;
}

static bool route_destination_equal(const route_destination *left, const route_destination *right) {
	if (left->numeric != right->numeric || left->port != right->port || left->srv != right->srv) {
		return false;
	}
	if (!left->numeric) {
		return strcmp(left->query_name, right->query_name) == 0;
	}
	if (left->numeric_address.family != right->numeric_address.family) {
		return false;
	}
	if (left->numeric_address.family == AF_INET) {
		return left->numeric_address.addr.v4 == right->numeric_address.addr.v4;
	}
	return left->numeric_address.family == AF_INET6 && memcmp(left->numeric_address.addr.v6, right->numeric_address.addr.v6, sizeof(left->numeric_address.addr.v6)) == 0;
}

static uint64_t route_hash_byte(uint64_t hash, uint8_t value) {
	return (hash ^ value) * ROUTE_TABLE_FNV_PRIME;
}

static uint64_t route_hash_destination(const route_destination *destination) {
	uint64_t hash = ROUTE_TABLE_FNV_OFFSET;
	hash = route_hash_byte(hash, destination->numeric ? UINT8_C(1) : UINT8_C(0));
	hash = route_hash_byte(hash, destination->srv ? UINT8_C(1) : UINT8_C(0));
	hash = route_hash_byte(hash, (uint8_t)(destination->port >> 8));
	hash = route_hash_byte(hash, (uint8_t)destination->port);
	if (!destination->numeric) {
		for (size_t index = 0; destination->query_name[index] != '\0'; index++) {
			hash = route_hash_byte(hash, (uint8_t)destination->query_name[index]);
		}
		return hash;
	}
	hash = route_hash_byte(hash, destination->numeric_address.family == AF_INET ? UINT8_C(4) : UINT8_C(6));
	const uint8_t *address = destination->numeric_address.family == AF_INET ? (const uint8_t *)&destination->numeric_address.addr.v4 : destination->numeric_address.addr.v6;
	size_t address_size = destination->numeric_address.family == AF_INET ? sizeof(destination->numeric_address.addr.v4) : sizeof(destination->numeric_address.addr.v6);
	for (size_t index = 0; index < address_size; index++) {
		hash = route_hash_byte(hash, address[index]);
	}
	return hash;
}

static size_t route_hash_vhost(const route_table *table, const char *vhost, size_t length) {
	uint64_t hash = ROUTE_TABLE_FNV_OFFSET;
	for (size_t i = 0; i < length; i++) {
		hash = route_hash_byte(hash, (uint8_t)tolower((unsigned char)vhost[i]));
	}
	return (size_t)(hash % table->route_count);
}

/* The sizing and writing passes use exactly the same name normalization. */
static bool route_name_prepare(const char *source, bool srv, route_strings *strings, char **name) {
	size_t source_size = strlen(source);
	bool root_name = source_size == 1 && source[0] == '.';
	if (source_size > 1 && source[source_size - 1] == '.' && source[source_size - 2] != '.') {
		source_size--;
	}
	size_t prefix_size = srv ? sizeof(ROUTE_TABLE_SRV_PREFIX) - 1U : 0;
	if (srv && (root_name || source_size == 0)) {
		source_size = 0;
		prefix_size--;
	}
	size_t offset = strings->used;
	if (source_size > SIZE_MAX - prefix_size - 1U || prefix_size + source_size + 1U > strings->limit - offset) {
		return false;
	}
	strings->used += prefix_size + source_size + 1U;
	if (strings->base == NULL) {
		return true;
	}
	char *result = strings->base + offset;
	*name = result;
	if (prefix_size > 0) {
		memcpy(result, ROUTE_TABLE_SRV_PREFIX, prefix_size);
	}
	for (size_t index = 0; index < source_size; index++) {
		unsigned char character = (unsigned char)source[index];
		result[prefix_size + index] = character >= 'A' && character <= 'Z' ? (char)(character - 'A' + 'a') : (char)character;
	}
	result[prefix_size + source_size] = '\0';
	return true;
}

static bool route_proxy_destination_prepare(const cJSON *proxy, route_destination *destination, route_strings *strings) {
	const char *address = cJSON_GetObjectItemCaseSensitive(proxy, "address")->valuestring;
	const cJSON *port = cJSON_GetObjectItemCaseSensitive(proxy, "port");
	destination->hash_next = SIZE_MAX;
	destination->srv = port == NULL;
	if (port != NULL) {
		destination->port = (in_port_t)port->valueint;
		int saved_errno = errno;
		destination->numeric_address = net_addr_parse(address);
		errno = saved_errno;
		destination->numeric = destination->numeric_address.family != 0;
		if (!destination->numeric) {
			memset(&destination->numeric_address, 0, sizeof(destination->numeric_address));
		}
	}
	return destination->numeric || route_name_prepare(address, destination->srv, strings, &destination->query_name);
}

static bool route_string_copy(const char *source, route_strings *strings, char **destination) {
	size_t offset = strings->used;
	size_t length = strlen(source) + 1U;
	if (length > strings->limit - offset) {
		return false;
	}
	strings->used += length;
	if (strings->base != NULL) {
		*destination = memcpy(strings->base + offset, source, length);
	}
	return true;
}

static void route_table_destination_add(route_table *table, size_t *buckets, size_t bucket_count, route_destination *candidate, size_t *result) {
	size_t bucket = (size_t)(route_hash_destination(candidate) % (uint64_t)bucket_count);
	for (size_t destination_index = buckets[bucket]; destination_index != SIZE_MAX; destination_index = table->destinations[destination_index].hash_next) {
		if (route_destination_equal(&table->destinations[destination_index], candidate)) {
			*result = destination_index;
			return;
		}
	}
	candidate->hash_next = buckets[bucket];
	buckets[bucket] = table->destination_count;
	table->destinations[table->destination_count] = *candidate;
	*result = table->destination_count++;
}

static route_table_build_status route_table_layout(const cJSON *proxy, route_layout *layout) {
	if (!cJSON_IsArray(proxy)) {
		return ROUTE_TABLE_BUILD_INVALID;
	}
	route_strings strings = { .limit = SIZE_MAX };
	const cJSON *item = NULL;
	cJSON_ArrayForEach(item, proxy) {
		const cJSON *address = cJSON_GetObjectItemCaseSensitive(item, "address");
		const cJSON *failover = cJSON_GetObjectItemCaseSensitive(item, "srv_failover");
		const cJSON *port = cJSON_GetObjectItemCaseSensitive(item, "port");
		const cJSON *vhosts = cJSON_GetObjectItemCaseSensitive(item, "vhost");
		if (!cJSON_IsString(address) || !cJSON_IsArray(vhosts) || (port != NULL && (!cJSON_IsNumber(port) || port->valueint < 0 || port->valueint > UINT16_MAX))
			|| (failover != NULL && (!cJSON_IsBool(failover) || (port != NULL && cJSON_IsTrue(failover))))) {
			return ROUTE_TABLE_BUILD_INVALID;
		}
		size_t start = layout->count;
		const cJSON *vhost = NULL;
		cJSON_ArrayForEach(vhost, vhosts) {
			if (cJSON_IsString(vhost)) {
				if (layout->count == SIZE_MAX || !route_string_copy(vhost->valuestring, &strings, NULL)) {
					return ROUTE_TABLE_BUILD_MEMORY;
				}
				layout->count++;
			}
		}
		if (layout->count != start) {
			route_destination candidate = { 0 };
			if (!route_string_copy(address->valuestring, &strings, NULL) || !route_proxy_destination_prepare(item, &candidate, &strings)) {
				return ROUTE_TABLE_BUILD_MEMORY;
			}
			/* Each contributing item has at least one route. Deduplication can only reduce this upper bound. */
			layout->capacity++;
		}
	}
	layout->bytes = sizeof(route_table);
	if (!route_layout_append(&layout->bytes, layout->capacity, sizeof(route_destination), offsetof(route_destination_alignment, value), &layout->destinations)
		|| !route_layout_append(&layout->bytes, layout->count, sizeof(route_entry), offsetof(route_entry_alignment, value), &layout->entries)
		|| !route_layout_append(&layout->bytes, layout->count, sizeof(size_t), offsetof(route_index_alignment, value), &layout->buckets)
		|| !route_layout_append(&layout->bytes, strings.used, 1, 1, &layout->strings)) {
		return ROUTE_TABLE_BUILD_MEMORY;
	}
	return ROUTE_TABLE_BUILD_OK;
}

static size_t route_vhost_lookup(const route_table *table, const char *vhost, size_t length) {
	if (table == NULL || table->route_count == 0) {
		return SIZE_MAX;
	}
	size_t bucket = route_hash_vhost(table, vhost, length);
	for (size_t i = table->vhost_buckets[bucket]; i != SIZE_MAX; i = table->routes[i].hash_next) {
		const char *configured = table->routes[i].vhost;
		if (strlen(configured) == length && strncasecmp(configured, vhost, length) == 0) {
			return i;
		}
	}
	return SIZE_MAX;
}

/* Reuse a published identity directly. A rejected candidate only needs to drop the references it acquired. */
static route_storage_status route_activity_acquire(route_activity_pool *pool, const route_table *active, const route_destination *destination, route_entry *route) {
	size_t previous = route_vhost_lookup(active, route->vhost, strlen(route->vhost));
	if (previous != SIZE_MAX) {
		const route_entry *old = &active->routes[previous];
		if (route_destination_equal(destination, &active->destinations[old->destination_index])) {
			if (old->activity->tables == SIZE_MAX) {
				return ROUTE_STORAGE_MEMORY;
			}
			old->activity->tables++;
			route->activity = old->activity;
			return ROUTE_STORAGE_OK;
		}
	}
	return route_activity_allocate(pool, &route->activity);
}

/* section: functions (exported) */
void route_activity_worker_add(route_activity *activity) {
	if (activity != NULL) {
		activity->workers++;
	}
}

void route_activity_worker_remove(route_activity *activity, const struct timespec *now) {
	if (activity == NULL) {
		return;
	}
	if (now != NULL) {
		activity->last_active_at = *now;
		activity->observed = true;
	}
	if (--activity->workers == 0 && activity->tables == 0) {
		route_activity_release(activity);
	}
}

route_table_build_status route_table_build(const conf *source, route_activity_pool *pool, const route_table *active, route_table **result) {
	if (source == NULL || pool == NULL || pool->capacity == 0 || (active != NULL && active->mapping.owner != &pool->storage) || result == NULL || *result != NULL) {
		return ROUTE_TABLE_BUILD_BAD_ARGUMENT;
	}
	if (pool->storage.unprotected_length != 0) {
		return ROUTE_TABLE_BUILD_FATAL;
	}
	/* A size check can fail before the first mapping attempt. Do not report errors left by an older generation. */
	pool->storage.diagnostics.advice_errno = 0;
	pool->storage.diagnostics.allocation_errno = 0;
	route_layout layout = { 0 };
	route_table_build_status status = route_table_layout(source->proxy, &layout);
	if (status != ROUTE_TABLE_BUILD_OK) {
		return status;
	}
	void *mapping = NULL;
	route_storage_status allocation = route_storage_allocate(&pool->storage, ROUTE_STORAGE_TABLE, layout.bytes, &mapping);
	if (allocation != ROUTE_STORAGE_OK) {
		return allocation == ROUTE_STORAGE_FATAL ? ROUTE_TABLE_BUILD_FATAL : ROUTE_TABLE_BUILD_MEMORY;
	}
	route_table *table = mapping;
	table->references = 1;
	char *base = (char *)table;
	route_strings strings = { .base = base + layout.strings, .limit = layout.bytes - layout.strings };
	size_t *buckets = NULL;
	if (layout.count != 0) {
		table->destinations = (route_destination *)(base + layout.destinations);
		table->routes = (route_entry *)(base + layout.entries);
		table->vhost_buckets = (size_t *)(base + layout.buckets);
		/* Capacity is bounded by count, whose size_t array already fits. */
		buckets = malloc(layout.capacity * sizeof(*buckets));
		if (buckets == NULL) {
			route_table_destroy(table);
			return ROUTE_TABLE_BUILD_MEMORY;
		}
		for (size_t bucket = 0; bucket < layout.capacity; bucket++) {
			buckets[bucket] = SIZE_MAX;
		}
	}
	const cJSON *proxy = NULL;
	cJSON_ArrayForEach(proxy, source->proxy) {
		proxy_prefix version = config_proxy_version(cJSON_GetObjectItemCaseSensitive(proxy, "pheader_version"));
		const cJSON *racing = cJSON_GetObjectItemCaseSensitive(proxy, "happy_eyeballs");
		conf_refresh_mode refresh = config_refresh_mode(cJSON_GetObjectItemCaseSensitive(proxy, "dns_refresh"), source->dns_refresh.mode);
		if (refresh == CONF_REFRESH_INVALID || version == PROXY_PREFIX_OTHER || (racing != NULL && !cJSON_IsBool(racing))) {
			route_table_destroy(table);
			free(buckets);
			return ROUTE_TABLE_BUILD_INVALID;
		}
		if (!route_bool_read(cJSON_GetObjectItemCaseSensitive(proxy, "pheader"))) {
			version = PROXY_PREFIX_OTHER;
		}
		const cJSON *vhosts = cJSON_GetObjectItemCaseSensitive(proxy, "vhost");
		bool has_routes = false;
		const cJSON *vhost = NULL;
		cJSON_ArrayForEach(vhost, vhosts) {
			has_routes = has_routes || cJSON_IsString(vhost);
		}
		if (!has_routes) {
			continue;
		}
		route_destination candidate = { 0 };
		char *address = NULL;
		if (!route_proxy_destination_prepare(proxy, &candidate, &strings) || !route_string_copy(cJSON_GetObjectItemCaseSensitive(proxy, "address")->valuestring, &strings, &address)) {
			route_table_destroy(table);
			free(buckets);
			return ROUTE_TABLE_BUILD_MEMORY;
		}
		size_t destination_index;
		route_table_destination_add(table, buckets, layout.capacity, &candidate, &destination_index);
		bool failover = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(proxy, "srv_failover"));
		if (failover) {
			table->destinations[destination_index].needs_srv_order = true;
		}
		cJSON_ArrayForEach(vhost, vhosts) {
			if (!cJSON_IsString(vhost)) {
				continue;
			}
			route_entry *route = &table->routes[table->route_count];
			route->configured_address = address;
			if (!route_string_copy(vhost->valuestring, &strings, &route->vhost)) {
				route_table_destroy(table);
				free(buckets);
				return ROUTE_TABLE_BUILD_MEMORY;
			}
			allocation = route_activity_acquire(pool, active, &table->destinations[destination_index], route);
			if (allocation != ROUTE_STORAGE_OK) {
				route_table_destroy(table);
				free(buckets);
				return allocation == ROUTE_STORAGE_FATAL ? ROUTE_TABLE_BUILD_FATAL : ROUTE_TABLE_BUILD_MEMORY;
			}
			route->destination_index = destination_index;
			route->dns_refresh = refresh;
			route->happy_eyeballs = !cJSON_IsFalse(racing);
			route->pheader_version = version;
			route->rewrite = route_bool_read(cJSON_GetObjectItemCaseSensitive(proxy, "rewrite"));
			route->srv_failover = failover;
			table->route_count++;
		}
	}
	free(buckets);
	for (size_t i = 0; i < table->route_count; i++) {
		table->vhost_buckets[i] = SIZE_MAX;
	}
	for (size_t i = table->route_count; i > 0; i--) {
		route_entry *route = &table->routes[i - 1];
		size_t bucket = route_hash_vhost(table, route->vhost, strlen(route->vhost));
		route->hash_next = table->vhost_buckets[bucket];
		table->vhost_buckets[bucket] = i - 1;
	}
	*result = table;
	return ROUTE_TABLE_BUILD_OK;
}

size_t route_table_destination_count(const route_table *table) {
	return table == NULL ? 0 : table->destination_count;
}

bool route_table_destination_get(const route_table *table, size_t destination_index, route_destination_view *result) {
	if (table == NULL || destination_index >= table->destination_count || result == NULL) {
		return false;
	}
	const route_destination *destination = &table->destinations[destination_index];
	result->needs_srv_order = destination->needs_srv_order;
	result->numeric = destination->numeric;
	result->numeric_address = destination->numeric_address;
	result->port = destination->port;
	result->query_name = destination->query_name;
	result->srv = destination->srv;
	return true;
}

void route_table_destroy(route_table *table) {
	if (table == NULL || --table->references > 0) {
		return;
	}
	for (size_t route_index = 0; route_index < table->route_count; route_index++) {
		route_activity_table_remove(table->routes[route_index].activity);
	}
	route_storage_release(&table->mapping, ROUTE_STORAGE_TABLE);
}

bool route_table_find(const route_table *table, const char *vhost, route_view *result) {
	if (table == NULL || vhost == NULL || result == NULL) {
		return false;
	}
	size_t length = strlen(vhost);
	if (length > 0 && vhost[length - 1] == '.') {
		length--;
	}
	return route_table_route_get(table, route_vhost_lookup(table, vhost, length), result);
}

bool route_table_retain(route_table *table) {
	if (table == NULL || table->references == SIZE_MAX) {
		return false;
	}
	table->references++;
	return true;
}

bool route_table_route_get(const route_table *table, size_t route_index, route_view *result) {
	if (table == NULL || route_index >= table->route_count || result == NULL) {
		return false;
	}
	const route_entry *route = &table->routes[route_index];
	result->activity = route->activity;
	result->configured_address = route->configured_address;
	result->destination_index = route->destination_index;
	result->dns_refresh = route->dns_refresh;
	result->happy_eyeballs = route->happy_eyeballs;
	result->pheader_version = route->pheader_version;
	result->rewrite = route->rewrite;
	result->srv_failover = route->srv_failover;
	result->vhost = route->vhost;
	return true;
}
