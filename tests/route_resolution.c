/*
 * route_resolution.c: Tests for per-generation route DNS resolution coordination
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <cjson/cJSON.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "config.h"
#include "network.h"
#include "resolver/cache.h"
#include "resolver/dns.h"
#include "resolver/hosts.h"
#include "resolver/supervisor.h"
#include "route/activity.h"
#include "route/bindings.h"
#include "route/pool.h"
#include "route/prewarmer.h"
#include "route/resolution.h"
#include "route/table.h"

/* section: defines */
/* assertion */
#define CHECK(condition, message) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s (errno=%d)\n", message, errno); \
			goto cleanup; \
		} \
	} while (0)

/* section: types */
typedef struct {
	resolver_cache_entry *entry;
	resolver_supervisor_schedule_status status;
} resolution_schedule_fixture;

/* section: global variables */
static route_activity_pool activity_pool;
static size_t allocation_count;
static size_t entry_array_count;
static size_t entry_array_length;
static size_t fail_allocation;
static size_t heap_count;
static void *heap_live[1024];
static bool heap_watch;
static route_storage_kind injected_kind;
static size_t injected_slot;
static bool injected_unprotected;
static size_t override_entry_count;
static size_t resolution_release_count;
static resolver_cache_entry *resolution_release_entries[16];
static uint64_t resolution_release_entry_ids[16];
static size_t resolution_release_status_count;
static size_t resolution_release_status_index;
static resolver_supervisor_release_status resolution_release_statuses[16];
static size_t resolution_schedule_fixture_count;
static size_t resolution_schedule_fixture_index;
static resolution_schedule_fixture resolution_schedule_fixtures[16];
static resolver_supervisor *resolution_schedule_supervisor;
static struct timespec resolution_schedule_time;

/* section: functions (local) */
static bool resolution_address_equal(const net_addr *address, sa_family_t family, const char *expected) {
	if (address == NULL || address->family != family || expected == NULL) {
		return false;
	}
	uint8_t expected_address[16] = { 0 };
	if (inet_pton(family, expected, expected_address) != 1) {
		return false;
	}
	size_t address_size = family == AF_INET ? sizeof(uint32_t) : sizeof(expected_address);
	return memcmp(&address->addr, expected_address, address_size) == 0;
}

static bool resolution_address_publish(resolver_cache_entry *entry, sa_family_t family, const char *address, uint32_t ttl, const struct timespec *completed_at) {
	dns_address_result result = { 0 };
	result.addresses = calloc(1, sizeof(*result.addresses));
	if (result.addresses == NULL) {
		return false;
	}
	result.address_count = 1;
	result.addresses[0].address = net_addr_parse(address);
	result.addresses[0].effective_ttl = ttl;
	result.addresses[0].record_ttl = ttl;
	const char *name = resolver_cache_entry_name(entry);
	if (result.addresses[0].address.family != family || snprintf(result.question_name, sizeof(result.question_name), "%s", name) <= 0
		|| snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", name) <= 0) {
		dns_address_result_destroy(&result);
		return false;
	}
	resolver_cache_publish_status status = resolver_cache_entry_publish_address(entry, DNS_ADDRESS_LOOKUP_OK, completed_at, &result);
	dns_address_result_destroy(&result);
	return status == (ttl == 0 ? RESOLVER_CACHE_PUBLISH_TRANSIENT : RESOLVER_CACHE_PUBLISH_STORED);
}

static bool resolution_bindings_build(const char *json, const hosts_table *hosts, resolver_cache *cache, conf *config, route_table **routes, route_bindings **bindings) {
	memset(config, 0, sizeof(*config));
	config->proxy = cJSON_Parse(json);
	return config->proxy != NULL && route_table_build(config, &activity_pool, NULL, routes) == ROUTE_TABLE_BUILD_OK && *routes != NULL
		&& route_bindings_build(*routes, hosts, cache, bindings) == ROUTE_BINDINGS_BUILD_OK && *bindings != NULL;
}

static uint64_t resolution_cache_entry_count(const resolver_cache *cache) {
	resolver_cache_metrics_snapshot metrics;
	return resolver_cache_metrics_get(cache, &metrics) ? metrics.entries_current : UINT64_MAX;
}

static resolver_supervisor_completion resolution_completion(resolver_cache_entry *entry, resolver_cache_publish_status publication, resolver_ipc_lookup_status status) {
	resolver_supervisor_completion completion = { 0 };
	completion.entry = entry;
	completion.publication = publication;
	completion.response.query_type = resolver_cache_entry_query_type(entry);
	completion.response.status = status;
	return completion;
}

static route_resolution_completion_status resolution_completion_observe(route_resolution *resolution, const resolver_supervisor_completion *completion, const struct timespec *now) {
	return route_resolution_completion_observe_with_supervisor(resolution, (resolver_supervisor *)(uintptr_t)1, completion, now);
}

static bool resolution_dispose_in_worker(route_resolution *active, route_bindings *bindings, route_resolution *retired, route_bindings *previous) {
	pid_t worker = fork();
	if (worker == -1) {
		return false;
	}
	if (worker == 0) {
		route_resolution_dispose_in_child(active);
		route_bindings_dispose_in_child(bindings);
		route_resolution_dispose_in_child(retired);
		if (heap_count != 0) {
			_exit(EXIT_FAILURE);
		}
		route_bindings_dispose_in_child(previous);
		_exit(EXIT_SUCCESS);
	}
	int status;
	return waitpid(worker, &status, 0) == worker && WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS;
}

static int resolution_fixture_write(const char *filename) {
	static const char fixture[] =
		"192.0.2.10 local.example\n"
		"192.0.2.50 host.target\n"
		"2001:db8::50 HOST.TARGET.\n";
	int fd = open(filename, O_CREAT | O_EXCL | O_WRONLY, 0600);
	if (fd == -1) {
		return -1;
	}
	ssize_t fixture_size = (ssize_t)(sizeof(fixture) - 1U);
	ssize_t written = write(fd, fixture, (size_t)fixture_size);
	int saved_errno = errno;
	if (close(fd) == -1 && written == fixture_size) {
		return -1;
	}
	errno = saved_errno;
	return written == fixture_size ? 0 : -1;
}

/* Account for the coordinator and its heap children across fork, including resized hosts vectors. */
static void resolution_heap_add(void *ptr) {
	if (heap_watch && ptr != NULL) {
		if (heap_count == sizeof(heap_live) / sizeof(heap_live[0])) {
			abort();
		}
		heap_live[heap_count++] = ptr;
	}
}

static size_t resolution_heap_find(const void *ptr) {
	for (size_t i = 0; i < heap_count; i++) {
		if (heap_live[i] == ptr) {
			return i;
		}
	}
	return heap_count;
}

static void resolution_schedule_reset(resolver_supervisor *supervisor, const struct timespec *now) {
	memset(resolution_schedule_fixtures, 0, sizeof(resolution_schedule_fixtures));
	resolution_schedule_fixture_count = 0;
	resolution_schedule_fixture_index = 0;
	resolution_schedule_supervisor = supervisor;
	resolution_schedule_time = *now;
	resolution_release_count = 0;
	memset(resolution_release_entries, 0, sizeof(resolution_release_entries));
	memset(resolution_release_entry_ids, 0, sizeof(resolution_release_entry_ids));
	resolution_release_status_count = 1;
	resolution_release_status_index = 0;
	resolution_release_statuses[0] = RESOLVER_SUPERVISOR_RELEASE_OK;
}

static bool resolution_srv_publish(resolver_cache_entry *entry, const char *const *targets, size_t target_count, uint32_t ttl, const struct timespec *completed_at) {
	dns_srv_result result = { 0 };
	result.records = calloc(target_count, sizeof(*result.records));
	if (result.records == NULL) {
		return false;
	}
	result.record_count = target_count;
	const char *name = resolver_cache_entry_name(entry);
	if (snprintf(result.question_name, sizeof(result.question_name), "%s", name) <= 0 || snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", name) <= 0) {
		dns_srv_result_destroy(&result);
		return false;
	}
	for (size_t target_index = 0; target_index < target_count; target_index++) {
		result.records[target_index].effective_ttl = ttl;
		result.records[target_index].port = (in_port_t)(25565U + target_index);
		result.records[target_index].priority = (uint16_t)(target_index % 2U);
		result.records[target_index].record_ttl = ttl;
		result.records[target_index].weight = (uint16_t)(target_index + 1U);
		if (snprintf(result.records[target_index].target, sizeof(result.records[target_index].target), "%s", targets[target_index]) <= 0) {
			dns_srv_result_destroy(&result);
			return false;
		}
	}
	resolver_cache_publish_status status = resolver_cache_entry_publish_srv(entry, DNS_SRV_LOOKUP_OK, completed_at, &result);
	dns_srv_result_destroy(&result);
	return status == (ttl == 0 ? RESOLVER_CACHE_PUBLISH_TRANSIENT : RESOLVER_CACHE_PUBLISH_STORED);
}

static bool resolution_static_build(const hosts_table *hosts, const char *json, size_t keys, size_t *allocations) {
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 100 };
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "static entry fixture failed");
	CHECK(route_bindings_entry_count(bindings) == keys, "incorrect number of unique bound keys");
	entry_array_length = keys;
	entry_array_count = 0;
	size_t start = allocation_count;
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK, "static entry build failed");
	*allocations = allocation_count - start;
	CHECK(entry_array_count == (keys == 0 ? 0U : 1U), "expected one array for nonempty bindings and none for numeric routes");
	route_resolution_destroy(resolution);
	resolution = NULL;
	for (size_t i = 1; i <= *allocations; i++) {
		fail_allocation = allocation_count + i;
		CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_MEMORY && resolution == NULL,
			"allocation failure exposed a coordinator");
		CHECK(resolution_cache_entry_count(cache) == keys, "failed build released a borrowed key");
	}
	fail_allocation = 0;
	/* A missing last binding forces rollback after indexing all preceding slots. */
	override_entry_count = keys + 1;
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_MEMORY && resolution == NULL, "incomplete bindings exposed a coordinator");
	override_entry_count = SIZE_MAX;
	start = allocation_count;
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_MEMORY && resolution == NULL && start == allocation_count,
		"entry array overflow reached allocation");
	override_entry_count = 0;
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK, "could not reuse bindings after a failed build");
	test_result = true;

cleanup:
	fail_allocation = 0;
	override_entry_count = 0;
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	bool released = cache != NULL && resolution_cache_entry_count(cache) == 0;
	resolver_cache_destroy(cache);
	return test_result && released;
}

static bool resolution_test_arguments(const hosts_table *hosts) {
	static const char json[] = "[{\"vhost\":[\"route\"],\"address\":\"dns.example\",\"port\":25565}]";
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 100 };
	struct timespec invalid_time = { .tv_sec = -1 };
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "argument fixtures could not be prepared");
	CHECK(route_resolution_build(NULL, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "NULL bindings were accepted");
	CHECK(route_resolution_build(bindings, NULL, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "NULL hosts were accepted");
	CHECK(route_resolution_build(bindings, hosts, NULL, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "NULL cache was accepted");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, NULL, &resolution) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "NULL build time was accepted");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &invalid_time, &resolution) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "invalid build time was accepted");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, NULL) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "NULL build output was accepted");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution != NULL, "valid coordinator could not be built");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_BAD_ARGUMENT, "nonempty build output was accepted");
	CHECK(route_resolution_destination_count(NULL) == 0 && route_resolution_destination_count(resolution) == 1, "destination count argument handling was incorrect");
	route_resolution_destination_view destination;
	memset(&destination, 0xFF, sizeof(destination));
	CHECK(!route_resolution_destination_get(NULL, 0, &destination) && !destination.first_terminal && destination.target_count == 0, "invalid destination access did not clear its output");
	CHECK(!route_resolution_destination_get(resolution, 1, &destination), "out-of-range destination was accepted");
	route_resolution_target_view target;
	memset(&target, 0xFF, sizeof(target));
	CHECK(!route_resolution_destination_target_get(resolution, 0, 0, &target) && target.name == NULL && target.addresses == NULL, "invalid target access did not clear its output");
	resolver_supervisor_completion completion = { 0 };
	CHECK(resolution_completion_observe(NULL, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT
		&& resolution_completion_observe(resolution, NULL, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT
		&& route_resolution_completion_observe_with_supervisor(resolution, NULL, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT
		&& resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT,
		"invalid completion arguments were accepted");
	CHECK(route_resolution_schedule(NULL, (resolver_supervisor *)(uintptr_t)1, &now, 1) == ROUTE_PREWARM_BAD_ARGUMENT
		&& route_resolution_schedule(resolution, NULL, &now, 1) == ROUTE_PREWARM_BAD_ARGUMENT
		&& route_resolution_schedule(resolution, (resolver_supervisor *)(uintptr_t)1, NULL, 1) == ROUTE_PREWARM_BAD_ARGUMENT
		&& route_resolution_schedule(resolution, (resolver_supervisor *)(uintptr_t)1, &now, 0) == ROUTE_PREWARM_BAD_ARGUMENT,
		"invalid schedule arguments were accepted");
	CHECK(route_resolution_background_release(NULL, (resolver_supervisor *)(uintptr_t)1, &now) == ROUTE_RESOLUTION_RELEASE_BAD_ARGUMENT
		&& route_resolution_background_release(resolution, NULL, &now) == ROUTE_RESOLUTION_RELEASE_BAD_ARGUMENT
		&& route_resolution_background_release(resolution, (resolver_supervisor *)(uintptr_t)1, NULL) == ROUTE_RESOLUTION_RELEASE_BAD_ARGUMENT
		&& route_resolution_background_release(resolution, (resolver_supervisor *)(uintptr_t)1, &invalid_time) == ROUTE_RESOLUTION_RELEASE_TIME,
		"invalid background-release arguments were accepted");
	CHECK(!route_resolution_scheduling_complete(NULL) && !route_resolution_warmup_complete(NULL), "NULL coordinator appeared complete");
	route_resolution_destroy(NULL);
	test_result = true;

cleanup:
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_dynamic_lifetime(const hosts_table *hosts) {
	static const char json[] = "["
		"{\"vhost\":[\"one\"],\"address\":\"one.example\",\"srv_failover\":true},"
		"{\"vhost\":[\"two\"],\"address\":\"two.example\"},"
		"{\"vhost\":[\"direct\"],\"address\":\"static.target\",\"port\":25565}"
	"]";
	static const char *const names[] = { "host.target", "shared.target", "host.target", "192.0.2.1", "static.target", "shared.target" };
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_resolution *active = NULL;
	route_resolution *retired = NULL;
	route_table *routes = NULL;
	route_binding_view owners[3];
	route_resolution_target_view a, b;
	route_resolution_destination_view view;
	const struct timespec now = { .tv_sec = 200 };
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "dynamic lifetime fixture failed");
	for (size_t i = 0; i < 3; i++) {
		CHECK(route_bindings_destination_get(bindings, i, &owners[i]), "missing binding");
		if (i < 2) {
			CHECK(resolution_srv_publish(owners[i].srv_entry, names, 6, 60, &now), "cannot warm mixed SRV answer");
		}
	}
	heap_watch = true;
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &retired) == ROUTE_RESOLUTION_BUILD_OK
		&& route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &active) == ROUTE_RESOLUTION_BUILD_OK && heap_count > 0, "cannot build two warm coordinators");
	CHECK(route_resolution_destination_get(active, 0, &view) && view.target_count == 4 && view.srv_record_count == 6
		&& route_resolution_destination_target_get(active, 0, 3, &a) && a.ipv4_entry == owners[2].ipv4_entry && a.ipv6_entry == owners[2].ipv6_entry, "static keys lost or duplicated");
	CHECK(route_resolution_destination_target_get(active, 0, 0, &a) && route_resolution_destination_target_get(active, 1, 0, &b)
		&& a.address_count == 2 && a.addresses == b.addresses && route_resolution_destination_target_get(retired, 0, 0, &b)
		&& a.addresses != b.addresses && b.address_count == 2, "hosts ownership escaped generation");
	CHECK(resolution_cache_entry_count(cache) == 6 && resolution_dispose_in_worker(active, NULL, retired, NULL), "inherited dynamic allocations survived Worker disposal");

	dns_srv_record next[] = { { .target = "next.example" }, { .target = "shared.target" }, { .target = "host.target" } };
	resolver_supervisor_completion completion = resolution_completion(owners[0].srv_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
	completion.response.payload.srv.records = next;
	completion.response.payload.srv.record_count = 3;
	CHECK(resolution_completion_observe(active, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK && resolution_cache_entry_count(cache) == 8
		&& route_resolution_destination_get(active, 0, &view) && view.target_count == 3 && view.srv_records == NULL, "overlapping transient replacement failed");
	strcpy(next[0].target, "partial.example");
	strcpy(next[2].target, "invalid..");
	CHECK(resolution_completion_observe(active, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK && resolution_cache_entry_count(cache) == 6
		&& route_resolution_destination_get(active, 0, &view) && view.target_count == 0 && view.result == ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE, "replacement rollback failed");
	CHECK(resolution_dispose_in_worker(active, NULL, retired, NULL) && route_resolution_destination_target_get(active, 1, 0, &a)
		&& resolution_address_equal(&a.addresses[0], AF_INET, "192.0.2.50"), "replacement damaged a shared hosts target");
	route_resolution_destroy(active);
	active = NULL;
	CHECK(resolution_cache_entry_count(cache) == 6 && resolution_dispose_in_worker(retired, NULL, NULL, NULL), "retired target was released early");
	route_resolution_destroy(retired);
	retired = NULL;
	CHECK(heap_count == 0 && resolution_cache_entry_count(cache) == 4, "dynamic storage or keys survived destruction");
	test_result = true;

cleanup:
	heap_watch = false;
	route_resolution_destroy(active);
	route_resolution_destroy(retired);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

/* Force failures at slot boundaries independent of the architecture's actual page capacity. */
static bool resolution_test_expansion_failure(const hosts_table *hosts, unsigned path, bool fatal, route_storage_kind kind) {
	static const char json[] = "[{\"vhost\":[\"srv\"],\"address\":\"srv.example\"}]";
	static const char *const names[] = { "host.target", "new.target" };
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	route_binding_view owner;
	route_resolution_destination_view view;
	route_storage storage = { .page_size = activity_pool.storage.page_size };
	const struct timespec now = { .tv_sec = 200 };
	resolver_supervisor *supervisor = (resolver_supervisor *)(uintptr_t)1;
	CHECK(cache && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings) && route_bindings_destination_get(bindings, 0, &owner), "cannot create failure fixture");
	heap_watch = true;
	if (path != 0) {
		CHECK(route_resolution_build(bindings, hosts, cache, &storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK, "cannot build cold coordinator");
	}
	CHECK(resolution_srv_publish(owner.srv_entry, names, 2, 60, &now), "cannot store failure fixture");
	injected_kind = kind;
	injected_slot = 2;
	injected_unprotected = fatal;
	if (path == 0) {
		route_resolution_build_status status = route_resolution_build(bindings, hosts, cache, &storage, &now, &resolution);
		CHECK(status == (fatal ? ROUTE_RESOLUTION_BUILD_FATAL : ROUTE_RESOLUTION_BUILD_OK) && (resolution == NULL) == fatal, "warm expansion failure misclassified");
	} else if (path == 1) {
		resolution_schedule_reset(supervisor, &now);
		resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = owner.srv_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_FRESH };
		resolution_schedule_fixture_count = 1;
		CHECK(route_resolution_schedule(resolution, supervisor, &now, 1) == (fatal ? ROUTE_PREWARM_FATAL : ROUTE_PREWARM_COMPLETE), "prewarm failure misclassified");
	} else {
		route_resolution_completion_status status;
		if (path == 2) {
			resolver_supervisor_completion completion = resolution_completion(owner.srv_entry, RESOLVER_CACHE_PUBLISH_STORED, RESOLVER_IPC_LOOKUP_OK);
			status = resolution_completion_observe(resolution, &completion, &now);
		} else {
			route_resolution_srv_published(resolution, owner.srv_entry);
			status = route_resolution_srv_reconcile(resolution, supervisor, &now);
		}
		CHECK(status == (fatal ? ROUTE_RESOLUTION_COMPLETION_FATAL : ROUTE_RESOLUTION_COMPLETION_OK), "completion failure misclassified");
	}
	CHECK(!injected_slot && route_storage_fork_allowed(&storage) != fatal && resolution_cache_entry_count(cache) == 1, "partial family retained after failure");
	CHECK(!resolution || (route_resolution_destination_get(resolution, 0, &view) && !view.target_count && view.result == ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE), "failed expansion exposed targets");
	test_result = true;

cleanup:
	injected_slot = 0;
	heap_watch = false;
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result && !heap_count;
}

static bool resolution_test_generation(const hosts_table *hosts) {
	static const char json[] = "["
		"{\"vhost\":[\"numeric\"],\"address\":\"192.0.2.20\",\"port\":25565},"
		"{\"vhost\":[\"hosts\"],\"address\":\"local.example\",\"port\":25565},"
		"{\"vhost\":[\"address\"],\"address\":\"address.example\",\"port\":25565},"
		"{\"vhost\":[\"srv\"],\"address\":\"service.example\"}"
	"]";
	static const char *const srv_targets[] = { "192.0.2.60", "host.target", "dns.target", "dns.target" };
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_bindings *bindings_second = NULL;
	route_resolution *resolution = NULL;
	route_resolution *resolution_second = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 200, .tv_nsec = 300 };
	resolver_supervisor *supervisor = (resolver_supervisor *)(uintptr_t)1;
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "generation fixtures could not be prepared");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution != NULL, "generation coordinator could not be built");
	CHECK(route_resolution_destination_count(resolution) == 4 && !route_resolution_warmup_complete(resolution), "initial generation terminal state was incorrect");
	route_resolution_destination_view numeric;
	route_resolution_destination_view local;
	route_resolution_destination_view address;
	route_resolution_destination_view srv;
	CHECK(route_resolution_destination_get(resolution, 0, &numeric) && numeric.first_terminal && numeric.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE
		&& route_resolution_destination_get(resolution, 1, &local) && local.first_terminal && local.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE,
		"immediate route sources were not terminal");
	CHECK(route_resolution_destination_get(resolution, 2, &address) && !address.first_terminal && address.pending_entry_count == 2
		&& route_resolution_destination_get(resolution, 3, &srv) && !srv.first_terminal && srv.pending_entry_count == 1,
		"DNS route sources did not begin pending");
	route_binding_view address_binding;
	route_binding_view srv_binding;
	CHECK(route_bindings_destination_get(bindings, 2, &address_binding) && address_binding.source == ROUTE_BINDING_SOURCE_DNS_ADDRESS
		&& route_bindings_destination_get(bindings, 3, &srv_binding) && srv_binding.source == ROUTE_BINDING_SOURCE_DNS_SRV,
		"DNS binding fixtures were incorrect");
	resolver_supervisor_completion malformed = resolution_completion(address_binding.ipv4_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	malformed.response.query_type = ns_t_srv;
	CHECK(resolution_completion_observe(resolution, &malformed, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT, "mismatched completion query type was accepted");
	malformed = resolution_completion(address_binding.ipv4_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_TEMPORARY_ERROR);
	CHECK(resolution_completion_observe(resolution, &malformed, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT, "nonterminal temporary completion was accepted");
	malformed = resolution_completion(address_binding.ipv4_entry, (resolver_cache_publish_status)UINT8_MAX, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(resolution_completion_observe(resolution, &malformed, &now) == ROUTE_RESOLUTION_COMPLETION_BAD_ARGUMENT, "unknown completion publication was accepted");
	CHECK(resolution_address_publish(address_binding.ipv4_entry, AF_INET, "192.0.2.30", 30, &now), "stored address fixture could not be published");
	CHECK(resolution_srv_publish(srv_binding.srv_entry, srv_targets, sizeof(srv_targets) / sizeof(srv_targets[0]), 30, &now), "stored SRV fixture could not be published");
	resolution_schedule_reset(supervisor, &now);
	for (size_t entry_index = 0; entry_index < route_bindings_entry_count(bindings); entry_index++) {
		resolver_cache_entry *entry = NULL;
		CHECK(route_bindings_entry_get(bindings, entry_index, &entry), "static schedule entry could not be read");
		resolution_schedule_fixtures[entry_index].entry = entry;
		uint16_t query_type = resolver_cache_entry_query_type(entry);
		resolution_schedule_fixtures[entry_index].status = query_type == ns_t_a ? RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE
			: query_type == ns_t_aaaa ? RESOLVER_SUPERVISOR_SCHEDULE_STARTED : RESOLVER_SUPERVISOR_SCHEDULE_FRESH;
	}
	resolution_schedule_fixture_count = route_bindings_entry_count(bindings);
	CHECK(route_resolution_schedule(resolution, supervisor, &now, 3) == ROUTE_PREWARM_MORE && resolution_schedule_fixture_index == 3, "static prewarm wave was incorrect");
	CHECK(route_resolution_destination_get(resolution, 2, &address) && !address.first_terminal && address.pending_entry_count == 2, "SCHEDULE_COMPLETE was counted before its completion was consumed");
	CHECK(route_resolution_destination_get(resolution, 3, &srv) && !srv.first_terminal && srv.pending_entry_count == 2 && srv.target_count == 3, "fresh SRV entry did not expand unique targets");
	CHECK(srv.srv_record_count == 4 && srv.srv_records != NULL && strcmp(srv.srv_records[0].target, "192.0.2.60") == 0
		&& strcmp(srv.srv_records[3].target, "dns.target") == 0 && srv.srv_records[2].priority == 0 && srv.srv_records[2].weight == 3
		&& srv.srv_records[2].port == 25567, "stored SRV metadata or DNS order was not retained");
	route_resolution_target_view numeric_target;
	route_resolution_target_view hosts_target;
	route_resolution_target_view dns_target;
	CHECK(route_resolution_destination_target_get(resolution, 3, 0, &numeric_target) && numeric_target.source == ROUTE_RESOLUTION_TARGET_NUMERIC
		&& resolution_address_equal(&numeric_target.numeric_address, AF_INET, "192.0.2.60"), "numeric SRV target was incorrect");
	CHECK(route_resolution_destination_target_get(resolution, 3, 1, &hosts_target) && hosts_target.source == ROUTE_RESOLUTION_TARGET_HOSTS && hosts_target.address_count == 2
		&& resolution_address_equal(&hosts_target.addresses[0], AF_INET, "192.0.2.50") && resolution_address_equal(&hosts_target.addresses[1], AF_INET6, "2001:db8::50"),
		"hosts SRV target was incorrect");
	CHECK(route_resolution_destination_target_get(resolution, 3, 2, &dns_target) && dns_target.source == ROUTE_RESOLUTION_TARGET_DNS
		&& strcmp(dns_target.name, "dns.target") == 0 && dns_target.ipv4_entry != NULL && dns_target.ipv6_entry != NULL,
		"DNS SRV target was incorrect");
	CHECK(resolution_cache_entry_count(cache) == 5, "dynamic SRV target entries were not generation-owned or deduplicated");
	resolution_schedule_reset(supervisor, &now);
	resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = dns_target.ipv4_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_LIMIT };
	resolution_schedule_fixture_count = 1;
	CHECK(route_resolution_schedule(resolution, supervisor, &now, 2) == ROUTE_PREWARM_CAPACITY && !route_resolution_scheduling_complete(resolution), "dynamic capacity failure consumed its queued entry");
	resolution_schedule_reset(supervisor, &now);
	resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = dns_target.ipv4_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
	resolution_schedule_fixtures[1] = (resolution_schedule_fixture){ .entry = dns_target.ipv6_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_MEMORY };
	resolution_schedule_fixture_count = 2;
	CHECK(route_resolution_schedule(resolution, supervisor, &now, 2) == ROUTE_PREWARM_MEMORY && !route_resolution_scheduling_complete(resolution),
		"dynamic memory failure did not preserve the rejected entry");
	resolution_schedule_reset(supervisor, &now);
	resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = dns_target.ipv6_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
	resolution_schedule_fixture_count = 1;
	CHECK(route_resolution_schedule(resolution, supervisor, &now, 1) == ROUTE_PREWARM_COMPLETE && route_resolution_scheduling_complete(resolution), "dynamic scheduling did not resume to completion");
	resolver_supervisor_completion early_completion = resolution_completion(dns_target.ipv4_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(route_resolution_completion_observe_with_supervisor(resolution, supervisor, &early_completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK,
		"completion did not clear dynamic background ownership before route processing");
	resolver_cache_entry *static_aaaa_entry = NULL;
	resolution_release_status_count = 2;
	resolution_release_status_index = 0;
	resolution_release_statuses[0] = RESOLVER_SUPERVISOR_RELEASE_OK;
	resolution_release_statuses[1] = RESOLVER_SUPERVISOR_RELEASE_IO;
	CHECK(route_bindings_entry_get(bindings, 1, &static_aaaa_entry) && route_resolution_background_release(resolution, supervisor, &now) == ROUTE_RESOLUTION_RELEASE_IO
		&& resolution_release_count == 2, "background release did not consume every remaining generation interest");
	bool static_aaaa_released = false;
	bool dynamic_ipv4_released = false;
	bool dynamic_ipv6_released = false;
	for (size_t release_index = 0; release_index < resolution_release_count; release_index++) {
		static_aaaa_released = static_aaaa_released || resolution_release_entries[release_index] == static_aaaa_entry;
		dynamic_ipv4_released = dynamic_ipv4_released || resolution_release_entries[release_index] == dns_target.ipv4_entry;
		dynamic_ipv6_released = dynamic_ipv6_released || resolution_release_entries[release_index] == dns_target.ipv6_entry;
	}
	CHECK(static_aaaa_released && !dynamic_ipv4_released && dynamic_ipv6_released, "background release did not honor completion-cleared ownership");
	CHECK(route_resolution_background_release(resolution, supervisor, &now) == ROUTE_RESOLUTION_RELEASE_OK && resolution_release_count == 2,
		"background release retried an already-cleared local ownership marker");
	resolver_supervisor_completion completion = resolution_completion(address_binding.ipv4_entry, RESOLVER_CACHE_PUBLISH_STORED, RESOLVER_IPC_LOOKUP_OK);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_get(resolution, 2, &address) && address.pending_entry_count == 1 && !address.first_terminal,
		"stored address completion was not observed");
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_get(resolution, 2, &address) && address.pending_entry_count == 1,
		"duplicate address completion changed terminal accounting");
	completion = resolution_completion(address_binding.ipv6_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_get(resolution, 2, &address) && address.first_terminal && address.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE,
		"dual-family address route did not complete after both terminal results");
	completion = resolution_completion(dns_target.ipv4_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_get(resolution, 3, &srv) && srv.pending_entry_count == 1 && !srv.first_terminal,
		"first dynamic target completion ended the SRV route early");
	completion = resolution_completion(dns_target.ipv6_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_get(resolution, 3, &srv) && srv.first_terminal && srv.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE
		&& route_resolution_warmup_complete(resolution), "SRV route did not complete after every target source reached a terminal result");
	CHECK(route_bindings_build(routes, hosts, cache, &bindings_second) == ROUTE_BINDINGS_BUILD_OK && bindings_second != NULL, "replacement bindings generation could not be built");
	CHECK(route_resolution_build(bindings_second, hosts, cache, &activity_pool.storage, &now, &resolution_second) == ROUTE_RESOLUTION_BUILD_OK && resolution_second != NULL
		&& resolution_cache_entry_count(cache) == 5, "replacement coordinator did not retain fresh SRV target entries before handoff");
	CHECK(resolution_dispose_in_worker(resolution_second, bindings_second, resolution, bindings), "worker failed to dispose of two generations sharing cached answers");
	route_resolution_destroy(resolution);
	resolution = NULL;
	route_bindings_destroy(bindings);
	bindings = NULL;
	CHECK(resolution_cache_entry_count(cache) == 5, "old generation destruction dropped target entries still used by its replacement");
	route_resolution_destroy(resolution_second);
	resolution_second = NULL;
	route_bindings_destroy(bindings_second);
	bindings_second = NULL;
	CHECK(resolution_cache_entry_count(cache) == 0, "final generation destruction leaked cache entries");
	test_result = true;

cleanup:
	route_resolution_destroy(resolution_second);
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings_second);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_mixed_ownership(const hosts_table *hosts) {
	/* Visit the warm SRV binding before the configured address whose A and AAAA it borrows. */
	static const char json[] = "["
		"{\"vhost\":[\"service\"],\"address\":\"service.example\"},"
		"{\"vhost\":[\"direct\"],\"address\":\"shared.target\",\"port\":25565}"
	"]";
	static const char *const targets[] = { "shared.target", "dynamic.target" };
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 250 };
	resolver_supervisor *supervisor = (resolver_supervisor *)(uintptr_t)1;
	route_binding_view srv;
	route_binding_view direct;
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings) && route_bindings_entry_count(bindings) == 3, "mixed bindings could not be prepared");
	CHECK(route_bindings_destination_get(bindings, 0, &srv) && route_bindings_destination_get(bindings, 1, &direct)
		&& resolution_srv_publish(srv.srv_entry, targets, 2, 30, &now) && resolution_address_publish(direct.ipv4_entry, AF_INET, "192.0.2.80", 30, &now), "mixed cache could not be warmed");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution_cache_entry_count(cache) == 5,
		"warm expansion did not reuse static keys");
	route_resolution_target_view shared;
	route_resolution_destination_view view;
	CHECK(route_resolution_destination_target_get(resolution, 0, 0, &shared) && shared.ipv4_entry == direct.ipv4_entry && shared.ipv6_entry == direct.ipv6_entry
		&& route_resolution_destination_get(resolution, 0, &view) && view.pending_entry_count == 3, "shared A result did not satisfy its SRV dependency");
	resolution_schedule_reset(supervisor, &now);
	resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = direct.ipv6_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
	resolution_schedule_fixture_count = 1;
	CHECK(route_resolution_schedule(resolution, supervisor, &now, 1) == ROUTE_PREWARM_MORE && resolution_schedule_fixture_index == 1, "shared AAAA was not scheduled before dynamic entries");
	CHECK(resolution_dispose_in_worker(resolution, bindings, NULL, NULL), "worker failed to dispose of mixed entries");

	/* Fail after acquiring a new pair. Drop that pair and the obsolete queued pair while keeping the direct lookup in flight. */
	dns_srv_record invalid[] = { { .target = "new.target" }, { .target = "invalid.." } };
	resolver_supervisor_completion completion = resolution_completion(srv.srv_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
	completion.response.payload.srv.records = invalid;
	completion.response.payload.srv.record_count = 2;
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK && route_resolution_scheduling_complete(resolution)
		&& resolution_cache_entry_count(cache) == 3 && resolution_release_count == 0, "failed replacement leaked dynamic keys or released static interest");
	CHECK(route_resolution_destination_get(resolution, 0, &view) && view.target_count == 0 && view.result == ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE
		&& route_resolution_destination_get(resolution, 1, &view) && view.pending_entry_count == 1, "failed SRV replacement disturbed the direct route");
	completion = resolution_completion(srv.srv_entry, RESOLVER_CACHE_PUBLISH_STORED, RESOLVER_IPC_LOOKUP_OK);
	CHECK(resolution_srv_publish(srv.srv_entry, targets, 1, 30, &now) && resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_scheduling_complete(resolution) && route_resolution_destination_get(resolution, 0, &view) && view.pending_entry_count == 1, "relink duplicated the static lookup");
	completion = resolution_completion(direct.ipv6_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK && route_resolution_warmup_complete(resolution), "shared AAAA did not complete warm-up");
	for (size_t i = 0; i < 2; i++) {
		CHECK(route_resolution_destination_get(resolution, i, &view) && view.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE, "a shared destination lost the warm A result");
	}
	route_resolution_destroy(resolution);
	resolution = NULL;
	CHECK(resolution_cache_entry_count(cache) == 3, "resolution dropped borrowed cache entries");
	route_bindings_destroy(bindings);
	bindings = NULL;
	CHECK(resolution_cache_entry_count(cache) == 0, "resolution retained an extra cache reference");
	test_result = true;

cleanup:
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_release_statuses(const hosts_table *hosts) {
	static const char json[] = "[{\"vhost\":[\"route\"],\"address\":\"dns.example\",\"port\":25565}]";
	static const struct {
		resolver_supervisor_release_status input;
		route_resolution_release_status output;
	} fixtures[] = {
		{ RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT, ROUTE_RESOLUTION_RELEASE_BAD_ARGUMENT },
		{ RESOLVER_SUPERVISOR_RELEASE_IO, ROUTE_RESOLUTION_RELEASE_IO },
		{ RESOLVER_SUPERVISOR_RELEASE_TIME, ROUTE_RESOLUTION_RELEASE_TIME }
	};
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = NULL;
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 225 };
	resolver_supervisor *supervisor = (resolver_supervisor *)(uintptr_t)1;
	for (size_t fixture_index = 0; fixture_index < sizeof(fixtures) / sizeof(fixtures[0]); fixture_index++) {
		cache = resolver_cache_create(NULL);
		CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "release-status fixtures could not be prepared");
		CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution != NULL,
			"release-status coordinator could not be built");
		resolver_cache_entry *entry = NULL;
		CHECK(route_bindings_entry_get(bindings, 0, &entry), "release-status entry could not be read");
		resolution_schedule_reset(supervisor, &now);
		resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
		resolution_schedule_fixture_count = 1;
		CHECK(route_resolution_schedule(resolution, supervisor, &now, 1) == ROUTE_PREWARM_MORE, "release-status interest could not be acquired");
		resolution_release_statuses[0] = fixtures[fixture_index].input;
		CHECK(route_resolution_background_release(resolution, supervisor, &now) == fixtures[fixture_index].output && resolution_release_count == 1, "supervisor release status was mapped incorrectly");
		CHECK(route_resolution_background_release(resolution, supervisor, &now) == ROUTE_RESOLUTION_RELEASE_OK && resolution_release_count == 1,
			"failed background release was retried after its local marker cleared");
		route_resolution_destroy(resolution);
		resolution = NULL;
		route_bindings_destroy(bindings);
		bindings = NULL;
		resolver_cache_destroy(cache);
		cache = NULL;
		route_table_destroy(routes);
		routes = NULL;
		cJSON_Delete(config.proxy);
		config.proxy = NULL;
	}
	test_result = true;

cleanup:
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_schedule_statuses(const hosts_table *hosts) {
	static const char json[] = "[{\"vhost\":[\"route\"],\"address\":\"dns.example\",\"port\":25565}]";
	static const struct {
		resolver_supervisor_schedule_status input;
		route_prewarm_status output;
	} fixtures[] = {
		{ RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT, ROUTE_PREWARM_BAD_ARGUMENT },
		{ RESOLVER_SUPERVISOR_SCHEDULE_IO, ROUTE_PREWARM_IO },
		{ RESOLVER_SUPERVISOR_SCHEDULE_LIMIT, ROUTE_PREWARM_CAPACITY },
		{ RESOLVER_SUPERVISOR_SCHEDULE_MEMORY, ROUTE_PREWARM_MEMORY },
		{ RESOLVER_SUPERVISOR_SCHEDULE_TIME, ROUTE_PREWARM_TIME }
	};
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = NULL;
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 250 };
	resolver_supervisor *supervisor = (resolver_supervisor *)(uintptr_t)1;
	for (size_t fixture_index = 0; fixture_index < sizeof(fixtures) / sizeof(fixtures[0]); fixture_index++) {
		cache = resolver_cache_create(NULL);
		CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "schedule-status fixtures could not be prepared");
		CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution != NULL,
			"schedule-status coordinator could not be built");
		resolver_cache_entry *entry = NULL;
		CHECK(route_bindings_entry_get(bindings, 0, &entry), "schedule-status entry could not be read");
		resolution_schedule_reset(supervisor, &now);
		resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = entry, .status = fixtures[fixture_index].input };
		resolution_schedule_fixture_count = 1;
		CHECK(route_resolution_schedule(resolution, supervisor, &now, 1) == fixtures[fixture_index].output && resolution_schedule_fixture_index == 1, "schedule status was mapped incorrectly");
		resolution_schedule_reset(supervisor, &now);
		resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
		resolution_schedule_fixture_count = 1;
		CHECK(route_resolution_schedule(resolution, supervisor, &now, 1) == ROUTE_PREWARM_MORE && resolution_schedule_fixture_index == 1, "failed schedule advanced past its rejected entry");
		route_resolution_destroy(resolution);
		resolution = NULL;
		route_bindings_destroy(bindings);
		bindings = NULL;
		resolver_cache_destroy(cache);
		cache = NULL;
		route_table_destroy(routes);
		routes = NULL;
		cJSON_Delete(config.proxy);
		config.proxy = NULL;
	}
	test_result = true;

cleanup:
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_shared_targets(const hosts_table *hosts) {
	static const char json[] = "["
		"{\"vhost\":[\"one\"],\"address\":\"one.example\"},"
		"{\"vhost\":[\"two\"],\"address\":\"two.example\"}"
	"]";
	static const char *const targets[] = { "shared.target" };
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 250, .tv_nsec = 350 };
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "shared-target fixtures could not be prepared");
	for (size_t destination_index = 0; destination_index < 2; destination_index++) {
		route_binding_view binding;
		CHECK(route_bindings_destination_get(bindings, destination_index, &binding) && binding.source == ROUTE_BINDING_SOURCE_DNS_SRV
			&& resolution_srv_publish(binding.srv_entry, targets, 1, 30, &now), "shared-target SRV fixture could not be published");
	}
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution != NULL
		&& resolution_cache_entry_count(cache) == 4, "shared-target coordinator did not deduplicate dynamic cache entries generation-wide");
	route_resolution_destination_view first_destination;
	route_resolution_destination_view second_destination;
	route_resolution_target_view first_target;
	route_resolution_target_view second_target;
	resolver_cache_entry *old_ipv4_entry = NULL;
	resolver_cache_entry *old_ipv6_entry = NULL;
	route_binding_view first_binding;
	route_binding_view second_binding;
	CHECK(route_resolution_destination_get(resolution, 0, &first_destination) && !first_destination.first_terminal && first_destination.pending_entry_count == 2
		&& route_resolution_destination_get(resolution, 1, &second_destination) && !second_destination.first_terminal && second_destination.pending_entry_count == 2,
		"shared-target destinations did not begin with the same two pending address sources");
	CHECK(route_resolution_destination_target_get(resolution, 0, 0, &first_target) && route_resolution_destination_target_get(resolution, 1, 0, &second_target)
		&& first_target.source == ROUTE_RESOLUTION_TARGET_DNS && second_target.source == ROUTE_RESOLUTION_TARGET_DNS
		&& first_target.ipv4_entry == second_target.ipv4_entry && first_target.ipv6_entry == second_target.ipv6_entry,
		"identical SRV targets did not share generation-owned address entries");
	old_ipv4_entry = first_target.ipv4_entry;
	old_ipv6_entry = first_target.ipv6_entry;
	uint64_t old_ipv4_id = resolver_cache_entry_id(old_ipv4_entry);
	uint64_t old_ipv6_id = resolver_cache_entry_id(old_ipv6_entry);
	CHECK(route_bindings_destination_get(bindings, 0, &first_binding) && route_bindings_destination_get(bindings, 1, &second_binding), "shared-target SRV bindings could not be read for replacement");
	resolution_schedule_reset((resolver_supervisor *)(uintptr_t)1, &now);
	resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = old_ipv4_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
	resolution_schedule_fixtures[1] = (resolution_schedule_fixture){ .entry = old_ipv6_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED };
	resolution_schedule_fixture_count = 2;
	CHECK(route_resolution_schedule(resolution, (resolver_supervisor *)(uintptr_t)1, &now, 2) == ROUTE_PREWARM_COMPLETE
		&& resolution_release_count == 0, "shared-target address entries could not acquire background ownership");
	CHECK(resolution_dispose_in_worker(resolution, bindings, NULL, NULL), "worker failed to dispose of shared dynamic targets");
	static const char *const replacement_targets[] = { "replacement.target" };
	dns_srv_record replacement_record = { 0 };
	CHECK(snprintf(replacement_record.target, sizeof(replacement_record.target), "%s", replacement_targets[0]) > 0, "shared-target replacement record could not be prepared");
	resolver_supervisor_completion replacement = resolution_completion(first_binding.srv_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
	replacement.response.payload.srv.records = &replacement_record;
	replacement.response.payload.srv.record_count = 1;
	CHECK(route_resolution_completion_observe_with_supervisor(resolution, (resolver_supervisor *)(uintptr_t)1, &replacement, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& resolution_release_count == 0, "shared target was released while still referenced by the second destination");
	replacement = resolution_completion(second_binding.srv_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
	replacement.response.payload.srv.records = &replacement_record;
	replacement.response.payload.srv.record_count = 1;
	CHECK(route_resolution_completion_observe_with_supervisor(resolution, (resolver_supervisor *)(uintptr_t)1, &replacement, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& resolution_release_count == 2 && resolution_release_entry_ids[0] == old_ipv4_id && resolution_release_entry_ids[1] == old_ipv6_id,
		"exclusive shared-target entries were not released after the final target unlink");
	CHECK(route_resolution_destination_target_get(resolution, 0, 0, &first_target) && route_resolution_destination_target_get(resolution, 1, 0, &second_target)
		&& first_target.name != NULL && strcmp(first_target.name, replacement_targets[0]) == 0 && first_target.ipv4_entry == second_target.ipv4_entry
		&& first_target.ipv6_entry == second_target.ipv6_entry, "shared-target replacement did not link the new target set");
	resolution_schedule_reset((resolver_supervisor *)(uintptr_t)1, &now);
	resolution_schedule_fixtures[0] = (resolution_schedule_fixture){ .entry = first_target.ipv4_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_FRESH };
	resolution_schedule_fixtures[1] = (resolution_schedule_fixture){ .entry = first_target.ipv6_entry, .status = RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE };
	resolution_schedule_fixture_count = 2;
	CHECK(route_resolution_schedule(resolution, (resolver_supervisor *)(uintptr_t)1, &now, 2) == ROUTE_PREWARM_COMPLETE, "dynamic FRESH and COMPLETE results did not remove their queue entries");
	resolver_supervisor_completion completion = resolution_completion(first_target.ipv4_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK, "shared IPv4 completion was not observed");
	completion = resolution_completion(first_target.ipv6_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_get(resolution, 0, &first_destination) && first_destination.first_terminal
		&& first_destination.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE
		&& route_resolution_destination_get(resolution, 1, &second_destination) && second_destination.first_terminal
		&& second_destination.result == ROUTE_RESOLUTION_DESTINATION_AVAILABLE && route_resolution_warmup_complete(resolution),
		"one shared target completion did not finish every dependent destination exactly once");
	/* A new target discovered solely by refresh must not enter the unrestricted dynamic queue. A subsequent normal lookup must still be able to prewarm it. */
	strcpy(replacement_record.target, "budgeted.target");
	replacement.refresh_only = true;
	CHECK(resolution_completion_observe(resolution, &replacement, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_destination_target_get(resolution, 1, 0, &second_target) && strcmp(second_target.name, replacement_record.target) == 0
		&& route_resolution_scheduling_complete(resolution) && route_resolution_warmup_complete(resolution), "refresh escaped into prewarming or reset readiness");
	replacement.refresh_only = false;
	CHECK(resolution_completion_observe(resolution, &replacement, &now) == ROUTE_RESOLUTION_COMPLETION_OK && !route_resolution_scheduling_complete(resolution),
		"independent demand could not prewarm refresh targets");
	test_result = true;

cleanup:
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_srv_terminals(const hosts_table *hosts) {
	static const char json[] = "["
		"{\"vhost\":[\"root\"],\"address\":\"root.example\"},"
		"{\"vhost\":[\"mixed\"],\"address\":\"mixed.example\"},"
		"{\"vhost\":[\"negative\"],\"address\":\"negative.example\"}"
	"]";
	bool test_result = false;
	conf config = { 0 };
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_cache_entry *unrelated = NULL;
	route_bindings *bindings = NULL;
	route_resolution *resolution = NULL;
	route_table *routes = NULL;
	const struct timespec now = { .tv_sec = 300, .tv_nsec = 400 };
	CHECK(cache != NULL && resolution_bindings_build(json, hosts, cache, &config, &routes, &bindings), "SRV terminal fixtures could not be prepared");
	CHECK(route_resolution_build(bindings, hosts, cache, &activity_pool.storage, &now, &resolution) == ROUTE_RESOLUTION_BUILD_OK && resolution != NULL, "SRV terminal coordinator could not be built");
	for (size_t destination_index = 0; destination_index < 2; destination_index++) {
		route_binding_view binding;
		CHECK(route_bindings_destination_get(bindings, destination_index, &binding) && binding.source == ROUTE_BINDING_SOURCE_DNS_SRV, "SRV terminal binding was incorrect");
		resolver_supervisor_completion completion = resolution_completion(binding.srv_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_OK);
		size_t record_count = destination_index == 0 ? 1U : 2U;
		completion.response.payload.srv.records = calloc(record_count, sizeof(*completion.response.payload.srv.records));
		CHECK(completion.response.payload.srv.records != NULL, "transient SRV completion could not be allocated");
		completion.response.payload.srv.record_count = record_count;
		CHECK(snprintf(completion.response.payload.srv.records[0].target, sizeof(completion.response.payload.srv.records[0].target), "%s", ".") > 0, "root SRV target could not be prepared");
		if (destination_index == 1) {
			CHECK(snprintf(completion.response.payload.srv.records[1].target, sizeof(completion.response.payload.srv.records[1].target), "%s", "dns.target") > 0,
				"ordinary mixed SRV target could not be prepared");
		}
		CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK, "transient SRV terminal completion was not observed");
		free(completion.response.payload.srv.records);
	}
	route_binding_view negative_binding;
	CHECK(route_bindings_destination_get(bindings, 2, &negative_binding), "negative SRV binding could not be read");
	resolver_supervisor_completion completion = resolution_completion(negative_binding.srv_entry, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NOT_FOUND);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK, "negative SRV completion was not observed");
	route_resolution_destination_view root;
	route_resolution_destination_view mixed;
	route_resolution_destination_view negative;
	CHECK(route_resolution_destination_get(resolution, 0, &root) && root.first_terminal && root.result == ROUTE_RESOLUTION_DESTINATION_SERVICE_UNAVAILABLE && root.target_count == 0,
		"root-only SRV RRset was not service-unavailable");
	CHECK(route_resolution_destination_get(resolution, 1, &mixed) && mixed.first_terminal && mixed.result == ROUTE_RESOLUTION_DESTINATION_CONTRADICTORY && mixed.target_count == 0,
		"mixed root and ordinary SRV RRset was not contradictory");
	CHECK(root.srv_records == NULL && root.srv_record_count == 0 && mixed.srv_records == NULL && mixed.srv_record_count == 0, "transient SRV metadata was retained after completion observation");
	CHECK(route_resolution_destination_get(resolution, 2, &negative) && negative.first_terminal && negative.result == ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE
		&& route_resolution_warmup_complete(resolution), "negative SRV route was not terminal unavailable");
	/* Batch two orphans with one ordinary completion. Repeated notifications for one owner must not lose the other. */
	static const char *const targets[] = { "new.target" };
	resolver_supervisor *supervisor = (resolver_supervisor *)(uintptr_t)1;
	for (size_t i = 0; i < 3; i++) {
		route_binding_view binding;
		CHECK(route_bindings_destination_get(bindings, i, &binding) && resolution_srv_publish(binding.srv_entry, targets, 1, 30, &now), "cannot publish replacement SRV target");
		route_resolution_srv_published(resolution, binding.srv_entry);
		route_resolution_srv_published(resolution, binding.srv_entry);
	}
	completion = resolution_completion(negative_binding.srv_entry, RESOLVER_CACHE_PUBLISH_STORED, RESOLVER_IPC_LOOKUP_OK);
	completion.refresh_only = true;
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_srv_reconcile(resolution, supervisor, &now) == ROUTE_RESOLUTION_COMPLETION_OK, "could not reconcile mixed SRV publications");
	for (size_t i = 0; i < 3; i++) {
		route_resolution_target_view target;
		CHECK(route_resolution_destination_target_get(resolution, i, 0, &target) && strcmp(target.name, targets[0]) == 0, "a batched SRV publication was lost");
	}
	route_resolution_srv_published(resolution, negative_binding.srv_entry);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_OK
		&& route_resolution_srv_reconcile(resolution, supervisor, &now) == ROUTE_RESOLUTION_COMPLETION_IGNORED, "a normal SRV completion was applied twice");
	CHECK(resolver_cache_entry_acquire(cache, "unrelated.example", ns_t_a, &unrelated) == RESOLVER_CACHE_ACQUIRE_OK, "unrelated completion entry could not be acquired");
	completion = resolution_completion(unrelated, RESOLVER_CACHE_PUBLISH_TRANSIENT, RESOLVER_IPC_LOOKUP_NODATA);
	CHECK(resolution_completion_observe(resolution, &completion, &now) == ROUTE_RESOLUTION_COMPLETION_IGNORED, "unrelated generation completion was not ignored");
	test_result = true;

cleanup:
	resolver_cache_entry_release(unrelated);
	route_resolution_destroy(resolution);
	route_bindings_destroy(bindings);
	resolver_cache_destroy(cache);
	route_table_destroy(routes);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool resolution_test_static_entries(const hosts_table *hosts) {
	static const char names[] = "["
		"{\"vhost\":[\"one\",\"alias\"],\"address\":\"one.example\",\"port\":25565},"
		"{\"vhost\":[\"other-port\"],\"address\":\"one.example\",\"port\":25566},"
		"{\"vhost\":[\"two\"],\"address\":\"two.example\",\"port\":25565}"
	"]";
	static const char address[] = "[{\"vhost\":[\"local\"],\"address\":\"192.0.2.1\",\"port\":25565}]";
	size_t dns;
	size_t numeric;
	return resolution_static_build(hosts, names, 4, &dns) && resolution_static_build(hosts, address, 0, &numeric) && dns == numeric + 1;
}

/* section: functions (exported) */
void *__real_calloc(size_t count, size_t size);
void __real_free(void *ptr);
void *__real_realloc(void *ptr, size_t size);
size_t __real_route_bindings_entry_count(const route_bindings *bindings);
void *__real_route_pool_allocate(route_pool *pool);

void *__wrap_calloc(size_t count, size_t size) {
	if (++allocation_count == fail_allocation) {
		errno = ENOMEM;
		return NULL;
	}
	if (count == entry_array_length && size > sizeof(void *)) {
		entry_array_count++;
	}
	void *ptr = __real_calloc(count, size);
	resolution_heap_add(ptr);
	return ptr;
}

void __wrap_free(void *ptr) {
	size_t i = resolution_heap_find(ptr);
	if (i < heap_count) {
		heap_live[i] = heap_live[--heap_count];
	}
	__real_free(ptr);
}

void *__wrap_realloc(void *ptr, size_t size) {
	size_t i = resolution_heap_find(ptr);
	void *result = __real_realloc(ptr, size);
	if (result != NULL) {
		if (i < heap_count) {
			heap_live[i] = result;
		} else {
			resolution_heap_add(result);
		}
	}
	return result;
}

resolver_supervisor_release_status __wrap_resolver_supervisor_entry_background_release(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	if (supervisor != resolution_schedule_supervisor || entry == NULL || now == NULL || now->tv_sec != resolution_schedule_time.tv_sec
		|| now->tv_nsec != resolution_schedule_time.tv_nsec || resolution_release_count >= sizeof(resolution_release_entries) / sizeof(resolution_release_entries[0])) {
		return RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
	}
	resolution_release_entries[resolution_release_count++] = entry;
	resolution_release_entry_ids[resolution_release_count - 1U] = resolver_cache_entry_id(entry);
	if (resolution_release_status_count == 0) {
		return RESOLVER_SUPERVISOR_RELEASE_OK;
	}
	return resolution_release_statuses[resolution_release_status_index < resolution_release_status_count ? resolution_release_status_index++ : resolution_release_status_count - 1U];
}

resolver_supervisor_schedule_status __wrap_resolver_supervisor_entry_schedule(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	if (resolution_schedule_fixture_index >= resolution_schedule_fixture_count || supervisor != resolution_schedule_supervisor || now == NULL
		|| now->tv_sec != resolution_schedule_time.tv_sec || now->tv_nsec != resolution_schedule_time.tv_nsec
		|| entry != resolution_schedule_fixtures[resolution_schedule_fixture_index].entry) {
		return RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT;
	}
	return resolution_schedule_fixtures[resolution_schedule_fixture_index++].status;
}

size_t __wrap_route_bindings_entry_count(const route_bindings *bindings) {
	return override_entry_count != 0 ? override_entry_count : __real_route_bindings_entry_count(bindings);
}

void *__wrap_route_pool_allocate(route_pool *pool) {
	if (injected_slot && pool->kind == injected_kind && --injected_slot == 0) {
		if (injected_unprotected) {
			/* Simulate only the latch here. The mapping tests exercise the actual rollback. */
			pool->storage->unprotected_length = pool->storage->page_size;
		}
		return NULL;
	}
	return __real_route_pool_allocate(pool);
}

/* section: functions (entry point) */
int main(void) {
	int test_result = EXIT_FAILURE;
	char directory[] = "/tmp/mcrelay-route-resolution-XXXXXX";
	char filename[256] = { 0 };
	hosts_table *hosts = NULL;
	size_t malformed_line_count = 0;
	CHECK(route_activity_pool_init(&activity_pool), "cannot initialize route activity pool");
	CHECK(mkdtemp(directory) != NULL, "cannot create route-resolution test directory");
	CHECK(snprintf(filename, sizeof(filename), "%s/hosts", directory) > 0, "cannot create route-resolution hosts path");
	CHECK(resolution_fixture_write(filename) == 0, "cannot write route-resolution hosts fixture");
	CHECK(hosts_table_load(filename, &hosts, &malformed_line_count) == HOSTS_LOAD_OK && hosts != NULL && malformed_line_count == 0, "cannot load route-resolution hosts fixture");
	CHECK(resolution_test_arguments(hosts), "route-resolution argument tests failed");
	CHECK(resolution_test_dynamic_lifetime(hosts), "dynamic ownership tests failed");
	for (unsigned path = 0; path < 4; path++) {
		for (unsigned fatal = 0; fatal < 2; fatal++) {
			CHECK(resolution_test_expansion_failure(hosts, path, fatal, ROUTE_STORAGE_SRV_TARGET), "target failure test failed");
			CHECK(resolution_test_expansion_failure(hosts, path, fatal, ROUTE_STORAGE_SRV_ENTRY), "entry failure test failed");
		}
	}
	CHECK(resolution_test_generation(hosts), "route-resolution generation tests failed");
	CHECK(resolution_test_mixed_ownership(hosts), "route-resolution mixed ownership tests failed");
	CHECK(resolution_test_release_statuses(hosts), "route-resolution release-status tests failed");
	CHECK(resolution_test_schedule_statuses(hosts), "route-resolution schedule-status tests failed");
	CHECK(resolution_test_shared_targets(hosts), "route-resolution shared-target tests failed");
	CHECK(resolution_test_srv_terminals(hosts), "route-resolution SRV terminal tests failed");
	CHECK(resolution_test_static_entries(hosts), "route-resolution static entry tests failed");
	test_result = EXIT_SUCCESS;

cleanup:
	hosts_table_destroy(hosts);
	if (filename[0] != '\0') {
		unlink(filename);
	}
	rmdir(directory);
	route_activity_pool_destroy(&activity_pool);
	return test_result;
}
