/*
 * route_table.c: Tests for immutable prepared proxy routes
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/inet.h>
#include <cjson/cJSON.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* section: headers (project) */
#include "config.h"
#include "network.h"
#include "route/activity.h"
#include "route/layout.h"
#include "route/table.h"

/* section: defines */
/* assertion */
#define CHECK(condition, message) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s\n", message); \
			goto cleanup; \
		} \
	} while (0)

/* section: global variables */
static route_activity_pool activity_pool;
static bool fail_scratch;

/* section: functions (local) */
static bool route_test_activity(void) {
	bool test_result = false;
	conf config = { 0 };
	route_table *first = NULL;
	route_table *second = NULL;
	route_view old, updated, other;
	route_activity *worker = NULL;
	struct timespec now = { .tv_sec = 500 };
	config.proxy = cJSON_Parse("[{\"vhost\":[\"One\",\"two\",\"three\"],\"address\":\"dns.example.\"}]");
	CHECK(config.proxy && route_table_build(&config, &activity_pool, NULL, &first) == ROUTE_TABLE_BUILD_OK && route_table_find(first, "one.", &old), "activity fixture failed");
	cJSON_Delete(config.proxy);
	worker = old.activity;
	worker->tracks_activity = false;
	route_activity_worker_add(worker);
	config.proxy = cJSON_Parse("[{\"vhost\":[\"ONE\",\"fresh\"],\"address\":\"dns.example\"},{\"vhost\":[\"bad\"],\"address\":\"example\",\"dns_refresh\":true}]");
	CHECK(config.proxy && route_table_build(&config, &activity_pool, first, &second) == ROUTE_TABLE_BUILD_INVALID && second == NULL, "partial replacement was published");
	CHECK(worker->tables == 1 && worker->workers == 1 && !worker->tracks_activity, "partial build changed live activity");
	cJSON_Delete(config.proxy);
	config.proxy = cJSON_Parse("[{\"vhost\":[\"two\"],\"address\":\"dns.example\",\"port\":25565},{\"vhost\":[\"ONE\"],\"address\":\"DNS.example\",\"dns_refresh\":\"active\"}]");
	fail_scratch = true;
	CHECK(route_table_build(&config, &activity_pool, first, &second) == ROUTE_TABLE_BUILD_MEMORY && !fail_scratch && second == NULL, "failed destination scratch allocation was accepted");
	CHECK(worker->tables == 1 && worker->workers == 1, "scratch failure changed active ownership");
	worker->tables = SIZE_MAX;
	route_table_build_status status = route_table_build(&config, &activity_pool, first, &second);
	worker->tables = 1;
	CHECK(status == ROUTE_TABLE_BUILD_MEMORY && second == NULL && worker->workers == 1, "activity reference overflow was accepted");
	CHECK(config.proxy && route_table_build(&config, &activity_pool, first, &second) == ROUTE_TABLE_BUILD_OK, "replacement fixture failed");
	CHECK(worker->tables == 2 && !worker->tracks_activity, "candidate changed published policy or failed to retain activity");
	CHECK(route_table_find(second, "one", &updated) && updated.activity == worker && updated.activity->workers == 1 && updated.dns_refresh == CONF_REFRESH_ACTIVE,
		"unchanged route lost its worker");
	CHECK(route_table_find(first, "two", &old) && route_table_find(second, "two", &other) && other.activity != old.activity && !other.activity->observed,
		"retargeted route inherited activity");
	route_table_destroy(first);
	first = NULL;
	route_activity_worker_add(worker);
	route_activity_worker_remove(worker, &now);
	CHECK(updated.activity->observed && updated.activity->last_active_at.tv_sec == 500 && updated.activity->workers == 1, "overlapping worker activity lost");
	route_table_destroy(second);
	second = NULL;
	CHECK(worker->tables == 0 && worker->workers == 1, "worker pinned a generation or lost its identity");
	CHECK(route_table_build(&config, &activity_pool, NULL, &second) == ROUTE_TABLE_BUILD_OK && route_table_find(second, "one", &updated), "reintroduced route could not be prepared");
	CHECK(updated.activity != worker && !updated.activity->observed && updated.activity->workers == 0, "reintroduced route inherited an obsolete worker");
	test_result = true;
cleanup:
	route_activity_worker_remove(worker, NULL);
	route_table_destroy(first);
	route_table_destroy(second);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool route_test_arguments(void) {
	bool test_result = false;
	conf config;
	memset(&config, 0, sizeof(config));
	route_table *table = NULL;
	CHECK(route_table_build(NULL, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_BAD_ARGUMENT, "missing route source was accepted");
	CHECK(route_table_build(&config, NULL, NULL, &table) == ROUTE_TABLE_BUILD_BAD_ARGUMENT, "missing activity pool was accepted");
	CHECK(route_table_build(&config, &activity_pool, NULL, NULL) == ROUTE_TABLE_BUILD_BAD_ARGUMENT, "missing table result was accepted");
	CHECK(route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_INVALID, "missing proxy implied reuse");
	config.proxy = cJSON_Parse("[]");
	CHECK(config.proxy != NULL && route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_OK && table != NULL, "empty route table could not be built");
	CHECK(!route_table_route_get(table, 0, &(route_view){ 0 }) && route_table_destination_count(table) == 0, "empty route table retained entries");
	CHECK(route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_BAD_ARGUMENT, "non-empty route-table result was accepted");
	CHECK(!route_table_find(NULL, "example", &(route_view){ 0 }) && !route_table_find(table, NULL, &(route_view){ 0 }) && !route_table_find(table, "example", NULL), "invalid route lookup succeeded");
	CHECK(!route_table_route_get(table, 0, &(route_view){ 0 }) && !route_table_destination_get(table, 0, &(route_destination_view){ 0 }), "out-of-range route access succeeded");
	test_result = true;

cleanup:
	route_table_destroy(table);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool route_test_invalid(void) {
	static const char *fixtures[] = {
		"{}",
		"[{}]",
		"[{\"vhost\":[],\"address\":1}]",
		"[{\"vhost\":\"example\",\"address\":\"target\"}]",
		"[{\"vhost\":[],\"address\":\"target\",\"port\":-1}]",
		"[{\"vhost\":[],\"address\":\"target\",\"srv_failover\":1}]",
		"[{\"vhost\":[],\"address\":\"target\",\"srv_failover\":true,\"port\":0}]",
		"[{\"vhost\":[],\"address\":\"target\",\"port\":65536}]",
		"[{\"vhost\":[\"valid\"],\"address\":\"one\"},{\"vhost\":[\"bad\"],\"address\":\"two\",\"happy_eyeballs\":1}]"
	};
	bool test_result = false;
	conf config;
	memset(&config, 0, sizeof(config));
	route_table *table = NULL;
	for (size_t index = 0; index < sizeof(fixtures) / sizeof(fixtures[0]); index++) {
		config.proxy = cJSON_Parse(fixtures[index]);
		CHECK(config.proxy != NULL && route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_INVALID && table == NULL, "malformed proxy table was accepted");
		cJSON_Delete(config.proxy);
		config.proxy = NULL;
	}
	test_result = true;

cleanup:
	route_table_destroy(table);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool route_test_layout(void) {
	bool test_result = false;
	size_t length = 5, offset = 0;
	CHECK(route_layout_append(&length, 3, 16, 8, &offset) && offset == 8 && length == 56, "typed region is misaligned");
	CHECK(!route_layout_append(&length, SIZE_MAX, 2, 1, &offset) && length == 56 && offset == 8, "array product overflow changed layout");
	CHECK(!route_layout_append(&length, SIZE_MAX - length + 1, 1, 1, &offset), "region sum overflow was accepted");
	length = SIZE_MAX - 1;
	CHECK(!route_layout_append(&length, 1, 1, 8, &offset) && length == SIZE_MAX - 1, "padding overflow was accepted");
	CHECK(route_layout_append(&length, 1, 1, 1, NULL) && length == SIZE_MAX, "last available byte could not be reserved");
	test_result = true;

cleanup:
	return test_result;
}

static bool route_test_names(void) {
	static const char json[] = "["
		"{\"vhost\":[\"address\"],\"address\":\"Example.COM..\",\"port\":25565},"
		"{\"vhost\":[\"srv\"],\"address\":\"Example.COM..\"},"
		"{\"vhost\":[\"root\"],\"address\":\".\"},"
		"{\"vhost\":[\"empty\"],\"address\":\"\"}"
	"]";
	bool test_result = false;
	conf config;
	memset(&config, 0, sizeof(config));
	route_table *table = NULL;
	config.proxy = cJSON_Parse(json);
	CHECK(config.proxy != NULL && route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_OK && table != NULL, "double-dot route table could not be built");
	CHECK(route_table_destination_count(table) == 3, "double-dot destinations were incorrectly deduplicated");
	route_destination_view destination;
	CHECK(route_table_destination_get(table, 2, &destination) && destination.srv && !strcmp(destination.query_name, "_minecraft._tcp"), "root owner size or normalization changed");
	CHECK(route_table_destination_get(table, 0, &destination) && !destination.srv && strcmp(destination.query_name, "example.com..") == 0, "explicit-port double-dot name was silently normalized");
	CHECK(route_table_destination_get(table, 1, &destination) && destination.srv && strcmp(destination.query_name, "_minecraft._tcp.example.com..") == 0, "SRV double-dot name was silently normalized");
	test_result = true;

cleanup:
	route_table_destroy(table);
	cJSON_Delete(config.proxy);
	return test_result;
}

static bool route_test_retain(void) {
	bool test_result = false;
	conf config = { 0 };
	route_table *table = NULL;
	route_view previous, current;
	config.proxy = cJSON_Parse("[{\"vhost\":[\"a\"],\"address\":\"Example.COM\",\"srv_failover\":true}]");
	CHECK(!route_table_retain(NULL) && route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_OK && route_table_find(table, "A", &previous), "shared table fixture failed");
	cJSON_Delete(config.proxy);
	config.proxy = NULL;
	CHECK(route_table_retain(table), "active table could not be shared");
	route_table_destroy(table);
	CHECK(route_table_find(table, "a.", &current) && current.activity == previous.activity && current.activity->tables == 1, "generation release changed shared route ownership");
	route_destination_view destination;
	CHECK(route_table_destination_get(table, current.destination_index, &destination) && destination.needs_srv_order && !strcmp(destination.query_name, "_minecraft._tcp.example.com"),
		"retired generation release lost the SRV order requirement");
	test_result = true;

cleanup:
	route_table_destroy(table);
	cJSON_Delete(config.proxy);
	return test_result;
}

static size_t route_test_route_count(const route_table *table) {
	size_t count = 0;
	while (route_table_route_get(table, count, &(route_view){ 0 })) {
		count++;
	}
	return count;
}

static bool route_test_routes(void) {
	static const char json[] = "["
		"{\"vhost\":[\"Alpha.Example\",\"beta.example\",9],\"address\":\"192.0.2.1\",\"port\":25565,\"rewrite\":true},"
		"{\"vhost\":[\"gamma.example\"],\"address\":\"192.0.2.1\",\"port\":25565,\"pheader\":1,\"pheader_version\":2,\"happy_eyeballs\":false,\"dns_refresh\":\"off\"},"
		"{\"vhost\":[\"v6-a.example\"],\"address\":\"2001:0db8::1\",\"port\":25565},"
		"{\"vhost\":[\"v6-b.example\"],\"address\":\"2001:db8::1\",\"port\":25565},"
		"{\"vhost\":[\"name-a.example\"],\"address\":\"Example.COM.\",\"port\":25566},"
		"{\"vhost\":[\"name-b.example\"],\"address\":\"example.com\",\"port\":25566},"
		"{\"vhost\":[\"srv-a.example\"],\"address\":\"Example.COM.\"},"
		"{\"vhost\":[\"srv-b.example\"],\"address\":\"example.com\",\"srv_failover\":true},"
		"{\"vhost\":[\"other-port.example\"],\"address\":\"example.com\",\"port\":25567},"
		"{\"vhost\":[\"odd.\"],\"address\":\"bad name\",\"port\":25565},"
		"{\"vhost\":[],\"address\":\"unused.example\",\"port\":25565}"
	"]";
	bool test_result = false;
	conf config;
	memset(&config, 0, sizeof(config));
	route_table *table = NULL;
	config.proxy = cJSON_Parse(json);
	config.dns_refresh.mode = CONF_REFRESH_ACTIVE;
	CHECK(config.proxy != NULL && route_table_build(&config, &activity_pool, NULL, &table) == ROUTE_TABLE_BUILD_OK && table != NULL, "route table could not be built");
	cJSON_Delete(config.proxy);
	config.proxy = NULL;
	CHECK(route_test_route_count(table) == 11 && route_table_destination_count(table) == 6, "route or deduplicated destination count was incorrect");
	route_view route;
	CHECK(route_table_find(table, "alpha.example.", &route) && strcmp(route.vhost, "Alpha.Example") == 0 && strcmp(route.configured_address, "192.0.2.1") == 0
		&& route.dns_refresh == CONF_REFRESH_ACTIVE && route.destination_index == 0 && route.happy_eyeballs && route.rewrite && route.pheader_version == PROXY_PREFIX_OTHER,
		"case-insensitive route lookup or flags were incorrect");
	route_view alias;
	CHECK(route_table_find(table, "beta.example", &alias) && alias.configured_address == route.configured_address && alias.activity != route.activity, "item aliases did not share only address storage");
	CHECK(route_table_find(table, "gamma.example", &route) && route.destination_index == 0 && route.dns_refresh == CONF_REFRESH_OFF
		&& !route.happy_eyeballs && route.pheader_version == PROXY_PREFIX_V2 && !route.rewrite,
		"shared numeric destination was not reused");
	CHECK(!route_table_find(table, "odd.", &route) && route_table_find(table, "odd..", &route), "legacy configured-vhost terminal-dot behavior changed");
	route_destination_view destination;
	CHECK(route_table_destination_get(table, 0, &destination) && destination.numeric && destination.numeric_address.family == AF_INET && destination.port == 25565
		&& destination.query_name == NULL && !destination.srv, "IPv4 destination was invalid");
	CHECK(route_table_destination_get(table, 1, &destination) && destination.numeric && destination.numeric_address.family == AF_INET6 && destination.port == 25565,
		"equivalent IPv6 literals were not deduplicated");
	CHECK(route_table_destination_get(table, 2, &destination) && !destination.numeric && strcmp(destination.query_name, "example.com") == 0 && destination.port == 25566 && !destination.srv,
		"explicit-port DNS destination was not normalized");
	CHECK(destination.numeric_address.family == 0 && destination.numeric_address.err == NET_OK, "name destination retained numeric-parser error state");
	CHECK(route_table_destination_get(table, 3, &destination) && !destination.numeric && strcmp(destination.query_name, "_minecraft._tcp.example.com") == 0 && destination.port == 0 && destination.srv,
		"SRV owner was not prepared exactly");
	CHECK(destination.needs_srv_order, "failover demand from a later alias was lost");
	CHECK(route_table_find(table, "srv-a.example", &route) && route.destination_index == 3 && !route.srv_failover
		&& route_table_find(table, "srv-b.example", &route) && route.destination_index == 3 && route.srv_failover, "SRV aliases did not retain independent failover settings");
	CHECK(route_table_destination_get(table, 4, &destination) && !destination.numeric && strcmp(destination.query_name, "example.com") == 0 && destination.port == 25567,
		"different explicit ports were incorrectly deduplicated");
	CHECK(route_table_destination_get(table, 5, &destination) && !destination.numeric && strcmp(destination.query_name, "bad name") == 0,
		"unresolvable destination was not retained for route-local failure");
	test_result = true;

cleanup:
	route_table_destroy(table);
	cJSON_Delete(config.proxy);
	return test_result;
}

/* section: functions (exported) */
void *__real_malloc(size_t size);

void *__wrap_malloc(size_t size) {
	if (fail_scratch) {
		fail_scratch = false;
		return NULL;
	}
	return __real_malloc(size);
}

/* section: functions (entry point) */
int main(void) {
	int result = EXIT_FAILURE;
	CHECK(route_activity_pool_init(&activity_pool), "cannot initialize route activity pool");
	CHECK(route_test_activity(), "route activity tests failed");
	CHECK(route_test_arguments(), "route argument tests failed");
	CHECK(route_test_invalid(), "route invalid-input tests failed");
	CHECK(route_test_layout(), "route layout tests failed");
	CHECK(route_test_names(), "route name tests failed");
	CHECK(route_test_retain(), "route sharing tests failed");
	CHECK(route_test_routes(), "route preparation tests failed");
	result = EXIT_SUCCESS;

cleanup:
	route_activity_pool_destroy(&activity_pool);
	return result;
}
