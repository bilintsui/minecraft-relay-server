/*
 * route_endpoint.c: Tests for fresh route endpoint selection and worker snapshots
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
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "config.h"
#include "network.h"
#include "protocol/proxy.h"
#include "resolver/cache.h"
#include "resolver/dns.h"
#include "resolver/hosts.h"
#include "resolver/supervisor.h"
#include "route/activity.h"
#include "route/bindings.h"
#include "route/endpoint.h"
#include "route/generation.h"
#include "route/prewarmer.h"
#include "route/resolution.h"
#include "route/srv.h"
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
	route_bindings *bindings;
	resolver_cache *cache;
	conf config;
	uint64_t identity;
	route_resolution *resolution;
	route_table *routes;
} endpoint_fixture;

/* section: global variables */
static route_activity_pool activity_pool;
static void *allocation_base;
static size_t allocation_count;
static size_t allocation_size;
static bool fail_allocation;
static bool fail_order_storage;
static size_t order_builds;

/* section: functions (local) */
static bool endpoint_address_equal(const net_addr *address, sa_family_t family, const char *expected) {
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

static bool endpoint_address_publish(resolver_cache_entry *entry, const char *const *addresses, size_t address_count, uint32_t ttl, const struct timespec *completed_at) {
	if (entry == NULL || addresses == NULL || address_count == 0 || completed_at == NULL) {
		return false;
	}
	uint16_t query_type = resolver_cache_entry_query_type(entry);
	sa_family_t family = query_type == ns_t_a ? AF_INET : query_type == ns_t_aaaa ? AF_INET6 : AF_UNSPEC;
	if (family == AF_UNSPEC) {
		return false;
	}
	dns_address_result result = { 0 };
	result.addresses = calloc(address_count, sizeof(*result.addresses));
	if (result.addresses == NULL) {
		return false;
	}
	result.address_count = address_count;
	result.rcode = ns_r_noerror;
	const char *name = resolver_cache_entry_name(entry);
	if (snprintf(result.question_name, sizeof(result.question_name), "%s", name) <= 0 || snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", name) <= 0) {
		dns_address_result_destroy(&result);
		return false;
	}
	for (size_t address_index = 0; address_index < address_count; address_index++) {
		result.addresses[address_index].address = net_addr_parse(addresses[address_index]);
		result.addresses[address_index].effective_ttl = ttl;
		result.addresses[address_index].record_ttl = ttl;
		if (result.addresses[address_index].address.family != family) {
			dns_address_result_destroy(&result);
			return false;
		}
	}
	resolver_cache_publish_status status = resolver_cache_entry_publish_address(entry, DNS_ADDRESS_LOOKUP_OK, completed_at, &result);
	dns_address_result_destroy(&result);
	return status == (ttl == 0 ? RESOLVER_CACHE_PUBLISH_TRANSIENT : RESOLVER_CACHE_PUBLISH_STORED);
}

static bool endpoint_binding_get(const endpoint_fixture *fixture, const char *vhost, route_binding_view *result, size_t *destination_index) {
	route_view route;
	if (fixture == NULL || !route_table_find(fixture->routes, vhost, &route) || !route_bindings_destination_get(fixture->bindings, route.destination_index, result)) {
		return false;
	}
	if (destination_index != NULL) {
		*destination_index = route.destination_index;
	}
	return true;
}

static route_resolution_completion_status endpoint_completion_observe(route_resolution *resolution, const resolver_supervisor_completion *completion, const struct timespec *now) {
	return route_resolution_completion_observe_with_supervisor(resolution, (resolver_supervisor *)(uintptr_t)1, completion, now);
}

static bool endpoint_fixture_build(endpoint_fixture *fixture, const hosts_table *hosts, const struct timespec *now) {
	static const char json[] = "["
		"{\"vhost\":[\"numeric\"],\"address\":\"192.0.2.10\",\"port\":25560,\"rewrite\":true,\"pheader\":true,\"pheader_version\":2},"
		"{\"vhost\":[\"hosts\"],\"address\":\"hosts.example\",\"port\":25561},"
		"{\"vhost\":[\"dns\"],\"address\":\"dns.example\",\"port\":25562,\"rewrite\":true},"
		"{\"vhost\":[\"srv\"],\"address\":\"service.example\",\"rewrite\":true},"
		"{\"vhost\":[\"failover\"],\"address\":\"service.example\",\"srv_failover\":true},"
		"{\"vhost\":[\"oneper\"],\"address\":\"service.example\",\"srv_failover\":true,\"happy_eyeballs\":false},"
		"{\"vhost\":[\"single\"],\"address\":\"dns.example\",\"port\":25562,\"happy_eyeballs\":false},"
		"{\"vhost\":[\"invalid\"],\"address\":\"invalid.example..\",\"port\":25563}"
	"]";
	if (fixture == NULL || hosts == NULL || now == NULL) {
		return false;
	}
	memset(fixture, 0, sizeof(*fixture));
	fixture->cache = resolver_cache_create(NULL);
	fixture->config.proxy = cJSON_Parse(json);
	fixture->identity = 42;
	return fixture->cache != NULL && fixture->config.proxy != NULL && route_table_build(&fixture->config, &activity_pool, NULL, &fixture->routes) == ROUTE_TABLE_BUILD_OK
		&& route_bindings_build(fixture->routes, hosts, fixture->cache, &fixture->bindings) == ROUTE_BINDINGS_BUILD_OK
		&& route_resolution_build(fixture->bindings, hosts, fixture->cache, &activity_pool.storage, now, &fixture->resolution) == ROUTE_RESOLUTION_BUILD_OK;
}

static void endpoint_fixture_destroy(endpoint_fixture *fixture) {
	if (fixture == NULL) {
		return;
	}
	route_resolution_destroy(fixture->resolution);
	route_bindings_destroy(fixture->bindings);
	route_table_destroy(fixture->routes);
	cJSON_Delete(fixture->config.proxy);
	resolver_cache_destroy(fixture->cache);
	memset(fixture, 0, sizeof(*fixture));
}

static int endpoint_fixture_write(const char *filename) {
	static const char fixture[] =
		"192.0.2.20 hosts.example host.target\n"
		"2001:db8::20 hosts.example host.target\n"
		"192.0.2.21 hosts.example\n"
		"192.0.2.22 hosts.example\n"
		"192.0.2.23 hosts.example\n";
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

static bool endpoint_negative_publish(resolver_cache_entry *entry, const struct timespec *completed_at, dns_address_lookup_status status) {
	if (entry == NULL || completed_at == NULL) {
		return false;
	}
	dns_address_result result = { 0 };
	const char *name = resolver_cache_entry_name(entry);
	if (snprintf(result.question_name, sizeof(result.question_name), "%s", name) <= 0
		|| snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", name) <= 0
		|| snprintf(result.negative.owner, sizeof(result.negative.owner), "%s", name) <= 0) {
		return false;
	}
	result.negative.effective_ttl = 30;
	result.negative.minimum = 30;
	result.negative.record_ttl = 30;
	result.negative.valid = true;
	result.rcode = status == DNS_ADDRESS_LOOKUP_NODATA ? ns_r_noerror : ns_r_nxdomain;
	resolver_cache_publish_status publication = resolver_cache_entry_publish_address(entry, status, completed_at, &result);
	dns_address_result_destroy(&result);
	return publication == RESOLVER_CACHE_PUBLISH_STORED;
}

static p_proxy endpoint_proxy(sa_family_t family) {
	p_proxy result;
	memset(&result, 0, sizeof(result));
	result.family = family;
	result.srcaddr = net_addr_parse(family == AF_INET ? "198.51.100.10" : "2001:db8::10");
	result.dstaddr = net_addr_parse(family == AF_INET ? "192.0.2.1" : "2001:db8::1");
	result.srcport = 40000;
	result.dstport = 25565;
	return result;
}

static route_endpoint_select_status endpoint_select(route_generation *generation, const char *vhost, const struct timespec *now, const p_proxy *inbound_proxy, route_endpoint_snapshot *result) {
	route_endpoint_requirements requirements;
	return route_endpoint_evaluate(generation, vhost, now, inbound_proxy, NULL, NULL, &requirements, result);
}

static bool endpoint_srv_publish(endpoint_fixture *fixture, resolver_cache_entry *entry, size_t destination_index, const dns_srv_record *records, size_t record_count,
	uint32_t ttl, const struct timespec *completed_at) {
	if (fixture == NULL || entry == NULL || records == NULL || record_count == 0 || completed_at == NULL) {
		return false;
	}
	dns_srv_result result = { 0 };
	result.records = calloc(record_count, sizeof(*result.records));
	if (result.records == NULL) {
		return false;
	}
	result.record_count = record_count;
	result.rcode = ns_r_noerror;
	const char *name = resolver_cache_entry_name(entry);
	if (snprintf(result.question_name, sizeof(result.question_name), "%s", name) <= 0 || snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", name) <= 0) {
		dns_srv_result_destroy(&result);
		return false;
	}
	for (size_t record_index = 0; record_index < record_count; record_index++) {
		result.records[record_index] = records[record_index];
		result.records[record_index].effective_ttl = ttl;
		result.records[record_index].record_ttl = ttl;
	}
	resolver_cache_publish_status publication = resolver_cache_entry_publish_srv(entry, DNS_SRV_LOOKUP_OK, completed_at, &result);
	dns_srv_result_destroy(&result);
	if (publication != RESOLVER_CACHE_PUBLISH_STORED) {
		return false;
	}
	resolver_supervisor_completion completion = { 0 };
	completion.entry = entry;
	completion.publication = publication;
	completion.response.query_type = ns_t_srv;
	completion.response.status = RESOLVER_IPC_LOOKUP_OK;
	if (endpoint_completion_observe(fixture->resolution, &completion, completed_at) != ROUTE_RESOLUTION_COMPLETION_OK) {
		return false;
	}
	route_resolution_destination_view destination;
	return route_resolution_destination_get(fixture->resolution, destination_index, &destination);
}

static bool endpoint_target_get(const endpoint_fixture *fixture, size_t destination_index, const char *name, route_resolution_target_view *result) {
	route_resolution_destination_view destination;
	if (fixture == NULL || name == NULL || result == NULL || !route_resolution_destination_get(fixture->resolution, destination_index, &destination)) {
		return false;
	}
	for (size_t target_index = 0; target_index < destination.target_count; target_index++) {
		if (!route_resolution_destination_target_get(fixture->resolution, destination_index, target_index, result)) {
			return false;
		}
		if (result->name != NULL && strcmp(result->name, name) == 0) {
			return true;
		}
	}
	return false;
}

static bool endpoint_test_arguments(const hosts_table *hosts) {
	bool test_result = false;
	endpoint_fixture fixture;
	const struct timespec now = { .tv_sec = 100 };
	const struct timespec invalid_now = { .tv_sec = 100, .tv_nsec = 1000000000L };
	p_proxy inbound = endpoint_proxy(AF_INET6);
	route_endpoint_snapshot snapshot;
	CHECK(endpoint_fixture_build(&fixture, hosts, &now), "endpoint argument fixture could not be built");
	CHECK(endpoint_select(NULL, "numeric", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT
		&& endpoint_select((route_generation *)&fixture, NULL, &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT
		&& endpoint_select((route_generation *)&fixture, "numeric", NULL, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT
		&& endpoint_select((route_generation *)&fixture, "numeric", &invalid_now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT
		&& endpoint_select((route_generation *)&fixture, "numeric", &now, NULL, &snapshot) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT
		&& endpoint_select((route_generation *)&fixture, "numeric", &now, &inbound, NULL) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT,
		"invalid endpoint-selection arguments were accepted");
	p_proxy invalid_proxy = inbound;
	invalid_proxy.dstaddr.family = AF_INET;
	CHECK(endpoint_select((route_generation *)&fixture, "numeric", &now, &invalid_proxy, &snapshot) == ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT, "inconsistent inbound endpoints were accepted");
	CHECK(endpoint_select((route_generation *)&fixture, "missing", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_NO_ROUTE, "unknown virtual host was not distinguished");
	CHECK(endpoint_select((route_generation *)&fixture, "invalid", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_UNAVAILABLE, "locally unavailable route was accepted");
	CHECK(endpoint_select((route_generation *)&fixture, "NUMERIC.", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.10") && snapshot.port == 25560 && snapshot.generation_identity == 42
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_IPV4_ONLY && snapshot.destination_index == 0 && snapshot.pheader_version == PROXY_PREFIX_V2 && snapshot.rewrite
		&& strcmp(snapshot.configured_address, "192.0.2.10") == 0
		&& strcmp(snapshot.target_name, "192.0.2.10") == 0 && strcmp(snapshot.vhost, "numeric") == 0 && snapshot.inbound_proxy.family == AF_INET6,
		"numeric endpoint or pointer-free metadata snapshot was incorrect");
	CHECK(endpoint_select((route_generation *)&fixture, "hosts", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && endpoint_address_equal(&snapshot.address, AF_INET6, "2001:db8::20"), "hosts selection did not prefer the inbound IPv6 family");
	CHECK(snapshot.dial.count == 4 && endpoint_address_equal(&snapshot.dial.items[1], AF_INET, "192.0.2.20") && endpoint_address_equal(&snapshot.dial.items[3], AF_INET, "192.0.2.22"),
		"asymmetric hosts candidates were truncated per family");
	inbound = endpoint_proxy(AF_INET);
	CHECK(endpoint_select((route_generation *)&fixture, "hosts", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.20"), "hosts selection did not prefer the inbound IPv4 family");
	test_result = true;

cleanup:
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_dns(const hosts_table *hosts) {
	bool test_result = false;
	endpoint_fixture fixture;
	const struct timespec built_at = { .tv_sec = 100 };
	p_proxy inbound = endpoint_proxy(AF_INET6);
	route_endpoint_snapshot snapshot;
	route_binding_view binding;
	CHECK(endpoint_fixture_build(&fixture, hosts, &built_at) && endpoint_binding_get(&fixture, "dns", &binding, NULL), "DNS endpoint fixture could not be built");
	CHECK(endpoint_select((route_generation *)&fixture, "dns", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_PENDING, "empty dual-family DNS route was not pending");
	static const char *const ipv4_addresses[] = { "192.0.2.40", "192.0.2.41" };
	CHECK(endpoint_address_publish(binding.ipv4_entry, ipv4_addresses, 2, 30, &built_at)
		&& endpoint_select((route_generation *)&fixture, "dns", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.40"), "fresh alternate family did not bypass a pending preferred query");
	CHECK(endpoint_negative_publish(binding.ipv6_entry, &built_at, DNS_ADDRESS_LOOKUP_NODATA)
		&& endpoint_select((route_generation *)&fixture, "dns", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_IPV4_ONLY
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.40"), "fresh alternate family did not bypass a terminally negative preferred family");
	route_endpoint_requirements requirements;
	route_endpoint_overlay overlay = { .entry = binding.ipv6_entry, .status = ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE };
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "dns", &built_at, &inbound, &overlay, NULL, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN, "an unavailable overlay was mistaken for DNS NODATA");
	CHECK(endpoint_negative_publish(binding.ipv6_entry, &built_at, DNS_ADDRESS_LOOKUP_NOT_FOUND)
		&& endpoint_select((route_generation *)&fixture, "dns", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN, "contradictory NXDOMAIN was mistaken for a single-family answer");
	static const char *const ipv6_addresses[] = { "2001:db8::40", "2001:db8::40", "2001:db8::41", "2001:db8::42" };
	CHECK(endpoint_address_publish(binding.ipv6_entry, ipv6_addresses, 4, 5, &built_at)
		&& endpoint_select((route_generation *)&fixture, "dns", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && endpoint_address_equal(&snapshot.address, AF_INET6, "2001:db8::40"), "fresh preferred family did not win");
	CHECK(snapshot.dial.count == 4 && endpoint_address_equal(&snapshot.dial.items[0], AF_INET6, "2001:db8::40") && endpoint_address_equal(&snapshot.dial.items[1], AF_INET, "192.0.2.40")
		&& endpoint_address_equal(&snapshot.dial.items[2], AF_INET6, "2001:db8::41") && endpoint_address_equal(&snapshot.dial.items[3], AF_INET, "192.0.2.41"), "wrong bounded interleave");
	CHECK(endpoint_select((route_generation *)&fixture, "single", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && snapshot.dial.count == 1
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && snapshot.address.family == AF_INET6, "shared destination lost per-route policy");
	static const struct {
		const char *header;
		sa_family_t family;
	} cases[] = {
		{ "PROXY TCP6 ::ffff:c000:201 ::ffff:c000:202 1 2\r\n", AF_INET },
		{ "PROXY TCP6 ::ffff:c000:201 2001:db8::2 1 2\r\n", AF_INET6 },
		{ "PROXY TCP6 2001:db8::1 ::ffff:c000:202 1 2\r\n", AF_INET6 },
		{ "PROXY TCP6 2001:db8::1 2001:db8::2 1 2\r\n", AF_INET6 }
	};
	for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		p_proxy pair;
		size_t consumed, length = strlen(cases[i].header);
		CHECK(protocol_proxy_read(cases[i].header, length, &pair, &consumed) == PROXY_READ_COMPLETE && consumed == length, "could not decode the route's inbound endpoints");
		CHECK(endpoint_select((route_generation *)&fixture, "dns", &built_at, &pair, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
			&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL
			&& endpoint_address_equal(&snapshot.address, cases[i].family, cases[i].family == AF_INET ? ipv4_addresses[0] : ipv6_addresses[0]), "wrong DNS family for the declared endpoints");
	}
	const struct timespec ipv6_expired = { .tv_sec = 105 };
	p_proxy ipv4 = endpoint_proxy(AF_INET);
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "dns", &ipv6_expired, &ipv4, NULL, NULL, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN && snapshot.dial.count == 2 && requirements.count == 1 && requirements.items[0].entry == binding.ipv4_entry,
		"observing an expired alternate added a resolver dependency or reported dual candidates");
	dns_address_record transient = { .address = net_addr_parse(ipv6_addresses[0]) };
	overlay.status = ROUTE_ENDPOINT_OVERLAY_POSITIVE;
	overlay.addresses = &transient;
	overlay.address_count = 1;
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "dns", &ipv6_expired, &ipv4, &overlay, NULL, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && snapshot.address.family == AF_INET && snapshot.dial.count == 3 && snapshot.dial.items[1].family == AF_INET6
		&& requirements.count == 1, "event-local alternate was ignored or changed selection");
	CHECK(endpoint_select((route_generation *)&fixture, "dns", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.40"), "expired preferred payload did not fall back to the fresh alternate");
	const struct timespec all_expired = { .tv_sec = 130 };
	CHECK(endpoint_select((route_generation *)&fixture, "dns", &all_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_PENDING,
		"strictly expired address payload remained selectable through warm-up state");
	const struct timespec negative_at = { .tv_sec = 140 };
	CHECK(endpoint_negative_publish(binding.ipv4_entry, &negative_at, DNS_ADDRESS_LOOKUP_NODATA) && endpoint_negative_publish(binding.ipv6_entry, &negative_at, DNS_ADDRESS_LOOKUP_NODATA)
		&& endpoint_select((route_generation *)&fixture, "dns", &negative_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_UNAVAILABLE,
		"two terminally negative address families did not make the route unavailable");
	CHECK(strcmp(snapshot.configured_address, "dns.example") == 0 && snapshot.port == 25562 && snapshot.address.family == AF_UNSPEC,
		"unresolved DNS route lost its configured destination or exposed a dial address");
	CHECK(endpoint_address_publish(binding.ipv6_entry, ipv6_addresses, 1, 60, &negative_at)
		&& endpoint_select((route_generation *)&fixture, "dns", &negative_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_IPV6_ONLY, "AAAA plus A NODATA did not identify IPv6-only candidates");
	const struct timespec negative_expired = { .tv_sec = 170 };
	CHECK(endpoint_select((route_generation *)&fixture, "dns", &negative_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN, "expired NODATA was treated as single-family evidence");
	test_result = true;

cleanup:
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_snapshot(const hosts_table *hosts) {
	bool test_result = false;
	endpoint_fixture fixture;
	const struct timespec now = { .tv_sec = 100 };
	p_proxy inbound = endpoint_proxy(AF_INET);
	route_endpoint_snapshot snapshot;
	CHECK(endpoint_fixture_build(&fixture, hosts, &now), "snapshot fixture could not be built");
	CHECK(endpoint_select((route_generation *)&fixture, "numeric", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK, "snapshot endpoint could not be selected");
	endpoint_fixture_destroy(&fixture);
	char proxy_header[PROTOPROXY_PACKETMAXLEN + 1] = { 0 };
	CHECK(snapshot.generation_identity == 42 && endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.10") && snapshot.port == 25560
		&& strcmp(snapshot.configured_address, "192.0.2.10") == 0 && strcmp(snapshot.target_name, "192.0.2.10") == 0 && strcmp(snapshot.vhost, "numeric") == 0
		&& protocol_proxy_write(proxy_header, snapshot.inbound_proxy, PROXY_PREFIX_V1) > 0 && strstr(proxy_header, "198.51.100.10 192.0.2.1 40000 25565") != NULL,
		"snapshot retained generation pointers or lost copied connection metadata");
	test_result = true;

cleanup:
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv(const hosts_table *hosts) {
	bool test_result = false;
	endpoint_fixture fixture;
	const struct timespec built_at = { .tv_sec = 200 };
	p_proxy inbound = endpoint_proxy(AF_INET6);
	route_endpoint_snapshot snapshot;
	route_binding_view binding;
	size_t destination_index = 0;
	CHECK(endpoint_fixture_build(&fixture, hosts, &built_at) && endpoint_binding_get(&fixture, "srv", &binding, &destination_index), "SRV endpoint fixture could not be built");
	CHECK(endpoint_select((route_generation *)&fixture, "srv", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_PENDING, "empty SRV owner was not pending");
	dns_srv_record records[4];
	memset(records, 0, sizeof(records));
	records[0].priority = 10;
	records[0].weight = 100;
	records[0].port = 25570;
	records[1].priority = 1;
	records[1].weight = 20;
	records[1].port = 25571;
	records[2].priority = 1;
	records[2].weight = 30;
	records[2].port = 25572;
	records[3].priority = 1;
	records[3].weight = 30;
	records[3].port = 25573;
	CHECK(snprintf(records[0].target, sizeof(records[0].target), "%s", "ignored.target") > 0
		&& snprintf(records[1].target, sizeof(records[1].target), "%s", "lower-weight.target") > 0
		&& snprintf(records[2].target, sizeof(records[2].target), "%s", "chosen.target") > 0
		&& snprintf(records[3].target, sizeof(records[3].target), "%s", "later.target") > 0
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination_index, records, 4, 30, &built_at), "deterministic SRV RRset could not be published");
	route_resolution_target_view target;
	CHECK(endpoint_target_get(&fixture, destination_index, "chosen.target", &target) && target.source == ROUTE_RESOLUTION_TARGET_DNS, "selected SRV target was not expanded as DNS work");
	static const char *const target_ipv4[] = { "192.0.2.72", "192.0.2.73" };
	static const char *const target_ipv6[] = { "2001:db8::72" };
	CHECK(endpoint_address_publish(target.ipv4_entry, target_ipv4, 2, 30, &built_at) && endpoint_address_publish(target.ipv6_entry, target_ipv6, 1, 5, &built_at),
		"selected SRV target addresses could not be published");
	CHECK(endpoint_select((route_generation *)&fixture, "srv", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET6, "2001:db8::72") && snapshot.port == 25572
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && strcmp(snapshot.target_name, "chosen.target") == 0,
		"SRV selector did not apply priority, weight, record order, and preferred family");
	inbound = endpoint_proxy(AF_INET);
	CHECK(endpoint_select((route_generation *)&fixture, "srv", &built_at, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.72"), "SRV address selection did not preserve DNS order");
	inbound = endpoint_proxy(AF_INET6);
	const struct timespec ipv6_expired = { .tv_sec = 205 };
	CHECK(endpoint_select((route_generation *)&fixture, "srv", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN && endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.72"), "expired SRV target family remained selectable");
	dns_srv_record host_record;
	memset(&host_record, 0, sizeof(host_record));
	host_record.port = 25580;
	CHECK(snprintf(host_record.target, sizeof(host_record.target), "%s", "host.target") > 0
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination_index, &host_record, 1, 30, &ipv6_expired)
		&& endpoint_select((route_generation *)&fixture, "srv", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET6, "2001:db8::20") && snapshot.port == 25580
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL,
		"SRV target did not use the generation hosts source before DNS");
	dns_srv_record numeric_record;
	memset(&numeric_record, 0, sizeof(numeric_record));
	numeric_record.port = 25581;
	CHECK(snprintf(numeric_record.target, sizeof(numeric_record.target), "%s", "192.0.2.81") > 0
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination_index, &numeric_record, 1, 30, &ipv6_expired)
		&& endpoint_select((route_generation *)&fixture, "srv", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.81") && snapshot.port == 25581
		&& snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_IPV4_ONLY,
		"numeric SRV target did not retain its fixed family");
	dns_srv_record root_records[2];
	memset(root_records, 0, sizeof(root_records));
	root_records[0].port = 25565;
	CHECK(snprintf(root_records[0].target, sizeof(root_records[0].target), "%s", ".") > 0
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination_index, root_records, 1, 30, &ipv6_expired)
		&& endpoint_select((route_generation *)&fixture, "failover", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_SERVICE_UNAVAILABLE
		&& endpoint_select((route_generation *)&fixture, "srv", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_SERVICE_UNAVAILABLE,
		"root-only SRV RRset was not service-unavailable");
	root_records[1].port = 25565;
	CHECK(snprintf(root_records[1].target, sizeof(root_records[1].target), "%s", "host.target") > 0
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination_index, root_records, 2, 30, &ipv6_expired)
		&& endpoint_select((route_generation *)&fixture, "failover", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_CONTRADICTORY
		&& endpoint_select((route_generation *)&fixture, "srv", &ipv6_expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_CONTRADICTORY,
		"mixed root and named SRV RRset was not contradictory");
	test_result = true;

cleanup:
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv_compact(const hosts_table *hosts) {
	bool test_result = false;
	const struct timespec now = { .tv_sec = 300 };
	const char *const ipv4[] = { "192.0.2.40" };
	dns_srv_record records[] = {
		{ .target = "192.0.2.10", .port = 25565 },
		{ .target = "host.target", .port = 25566 },
		{ .port = 25567 },
		{ .target = "192.0.2.30", .port = 25568 }
	};
	/* A 255-byte wire name has 253 plain-text characters without a terminal dot. */
	memset(records[2].target, 'a', NS_MAXCDNAME - 2U);
	for (size_t i = NS_MAXLABEL; i < NS_MAXCDNAME - 2U; i += NS_MAXLABEL + 1U) {
		records[2].target[i] = '.';
	}
	p_proxy inbound = endpoint_proxy(AF_INET);
	endpoint_fixture fixture = { 0 };
	route_endpoint_snapshot snapshot = { 0 }, moved = { 0 };
	route_binding_view binding;
	route_resolution_target_view target;
	size_t destination;
	CHECK(endpoint_fixture_build(&fixture, hosts, &now) && endpoint_binding_get(&fixture, "failover", &binding, &destination)
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, 4, 30, &now)
		&& endpoint_target_get(&fixture, destination, records[2].target, &target) && endpoint_address_publish(target.ipv4_entry, ipv4, 1, 30, &now), "cannot prepare mixed-length SRV names");
	allocation_count = 0;
	CHECK(endpoint_select((route_generation *)&fixture, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && snapshot.backup_count == 3, "cannot select all three backups");
	size_t names_size = sizeof("host.target") + strlen(records[2].target) + 1U + sizeof("192.0.2.30");
	CHECK(allocation_count == 1 && sizeof(route_endpoint_target) < ROUTE_ENDPOINT_TEXT_SIZE && allocation_size == 3 * sizeof(route_endpoint_target) + names_size,
		"backup storage must contain only descriptors and actual name bytes in a single allocation");
	route_endpoint_snapshot_move(&moved, &snapshot);
	dns_srv_record replacement = { .target = "192.0.2.84", .port = 25580 };
	CHECK(endpoint_srv_publish(&fixture, binding.srv_entry, destination, &replacement, 1, 30, &now), "cannot replace answer after snapshot");
	endpoint_fixture_destroy(&fixture);
	CHECK(moved.backup_count == 3 && moved.backups[1].dial.count == 1 && endpoint_address_equal(&moved.backups[1].dial.items[0], AF_INET, ipv4[0]), "frozen DNS backup changed");
	for (size_t i = 0; i < moved.backup_count; i++) {
		CHECK(strcmp(route_endpoint_target_name(&moved, &moved.backups[i]), records[i + 1].target) == 0 && moved.backups[i].port == records[i + 1].port, "packed backup name or port changed");
	}
	test_result = true;

cleanup:
	route_endpoint_snapshot_destroy(&moved);
	route_endpoint_snapshot_destroy(&snapshot);
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv_failover(const hosts_table *hosts) {
	static const dns_srv_record records[] = {
		{ .target = "192.0.2.20", .port = 25569, .priority = 2, .weight = 99 },
		{ .target = "host.target", .port = 25566, .priority = 1, .weight = 10 },
		{ .target = "cold.target", .port = 25567, .priority = 1, .weight = 10 },
		{ .target = "HOST.TARGET.", .port = 25566, .priority = 2, .weight = 20 },
		{ .target = "host.target", .port = 25568, .priority = 1, .weight = 5 },
		{ .target = "primary.target", .port = 25565, .priority = 1, .weight = 20 },
		{ .target = "192.0.2.21", .port = 0, .priority = 1, .weight = 30 }
	};
	static const char *const ipv4[] = { "192.0.2.20", "192.0.2.21" };
	static const char *const ipv6[] = { "2001:db8::20", "2001:db8::21" };
	bool test_result = false;
	const struct timespec now = { .tv_sec = 300 };
	const struct timespec expired = { .tv_sec = 310 };
	p_proxy inbound = endpoint_proxy(AF_INET6);
	endpoint_fixture fixture = { 0 };
	route_endpoint_snapshot snapshot = { 0 }, moved = { 0 };
	route_binding_view binding;
	route_resolution_target_view primary, cold;
	size_t destination;
	route_srv_order scratch;
	size_t count = sizeof(records) / sizeof(records[0]);
	CHECK(endpoint_fixture_build(&fixture, hosts, &now) && endpoint_binding_get(&fixture, "failover", &binding, &destination)
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, count, 30, &now)
		&& endpoint_target_get(&fixture, destination, "primary.target", &primary) && endpoint_target_get(&fixture, destination, "cold.target", &cold), "cannot prepare ordered SRV targets");
	resolver_cache_view answer = { .srv_records = records, .srv_record_count = count, .status = RESOLVER_CACHE_VIEW_FRESH_POSITIVE };
	route_srv_order_view order = route_resolution_destination_srv_order(fixture.resolution, destination, &answer, &scratch);
	CHECK(order.items != NULL && order.items != scratch.items && order.count == 6 && order.items[0].record_index == 6 && order.items[1].record_index == 5 && order.items[2].record_index == 1
		&& order.items[3].record_index == 2 && order.items[4].record_index == 4 && order.items[5].record_index == 0, "cached SRV order lost stable ranking or canonical deduplication");
	CHECK(order.items[2].target_index == order.items[4].target_index && order.items[2].name_position == order.items[4].name_position
		&& order.items[2].target_index != order.items[3].target_index, "shared names did not preserve distinct port and progress positions");
	CHECK(endpoint_select((route_generation *)&fixture, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_PENDING && snapshot.port == 25565,
		"cold primary bypassed interactive resolution");
	CHECK(endpoint_address_publish(primary.ipv4_entry, ipv4, 2, 30, &now) && endpoint_address_publish(primary.ipv6_entry, ipv6, 2, 30, &now)
		&& endpoint_address_publish(cold.ipv4_entry, ipv4, 2, 10, &now), "cannot populate target addresses");
	CHECK(endpoint_select((route_generation *)&fixture, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && snapshot.srv_failover && !snapshot.srv_missing
		&& snapshot.srv_position == 1 && snapshot.port == 25565 && snapshot.dial.count == 4 && snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL
		&& snapshot.dial.items[0].family == AF_INET6 && snapshot.dial.items[1].family == AF_INET && snapshot.backup_count == 4
		&& snapshot.backups[0].port == 25566 && snapshot.backups[0].dial.count == 2 && snapshot.backups[0].candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL
		&& snapshot.backups[1].port == 25567 && snapshot.backups[1].dial.count == 2 && snapshot.backups[1].candidates == ROUTE_ENDPOINT_CANDIDATES_UNKNOWN
		&& snapshot.backups[2].port == 25568 && snapshot.backups[3].port == 25569, "per-target address ordering, evidence, or host/port identity was lost");
	route_endpoint_snapshot_move(&moved, &snapshot);
	CHECK(snapshot.backup_count == 0 && snapshot.backups == NULL && moved.backup_count == 4, "snapshot transfer retained two owners");
	route_endpoint_requirements requirements;
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "oneper", &expired, &inbound, NULL, NULL, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && requirements.count == 2
		&& snapshot.srv_missing && snapshot.dial.count == 1 && snapshot.candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && snapshot.backup_count == 3 && snapshot.backups[0].dial.count == 1
		&& snapshot.backups[0].candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL && snapshot.backups[1].port == 25568 && snapshot.backups[2].port == 25569
		&& resolver_cache_entry_fresh_status(cold.ipv4_entry, &now) == RESOLVER_CACHE_VIEW_FRESH_POSITIVE, "cold backup blocked a later usable target or modified the shared cache");
	route_endpoint_snapshot_destroy(&snapshot);
	CHECK(endpoint_negative_publish(cold.ipv4_entry, &expired, DNS_ADDRESS_LOOKUP_NODATA) && endpoint_negative_publish(cold.ipv6_entry, &expired, DNS_ADDRESS_LOOKUP_NODATA)
		&& endpoint_select((route_generation *)&fixture, "failover", &expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && !snapshot.srv_missing && snapshot.backup_count == 3,
		"wholly negative backup was reported as missing");
	route_endpoint_snapshot_destroy(&snapshot);
	fail_allocation = true;
	CHECK(endpoint_select((route_generation *)&fixture, "failover", &expired, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_MEMORY && snapshot.backups == NULL && snapshot.backup_count == 0,
		"backup allocation failure was not distinguished from DNS unavailability");
	fail_allocation = false;
	endpoint_fixture_destroy(&fixture);
	CHECK(strcmp(route_endpoint_target_name(&moved, &moved.backups[1]), "cold.target") == 0 && endpoint_address_equal(&moved.backups[1].dial.items[0], AF_INET, "192.0.2.20"),
		"moved plan retained generation pointers");
	test_result = true;

cleanup:
	fail_allocation = false;
	route_endpoint_snapshot_destroy(&moved);
	route_endpoint_snapshot_destroy(&snapshot);
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv_index(const hosts_table *hosts) {
	dns_srv_record records[] = {
		{ .target = "host.target", .port = 26001, .priority = 3 },
		{ .target = "192.0.2.50", .port = 26002, .priority = 1 },
		{ .target = "host.target", .port = 26003, .priority = 2 }
	};
	const struct timespec now = { .tv_sec = 350 };
	const size_t count = sizeof(records) / sizeof(records[0]);
	p_proxy inbound = endpoint_proxy(AF_INET);
	route_endpoint_snapshot snapshot = { 0 };
	route_endpoint_requirements requirements;
	endpoint_fixture fixture = { 0 };
	route_binding_view binding;
	route_srv_order scratch;
	size_t destination;
	bool test_result = false;
	CHECK(endpoint_fixture_build(&fixture, hosts, &now) && endpoint_binding_get(&fixture, "failover", &binding, &destination)
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, count, 30, &now), "cannot prepare SRV order index");
	resolver_cache_view answer = { .srv_records = records, .srv_record_count = count, .status = RESOLVER_CACHE_VIEW_FRESH_POSITIVE };
	route_srv_order_view order = route_resolution_destination_srv_order(fixture.resolution, destination, &answer, &scratch);
	CHECK(order.items && order.items != scratch.items && order.items[0].target_index == 1 && order.items[1].target_index == 0 && order.items[2].name_position == 1,
		"sorted record positions were confused with target or shared-name indices");
	uint64_t identity = order.identity;
	records[0].record_ttl = 123;
	CHECK(route_resolution_destination_srv_order(fixture.resolution, destination, &answer, &scratch).items == order.items, "TTL changes invalidated a matching order");
	records[0].priority = 1;
	records[0].weight = 9;
	records[1].port = 26004;
	route_endpoint_overlay overlay = { .entry = binding.srv_entry, .srv_records = records, .srv_record_count = count, .status = ROUTE_ENDPOINT_OVERLAY_POSITIVE };
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "failover", &now, &inbound, &overlay, NULL, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.port == 26001 && snapshot.backup_count == 2 && snapshot.backups[0].port == 26004 && endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.20"),
		"same-size transient answer used stale ordering or target indices");
	route_endpoint_snapshot_destroy(&snapshot);
	CHECK(endpoint_select((route_generation *)&fixture, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && snapshot.port == 26002,
		"transient order replaced the stored owner index");
	route_endpoint_snapshot_destroy(&snapshot);
	strcpy(records[0].target, "192.0.2.51");
	CHECK(route_resolution_destination_srv_order(fixture.resolution, destination, &answer, &scratch).items == scratch.items
		&& scratch.items[0].target_index == DNS_SRV_RECORD_LIMIT, "unobserved target was mapped to another name");
	CHECK(endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, count, 30, &now), "cannot replace same-length SRV answer");
	order = route_resolution_destination_srv_order(fixture.resolution, destination, &answer, &scratch);
	CHECK(order.items && order.items != scratch.items && order.identity != identity && order.items[0].target_index == 0 && order.items[2].target_index == 2
		&& endpoint_select((route_generation *)&fixture, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& endpoint_address_equal(&snapshot.address, AF_INET, "192.0.2.51"), "replacement reused an old target index at identical completion time");
	test_result = true;

cleanup:
	route_endpoint_snapshot_destroy(&snapshot);
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv_limit(const hosts_table *hosts) {
	bool test_result = false;
	const struct timespec now = { .tv_sec = 400 };
	p_proxy inbound = endpoint_proxy(AF_INET);
	endpoint_fixture fixture;
	route_endpoint_snapshot snapshot = { 0 };
	route_binding_view binding;
	size_t destination;
	dns_srv_record records[DNS_SRV_RECORD_LIMIT] = { 0 };
	CHECK(endpoint_fixture_build(&fixture, hosts, &now) && endpoint_binding_get(&fixture, "failover", &binding, &destination), "cannot build large SRV fixture");
	for (size_t i = 0; i < DNS_SRV_RECORD_LIMIT; i++) {
		records[i].port = (in_port_t)(25000 + i);
		strcpy(records[i].target, "host.target");
	}
	CHECK(endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, DNS_SRV_RECORD_LIMIT, 30, &now)
		&& endpoint_select((route_generation *)&fixture, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && snapshot.backup_count == DNS_SRV_RECORD_LIMIT - 1
		&& snapshot.backups[snapshot.backup_count - 1].port == 25000 + DNS_SRV_RECORD_LIMIT - 1, "large SRV plan was truncated before dialing");
	route_endpoint_snapshot_destroy(&snapshot);
	fail_allocation = true;
	CHECK(endpoint_select((route_generation *)&fixture, "srv", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && !snapshot.srv_failover && snapshot.backups == NULL,
		"disabled failover used backup storage");
	fail_allocation = false;
	for (size_t i = 0; i < 12; i++) {
		snprintf(records[i].target, sizeof(records[i].target), "negative-%zu.example", i);
	}
	CHECK(endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, 13, 30, &now), "cannot publish negative chain");
	for (size_t i = 0; i < 12; i++) {
		route_resolution_target_view target;
		CHECK(endpoint_target_get(&fixture, destination, records[i].target, &target) && endpoint_negative_publish(target.ipv4_entry, &now, DNS_ADDRESS_LOOKUP_NODATA)
			&& endpoint_negative_publish(target.ipv6_entry, &now, DNS_ADDRESS_LOOKUP_NODATA), "cannot publish terminal target negatives");
	}
	fail_allocation = true;
	route_endpoint_requirements requirements;
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "failover", &now, &inbound, NULL, NULL, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.srv_position == 12 && snapshot.port == 25012 && snapshot.backups == NULL && requirements.count == 1, "cached negatives exhausted the waiter or allocated a single-target plan");
	CHECK(endpoint_select((route_generation *)&fixture, "srv", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_UNAVAILABLE, "disabled route advanced past the first target");
	test_result = true;

cleanup:
	fail_allocation = false;
	route_endpoint_snapshot_destroy(&snapshot);
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv_lookups(const hosts_table *hosts) {
	dns_srv_record records[] = {
		{ .target = "host.target", .port = 25565 },
		{ .target = "backup.example", .port = 25566 },
		{ .target = "backup.example", .port = 25567 },
		{ .target = "192.0.2.52", .port = 25568 }
	};
	const char *const ipv4[] = { "192.0.2.53" };
	const struct timespec now = { .tv_sec = 370 };
	const struct timespec expired = { .tv_sec = 375 };
	p_proxy inbound = endpoint_proxy(AF_INET);
	route_endpoint_snapshot snapshot = { 0 };
	route_endpoint_progress progress = { 0 };
	route_endpoint_requirements requirements;
	endpoint_fixture fixture = { 0 };
	route_binding_view binding;
	route_resolution_target_view backup;
	size_t destination;
	bool test_result = false;
	CHECK(endpoint_fixture_build(&fixture, hosts, &now) && endpoint_binding_get(&fixture, "failover", &binding, &destination)
		&& endpoint_srv_publish(&fixture, binding.srv_entry, destination, records, 4, 30, &now)
		&& endpoint_target_get(&fixture, destination, "backup.example", &backup) && endpoint_address_publish(backup.ipv4_entry, ipv4, 1, 30, &now), "cannot prepare partial backup");
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "failover", &now, &inbound, NULL, &progress, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& snapshot.backup_count == 3 && !snapshot.srv_missing && progress.supplement_count == 1 && progress.supplements[0] == 1, "one missing family should register once across both ports");
	route_endpoint_snapshot_destroy(&snapshot);
	CHECK(endpoint_negative_publish(backup.ipv6_entry, &now, DNS_ADDRESS_LOOKUP_NODATA)
		&& route_endpoint_evaluate((route_generation *)&fixture, "failover", &now, &inbound, NULL, &progress, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& progress.supplement_count == 0 && snapshot.backup_count == 3, "fresh NODATA still queued a supplement");
	route_endpoint_snapshot_destroy(&snapshot);
	CHECK(endpoint_address_publish(backup.ipv4_entry, ipv4, 1, 5, &now)
		&& route_endpoint_evaluate((route_generation *)&fixture, "failover", &expired, &inbound, NULL, &progress, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& progress.supplement_count == 1 && progress.supplements[0] == 1 && snapshot.srv_missing && snapshot.backup_count == 1, "expired backup was skipped or duplicated");
	route_endpoint_snapshot_destroy(&snapshot);
	route_endpoint_overlay overlay = { .entry = backup.ipv4_entry, .status = ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE };
	CHECK(route_endpoint_evaluate((route_generation *)&fixture, "failover", &expired, &inbound, &overlay, &progress, &requirements, &snapshot) == ROUTE_ENDPOINT_SELECT_OK
		&& progress.supplement_count == 1 && !snapshot.srv_missing, "transient negative suppressed a missing shared address");
	test_result = true;

cleanup:
	route_endpoint_snapshot_destroy(&snapshot);
	endpoint_fixture_destroy(&fixture);
	return test_result;
}

static bool endpoint_test_srv_storage(const hosts_table *hosts) {
	static const char *const proxies[] = {
		"[{\"vhost\":[\"single\"],\"address\":\"service.example\"}]",
		"[{\"vhost\":[\"failover\"],\"address\":\"service.example\",\"srv_failover\":true},{\"vhost\":[\"single\"],\"address\":\"SERVICE.EXAMPLE.\",\"srv_failover\":false}]",
		"[{\"vhost\":[\"single\"],\"address\":\"service.example\",\"srv_failover\":false}]"
	};
	const struct timespec now = { .tv_sec = 360 };
	endpoint_fixture generations[3] = { 0 };
	route_resolution_destination_view view;
	route_binding_view binding;
	route_srv_order scratch;
	route_endpoint_snapshot snapshot = { 0 };
	p_proxy inbound = endpoint_proxy(AF_INET);
	bool test_result = false;
	resolver_cache *cache = resolver_cache_create(NULL);
	dns_srv_record *records = calloc(DNS_SRV_RECORD_LIMIT, sizeof(*records));
	CHECK(cache != NULL && records != NULL, "cannot prepare SRV storage test");
	for (size_t i = 0; i < DNS_SRV_RECORD_LIMIT; i++) {
		strcpy(records[i].target, "192.0.2.10");
		records[i].port = (in_port_t)(25565 + i / 2);
		records[i].priority = (uint16_t)(DNS_SRV_RECORD_LIMIT - i);
	}
	order_builds = 0;
	for (size_t i = 0; i < 3; i++) {
		endpoint_fixture *fixture = &generations[i];
		fixture->cache = cache;
		fixture->identity = i + 1;
		fixture->config.proxy = cJSON_Parse(proxies[i]);
		const route_table *active = i == 0 ? NULL : generations[i - 1].routes;
		CHECK(fixture->config.proxy && route_table_build(&fixture->config, &activity_pool, active, &fixture->routes) == ROUTE_TABLE_BUILD_OK && route_table_destination_count(fixture->routes) == 1
			&& route_bindings_build(fixture->routes, hosts, cache, &fixture->bindings) == ROUTE_BINDINGS_BUILD_OK && endpoint_binding_get(fixture, "single", &binding, NULL)
			&& binding.needs_srv_order == (i == 1), "generation did not aggregate independent alias policies");
		if (i != 0) {
			route_view previous, current;
			CHECK(route_table_find(generations[i - 1].routes, "single", &previous) && route_table_find(fixture->routes, "single", &current)
				&& current.activity == previous.activity, "changing ordering demand broke activity inheritance");
		}
		size_t before = order_builds;
		CHECK(route_resolution_build(fixture->bindings, hosts, cache, &activity_pool.storage, &now, &fixture->resolution) == ROUTE_RESOLUTION_BUILD_OK, "cannot expand a warm SRV owner");
		if (i == 0) {
			CHECK(endpoint_srv_publish(fixture, binding.srv_entry, 0, records, 2, 60, &now), "cannot populate the initial owner");
		}
		CHECK(route_resolution_destination_get(fixture->resolution, 0, &view) && view.srv_record_count == 2 && view.srv_records == allocation_base
			&& view.srv_records[0].priority == records[0].priority && view.srv_records[1].priority == records[1].priority, "raw SRV records lost wire order or ownership");
		CHECK(order_builds == before + (i == 1) && (i == 1 || allocation_size == 2 * sizeof(*records)), "disabled owner sorted or stored an index");
		resolver_cache_view owner;
		CHECK(resolver_cache_entry_view(binding.srv_entry, &now, &owner), "cannot read shared owner view");
		route_srv_order_view order = route_resolution_destination_srv_order(fixture->resolution, 0, &owner, &scratch);
		CHECK((order.items != NULL) == (i == 1) && order_builds == before + (i == 1), "warm SRV demand was ignored or reconstructed on read");
		CHECK(endpoint_select((route_generation *)fixture, "single", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && !snapshot.srv_failover, "alias policy leaked");
		route_endpoint_snapshot_destroy(&snapshot);
	}
	endpoint_fixture *enabled = &generations[1];
	CHECK(endpoint_select((route_generation *)enabled, "failover", &now, &inbound, &snapshot) == ROUTE_ENDPOINT_SELECT_OK && snapshot.srv_failover && order_builds == 1,
		"retired failover generation lost its index");
	route_endpoint_snapshot_destroy(&snapshot);
	for (size_t count = 1; count <= DNS_SRV_RECORD_LIMIT; count *= 2) {
		size_t before = order_builds;
		CHECK(endpoint_srv_publish(enabled, binding.srv_entry, 0, records, count, 60, &now) && route_resolution_destination_get(enabled->resolution, 0, &view)
			&& view.srv_record_count == count && view.srv_records == allocation_base, "record storage was not retained in one allocation");
		resolver_cache_view owner;
		CHECK(resolver_cache_entry_view(binding.srv_entry, &now, &owner) && owner.srv_record_count == count, "missing stored SRV view");
		for (size_t i = 0; i < count; i++) {
			const dns_srv_record *item = resolver_cache_view_srv(&owner, i);
			CHECK(item != NULL && item->priority == view.srv_records[i].priority && item->port == view.srv_records[i].port && item->effective_ttl == view.srv_records[i].effective_ttl,
				"generation copy lost data or order from the cache view");
		}
		route_srv_order_view order = route_resolution_destination_srv_order(enabled->resolution, 0, &owner, &scratch);
		size_t unique = (count + 1) / 2;
		CHECK(order.items && order.items != scratch.items && order.count == unique && order.items[0].record_index == count - 1 && order_builds == before + 1,
			"duplicate ports inflated the index or repeated a sort");
		size_t raw = count * sizeof(*records);
		size_t alignment = sizeof(route_srv_order) - sizeof(scratch.items);
		size_t offset = (raw + alignment - 1) / alignment * alignment;
		CHECK(allocation_size == offset + alignment + unique * sizeof(route_srv_item)
			&& (const unsigned char *)order.items == (const unsigned char *)allocation_base + offset + offsetof(route_srv_order, items), "unexpected retained index size or location");
	}
	strcpy(records[0].target, "rollback.invalid");
	resolver_cache_metrics_snapshot before, after;
	CHECK(resolver_cache_metrics_get(cache, &before), "cannot read pre-failure reference counts");
	fail_order_storage = true;
	CHECK(endpoint_srv_publish(enabled, binding.srv_entry, 0, records, 1, 60, &now) && !fail_order_storage && route_resolution_destination_get(enabled->resolution, 0, &view)
		&& view.result == ROUTE_RESOLUTION_DESTINATION_UNAVAILABLE && view.srv_records == NULL && view.target_count == 0
		&& resolver_cache_metrics_get(cache, &after) && after.entries_current == before.entries_current, "failed index allocation leaked new A/AAAA entries or a partial answer");
	CHECK(endpoint_srv_publish(enabled, binding.srv_entry, 0, records, 1, 60, &now) && route_resolution_destination_get(enabled->resolution, 0, &view)
		&& view.target_count == 1 && view.srv_record_count == 1, "SRV replacement did not recover after allocation failure");
	test_result = true;

cleanup:
	fail_order_storage = false;
	fail_allocation = false;
	route_endpoint_snapshot_destroy(&snapshot);
	for (size_t i = 0; i < 3; i++) {
		generations[i].cache = NULL;
		endpoint_fixture_destroy(&generations[i]);
	}
	resolver_cache_destroy(cache);
	free(records);
	return test_result;
}

/* section: functions (exported) */
void *__real_calloc(size_t count, size_t size);
bool __real_route_srv_order_build(const resolver_cache_view *view, const uint8_t *mapping, route_srv_order *order);

void *__wrap_calloc(size_t count, size_t size) {
	if (fail_allocation) {
		fail_allocation = false;
		errno = ENOMEM;
		return NULL;
	}
	allocation_count++;
	allocation_size = count * size;
	allocation_base = __real_calloc(count, size);
	return allocation_base;
}

resolver_supervisor_release_status __wrap_resolver_supervisor_entry_background_release(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	(void)supervisor;
	(void)entry;
	(void)now;
	return RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
}

resolver_supervisor_schedule_status __wrap_resolver_supervisor_entry_schedule(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	(void)supervisor;
	(void)entry;
	(void)now;
	return RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT;
}

const route_bindings *__wrap_route_generation_bindings(const route_generation *generation) {
	const endpoint_fixture *fixture = (const endpoint_fixture *)generation;
	return fixture == NULL ? NULL : fixture->bindings;
}

uint64_t __wrap_route_generation_identity(const route_generation *generation) {
	const endpoint_fixture *fixture = (const endpoint_fixture *)generation;
	return fixture == NULL ? 0 : fixture->identity;
}

route_resolution *__wrap_route_generation_resolution(route_generation *generation) {
	const endpoint_fixture *fixture = (const endpoint_fixture *)generation;
	return fixture == NULL ? NULL : fixture->resolution;
}

const route_table *__wrap_route_generation_routes(const route_generation *generation) {
	const endpoint_fixture *fixture = (const endpoint_fixture *)generation;
	return fixture == NULL ? NULL : fixture->routes;
}

bool __wrap_route_srv_order_build(const resolver_cache_view *view, const uint8_t *mapping, route_srv_order *order) {
	order_builds++;
	if (fail_order_storage && mapping != NULL) {
		fail_order_storage = false;
		fail_allocation = true;
	}
	return __real_route_srv_order_build(view, mapping, order);
}

/* section: functions (entry point) */
int main(void) {
	int test_result = EXIT_FAILURE;
	char directory[] = "/tmp/mcrelay-route-endpoint-XXXXXX";
	char filename[256] = { 0 };
	hosts_table *hosts = NULL;
	size_t malformed_line_count = 0;
	CHECK(route_activity_pool_init(&activity_pool), "cannot initialize route activity pool");
	CHECK(mkdtemp(directory) != NULL, "cannot create route-endpoint test directory");
	CHECK(snprintf(filename, sizeof(filename), "%s/hosts", directory) > 0, "cannot create route-endpoint hosts path");
	CHECK(endpoint_fixture_write(filename) == 0, "cannot write route-endpoint hosts fixture");
	CHECK(hosts_table_load(filename, &hosts, &malformed_line_count) == HOSTS_LOAD_OK && hosts != NULL && malformed_line_count == 0, "cannot load route-endpoint hosts fixture");
	CHECK(endpoint_test_arguments(hosts), "route-endpoint argument tests failed");
	CHECK(endpoint_test_dns(hosts), "route-endpoint DNS tests failed");
	CHECK(endpoint_test_snapshot(hosts), "route-endpoint snapshot tests failed");
	CHECK(endpoint_test_srv(hosts), "route-endpoint SRV tests failed");
	CHECK(endpoint_test_srv_compact(hosts), "route-endpoint compact backup tests failed");
	CHECK(endpoint_test_srv_failover(hosts), "route-endpoint SRV failover tests failed");
	CHECK(endpoint_test_srv_index(hosts), "route-endpoint SRV index tests failed");
	CHECK(endpoint_test_srv_limit(hosts), "route-endpoint SRV limit tests failed");
	CHECK(endpoint_test_srv_lookups(hosts), "route-endpoint SRV supplement tests failed");
	CHECK(endpoint_test_srv_storage(hosts), "route-endpoint SRV storage tests failed");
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
