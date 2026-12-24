/*
 * connection/setup.c: Shared connection setup types and helpers
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <inttypes.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* section: headers (self) */
#include "setup.h"

/* section: functions (local) */
static const char *connection_candidate_name(route_endpoint_candidates candidates) {
	switch (candidates) {
		case ROUTE_ENDPOINT_CANDIDATES_IPV4_ONLY:
			return "ipv4_only";
		case ROUTE_ENDPOINT_CANDIDATES_IPV6_ONLY:
			return "ipv6_only";
		case ROUTE_ENDPOINT_CANDIDATES_DUAL:
			return "dual";
		default:
			return "unknown";
	}
}

static bool connection_proxy_provenance_valid(const connection_proxy_provenance *proxy) {
	return proxy != NULL && proxy->origin >= CONNECTION_PROXY_DIRECT && proxy->origin <= CONNECTION_PROXY_UNKNOWN && memchr(&proxy->peer, '\0', sizeof(proxy->peer)) != NULL
		&& (proxy->origin == CONNECTION_PROXY_DIRECT || net_family_name(proxy->peer_family) != NULL);
}

/* section: functions (exported) */
bool connection_setup_address_valid(const net_addr *address) {
	return address != NULL && address->err == NET_OK && (address->family == AF_INET || address->family == AF_INET6);
}

bool connection_setup_bundle_valid(const net_addrbundle *address) {
	return address != NULL && net_family_name(address->family) != NULL && memchr(&address->address, '\0', sizeof(address->address)) != NULL;
}

const char *connection_setup_destination(const route_endpoint_snapshot *endpoint) {
	if (endpoint == NULL) {
		return NULL;
	}
	return endpoint->target_name[0] == '\0' ? endpoint->configured_address : endpoint->target_name;
}

void connection_setup_destination_fields(const route_endpoint_snapshot *endpoint, const connection_observation *observation, char fields[CONNECTION_SETUP_DESTINATION_FIELDS_SIZE]) {
	const size_t capacity = CONNECTION_SETUP_DESTINATION_FIELDS_SIZE;
	const route_endpoint_target *backup = connection_setup_winning_backup(endpoint, observation);
	const char *destination = backup ? route_endpoint_target_name(endpoint, backup) : connection_setup_destination(endpoint);
	if (destination == NULL || destination[0] == '\0') {
		fields[0] = '\0';
		return;
	}
	in_port_t port = backup ? backup->port : endpoint->port;
	if (port == 0) {
		snprintf(fields, capacity, ", dst: %s", destination);
		return;
	}
	const route_candidates *dial = backup ? &backup->dial : &endpoint->dial;
	const net_addr *selected = &endpoint->address;
	if (observation != NULL && observation->winner < dial->count && observation->winner < ROUTE_CANDIDATE_LIMIT) {
		selected = &dial->items[observation->winner];
	}
	if (!connection_setup_address_valid(selected)) {
		snprintf(fields, capacity, ", dst: %s, dst_port: %u", destination, port);
		return;
	}
	net_addr configured = net_addr_parse(destination);
	bool same_address = configured.err == NET_OK && configured.family == selected->family
		&& (selected->family == AF_INET ? configured.addr.v4 == selected->addr.v4 : memcmp(configured.addr.v6, selected->addr.v6, sizeof(selected->addr.v6)) == 0);
	const char *family = net_family_name(selected->family);
	const char *candidates = connection_candidate_name(backup ? backup->candidates : endpoint->candidates);
	net_addrp ip = net_ntop(selected->family, &selected->addr);
	const char *label = same_address ? "" : ", dst_ip: ";
	int size = snprintf(fields, capacity, ", dst: %s, dst_port: %u%s%s, dst_family: %s, dst_candidates: %s", destination, port, label, same_address ? "" : ip.text, family, candidates);
	if (observation != NULL && observation->result.count && size > 0 && (size_t)size < capacity) {
		size_t remaining = capacity - (size_t)size;
		int written = snprintf(fields + size, remaining, ", attempts: %" PRIu32 ", connect_ms: %" PRIu64, observation->result.count, observation->dial_ms);
		if (endpoint->srv_failover && written > 0 && (size_t)written < remaining) {
			snprintf(fields + size + written, remaining - (size_t)written, ", srv_targets: %u", (unsigned int)observation->result.attempted_targets);
		}
	}
}

void connection_setup_log_access(const connection_setup_snapshot *snapshot, mksys_level level, const net_addrbundle *source, const char *format, ...) {
	if (snapshot == NULL || level > snapshot->log_level || format == NULL || memchr(snapshot->log_filename, '\0', sizeof(snapshot->log_filename)) == NULL) {
		return;
	}
	char details[LOG_MESSAGE_SIZE];
	va_list args;
	va_start(args, format);
	int size = vsnprintf(details, sizeof(details), format, args);
	va_end(args);
	if (size >= 0) {
		connection_setup_log_record(snapshot->log_filename, snapshot->log_level, level, &snapshot->proxy, source, details);
	}
}

void connection_setup_log_record(const char *filename, uint8_t maxlevel, mksys_level level, const connection_proxy_provenance *proxy, const net_addrbundle *source, const char *details) {
	connection_setup_log_record_at(filename, maxlevel, level, proxy, source, (time_t)-1, details);
}

void connection_setup_log_record_at(const char *filename, uint8_t maxlevel, mksys_level level, const connection_proxy_provenance *proxy, const net_addrbundle *source,
	time_t at, const char *details) {
	static const char *const outcomes[] = {
		[CONNECTION_PROXY_TRUSTED] = "accepted_trusted",
		[CONNECTION_PROXY_UNTRUSTED_ACCEPT] = "accepted_untrusted",
		[CONNECTION_PROXY_UNTRUSTED_IGNORE] = "ignored_untrusted",
		[CONNECTION_PROXY_UNKNOWN] = "unknown"
	};
	if (filename == NULL || level > maxlevel || !connection_proxy_provenance_valid(proxy) || !connection_setup_bundle_valid(source) || details == NULL) {
		return;
	}
	if (proxy->origin == CONNECTION_PROXY_DIRECT) {
		mksysmsg_at(filename, maxlevel, level, at,
			"src: %s, src_port: %u, src_family: %s, %s",
			source->address.text, source->port, net_family_name(source->family), details
		);
	} else {
		mksysmsg_at(filename, maxlevel, level, at,
			"peer: %s, peer_port: %u, peer_family: %s, proxy: %s, src: %s, src_port: %u, src_family: %s, %s",
			proxy->peer.text, proxy->peer_port, net_family_name(proxy->peer_family), outcomes[proxy->origin], source->address.text, source->port, net_family_name(source->family), details
		);
	}
}

bool connection_setup_snapshot_valid(const connection_setup_snapshot *snapshot) {
	return snapshot != NULL && memchr(snapshot->icon_b64, '\0', sizeof(snapshot->icon_b64)) != NULL
		&& memchr(snapshot->log_filename, '\0', sizeof(snapshot->log_filename)) != NULL
		&& connection_proxy_provenance_valid(&snapshot->proxy)
		&& snapshot->route_status >= CONNECTION_SETUP_ROUTE_BYPASS && snapshot->route_status <= CONNECTION_SETUP_ROUTE_UNAVAILABLE;
}

const route_endpoint_target *connection_setup_winning_backup(const route_endpoint_snapshot *endpoint, const connection_observation *observation) {
	if (endpoint == NULL || observation == NULL || observation->winner == SIZE_MAX) {
		return NULL;
	}
	size_t target = observation->result.winner_target;
	return target > 0 && target <= endpoint->backup_count ? &endpoint->backups[target - 1] : NULL;
}
