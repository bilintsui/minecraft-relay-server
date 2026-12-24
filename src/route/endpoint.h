/*
 * route/endpoint.h: Header file of route/endpoint.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_ENDPOINT_H_INCLUDED_

#define _MRS_ROUTE_ENDPOINT_H_INCLUDED_

/* section: headers (library) */
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "../define/global.h"
#include "../network.h"
#include "../protocol/proxy.h"
#include "../resolver/cache.h"
#include "../resolver/dns.h"
#include "candidates.h"
#include "generation.h"
#include "resolution.h"

/* section: defines */
/* snapshot text */
#define ROUTE_ENDPOINT_TEXT_SIZE	(ADDRESS_MAXLEN + 1U)

/* one SRV owner plus the selected target's address families */
#define ROUTE_ENDPOINT_REQUIREMENT_LIMIT	3

/* section: types */
typedef enum {
	ROUTE_ENDPOINT_CANDIDATES_UNKNOWN,
	ROUTE_ENDPOINT_CANDIDATES_IPV4_ONLY,
	ROUTE_ENDPOINT_CANDIDATES_IPV6_ONLY,
	ROUTE_ENDPOINT_CANDIDATES_DUAL
} route_endpoint_candidates;
typedef enum {
	ROUTE_ENDPOINT_OVERLAY_NONE,
	ROUTE_ENDPOINT_OVERLAY_POSITIVE,
	ROUTE_ENDPOINT_OVERLAY_LATE,
	ROUTE_ENDPOINT_OVERLAY_LIMIT,
	ROUTE_ENDPOINT_OVERLAY_MEMORY,
	ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE
} route_endpoint_overlay_status;
typedef struct route_endpoint_overlay {
	const dns_address_record *addresses;
	size_t address_count;
	const struct timespec *deadline;
	resolver_cache_entry *entry;
	const struct route_endpoint_overlay *next;
	const dns_srv_record *srv_records;
	size_t srv_record_count;
	route_endpoint_overlay_status status;
} route_endpoint_overlay;
/* A waiter may drop a transient negative overlay as soon as it moves on to another name. */
typedef struct {
	uint64_t order;
	bool skipped[DNS_SRV_RECORD_LIMIT];
	/* Ordered backup positions with missing DNS data. They stay with the waiter and never enter the dial snapshot. */
	uint8_t supplement_count;
	uint8_t supplements[DNS_SRV_RECORD_LIMIT];
} route_endpoint_progress;
typedef struct {
	resolver_cache_entry *entry;
	bool pending;
} route_endpoint_requirement;
typedef struct {
	size_t count;
	route_endpoint_requirement items[ROUTE_ENDPOINT_REQUIREMENT_LIMIT];
} route_endpoint_requirements;
typedef enum {
	ROUTE_ENDPOINT_SELECT_OK,
	ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT,
	ROUTE_ENDPOINT_SELECT_CONTRADICTORY,
	ROUTE_ENDPOINT_SELECT_LIMIT,
	ROUTE_ENDPOINT_SELECT_MEMORY,
	ROUTE_ENDPOINT_SELECT_NO_ROUTE,
	ROUTE_ENDPOINT_SELECT_PENDING,
	ROUTE_ENDPOINT_SELECT_SERVICE_UNAVAILABLE,
	ROUTE_ENDPOINT_SELECT_UNAVAILABLE
} route_endpoint_select_status;
typedef struct {
	/* Byte offset into the snapshot's single block of descriptors followed by terminated names. */
	size_t name_offset;
	in_port_t port;
	route_endpoint_candidates candidates;
	route_candidates dial;
} route_endpoint_target;
typedef struct {
	net_addr address;
	route_candidates dial;
	route_endpoint_candidates candidates;
	char configured_address[ROUTE_ENDPOINT_TEXT_SIZE];
	size_t destination_index;
	uint64_t generation_identity;
	p_proxy inbound_proxy;
	in_port_t port;
	proxy_prefix pheader_version;
	bool rewrite;
	char target_name[ROUTE_ENDPOINT_TEXT_SIZE];
	char vhost[ROUTE_ENDPOINT_TEXT_SIZE];
	bool srv_failover;
	bool srv_missing;
	size_t srv_position;
	size_t backup_count;
	route_endpoint_target *backups;
} route_endpoint_snapshot;

/* section: functions (exported) */
/* Evaluation reports the cache-entry chain that determined a pending result. Overlays are event-scoped waiter-owned results and never modify the shared cache. */
/* Pass zero-initialized per-waiter progress or NULL for a single evaluation. The output must not own a previous snapshot. */
/* Returned snapshots own all data and contain no generation or cache pointers. */
/* An unresolved route can still supply its destination name and port. */
route_endpoint_select_status route_endpoint_evaluate(route_generation *generation, const char *vhost, const struct timespec *now, const p_proxy *inbound_proxy,
	const route_endpoint_overlay *overlays, route_endpoint_progress *progress, route_endpoint_requirements *requirements, route_endpoint_snapshot *result);
void route_endpoint_snapshot_destroy(route_endpoint_snapshot *snapshot);
/* The destination must not already own a backup block. */
void route_endpoint_snapshot_move(route_endpoint_snapshot *destination, route_endpoint_snapshot *source);
static inline const char *route_endpoint_target_name(const route_endpoint_snapshot *snapshot, const route_endpoint_target *target) {
	return (const char *)snapshot->backups + target->name_offset;
}

#endif
