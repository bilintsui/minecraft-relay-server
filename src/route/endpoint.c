/*
 * route/endpoint.c: Fresh route endpoint selection and worker snapshots
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* section: headers (project) */
#include "../define/global.h"
#include "../network.h"
#include "../protocol/proxy.h"
#include "../resolver/cache.h"
#include "../resolver/dns.h"
#include "../resolver/util.h"
#include "../timeutil.h"
#include "bindings.h"
#include "candidates.h"
#include "generation.h"
#include "resolution.h"
#include "srv.h"
#include "table.h"

/* section: headers (self) */
#include "endpoint.h"

/* section: types */
typedef enum {
	ROUTE_ENDPOINT_ADDRESS_OK,
	ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT,
	ROUTE_ENDPOINT_ADDRESS_LIMIT,
	ROUTE_ENDPOINT_ADDRESS_PENDING,
	ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE
} route_endpoint_address_status;
typedef struct {
	const dns_srv_record *record;
	route_endpoint_candidates candidates;
	route_candidates dial;
} route_endpoint_backup;

/* section: functions (local) */
static route_endpoint_candidates route_endpoint_address_candidates(sa_family_t family) {
	return family == AF_INET ? ROUTE_ENDPOINT_CANDIDATES_IPV4_ONLY : ROUTE_ENDPOINT_CANDIDATES_IPV6_ONLY;
}

static route_endpoint_address_status route_endpoint_addresses_select(const net_addr *addresses, size_t address_count, sa_family_t preferred_family, route_endpoint_snapshot *result) {
	if (address_count > 0 && addresses == NULL) {
		return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
	}
	route_candidates first = { 0 }, second = { 0 };
	for (size_t index = 0; index < address_count; index++) {
		route_candidates_add(addresses[index].family == preferred_family ? &first : &second, &addresses[index]);
		if (first.count == ROUTE_CANDIDATE_LIMIT && second.count == ROUTE_CANDIDATE_LIMIT) {
			break;
		}
	}
	route_candidates_interleave(&result->dial, &first, &second);
	if (result->dial.count == 0) {
		return ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE;
	}
	result->address = result->dial.items[0];
	result->candidates = first.count && second.count ? ROUTE_ENDPOINT_CANDIDATES_DUAL : route_endpoint_address_candidates(result->address.family);
	return ROUTE_ENDPOINT_ADDRESS_OK;
}

static bool route_endpoint_string_copy(char *destination, size_t destination_size, const char *source) {
	if (destination == NULL || destination_size == 0 || source == NULL) {
		return false;
	}
	size_t source_size = strlen(source);
	if (source_size >= destination_size) {
		return false;
	}
	memcpy(destination, source, source_size + 1U);
	return true;
}

static route_endpoint_select_status route_endpoint_backups_copy(route_endpoint_snapshot *result, const route_endpoint_backup *backups, size_t count) {
	if (count == 0) {
		return ROUTE_ENDPOINT_SELECT_OK;
	}
	size_t offset;
	if (!resolver_size_multiply(count, sizeof(*result->backups), &offset)) {
		return ROUTE_ENDPOINT_SELECT_LIMIT;
	}
	size_t size = offset;
	for (size_t i = 0; i < count; i++) {
		size_t length = strlen(backups[i].record->target) + 1U;
		if (length > ROUTE_ENDPOINT_TEXT_SIZE || !resolver_size_add(&size, length)) {
			return ROUTE_ENDPOINT_SELECT_LIMIT;
		}
	}
	result->backups = calloc(1, size);
	if (result->backups == NULL) {
		return ROUTE_ENDPOINT_SELECT_MEMORY;
	}
	for (size_t i = 0; i < count; i++) {
		route_endpoint_target *target = &result->backups[i];
		const char *name = backups[i].record->target;
		size_t length = strlen(name) + 1U;
		target->name_offset = offset;
		memcpy((char *)result->backups + offset, name, length);
		offset += length;
		target->port = backups[i].record->port;
		target->candidates = backups[i].candidates;
		target->dial = backups[i].dial;
	}
	result->backup_count = count;
	return ROUTE_ENDPOINT_SELECT_OK;
}

static bool route_endpoint_cache_late(const resolver_cache_entry *entry, const route_endpoint_overlay *overlays) {
	struct timespec completed_at, expires_at;
	return overlays != NULL && overlays->deadline != NULL && resolver_cache_entry_deadlines(entry, &completed_at, &expires_at) && timeutil_compare(&completed_at, overlays->deadline) > 0;
}

static route_endpoint_candidates route_endpoint_cache_candidates(sa_family_t selected, const resolver_cache_entry *other, const struct timespec *now, const route_endpoint_overlay *overlays) {
	/* Selection already validated the overlay chain. An unavailable overlay can indicate a scheduling failure. */
	for (const route_endpoint_overlay *overlay = overlays; overlay != NULL; overlay = overlay->next) {
		if (overlay->entry != other) {
			continue;
		}
		if (overlay->status == ROUTE_ENDPOINT_OVERLAY_NONE) {
			break;
		}
		return overlay->status == ROUTE_ENDPOINT_OVERLAY_POSITIVE && overlay->address_count > 0 ? ROUTE_ENDPOINT_CANDIDATES_DUAL : ROUTE_ENDPOINT_CANDIDATES_UNKNOWN;
	}
	if (route_endpoint_cache_late(other, overlays)) {
		return ROUTE_ENDPOINT_CANDIDATES_UNKNOWN;
	}
	switch (resolver_cache_entry_fresh_status(other, now)) {
		case RESOLVER_CACHE_VIEW_FRESH_POSITIVE:
			return ROUTE_ENDPOINT_CANDIDATES_DUAL;
		case RESOLVER_CACHE_VIEW_FRESH_NODATA:
			return route_endpoint_address_candidates(selected);
		default:
			return ROUTE_ENDPOINT_CANDIDATES_UNKNOWN;
	}
}

static bool route_endpoint_entry_view(resolver_cache_entry *entry, const struct timespec *now, const route_endpoint_overlay *overlays, bool passive, resolver_cache_view *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (entry == NULL || now == NULL || result == NULL) {
		return false;
	}
	const route_endpoint_overlay *match = NULL;
	const route_endpoint_overlay *overlay = overlays;
	for (size_t overlay_index = 0; overlay != NULL && overlay_index < ROUTE_ENDPOINT_REQUIREMENT_LIMIT; overlay_index++) {
		if (overlay->entry == NULL || overlay->status > ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE) {
			return false;
		}
		if (overlay->entry == entry && match == NULL) {
			match = overlay;
		}
		overlay = overlay->next;
	}
	if (overlay != NULL) {
		return false;
	}
	if (match == NULL || match->status == ROUTE_ENDPOINT_OVERLAY_NONE) {
		if ((passive && resolver_cache_entry_fresh_status(entry, now) == RESOLVER_CACHE_VIEW_EMPTY) || route_endpoint_cache_late(entry, overlays)) {
			result->status = RESOLVER_CACHE_VIEW_EMPTY;
			return true;
		}
		return resolver_cache_entry_view(entry, now, result);
	}
	if (match->status == ROUTE_ENDPOINT_OVERLAY_LATE) {
		result->status = RESOLVER_CACHE_VIEW_EMPTY;
		return true;
	}
	if (match->status != ROUTE_ENDPOINT_OVERLAY_POSITIVE) {
		result->status = RESOLVER_CACHE_VIEW_FRESH_NODATA;
		return true;
	}
	/* The waiter owns this contiguous overlay for the duration of selection. */
	result->addresses = match->addresses;
	result->address_count = match->address_count;
	result->srv_records = match->srv_records;
	result->srv_record_count = match->srv_record_count;
	result->status = RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
	return true;
}

static route_endpoint_select_status route_endpoint_local_failure(const route_endpoint_overlay *overlays, const resolver_cache_entry *first, const resolver_cache_entry *second) {
	for (const route_endpoint_overlay *overlay = overlays; overlay != NULL; overlay = overlay->next) {
		if (overlay->entry == first || overlay->entry == second) {
			if (overlay->status == ROUTE_ENDPOINT_OVERLAY_LIMIT) {
				return ROUTE_ENDPOINT_SELECT_LIMIT;
			}
			if (overlay->status == ROUTE_ENDPOINT_OVERLAY_MEMORY) {
				return ROUTE_ENDPOINT_SELECT_MEMORY;
			}
		}
	}
	return ROUTE_ENDPOINT_SELECT_UNAVAILABLE;
}

static bool route_endpoint_requirement_add(route_endpoint_requirements *requirements, resolver_cache_entry *entry, bool pending) {
	if (requirements == NULL || entry == NULL) {
		return false;
	}
	for (size_t requirement_index = 0; requirement_index < requirements->count; requirement_index++) {
		if (requirements->items[requirement_index].entry == entry) {
			requirements->items[requirement_index].pending = requirements->items[requirement_index].pending || pending;
			return true;
		}
	}
	if (requirements->count >= ROUTE_ENDPOINT_REQUIREMENT_LIMIT) {
		return false;
	}
	requirements->items[requirements->count].entry = entry;
	requirements->items[requirements->count].pending = pending;
	requirements->count++;
	return true;
}

static route_endpoint_address_status route_endpoint_cache_addresses(const resolver_cache_view *view, sa_family_t family, route_candidates *result) {
	for (size_t i = 0; i < view->address_count && result->count < ROUTE_CANDIDATE_LIMIT; i++) {
		const dns_address_record *record = resolver_cache_view_address(view, i);
		if (record == NULL) {
			return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
		}
		if (record->address.family == family) {
			route_candidates_add(result, &record->address);
		}
	}
	return result->count ? ROUTE_ENDPOINT_ADDRESS_OK : ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
}

static route_endpoint_address_status route_endpoint_cache_family_select(resolver_cache_entry *entry, sa_family_t family, const struct timespec *now,
	const route_endpoint_overlay *overlays, route_endpoint_requirements *requirements, route_candidates *result) {
	if (entry == NULL) {
		return ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE;
	}
	uint16_t expected_query_type = family == AF_INET ? ns_t_a : family == AF_INET6 ? ns_t_aaaa : 0;
	if (expected_query_type == 0 || resolver_cache_entry_query_type(entry) != expected_query_type || result == NULL) {
		return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
	}
	resolver_cache_view view;
	if (!route_endpoint_entry_view(entry, now, overlays, requirements == NULL, &view)) {
		return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
	}
	if (requirements != NULL && !route_endpoint_requirement_add(requirements, entry, view.status == RESOLVER_CACHE_VIEW_EMPTY)) {
		return ROUTE_ENDPOINT_ADDRESS_LIMIT;
	}
	if (view.status == RESOLVER_CACHE_VIEW_EMPTY) {
		return ROUTE_ENDPOINT_ADDRESS_PENDING;
	}
	if (view.status != RESOLVER_CACHE_VIEW_FRESH_POSITIVE) {
		return ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE;
	}
	return route_endpoint_cache_addresses(&view, family, result);
}

static route_endpoint_address_status route_endpoint_cache_select(resolver_cache_entry *ipv4_entry, resolver_cache_entry *ipv6_entry, sa_family_t preferred_family,
	const struct timespec *now, const route_endpoint_overlay *overlays, route_endpoint_requirements *requirements, route_endpoint_snapshot *result) {
	resolver_cache_entry *preferred_entry = preferred_family == AF_INET ? ipv4_entry : preferred_family == AF_INET6 ? ipv6_entry : NULL;
	resolver_cache_entry *alternate_entry = preferred_family == AF_INET ? ipv6_entry : preferred_family == AF_INET6 ? ipv4_entry : NULL;
	if (preferred_entry == NULL && alternate_entry == NULL) {
		return ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE;
	}
	route_candidates first = { 0 }, second = { 0 };
	route_endpoint_address_status preferred_status = route_endpoint_cache_family_select(preferred_entry, preferred_family, now, overlays, requirements, &first);
	if (preferred_status == ROUTE_ENDPOINT_ADDRESS_OK) {
		result->candidates = route_endpoint_cache_candidates(preferred_family, alternate_entry, now, overlays);
		/* Only read an already fresh alternate. Do not expire it or add a waiter dependency. */
		if (result->candidates == ROUTE_ENDPOINT_CANDIDATES_DUAL) {
			resolver_cache_view view;
			sa_family_t other = preferred_family == AF_INET ? AF_INET6 : AF_INET;
			if (!route_endpoint_entry_view(alternate_entry, now, overlays, true, &view) || route_endpoint_cache_addresses(&view, other, &second) != ROUTE_ENDPOINT_ADDRESS_OK) {
				return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
			}
		}
		route_candidates_interleave(&result->dial, &first, &second);
		result->address = first.items[0];
		return preferred_status;
	}
	if (preferred_status == ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT || preferred_status == ROUTE_ENDPOINT_ADDRESS_LIMIT) {
		return preferred_status;
	}
	sa_family_t alternate_family = preferred_family == AF_INET ? AF_INET6 : preferred_family == AF_INET6 ? AF_INET : AF_UNSPEC;
	route_endpoint_address_status alternate_status = route_endpoint_cache_family_select(alternate_entry, alternate_family, now, overlays, requirements, &first);
	if (alternate_status == ROUTE_ENDPOINT_ADDRESS_OK) {
		result->dial = first;
		result->address = first.items[0];
		result->candidates = route_endpoint_cache_candidates(alternate_family, preferred_entry, now, overlays);
		return alternate_status;
	}
	if (alternate_status == ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT || alternate_status == ROUTE_ENDPOINT_ADDRESS_LIMIT) {
		return alternate_status;
	}
	return preferred_status == ROUTE_ENDPOINT_ADDRESS_PENDING || alternate_status == ROUTE_ENDPOINT_ADDRESS_PENDING ? ROUTE_ENDPOINT_ADDRESS_PENDING : ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE;
}

static route_endpoint_select_status route_endpoint_select_status_from_address(route_endpoint_address_status status) {
	switch (status) {
		case ROUTE_ENDPOINT_ADDRESS_OK:
			return ROUTE_ENDPOINT_SELECT_OK;
		case ROUTE_ENDPOINT_ADDRESS_PENDING:
			return ROUTE_ENDPOINT_SELECT_PENDING;
		case ROUTE_ENDPOINT_ADDRESS_LIMIT:
			return ROUTE_ENDPOINT_SELECT_LIMIT;
		case ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE:
			return ROUTE_ENDPOINT_SELECT_UNAVAILABLE;
		case ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT:
		default:
			return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
}

static bool route_endpoint_srv_needs_address(const route_resolution_target_view *target, route_endpoint_address_status status, const route_endpoint_snapshot *candidate,
	const route_endpoint_overlay *overlays, const struct timespec *now) {
	if (target->source != ROUTE_RESOLUTION_TARGET_DNS) {
		return false;
	}
	/* Without overlays, selection already proved both families fresh for a dual or positive/NODATA pair. */
	if (overlays == NULL && status != ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE) {
		if (status == ROUTE_ENDPOINT_ADDRESS_PENDING) {
			return true;
		}
		if (status != ROUTE_ENDPOINT_ADDRESS_OK || candidate->candidates != ROUTE_ENDPOINT_CANDIDATES_UNKNOWN) {
			return false;
		}
	}
	/* Event-local answers and unknown family evidence do not describe the shared cache. */
	return resolver_cache_entry_fresh_status(target->ipv4_entry, now) == RESOLVER_CACHE_VIEW_EMPTY || resolver_cache_entry_fresh_status(target->ipv6_entry, now) == RESOLVER_CACHE_VIEW_EMPTY;
}

static route_endpoint_select_status route_endpoint_srv_record_select(const resolver_cache_view *view, const dns_srv_record **result) {
	if (view->srv_record_count == 0 || view->srv_record_count > DNS_SRV_RECORD_LIMIT) {
		return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
	bool root = false;
	const dns_srv_record *best = NULL;
	for (size_t i = 0; i < view->srv_record_count; i++) {
		const dns_srv_record *record = resolver_cache_view_srv(view, i);
		if (record == NULL || record->target[0] == '\0') {
			return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
		}
		if (strcmp(record->target, ".") == 0) {
			root = true;
		} else if (best == NULL || route_srv_precedes(record, best)) {
			best = record;
		}
	}
	if (root) {
		return best == NULL ? ROUTE_ENDPOINT_SELECT_SERVICE_UNAVAILABLE : ROUTE_ENDPOINT_SELECT_CONTRADICTORY;
	}
	*result = best;
	return ROUTE_ENDPOINT_SELECT_OK;
}

static route_endpoint_address_status route_endpoint_target_select(const route_resolution_target_view *target, sa_family_t preferred_family, const struct timespec *now,
	const route_endpoint_overlay *overlays, route_endpoint_requirements *requirements, route_endpoint_snapshot *result) {
	if (target == NULL) {
		return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
	}
	switch (target->source) {
		case ROUTE_RESOLUTION_TARGET_NUMERIC:
			return route_endpoint_addresses_select(&target->numeric_address, 1, preferred_family, result);
		case ROUTE_RESOLUTION_TARGET_HOSTS:
			return route_endpoint_addresses_select(target->addresses, target->address_count, preferred_family, result);
		case ROUTE_RESOLUTION_TARGET_DNS:
			return route_endpoint_cache_select(target->ipv4_entry, target->ipv6_entry, preferred_family, now, overlays, requirements, result);
		default:
			return ROUTE_ENDPOINT_ADDRESS_BAD_ARGUMENT;
	}
}

static route_endpoint_select_status route_endpoint_srv_select(const route_resolution *resolution, const route_view *route, const resolver_cache_view *view, sa_family_t family,
	const struct timespec *now, const route_endpoint_overlay *overlays, route_endpoint_progress *progress, route_endpoint_requirements *requirements, route_endpoint_snapshot *result) {
	route_srv_order scratch;
	route_srv_order_view order = route_resolution_destination_srv_order(resolution, route->destination_index, view, &scratch);
	if (order.items == NULL) {
		return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
	route_endpoint_progress local = { 0 };
	if (progress == NULL) {
		progress = &local;
	}
	if (order.identity != progress->order) {
		memset(progress, 0, sizeof(*progress));
		progress->order = order.identity;
	}
	bool listed[DNS_SRV_RECORD_LIMIT] = { false };
	bool selected = false;
	progress->supplement_count = 0;
	size_t backup_count = 0;
	route_endpoint_backup backups[DNS_SRV_RECORD_LIMIT - 1];
	route_endpoint_snapshot backup = { 0 };
	for (size_t i = 0; i < order.count; i++) {
		const route_srv_item *item = &order.items[i];
		if (!selected && progress->skipped[item->name_position]) {
			continue;
		}
		const dns_srv_record *record = resolver_cache_view_srv(view, item->record_index);
		if (record == NULL) {
			return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
		}
		if (record->port == 0) {
			continue;
		}
		if (!selected) {
			if (!route_endpoint_string_copy(result->target_name, sizeof(result->target_name), record->target)) {
				return ROUTE_ENDPOINT_SELECT_LIMIT;
			}
			result->port = record->port;
			result->srv_position = i;
			/* Keep the owner, replacing (rather than accumulating) the previous target's address dependencies. */
			requirements->count = 1;
		}
		route_resolution_target_view target;
		if (!route_resolution_destination_target_get(resolution, route->destination_index, item->target_index, &target)) {
			continue;
		}
		route_endpoint_snapshot *candidate = selected ? &backup : result;
		bool skipped = progress->skipped[item->name_position];
		route_endpoint_address_status status = skipped ? ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE : route_endpoint_target_select(&target, family, now, overlays, selected ? NULL : requirements, candidate);
		if (selected && !listed[item->name_position] && route_endpoint_srv_needs_address(&target, status, candidate, overlays, now)) {
			progress->supplements[progress->supplement_count++] = (uint8_t)i;
			listed[item->name_position] = true;
		}
		if (status == ROUTE_ENDPOINT_ADDRESS_UNAVAILABLE) {
			if (!selected) {
				route_endpoint_select_status failure = route_endpoint_local_failure(overlays, target.ipv4_entry, target.ipv6_entry);
				if (failure != ROUTE_ENDPOINT_SELECT_UNAVAILABLE) {
					return failure;
				}
				progress->skipped[item->name_position] = true;
			}
			continue;
		}
		if (selected && status == ROUTE_ENDPOINT_ADDRESS_PENDING) {
			result->srv_missing = true;
			continue;
		}
		if (status != ROUTE_ENDPOINT_ADDRESS_OK) {
			return route_endpoint_select_status_from_address(status);
		}
		if (!selected) {
			selected = true;
			continue;
		}
		backups[backup_count].record = record;
		backups[backup_count].candidates = backup.candidates;
		backups[backup_count].dial = backup.dial;
		if (!route->happy_eyeballs) {
			backups[backup_count].dial.count = 1;
		}
		backup_count++;
	}
	return selected ? route_endpoint_backups_copy(result, backups, backup_count) : ROUTE_ENDPOINT_SELECT_UNAVAILABLE;
}

static bool route_endpoint_target_find(const route_resolution *resolution, size_t destination_index, size_t target_count, const char *name, route_resolution_target_view *result) {
	if (name == NULL || result == NULL) {
		return false;
	}
	for (size_t target_index = 0; target_index < target_count; target_index++) {
		route_resolution_target_view candidate;
		if (!route_resolution_destination_target_get(resolution, destination_index, target_index, &candidate)) {
			return false;
		}
		if (candidate.name != NULL && strcmp(candidate.name, name) == 0) {
			*result = candidate;
			return true;
		}
	}
	return false;
}

/* section: functions (exported) */
route_endpoint_select_status route_endpoint_evaluate(route_generation *generation, const char *vhost, const struct timespec *now, const p_proxy *inbound_proxy,
	const route_endpoint_overlay *overlays, route_endpoint_progress *progress, route_endpoint_requirements *requirements, route_endpoint_snapshot *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (requirements != NULL) {
		memset(requirements, 0, sizeof(*requirements));
	}
	if (generation == NULL || vhost == NULL || inbound_proxy == NULL || requirements == NULL || result == NULL || route_generation_identity(generation) == 0
		|| !timeutil_valid(now)
		|| (inbound_proxy->family != AF_INET && inbound_proxy->family != AF_INET6) || inbound_proxy->srcaddr.family != inbound_proxy->family
		|| inbound_proxy->dstaddr.family != inbound_proxy->family || inbound_proxy->srcaddr.err != NET_OK || inbound_proxy->dstaddr.err != NET_OK) {
		return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
	const route_table *routes = route_generation_routes(generation);
	const route_bindings *bindings = route_generation_bindings(generation);
	const route_resolution *resolution = route_generation_resolution(generation);
	if (routes == NULL || bindings == NULL || resolution == NULL) {
		return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
	route_view route;
	if (!route_table_find(routes, vhost, &route)) {
		return ROUTE_ENDPOINT_SELECT_NO_ROUTE;
	}
	route_binding_view binding;
	if (!route_bindings_destination_get(bindings, route.destination_index, &binding)) {
		return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
	bool configured_address_fits = route_endpoint_string_copy(result->configured_address, sizeof(result->configured_address), route.configured_address);
	result->port = binding.port;
	result->srv_failover = route.srv_failover;
	route_endpoint_address_status address_status;
	switch (binding.source) {
		case ROUTE_BINDING_SOURCE_NUMERIC:
			address_status = route_endpoint_addresses_select(&binding.numeric_address, 1, inbound_proxy->family, result);
			break;
		case ROUTE_BINDING_SOURCE_HOSTS:
			address_status = route_endpoint_addresses_select(binding.addresses, binding.address_count, inbound_proxy->family, result);
			break;
		case ROUTE_BINDING_SOURCE_DNS_ADDRESS:
			address_status = route_endpoint_cache_select(binding.ipv4_entry, binding.ipv6_entry, inbound_proxy->family, now, overlays, requirements, result);
			break;
		case ROUTE_BINDING_SOURCE_DNS_SRV: {
			resolver_cache_view srv_view;
			if (binding.srv_entry == NULL || resolver_cache_entry_query_type(binding.srv_entry) != ns_t_srv || !route_endpoint_entry_view(binding.srv_entry, now, overlays, false, &srv_view)) {
				return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
			}
			if (!route_endpoint_requirement_add(requirements, binding.srv_entry, srv_view.status == RESOLVER_CACHE_VIEW_EMPTY)) {
				return ROUTE_ENDPOINT_SELECT_LIMIT;
			}
			if (srv_view.status == RESOLVER_CACHE_VIEW_EMPTY) {
				return ROUTE_ENDPOINT_SELECT_PENDING;
			}
			if (srv_view.status != RESOLVER_CACHE_VIEW_FRESH_POSITIVE) {
				return route.srv_failover ? route_endpoint_local_failure(overlays, binding.srv_entry, NULL) : ROUTE_ENDPOINT_SELECT_UNAVAILABLE;
			}
			const dns_srv_record *selected_record = NULL;
			route_endpoint_select_status srv_status = route_endpoint_srv_record_select(&srv_view, &selected_record);
			if (srv_status != ROUTE_ENDPOINT_SELECT_OK) {
				return srv_status;
			}
			if (route.srv_failover) {
				srv_status = route_endpoint_srv_select(resolution, &route, &srv_view, inbound_proxy->family, now, overlays, progress, requirements, result);
				if (srv_status != ROUTE_ENDPOINT_SELECT_OK) {
					return srv_status;
				}
				address_status = ROUTE_ENDPOINT_ADDRESS_OK;
				break;
			}
			if (!route_endpoint_string_copy(result->target_name, sizeof(result->target_name), selected_record->target)) {
				return ROUTE_ENDPOINT_SELECT_LIMIT;
			}
			result->port = selected_record->port;
			route_resolution_destination_view destination;
			route_resolution_target_view target;
			if (!route_resolution_destination_get(resolution, route.destination_index, &destination)
				|| !route_endpoint_target_find(resolution, route.destination_index, destination.target_count, selected_record->target, &target)) {
				return ROUTE_ENDPOINT_SELECT_UNAVAILABLE;
			}
			address_status = route_endpoint_target_select(&target, inbound_proxy->family, now, overlays, requirements, result);
			break;
		}
		case ROUTE_BINDING_SOURCE_UNAVAILABLE:
			return ROUTE_ENDPOINT_SELECT_UNAVAILABLE;
		default:
			return ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT;
	}
	if (address_status != ROUTE_ENDPOINT_ADDRESS_OK) {
		return route_endpoint_select_status_from_address(address_status);
	}
	if (!configured_address_fits || (result->target_name[0] == '\0' && !route_endpoint_string_copy(result->target_name, sizeof(result->target_name), route.configured_address))
		|| !route_endpoint_string_copy(result->vhost, sizeof(result->vhost), route.vhost)) {
		route_endpoint_snapshot_destroy(result);
		return ROUTE_ENDPOINT_SELECT_LIMIT;
	}
	if (!route.happy_eyeballs) {
		result->dial.count = 1;
	}
	result->destination_index = route.destination_index;
	result->generation_identity = route_generation_identity(generation);
	result->inbound_proxy = *inbound_proxy;
	result->pheader_version = route.pheader_version;
	result->rewrite = route.rewrite;
	return ROUTE_ENDPOINT_SELECT_OK;
}

void route_endpoint_snapshot_destroy(route_endpoint_snapshot *snapshot) {
	if (snapshot != NULL) {
		free(snapshot->backups);
		memset(snapshot, 0, sizeof(*snapshot));
	}
}

void route_endpoint_snapshot_move(route_endpoint_snapshot *destination, route_endpoint_snapshot *source) {
	if (destination != NULL && source != NULL && destination != source) {
		*destination = *source;
		memset(source, 0, sizeof(*source));
	}
}
