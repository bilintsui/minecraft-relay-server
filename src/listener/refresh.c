/*
 * listener/refresh.c: Derive refresh demand from the published route graph
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

/* section: headers (project) */
#include "../resolver/cache.h"
#include "../resolver/refresh.h"
#include "../route/bindings.h"
#include "../route/endpoint.h"
#include "../route/generation.h"
#include "../route/generation_registry.h"
#include "../route/resolution.h"
#include "../route/srv.h"
#include "../timeutil.h"
#include "context.h"

/* section: headers (self) */
#include "refresh.h"

/* section: functions (local) */
static bool listener_refresh_configured(const route_table *routes) {
	route_view route;
	for (size_t i = 0; route_table_route_get(routes, i, &route); i++) {
		if (route.dns_refresh != CONF_REFRESH_OFF || route.srv_failover) {
			return true;
		}
	}
	return false;
}

/* An orphaned SRV lookup may update the cache without a route completion. Check the current RRset, leaving expired payloads untouched. */
static bool listener_refresh_current_owner(resolver_cache_entry *entry, const struct timespec *now, resolver_cache_view *owner) {
	return resolver_cache_entry_fresh_status(entry, now) == RESOLVER_CACHE_VIEW_FRESH_POSITIVE && resolver_cache_entry_view(entry, now, owner);
}

static bool listener_refresh_destination(listener_context *context, size_t index, bool periodic, bool failover, const struct timespec *now) {
	route_binding_view binding;
	if (!route_bindings_destination_get(context->route_bindings, index, &binding)) {
		errno = EINVAL;
		return false;
	}
	if (binding.source == ROUTE_BINDING_SOURCE_DNS_ADDRESS) {
		return !periodic || (resolver_refresh_require(context->refresh, binding.ipv4_entry, now) && resolver_refresh_require(context->refresh, binding.ipv6_entry, now));
	}
	if (binding.source != ROUTE_BINDING_SOURCE_DNS_SRV) {
		return true;
	}
	route_resolution_destination_view destination;
	if (periodic && !resolver_refresh_require(context->refresh, binding.srv_entry, now)) {
		return false;
	}
	if (!route_resolution_destination_get(context->route_resolution, index, &destination)) {
		errno = EINVAL;
		return false;
	}
	/* Keep targets through an ordinary in-flight renewal, but not after failure or a TTL-zero response. */
	if (destination.srv_record_count == 0 || resolver_refresh_unavailable(context->refresh, binding.srv_entry, now)) {
		return true;
	}
	/* Preserve pending work for live backup names only. A change of port does not change the A/AAAA keys. */
	resolver_cache_view owner;
	failover = failover && listener_refresh_current_owner(binding.srv_entry, now, &owner);
	for (size_t i = 0; i < destination.target_count; i++) {
		route_resolution_target_view target;
		if (!route_resolution_destination_target_get(context->route_resolution, index, i, &target)) {
			errno = EINVAL;
			return false;
		}
		if (target.source != ROUTE_RESOLUTION_TARGET_DNS) {
			continue;
		}
		if (periodic && (!resolver_refresh_require(context->refresh, target.ipv4_entry, now) || !resolver_refresh_require(context->refresh, target.ipv6_entry, now))) {
			return false;
		}
		if (failover) {
			for (size_t j = 0; j < owner.srv_record_count; j++) {
				const dns_srv_record *record = &owner.srv_records[j];
				if (record->port != 0 && strcmp(record->target, target.name) == 0) {
					resolver_refresh_preserve(context->refresh, binding.srv_entry, target.ipv4_entry);
					resolver_refresh_preserve(context->refresh, binding.srv_entry, target.ipv6_entry);
					break;
				}
			}
		}
	}
	return true;
}

static void listener_refresh_observe(void *data, resolver_cache_entry *entry, resolver_supervisor_refresh_event event, const struct timespec *now) {
	listener_context *context = data;
	resolver_refresh_observe(context->refresh, entry, event, now);
	/* A failed or orphaned job can retire without a route completion. */
	if ((event == RESOLVER_SUPERVISOR_REFRESH_FAILED || event == RESOLVER_SUPERVISOR_REFRESH_TRANSIENT || event == RESOLVER_SUPERVISOR_REFRESH_STORED)
		&& resolver_cache_entry_query_type(entry) == ns_t_srv) {
		context->refresh_dirty = true;
	}
}

static bool listener_refresh_rebuild(listener_context *context, const struct timespec *now, bool reload) {
	struct timespec next = { 0 };
	size_t periodic = SIZE_MAX, failover = SIZE_MAX;
	route_view route;
	for (size_t i = 0; route_table_route_get(context->routes, i, &route); i++) {
		route_activity *activity = route.activity;
		activity->refresh_active = route.dns_refresh == CONF_REFRESH_ALWAYS;
		activity->tracks_activity = route.dns_refresh == CONF_REFRESH_ACTIVE;
		if (activity->tracks_activity) {
			if (activity->workers != 0) {
				activity->refresh_active = true;
			} else if (activity->observed) {
				struct timespec end;
				if (!timeutil_add_seconds(&activity->last_active_at, context->config->dns_refresh.active_seconds, &end)) {
					errno = EOVERFLOW;
					return false;
				}
				activity->refresh_active = timeutil_compare(now, &end) < 0;
				if (activity->refresh_active && (next.tv_sec == 0 || timeutil_compare(&end, &next) < 0)) {
					next = end;
				}
			}
		}
		/* A vhost array expands into adjacent routes. Visit the shared target set once. */
		bool require = activity->refresh_active && periodic != route.destination_index;
		bool preserve = route.srv_failover && failover != route.destination_index;
		if ((require || preserve) && !listener_refresh_destination(context, route.destination_index, require, preserve, now)) {
			return false;
		}
		if (require) {
			periodic = route.destination_index;
		}
		if (preserve) {
			failover = route.destination_index;
		}
	}
	context->refresh_dirty = false;
	context->refresh_inactive_at = next;
	return resolver_refresh_commit(context->refresh, context->resolver, now, reload);
}

/* section: functions (exported) */
bool listener_refresh_prepare(listener_context *context, const route_table *routes) {
	if (context->refresh == NULL && listener_refresh_configured(routes)) {
		context->refresh = resolver_refresh_create();
		return context->refresh != NULL;
	}
	return true;
}

bool listener_refresh_process(listener_context *context, const struct timespec *now, struct timespec *deadline) {
	const struct timespec *inactive = &context->refresh_inactive_at;
	if (inactive->tv_sec != 0 && timeutil_compare(inactive, now) <= 0) {
		context->refresh_dirty = true;
	}
	if (!listener_refresh_reconcile(context, now)) {
		return false;
	}
	*deadline = *inactive;
	return resolver_refresh_process(context->refresh, context->resolver, now, deadline);
}

bool listener_refresh_publish(listener_context *context, const struct timespec *now) {
	if (context->refresh == NULL) {
		return true;
	}
	context->refresh_enabled = listener_refresh_configured(context->routes);
	resolver_supervisor_refresh_observe(context->resolver, context->refresh_enabled ? listener_refresh_observe : NULL, context);
	return listener_refresh_rebuild(context, now, true);
}

bool listener_refresh_reconcile(listener_context *context, const struct timespec *now) {
	return !context->refresh_dirty || listener_refresh_rebuild(context, now, false);
}

bool listener_refresh_supplement(listener_context *context, const route_endpoint_snapshot *endpoint, const route_endpoint_progress *progress, const struct timespec *now) {
	if (progress == NULL || !endpoint->srv_failover || !context->refresh_enabled || endpoint->generation_identity != route_generation_identity(route_generation_registry_active(context->generations))) {
		return true;
	}
	route_binding_view binding;
	resolver_cache_view owner;
	size_t index = endpoint->destination_index;
	if (!route_bindings_destination_get(context->route_bindings, index, &binding) || binding.source != ROUTE_BINDING_SOURCE_DNS_SRV
		|| !listener_refresh_current_owner(binding.srv_entry, now, &owner)) {
		return true;
	}
	route_srv_order scratch;
	const route_srv_order *order = route_resolution_destination_srv_order(context->route_resolution, index, owner.srv_records, owner.srv_record_count, &scratch);
	if (order == NULL || order->identity != progress->order || endpoint->srv_position >= order->count) {
		return true;
	}
	const dns_srv_record *primary = &owner.srv_records[order->items[endpoint->srv_position].record_index];
	if (primary->port != endpoint->port || strcmp(primary->target, endpoint->target_name) != 0) {
		return true;
	}
	/* Only future selections may benefit. Never attach a new dependency to this waiter. */
	for (size_t i = 0; i < progress->supplement_count; i++) {
		size_t position = progress->supplements[i];
		if (position <= endpoint->srv_position || position >= order->count) {
			continue;
		}
		const route_srv_item *item = &order->items[position];
		const dns_srv_record *record = &owner.srv_records[item->record_index];
		route_resolution_target_view target;
		if (record->port == 0 || !route_resolution_destination_target_get(context->route_resolution, index, item->target_index, &target) || target.source != ROUTE_RESOLUTION_TARGET_DNS) {
			continue;
		}
		if (!resolver_refresh_supplement(context->refresh, binding.srv_entry, target.ipv4_entry, target.ipv6_entry, now)) {
			return false;
		}
	}
	return true;
}
