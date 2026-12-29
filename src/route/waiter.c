/*
 * route/waiter.c: Per-connection asynchronous route resolution waiters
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
#include "../define/global.h"
#include "../protocol/proxy.h"
#include "../resolver/cache.h"
#include "../resolver/dns.h"
#include "../resolver/ipc.h"
#include "../resolver/supervisor.h"
#include "../timeutil.h"
#include "endpoint.h"
#include "generation.h"

/* section: headers (self) */
#include "waiter.h"

/* section: defines */
/* bounded synchronous reevaluation */
#define ROUTE_WAITER_PROGRESS_ITERATION_LIMIT	8

/* section: types */
typedef struct {
	bool completion_pending;
	resolver_cache_entry *entry;
	bool interest;
	route_endpoint_overlay overlay;
} route_waiter_entry;
struct route_waiter {
	struct timespec deadline;
	route_waiter_entry entries[ROUTE_ENDPOINT_REQUIREMENT_LIMIT];
	route_generation *generation;
	p_proxy inbound_proxy;
	route_endpoint_progress progress;
	route_endpoint_snapshot snapshot;
	bool snapshot_taken;
	route_waiter_status status;
	char vhost[ROUTE_ENDPOINT_TEXT_SIZE];
};

/* section: functions (local) */
static route_waiter_destroy_status route_waiter_destroy_status_from_release(resolver_supervisor_release_status status) {
	switch (status) {
		case RESOLVER_SUPERVISOR_RELEASE_OK:
		case RESOLVER_SUPERVISOR_RELEASE_SATISFIED:
			return ROUTE_WAITER_DESTROY_OK;
		case RESOLVER_SUPERVISOR_RELEASE_IO:
			return ROUTE_WAITER_DESTROY_IO;
		case RESOLVER_SUPERVISOR_RELEASE_TIME:
			return ROUTE_WAITER_DESTROY_TIME;
		case RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT:
		default:
			return ROUTE_WAITER_DESTROY_BAD_ARGUMENT;
	}
}

static route_waiter_destroy_status route_waiter_destroy_status_merge(route_waiter_destroy_status result, route_waiter_destroy_status status) {
	return result == ROUTE_WAITER_DESTROY_OK ? status : result;
}

static route_waiter_entry *route_waiter_entry_find(route_waiter *waiter, const resolver_cache_entry *entry) {
	for (size_t entry_index = 0; entry_index < ROUTE_ENDPOINT_REQUIREMENT_LIMIT; entry_index++) {
		if (waiter->entries[entry_index].entry == entry) {
			return &waiter->entries[entry_index];
		}
	}
	return NULL;
}

static route_waiter_destroy_status route_waiter_entry_interest_release(route_waiter_entry *entry, resolver_supervisor *supervisor, const struct timespec *now) {
	if (entry == NULL) {
		return ROUTE_WAITER_DESTROY_BAD_ARGUMENT;
	}
	if (!entry->interest) {
		return ROUTE_WAITER_DESTROY_OK;
	}
	entry->interest = false;
	resolver_supervisor_release_status release_status;
	if (supervisor == NULL || now == NULL) {
		release_status = RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
	} else if (!timeutil_valid(now)) {
		release_status = RESOLVER_SUPERVISOR_RELEASE_TIME;
	} else {
		release_status = resolver_supervisor_entry_interactive_release(supervisor, entry->entry, now);
	}
	return route_waiter_destroy_status_from_release(release_status);
}

static route_waiter_destroy_status route_waiter_entries_interests_release(route_waiter *waiter, resolver_supervisor *supervisor, const struct timespec *now) {
	if (waiter == NULL) {
		return ROUTE_WAITER_DESTROY_BAD_ARGUMENT;
	}
	route_waiter_destroy_status result = ROUTE_WAITER_DESTROY_OK;
	for (size_t entry_index = 0; entry_index < ROUTE_ENDPOINT_REQUIREMENT_LIMIT; entry_index++) {
		route_waiter_entry *entry = &waiter->entries[entry_index];
		if (entry->interest) {
			route_waiter_destroy_status status = route_waiter_entry_interest_release(entry, supervisor, now);
			result = route_waiter_destroy_status_merge(result, status);
		}
	}
	return result;
}

static void route_waiter_entry_overlay_clear(route_waiter_entry *entry) {
	free((void *)entry->overlay.addresses);
	free((void *)entry->overlay.srv_records);
	memset(&entry->overlay, 0, sizeof(entry->overlay));
	entry->overlay.entry = entry->entry;
}

static route_waiter_destroy_status route_waiter_entry_clear(route_waiter_entry *entry, resolver_supervisor *supervisor, const struct timespec *now) {
	if (entry == NULL) {
		return ROUTE_WAITER_DESTROY_BAD_ARGUMENT;
	}
	route_waiter_destroy_status result = route_waiter_entry_interest_release(entry, supervisor, now);
	route_waiter_entry_overlay_clear(entry);
	resolver_cache_entry_release(entry->entry);
	memset(entry, 0, sizeof(*entry));
	return result;
}

static void route_waiter_entry_dispose(route_waiter_entry *entry) {
	if (entry == NULL) {
		return;
	}
	entry->interest = false;
	route_waiter_entry_overlay_clear(entry);
	resolver_cache_entry_release(entry->entry);
	memset(entry, 0, sizeof(*entry));
}

static route_waiter_completion_status route_waiter_entry_overlay_records_copy(route_waiter_entry *entry, size_t record_count, size_t record_limit, size_t record_size, const void *source, void **result) {
	if (record_count == 0 || record_count > record_limit || record_size == 0 || source == NULL || result == NULL || record_count > SIZE_MAX / record_size) {
		entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE;
		return ROUTE_WAITER_COMPLETION_BAD_ARGUMENT;
	}
	void *records = malloc(record_count * record_size);
	if (records == NULL) {
		entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_MEMORY;
		return ROUTE_WAITER_COMPLETION_MEMORY;
	}
	memcpy(records, source, record_count * record_size);
	*result = records;
	return ROUTE_WAITER_COMPLETION_OK;
}

static bool route_waiter_entry_overlay_reset(route_waiter_entry *entry, const route_waiter *waiter, const struct timespec *completed_at) {
	route_waiter_entry_overlay_clear(entry);
	if (timeutil_compare(completed_at, &waiter->deadline) <= 0) {
		return true;
	}
	/* A late answer cannot act as a terminal negative and authorize another target. */
	entry->overlay.status = waiter->snapshot.srv_failover ? ROUTE_ENDPOINT_OVERLAY_LATE : ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE;
	return false;
}

static const route_endpoint_overlay *route_waiter_entry_overlays_link(route_waiter *waiter) {
	const route_endpoint_overlay *head = NULL;
	for (size_t entry_index = ROUTE_ENDPOINT_REQUIREMENT_LIMIT; entry_index > 0; entry_index--) {
		route_waiter_entry *entry = &waiter->entries[entry_index - 1U];
		if (entry->entry == NULL) {
			continue;
		}
		/* A transient SRV publication cleared the previous payload. Any stored answer now present superseded it, even when the query lost its last interest. */
		struct timespec completed_at, expires_at;
		if (entry->overlay.srv_records != NULL && resolver_cache_entry_deadlines(entry->entry, &completed_at, &expires_at)) {
			route_waiter_entry_overlay_reset(entry, waiter, &completed_at);
		}
		entry->overlay.entry = entry->entry;
		entry->overlay.deadline = waiter->snapshot.srv_failover ? &waiter->deadline : NULL;
		entry->overlay.next = head;
		head = &entry->overlay;
	}
	return head;
}

static route_waiter_status route_waiter_status_from_destroy(route_waiter_destroy_status status) {
	switch (status) {
		case ROUTE_WAITER_DESTROY_IO:
			return ROUTE_WAITER_IO;
		case ROUTE_WAITER_DESTROY_TIME:
			return ROUTE_WAITER_TIME;
		case ROUTE_WAITER_DESTROY_BAD_ARGUMENT:
			return ROUTE_WAITER_BAD_ARGUMENT;
		case ROUTE_WAITER_DESTROY_OK:
		default:
			return ROUTE_WAITER_PENDING;
	}
}

static route_waiter_status route_waiter_entries_reconcile(route_waiter *waiter, const route_endpoint_requirements *requirements, resolver_supervisor *supervisor, const struct timespec *now) {
	bool needed[ROUTE_ENDPOINT_REQUIREMENT_LIMIT] = { false };
	for (size_t requirement_index = 0; requirement_index < requirements->count; requirement_index++) {
		route_waiter_entry *existing = route_waiter_entry_find(waiter, requirements->items[requirement_index].entry);
		if (existing != NULL) {
			needed[(size_t)(existing - waiter->entries)] = true;
		}
	}
	route_waiter_destroy_status clear_status = ROUTE_WAITER_DESTROY_OK;
	for (size_t entry_index = 0; entry_index < ROUTE_ENDPOINT_REQUIREMENT_LIMIT; entry_index++) {
		if (waiter->entries[entry_index].entry != NULL && !needed[entry_index]) {
			route_waiter_destroy_status status = route_waiter_entry_clear(&waiter->entries[entry_index], supervisor, now);
			clear_status = route_waiter_destroy_status_merge(clear_status, status);
		}
	}
	if (clear_status != ROUTE_WAITER_DESTROY_OK) {
		return route_waiter_status_from_destroy(clear_status);
	}
	for (size_t requirement_index = 0; requirement_index < requirements->count; requirement_index++) {
		resolver_cache_entry *cache_entry = requirements->items[requirement_index].entry;
		if (route_waiter_entry_find(waiter, cache_entry) != NULL) {
			continue;
		}
		route_waiter_entry *available = route_waiter_entry_find(waiter, NULL);
		if (available == NULL || !resolver_cache_entry_retain(cache_entry)) {
			return ROUTE_WAITER_LIMIT;
		}
		available->entry = cache_entry;
		available->overlay.entry = cache_entry;
	}
	return ROUTE_WAITER_PENDING;
}

static route_waiter_status route_waiter_status_from_endpoint(route_endpoint_select_status status) {
	switch (status) {
		case ROUTE_ENDPOINT_SELECT_OK:
			return ROUTE_WAITER_READY;
		case ROUTE_ENDPOINT_SELECT_CONTRADICTORY:
			return ROUTE_WAITER_CONTRADICTORY;
		case ROUTE_ENDPOINT_SELECT_LIMIT:
			return ROUTE_WAITER_LIMIT;
		case ROUTE_ENDPOINT_SELECT_MEMORY:
			return ROUTE_WAITER_MEMORY;
		case ROUTE_ENDPOINT_SELECT_NO_ROUTE:
			return ROUTE_WAITER_NO_ROUTE;
		case ROUTE_ENDPOINT_SELECT_PENDING:
			return ROUTE_WAITER_PENDING;
		case ROUTE_ENDPOINT_SELECT_SERVICE_UNAVAILABLE:
			return ROUTE_WAITER_SERVICE_UNAVAILABLE;
		case ROUTE_ENDPOINT_SELECT_UNAVAILABLE:
			return ROUTE_WAITER_UNAVAILABLE;
		case ROUTE_ENDPOINT_SELECT_BAD_ARGUMENT:
		default:
			return ROUTE_WAITER_BAD_ARGUMENT;
	}
}

static route_waiter_status route_waiter_terminal_set(route_waiter *waiter, route_waiter_status status, resolver_supervisor *supervisor, const struct timespec *now) {
	route_waiter_destroy_status release_status = route_waiter_entries_interests_release(waiter, supervisor, now);
	if (release_status != ROUTE_WAITER_DESTROY_OK) {
		status = route_waiter_status_from_destroy(release_status);
	}
	waiter->status = status;
	return status;
}

/* section: functions (exported) */
route_waiter_completion_status route_waiter_completion_observe(route_waiter *waiter, const resolver_supervisor_completion *completion) {
	if (waiter == NULL || completion == NULL || completion->entry == NULL || !timeutil_valid(&completion->response.completed_at)
		|| completion->response.query_type != resolver_cache_entry_query_type(completion->entry) || completion->response.status < RESOLVER_IPC_LOOKUP_OK
		|| completion->response.status > RESOLVER_IPC_LOOKUP_TRUNCATED || completion->response.status == RESOLVER_IPC_LOOKUP_TEMPORARY_ERROR) {
		return ROUTE_WAITER_COMPLETION_BAD_ARGUMENT;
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
			return ROUTE_WAITER_COMPLETION_BAD_ARGUMENT;
	}
	route_waiter_entry *entry = route_waiter_entry_find(waiter, completion->entry);
	if (entry == NULL) {
		return ROUTE_WAITER_COMPLETION_IGNORED;
	}
	entry->completion_pending = false;
	entry->interest = false;
	if (!route_waiter_entry_overlay_reset(entry, waiter, &completion->response.completed_at) || completion->publication == RESOLVER_CACHE_PUBLISH_STORED) {
		return ROUTE_WAITER_COMPLETION_OK;
	}
	if (waiter->snapshot.srv_failover && (completion->publication == RESOLVER_CACHE_PUBLISH_LIMIT || completion->response.status == RESOLVER_IPC_LOOKUP_LIMIT)) {
		entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_LIMIT;
		return ROUTE_WAITER_COMPLETION_OK;
	}
	if (waiter->snapshot.srv_failover && (completion->publication == RESOLVER_CACHE_PUBLISH_MEMORY || completion->response.status == RESOLVER_IPC_LOOKUP_MEMORY)) {
		entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_MEMORY;
		return ROUTE_WAITER_COMPLETION_OK;
	}
	if (completion->publication != RESOLVER_CACHE_PUBLISH_TRANSIENT || completion->response.status != RESOLVER_IPC_LOOKUP_OK) {
		entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE;
		return ROUTE_WAITER_COMPLETION_OK;
	}
	uint16_t query_type = completion->response.query_type;
	if (query_type == ns_t_a || query_type == ns_t_aaaa) {
		size_t record_count = completion->response.payload.address.address_count;
		void *records = NULL;
		route_waiter_completion_status copy_status = route_waiter_entry_overlay_records_copy(entry, record_count, DNS_ADDRESS_RECORD_LIMIT,
			sizeof(*completion->response.payload.address.addresses), completion->response.payload.address.addresses, &records);
		if (copy_status != ROUTE_WAITER_COMPLETION_OK) {
			return copy_status;
		}
		entry->overlay.addresses = records;
		entry->overlay.address_count = record_count;
	} else if (query_type == ns_t_srv) {
		size_t record_count = completion->response.payload.srv.record_count;
		void *records = NULL;
		route_waiter_completion_status copy_status = route_waiter_entry_overlay_records_copy(entry, record_count, DNS_SRV_RECORD_LIMIT,
			sizeof(*completion->response.payload.srv.records), completion->response.payload.srv.records, &records);
		if (copy_status != ROUTE_WAITER_COMPLETION_OK) {
			return copy_status;
		}
		entry->overlay.srv_records = records;
		entry->overlay.srv_record_count = record_count;
	} else {
		entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE;
		return ROUTE_WAITER_COMPLETION_BAD_ARGUMENT;
	}
	entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_POSITIVE;
	return ROUTE_WAITER_COMPLETION_OK;
}

route_waiter_create_status route_waiter_create(route_generation *generation, const char *vhost, const p_proxy *inbound_proxy, const struct timespec *now, route_waiter **result) {
	if (generation == NULL || vhost == NULL || inbound_proxy == NULL || !timeutil_valid(now) || result == NULL || *result != NULL
		|| LISTENER_ROUTE_WAIT_TIMEOUT_SEC == 0 || (inbound_proxy->family != AF_INET && inbound_proxy->family != AF_INET6)
		|| inbound_proxy->srcaddr.family != inbound_proxy->family || inbound_proxy->dstaddr.family != inbound_proxy->family
		|| inbound_proxy->srcaddr.err != NET_OK || inbound_proxy->dstaddr.err != NET_OK) {
		return ROUTE_WAITER_CREATE_BAD_ARGUMENT;
	}
	size_t vhost_size = strlen(vhost);
	if (vhost_size >= ROUTE_ENDPOINT_TEXT_SIZE) {
		return ROUTE_WAITER_CREATE_LIMIT;
	}
	struct timespec deadline;
	if (!timeutil_add_seconds(now, LISTENER_ROUTE_WAIT_TIMEOUT_SEC, &deadline)) {
		return ROUTE_WAITER_CREATE_TIME;
	}
	route_waiter *waiter = calloc(1, sizeof(*waiter));
	if (waiter == NULL) {
		return ROUTE_WAITER_CREATE_MEMORY;
	}
	if (!route_generation_retain(generation)) {
		free(waiter);
		return ROUTE_WAITER_CREATE_LIMIT;
	}
	waiter->deadline = deadline;
	waiter->generation = generation;
	waiter->inbound_proxy = *inbound_proxy;
	waiter->status = ROUTE_WAITER_PENDING;
	memcpy(waiter->vhost, vhost, vhost_size + 1U);
	*result = waiter;
	return ROUTE_WAITER_CREATE_OK;
}

bool route_waiter_deadline(const route_waiter *waiter, struct timespec *result) {
	if (waiter == NULL || result == NULL) {
		return false;
	}
	*result = waiter->deadline;
	return true;
}

route_waiter_destroy_status route_waiter_destroy(route_waiter *waiter, resolver_supervisor *supervisor, const struct timespec *now) {
	if (waiter == NULL) {
		return ROUTE_WAITER_DESTROY_OK;
	}
	route_waiter_destroy_status result = ROUTE_WAITER_DESTROY_OK;
	for (size_t entry_index = 0; entry_index < ROUTE_ENDPOINT_REQUIREMENT_LIMIT; entry_index++) {
		route_waiter_destroy_status status = route_waiter_entry_clear(&waiter->entries[entry_index], supervisor, now);
		result = route_waiter_destroy_status_merge(result, status);
	}
	route_endpoint_snapshot_destroy(&waiter->snapshot);
	route_generation_release(waiter->generation);
	free(waiter);
	return result;
}

void route_waiter_dispose(route_waiter *waiter) {
	if (waiter == NULL) {
		return;
	}
	for (size_t entry_index = 0; entry_index < ROUTE_ENDPOINT_REQUIREMENT_LIMIT; entry_index++) {
		route_waiter_entry_dispose(&waiter->entries[entry_index]);
	}
	route_endpoint_snapshot_destroy(&waiter->snapshot);
	route_generation_release(waiter->generation);
	free(waiter);
}

route_waiter_status route_waiter_progress(route_waiter *waiter, resolver_supervisor *supervisor, const struct timespec *now) {
	if (waiter == NULL || supervisor == NULL || now == NULL) {
		return ROUTE_WAITER_BAD_ARGUMENT;
	}
	if (!timeutil_valid(now)) {
		return ROUTE_WAITER_TIME;
	}
	if (waiter->status != ROUTE_WAITER_PENDING) {
		return waiter->status;
	}
	for (size_t iteration = 0; iteration < ROUTE_WAITER_PROGRESS_ITERATION_LIMIT; iteration++) {
		route_endpoint_requirements requirements;
		const route_endpoint_overlay *overlays = route_waiter_entry_overlays_link(waiter);
		route_endpoint_select_status endpoint_status = route_endpoint_evaluate(waiter->generation, waiter->vhost, now, &waiter->inbound_proxy, overlays, &waiter->progress, &requirements,
			&waiter->snapshot);
		route_waiter_status status = route_waiter_status_from_endpoint(endpoint_status);
		if (status != ROUTE_WAITER_PENDING) {
			return route_waiter_terminal_set(waiter, status, supervisor, now);
		}
		status = route_waiter_entries_reconcile(waiter, &requirements, supervisor, now);
		if (status != ROUTE_WAITER_PENDING) {
			return route_waiter_terminal_set(waiter, status, supervisor, now);
		}
		if (timeutil_compare(now, &waiter->deadline) >= 0) {
			return route_waiter_terminal_set(waiter, ROUTE_WAITER_TIMEOUT, supervisor, now);
		}
		bool reevaluate = false;
		for (size_t requirement_index = 0; requirement_index < requirements.count; requirement_index++) {
			if (!requirements.items[requirement_index].pending) {
				continue;
			}
			route_waiter_entry *entry = route_waiter_entry_find(waiter, requirements.items[requirement_index].entry);
			if (entry == NULL) {
				return route_waiter_terminal_set(waiter, ROUTE_WAITER_BAD_ARGUMENT, supervisor, now);
			}
			if (entry->overlay.status != ROUTE_ENDPOINT_OVERLAY_NONE || entry->interest || entry->completion_pending) {
				continue;
			}
			resolver_supervisor_schedule_status schedule_status = resolver_supervisor_entry_schedule_interactive(supervisor, entry->entry, now);
			switch (schedule_status) {
				case RESOLVER_SUPERVISOR_SCHEDULE_STARTED:
				case RESOLVER_SUPERVISOR_SCHEDULE_COALESCED:
					entry->interest = true;
					break;
				case RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE:
					entry->completion_pending = true;
					break;
				case RESOLVER_SUPERVISOR_SCHEDULE_FRESH:
					reevaluate = true;
					break;
				case RESOLVER_SUPERVISOR_SCHEDULE_LIMIT:
				case RESOLVER_SUPERVISOR_SCHEDULE_MEMORY:
					if (waiter->snapshot.srv_failover) {
						entry->overlay.status = schedule_status == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT ? ROUTE_ENDPOINT_OVERLAY_LIMIT : ROUTE_ENDPOINT_OVERLAY_MEMORY;
					} else {
						entry->overlay.status = ROUTE_ENDPOINT_OVERLAY_UNAVAILABLE;
					}
					reevaluate = true;
					break;
				case RESOLVER_SUPERVISOR_SCHEDULE_IO:
					return route_waiter_terminal_set(waiter, ROUTE_WAITER_IO, supervisor, now);
				case RESOLVER_SUPERVISOR_SCHEDULE_TIME:
					return route_waiter_terminal_set(waiter, ROUTE_WAITER_TIME, supervisor, now);
				case RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT:
				default:
					return route_waiter_terminal_set(waiter, ROUTE_WAITER_BAD_ARGUMENT, supervisor, now);
			}
		}
		if (!reevaluate) {
			return ROUTE_WAITER_PENDING;
		}
	}
	return route_waiter_terminal_set(waiter, ROUTE_WAITER_BAD_ARGUMENT, supervisor, now);
}

bool route_waiter_snapshot_take(route_waiter *waiter, route_endpoint_snapshot *result) {
	if (waiter == NULL || result == NULL || waiter->status == ROUTE_WAITER_PENDING || waiter->snapshot_taken
		|| (waiter->status != ROUTE_WAITER_READY && waiter->snapshot.configured_address[0] == '\0' && waiter->snapshot.target_name[0] == '\0')) {
		return false;
	}
	route_endpoint_snapshot_move(result, &waiter->snapshot);
	waiter->snapshot_taken = true;
	return true;
}

const route_endpoint_progress *route_waiter_supplements(const route_waiter *waiter) {
	if (waiter == NULL || waiter->status != ROUTE_WAITER_READY || !waiter->snapshot_taken || waiter->progress.supplement_count == 0) {
		return NULL;
	}
	return &waiter->progress;
}
