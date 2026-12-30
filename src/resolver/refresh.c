/*
 * resolver/refresh.c: Expiry heaps and admission budget for proactive lookups
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <time.h>

/* section: headers (project) */
#include "../metrics.h"
#include "../timeutil.h"

/* section: headers (self) */
#include "refresh.h"

/* section: defines */
/* Scheduling budget */
#define REFRESH_BATCH_LIMIT	16U
#define REFRESH_BURST		8U
#define REFRESH_CLEANUP_LIMIT	64U
#define REFRESH_PERIODIC_SHARE	3U
#define REFRESH_SUPPLEMENT_NAMES	4U
#define REFRESH_TOKEN_MS	250U

/* Refresh and retry intervals */
#define REFRESH_MIN_MS		5000U
#define REFRESH_MAX_MS		300000U

/* section: types */
typedef enum {
	REFRESH_PERIODIC,
	REFRESH_SUPPLEMENTAL,
	REFRESH_CLASS_COUNT
} refresh_class;
typedef struct refresh_key {
	resolver_cache_entry *entry;
	struct timespec due;
	struct timespec not_before;
	struct timespec transient_due;
	size_t heap_index;
	struct refresh_key *next;
	struct refresh_request *requests;
	uint32_t backoff_ms;
	refresh_class heap;
	bool eligible;
	bool interest;
	bool periodic;
	bool required;
	uint8_t transient_stage;
} refresh_key;
/* Index each outstanding address lookup both by its SRV owner (four shared names) and by key (one publication satisfies every owner). */
typedef struct refresh_request {
	uint64_t owner;
	uint64_t name;
	struct timespec expires;
	refresh_key *key;
	struct refresh_request *by_owner;
	struct refresh_request **owner_link;
	struct refresh_request *by_key;
	bool required;
} refresh_request;
/* At most one supplemental heap head can yield mid-scan. The checked prefix stays valid up to its earliest owner expiry. */
typedef struct {
	refresh_key *key;
	refresh_request **link;
	struct timespec expires;
} refresh_scan;
/* The listener allocates this pool only when a route enables refresh. Touch slots on demand. Each live key holds one cache reference, bounding the pool by the cache entry limit. */
struct resolver_refresh {
	refresh_key *buckets[RESOLVER_CACHE_ENTRY_LIMIT];
	refresh_key *heap[RESOLVER_CACHE_ENTRY_LIMIT];
	refresh_key keys[RESOLVER_CACHE_ENTRY_LIMIT];
	refresh_request *requests[RESOLVER_CACHE_ENTRY_LIMIT];
	size_t allocated;
	refresh_key *free_list;
	size_t heap_size[REFRESH_CLASS_COUNT];
	resolver_refresh_metrics metrics;
	struct timespec refill;
	refresh_scan scan;
	unsigned periodic_streak;
	unsigned tokens;
	bool time_error;
};

/* section: functions (local) */
static bool refresh_before(const refresh_key *left, const refresh_key *right) {
	int order = timeutil_compare(&left->due, &right->due);
	return order < 0 || (order == 0 && resolver_cache_entry_id(left->entry) < resolver_cache_entry_id(right->entry));
}

static refresh_key **refresh_bucket(resolver_refresh *state, const resolver_cache_entry *entry) {
	return &state->buckets[resolver_cache_entry_id(entry) % RESOLVER_CACHE_ENTRY_LIMIT];
}

static void refresh_clear_transient(refresh_key *key) {
	key->transient_stage = 0;
	key->transient_due = (struct timespec){ 0 };
}

static void refresh_deadline_reduce(struct timespec *deadline, const struct timespec *candidate) {
	if ((deadline->tv_sec == 0 && deadline->tv_nsec == 0) || timeutil_compare(candidate, deadline) < 0) {
		*deadline = *candidate;
	}
}

static refresh_key *refresh_find(resolver_refresh *state, const resolver_cache_entry *entry) {
	for (refresh_key *key = *refresh_bucket(state, entry); key != NULL; key = key->next) {
		if (key->entry == entry) {
			return key;
		}
	}
	return NULL;
}

static refresh_key *refresh_get(resolver_refresh *state, resolver_cache_entry *entry) {
	refresh_key *key = refresh_find(state, entry);
	if (key != NULL) {
		return key;
	}
	if (state->free_list != NULL) {
		key = state->free_list;
		state->free_list = key->next;
	} else if (state->allocated < RESOLVER_CACHE_ENTRY_LIMIT) {
		key = &state->keys[state->allocated++];
	} else {
		errno = EINVAL;
		return NULL;
	}
	if (!resolver_cache_entry_retain(entry)) {
		key->next = state->free_list;
		state->free_list = key;
		errno = EINVAL;
		return NULL;
	}
	refresh_key **bucket = refresh_bucket(state, entry);
	*key = (refresh_key){ .entry = entry, .heap_index = SIZE_MAX, .next = *bucket };
	*bucket = key;
	state->metrics.entries_current++;
	return key;
}

/* Logical indices grow from opposite ends. Each retained cache key occupies at most one slot across both heaps. */
static refresh_key **refresh_heap_slot(resolver_refresh *state, refresh_class heap, size_t index) {
	return &state->heap[heap == REFRESH_PERIODIC ? index : RESOLVER_CACHE_ENTRY_LIMIT - 1 - index];
}

static void refresh_heap_move(resolver_refresh *state, size_t index, refresh_key *key) {
	*refresh_heap_slot(state, key->heap, index) = key;
	key->heap_index = index;
}

static void refresh_heap_place(resolver_refresh *state, size_t index, refresh_key *key) {
	refresh_class heap = key->heap;
	size_t size = state->heap_size[heap];
	while (index > 0) {
		size_t parent = (index - 1) / 2;
		refresh_key *above = *refresh_heap_slot(state, heap, parent);
		if (!refresh_before(key, above)) {
			break;
		}
		refresh_heap_move(state, index, above);
		index = parent;
	}
	while (2 * index + 1 < size) {
		size_t child = 2 * index + 1;
		refresh_key *below = *refresh_heap_slot(state, heap, child);
		if (child + 1 < size && refresh_before(*refresh_heap_slot(state, heap, child + 1), below)) {
			below = *refresh_heap_slot(state, heap, ++child);
		}
		if (!refresh_before(below, key)) {
			break;
		}
		refresh_heap_move(state, index, below);
		index = child;
	}
	refresh_heap_move(state, index, key);
}

static void refresh_heap_remove(resolver_refresh *state, refresh_key *key) {
	if (key->heap_index == SIZE_MAX) {
		return;
	}
	size_t index = key->heap_index;
	key->heap_index = SIZE_MAX;
	size_t last = --state->heap_size[key->heap];
	refresh_key **slot = refresh_heap_slot(state, key->heap, last);
	if (index < last) {
		refresh_heap_place(state, index, *slot);
	}
	*slot = NULL;
}

static void refresh_heap_set(resolver_refresh *state, refresh_key *key, const struct timespec *due) {
	refresh_class heap = key->requests == NULL ? REFRESH_PERIODIC : REFRESH_SUPPLEMENTAL;
	if (key->heap != heap) {
		refresh_heap_remove(state, key);
		key->heap = heap;
	}
	key->due = *due;
	size_t index = key->heap_index == SIZE_MAX ? state->heap_size[heap]++ : key->heap_index;
	refresh_heap_place(state, index, key);
}

static refresh_key *refresh_heap_top(resolver_refresh *state, refresh_class heap) {
	return state->heap_size[heap] == 0 ? NULL : *refresh_heap_slot(state, heap, 0);
}

static uint64_t refresh_jitter(const refresh_key *key, const struct timespec *now, uint32_t base, uint32_t maximum, uint8_t stage) {
	uint64_t seed = resolver_cache_entry_id(key->entry) * UINT64_C(2654435761) + (uint64_t)now->tv_nsec + stage * UINT64_C(2246822519);
	uint64_t delay = (uint64_t)base * (80U + seed % 41U) / 100U;
	return delay < REFRESH_MIN_MS ? REFRESH_MIN_MS : delay > maximum ? maximum : delay;
}

static void refresh_key_release(resolver_refresh *state, refresh_key *key) {
	if (state->scan.key == key) {
		state->scan = (refresh_scan){ 0 };
	}
	refresh_heap_remove(state, key);
	refresh_key **link = refresh_bucket(state, key->entry);
	while (*link != key) {
		link = &(*link)->next;
	}
	*link = key->next;
	resolver_cache_entry_release(key->entry);
	key->entry = NULL;
	key->next = state->free_list;
	state->free_list = key;
	state->metrics.entries_current--;
}

static void refresh_next(resolver_refresh *state, refresh_key *key, const struct timespec *now) {
	struct timespec completed, expires, floor;
	key->backoff_ms = 0;
	refresh_clear_transient(key);
	if (!resolver_cache_entry_deadlines(key->entry, &completed, &expires)) {
		if (key->periodic) {
			refresh_heap_set(state, key, now);
		} else {
			refresh_key_release(state, key);
		}
		return;
	}
	if (!timeutil_add_milliseconds(&completed, REFRESH_MIN_MS, &floor)) {
		state->time_error = true;
		return;
	}
	key->not_before = floor;
	if (key->periodic) {
		refresh_heap_set(state, key, timeutil_compare(&floor, &expires) > 0 ? &floor : &expires);
	} else if (timeutil_compare(&expires, &floor) < 0 && timeutil_compare(now, &floor) < 0) {
		/* The cache can discard a short-lived payload before another client requests the same key. */
		refresh_heap_remove(state, key);
	} else {
		refresh_key_release(state, key);
	}
}

static void refresh_pressure(resolver_refresh *state, refresh_key *key, const struct timespec *now) {
	struct timespec retry;
	if (!timeutil_add_seconds(now, 1, &retry)) {
		state->time_error = true;
	} else {
		refresh_heap_set(state, key, &retry);
	}
}

static bool refresh_refill(resolver_refresh *state, const struct timespec *now) {
	if (state->tokens == REFRESH_BURST) {
		state->refill = *now;
		return true;
	}
	uint64_t elapsed;
	if (!timeutil_elapsed_ns(&state->refill, now, &elapsed)) {
		return false;
	}
	uint64_t tokens = elapsed / (REFRESH_TOKEN_MS * UINT64_C(1000000));
	if (tokens >= REFRESH_BURST - state->tokens) {
		state->refill = *now;
		state->tokens = REFRESH_BURST;
		return true;
	}
	state->tokens += (unsigned)tokens;
	return timeutil_add_milliseconds(&state->refill, tokens * REFRESH_TOKEN_MS, &state->refill);
}

/* Only the due-key pass can yield. Reconciliation rechecks the entire list, and publication or teardown clears it. */
static bool refresh_requests_prune(resolver_refresh *state, refresh_key *key, const struct timespec *now, size_t *budget) {
	refresh_scan scan = { .key = key, .link = &key->requests };
	if (budget != NULL && state->scan.key == key && timeutil_compare(now, &state->scan.expires) < 0) {
		scan = state->scan;
	}
	while (*scan.link != NULL) {
		if (budget != NULL) {
			if (*budget == 0) {
				state->scan = scan;
				return false;
			}
			(*budget)--;
		}
		refresh_request *request = *scan.link;
		if (now != NULL && (budget != NULL || request->required) && timeutil_compare(now, &request->expires) < 0) {
			if (budget == NULL) {
				request->required = false;
			}
			refresh_deadline_reduce(&scan.expires, &request->expires);
			scan.link = &request->by_key;
			continue;
		}
		*request->owner_link = request->by_owner;
		if (request->by_owner != NULL) {
			request->by_owner->owner_link = request->owner_link;
		}
		*scan.link = request->by_key;
		free(request);
	}
	if (budget != NULL || state->scan.key == key) {
		state->scan = key->requests == NULL ? (refresh_scan){ 0 } : scan;
	}
	return true;
}

/* A one-time lookup leaves only a passive floor. A periodic recheck also respects its independent stage deadline. */
static void refresh_reschedule(resolver_refresh *state, refresh_key *key, const struct timespec *now, uint64_t delay) {
	if (!timeutil_add_milliseconds(now, delay, &key->not_before)) {
		state->time_error = true;
	} else if (key->periodic) {
		refresh_heap_set(state, key, timeutil_compare(&key->transient_due, &key->not_before) > 0 ? &key->transient_due : &key->not_before);
	} else {
		refresh_heap_remove(state, key);
	}
}

static void refresh_retry(resolver_refresh *state, refresh_key *key, const struct timespec *now) {
	uint32_t base = key->backoff_ms == 0 ? REFRESH_MIN_MS : 2 * key->backoff_ms;
	key->backoff_ms = base < REFRESH_MAX_MS ? base : REFRESH_MAX_MS;
	refresh_reschedule(state, key, now, refresh_jitter(key, now, key->backoff_ms, REFRESH_MAX_MS, 0));
}

static void refresh_transient(resolver_refresh *state, refresh_key *key, const struct timespec *now) {
	static const uint32_t delays[] = { REFRESH_MIN_MS, 30000U, 300000U, 1800000U, 7200000U, 21600000U };
	const size_t stages = sizeof(delays) / sizeof(delays[0]);
	key->backoff_ms = 0;
	/* Demand lookups can finish during the wait. Only a result at or after the original deadline advances the stage. */
	if (key->periodic && (key->transient_stage == 0 || timeutil_compare(now, &key->transient_due) >= 0)) {
		if (key->transient_stage < stages) {
			key->transient_stage++;
		}
		uint64_t delay = refresh_jitter(key, now, delays[key->transient_stage - 1], delays[stages - 1], key->transient_stage);
		if (!timeutil_add_milliseconds(now, delay, &key->transient_due)) {
			state->time_error = true;
			return;
		}
	}
	refresh_reschedule(state, key, now, REFRESH_MIN_MS);
}

/* section: functions (exported) */
bool resolver_refresh_commit(resolver_refresh *state, resolver_supervisor *supervisor, const struct timespec *now) {
	for (size_t i = 0; i < state->allocated; i++) {
		refresh_key *key = &state->keys[i];
		if (key->entry == NULL) {
			continue;
		}
		refresh_requests_prune(state, key, now, NULL);
		bool eligible = key->eligible;
		key->eligible = false;
		key->periodic = key->required;
		key->required = false;
		if (key->periodic) {
			if (key->requests == NULL && key->heap == REFRESH_SUPPLEMENTAL && key->heap_index != SIZE_MAX) {
				refresh_heap_set(state, key, &key->due);
			}
			continue;
		}
		refresh_clear_transient(key);
		if (key->requests != NULL) {
			continue;
		}
		if (key->interest) {
			resolver_supervisor_release_status status = resolver_supervisor_entry_refresh_release(supervisor, key->entry, now);
			if (status != RESOLVER_SUPERVISOR_RELEASE_OK && status != RESOLVER_SUPERVISOR_RELEASE_SATISFIED) {
				errno = status == RESOLVER_SUPERVISOR_RELEASE_IO ? EIO : status == RESOLVER_SUPERVISOR_RELEASE_TIME ? EOVERFLOW : EINVAL;
				return false;
			}
			key->interest = false;
		}
		/* A passive limit never wakes the listener. Keep the failure streak across cooldowns, reclaiming it after a long idle period. */
		refresh_heap_remove(state, key);
		if (!eligible || (timeutil_compare(now, &key->not_before) >= 0 && (key->backoff_ms == 0 || now->tv_sec - key->not_before.tv_sec >= (time_t)(REFRESH_MAX_MS / 1000U)))) {
			refresh_key_release(state, key);
		}
	}
	if (state->time_error) {
		errno = EOVERFLOW;
		return false;
	}
	return true;
}

resolver_refresh *resolver_refresh_create(void) {
	resolver_refresh *state = calloc(1, sizeof(*state));
	if (state != NULL) {
		state->tokens = REFRESH_BURST;
	}
	return state;
}

void resolver_refresh_destroy(resolver_refresh *state) {
	if (state != NULL) {
		for (size_t i = 0; i < state->allocated; i++) {
			refresh_requests_prune(state, &state->keys[i], NULL, NULL);
			resolver_cache_entry_release(state->keys[i].entry);
		}
		free(state);
	}
}

void resolver_refresh_dispose_in_child(resolver_refresh *state) {
	if (state == NULL) {
		return;
	}
	/* Each request is indexed twice. The owner chains cover them all without touching the key array. */
	for (size_t bucket = 0; bucket < RESOLVER_CACHE_ENTRY_LIMIT; bucket++) {
		refresh_request *request = state->requests[bucket];
		while (request != NULL) {
			refresh_request *next = request->by_owner;
			free(request);
			request = next;
		}
	}
	free(state);
}

void resolver_refresh_metrics_get(const resolver_refresh *state, const struct timespec *now, resolver_refresh_metrics *result) {
	*result = state == NULL ? (resolver_refresh_metrics){ 0 } : state->metrics;
	if (state != NULL) {
		for (size_t i = 0; i < state->allocated; i++) {
			const refresh_key *key = &state->keys[i];
			if (key->entry == NULL || key->interest) {
				continue;
			}
			bool guarded = timeutil_compare(&key->not_before, now) > 0;
			if (key->heap_index != SIZE_MAX && timeutil_compare(&key->due, now) <= 0) {
				result->pending_current++;
			} else if (key->backoff_ms != 0 && guarded && timeutil_compare(&key->not_before, &key->transient_due) >= 0) {
				result->backoff_current++;
			} else if (key->periodic && key->heap_index != SIZE_MAX && key->transient_stage != 0 && (guarded || timeutil_compare(&key->transient_due, now) > 0)) {
				/* Include the spacing guard after an early observation, but exclude admission pressure alone. */
				result->transient_current++;
			}
		}
	}
}

void resolver_refresh_observe(void *context, resolver_cache_entry *entry, resolver_supervisor_refresh_event event, const struct timespec *now) {
	resolver_refresh *state = context;
	refresh_key *key = refresh_find(state, entry);
	if (key == NULL) {
		return;
	}
	if (event == RESOLVER_SUPERVISOR_REFRESH_DISPATCHED) {
		/* The removed key retains its admission class until dispatch, even if an owner joins or leaves during EPOLLOUT. */
		if (key->heap == REFRESH_SUPPLEMENTAL) {
			state->periodic_streak = 0;
		} else if (state->periodic_streak < REFRESH_PERIODIC_SHARE) {
			state->periodic_streak++;
		}
		/* An atomic send may have waited for EPOLLOUT. Refill up to actual dispatch before charging it. */
		if (!refresh_refill(state, now)) {
			state->time_error = true;
		} else if (state->tokens != 0) {
			state->tokens--;
		}
		return;
	}
	if (event != RESOLVER_SUPERVISOR_REFRESH_DEFERRED && event != RESOLVER_SUPERVISOR_REFRESH_PRESSURE) {
		refresh_requests_prune(state, key, NULL, NULL);
		if (key->interest) {
			uint64_t *counter = event == RESOLVER_SUPERVISOR_REFRESH_FAILED ? &state->metrics.failed_total : &state->metrics.completed_total;
			(void)metrics_counter_add(counter, 1, &state->metrics.saturation_total);
		}
	}
	key->interest = false;
	switch (event) {
		case RESOLVER_SUPERVISOR_REFRESH_DEFERRED:
			refresh_heap_set(state, key, now);
			break;
		case RESOLVER_SUPERVISOR_REFRESH_FAILED:
			refresh_retry(state, key, now);
			break;
		case RESOLVER_SUPERVISOR_REFRESH_PRESSURE:
			refresh_pressure(state, key, now);
			break;
		case RESOLVER_SUPERVISOR_REFRESH_STORED:
			refresh_next(state, key, now);
			break;
		case RESOLVER_SUPERVISOR_REFRESH_TRANSIENT:
			refresh_transient(state, key, now);
			break;
		case RESOLVER_SUPERVISOR_REFRESH_DISPATCHED:
			break;
	}
}

void resolver_refresh_preserve(resolver_refresh *state, const resolver_cache_entry *owner, const resolver_cache_entry *entry) {
	refresh_key *key = refresh_find(state, entry);
	if (key == NULL) {
		return;
	}
	key->eligible = true;
	uint64_t id = resolver_cache_entry_id(owner);
	for (refresh_request *request = state->requests[id % RESOLVER_CACHE_ENTRY_LIMIT]; request != NULL; request = request->by_owner) {
		if (request->owner == id && request->key == key) {
			struct timespec completed;
			request->required = resolver_cache_entry_deadlines(owner, &completed, &request->expires);
			break;
		}
	}
}

bool resolver_refresh_process(resolver_refresh *state, resolver_supervisor *supervisor, const struct timespec *now, struct timespec *deadline) {
	if (state->time_error || !refresh_refill(state, now)) {
		errno = EOVERFLOW;
		return false;
	}
	size_t calls = 0, cleanup = REFRESH_CLEANUP_LIMIT;
	while (true) {
		refresh_key *periodic = refresh_heap_top(state, REFRESH_PERIODIC);
		refresh_key *supplement = refresh_heap_top(state, REFRESH_SUPPLEMENTAL);
		bool renewal_due = periodic != NULL && timeutil_compare(&periodic->due, now) <= 0;
		bool backup_due = supplement != NULL && timeutil_compare(&supplement->due, now) <= 0;
		bool use_backup = backup_due && (!renewal_due || state->periodic_streak == REFRESH_PERIODIC_SHARE);
		if (calls == REFRESH_BATCH_LIMIT || (!renewal_due && !backup_due) || (use_backup && !refresh_requests_prune(state, supplement, now, &cleanup))) {
			/* Quota yields immediately resume runnable work. Blocked admissions below have independent wake-ups. */
			if (periodic != NULL) {
				refresh_deadline_reduce(deadline, &periodic->due);
			}
			if (supplement != NULL) {
				refresh_deadline_reduce(deadline, &supplement->due);
			}
			break;
		}
		refresh_key *key = use_backup ? supplement : periodic;
		if (use_backup && key->requests == NULL) {
			if (key->periodic) {
				refresh_heap_set(state, key, &key->due);
			} else {
				refresh_key_release(state, key);
			}
			continue;
		}
		/* Admission can dispatch or fail synchronously. Establish ownership before the observer runs. */
		calls++;
		refresh_heap_remove(state, key);
		key->interest = true;
		resolver_supervisor_schedule_status status;
		if (!resolver_supervisor_entry_schedule_refresh(supervisor, key->entry, now, state->tokens != 0, &status)) {
			key->interest = false;
			refresh_heap_set(state, key, &key->due);
			if (state->tokens == 0) {
				struct timespec refill;
				if (!timeutil_add_milliseconds(&state->refill, REFRESH_TOKEN_MS, &refill)) {
					errno = EOVERFLOW;
					return false;
				}
				refresh_deadline_reduce(deadline, &refill);
			}
			/* A busy helper will wake the listener. Never arm a timer for an already blocked key. */
			break;
		}
		if (status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED || status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED) {
			continue;
		}
		key->interest = false;
		if (status == RESOLVER_SUPERVISOR_SCHEDULE_FRESH) {
			refresh_requests_prune(state, key, NULL, NULL);
			refresh_next(state, key, now);
		} else if (status == RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE) {
			/* Publication was already observed. Preserve retry history and let other keys progress while the listener drains this completion. */
			refresh_pressure(state, key, now);
		} else if (status == RESOLVER_SUPERVISOR_SCHEDULE_MEMORY || status == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT) {
			refresh_pressure(state, key, now);
			refresh_deadline_reduce(deadline, &key->due);
			break;
		} else {
			errno = status == RESOLVER_SUPERVISOR_SCHEDULE_IO ? EIO : status == RESOLVER_SUPERVISOR_SCHEDULE_TIME ? EOVERFLOW : EINVAL;
			return false;
		}
	}
	if (state->time_error) {
		errno = EOVERFLOW;
		return false;
	}
	return true;
}

bool resolver_refresh_require(resolver_refresh *state, resolver_cache_entry *entry, const struct timespec *now) {
	refresh_key *key = refresh_get(state, entry);
	if (key == NULL) {
		return false;
	}
	if (!key->periodic) {
		key->periodic = true;
		if (!key->interest && key->heap_index == SIZE_MAX) {
			if (key->backoff_ms != 0 || (timeutil_compare(now, &key->not_before) < 0 && resolver_cache_entry_fresh_status(entry, now) == RESOLVER_CACHE_VIEW_EMPTY)) {
				refresh_heap_set(state, key, &key->not_before);
			} else {
				refresh_next(state, key, now);
			}
		}
	}
	key->required = true;
	if (state->time_error) {
		errno = EOVERFLOW;
		return false;
	}
	return true;
}

bool resolver_refresh_supplement(resolver_refresh *state, const resolver_cache_entry *owner, resolver_cache_entry *ipv4, resolver_cache_entry *ipv6, const struct timespec *now) {
	struct timespec completed, expires;
	if (resolver_cache_entry_fresh_status(owner, now) != RESOLVER_CACHE_VIEW_FRESH_POSITIVE || !resolver_cache_entry_deadlines(owner, &completed, &expires)) {
		return true;
	}
	uint64_t id = resolver_cache_entry_id(owner), name = resolver_cache_entry_id(ipv4);
	refresh_request **bucket = &state->requests[id % RESOLVER_CACHE_ENTRY_LIMIT];
	uint64_t names[REFRESH_SUPPLEMENT_NAMES];
	size_t count = 0;
	bool reserved = false;
	resolver_cache_entry *entries[] = { ipv4, ipv6 };
	for (refresh_request *request = *bucket; request != NULL; request = request->by_owner) {
		if (request->owner != id) {
			continue;
		}
		if (request->name == name) {
			reserved = true;
			entries[request->key->entry == ipv4 ? 0 : 1] = NULL;
		}
		size_t i = 0;
		while (i < count && names[i] != request->name) {
			i++;
		}
		if (i == count) {
			names[count++] = request->name;
		}
	}
	if (!reserved && count >= REFRESH_SUPPLEMENT_NAMES) {
		return true;
	}
	for (size_t i = 0; i < 2; i++) {
		resolver_cache_entry *entry = entries[i];
		if (entry == NULL || resolver_cache_entry_fresh_status(entry, now) != RESOLVER_CACHE_VIEW_EMPTY) {
			continue;
		}
		refresh_key *key = refresh_find(state, entry);
		if (key != NULL && (key->transient_stage != 0 || timeutil_compare(now, &key->not_before) < 0)) {
			continue;
		}
		struct timespec end, floor;
		if (key == NULL && resolver_cache_entry_deadlines(entry, &completed, &end)) {
			if (!timeutil_add_milliseconds(&completed, REFRESH_MIN_MS, &floor)) {
				errno = EOVERFLOW;
				return false;
			}
			if (timeutil_compare(now, &floor) < 0) {
				continue;
			}
		}
		refresh_request *request = calloc(1, sizeof(*request));
		if (request == NULL) {
			continue;
		}
		if (key == NULL && (key = refresh_get(state, entry)) == NULL) {
			free(request);
			continue;
		}
		*request = (refresh_request){ .owner = id, .name = name, .expires = expires, .key = key, .by_key = key->requests, .by_owner = *bucket, .owner_link = bucket };
		key->requests = request;
		if (*bucket != NULL) {
			(*bucket)->owner_link = &request->by_owner;
		}
		*bucket = request;
		if (state->scan.key == key) {
			/* This newly validated owner precedes the cursor. Include it in the prefix validity bound. */
			refresh_deadline_reduce(&state->scan.expires, &expires);
		}
		if (!key->interest && key->heap_index == SIZE_MAX) {
			refresh_heap_set(state, key, now);
		} else if (key->heap_index != SIZE_MAX && key->heap == REFRESH_PERIODIC) {
			refresh_heap_set(state, key, &key->due);
		}
	}
	return true;
}

bool resolver_refresh_unavailable(resolver_refresh *state, const resolver_cache_entry *entry, const struct timespec *now) {
	const refresh_key *key = refresh_find(state, entry);
	return key != NULL && (key->backoff_ms != 0 || key->transient_stage != 0) && resolver_cache_entry_fresh_status(entry, now) != RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
}
