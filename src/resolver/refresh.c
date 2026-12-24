/*
 * resolver/refresh.c: Expiry heap and admission budget for proactive lookups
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
#define REFRESH_TOKEN_MS	250U

/* Refresh and retry intervals */
#define REFRESH_MIN_MS		5000U
#define REFRESH_MAX_MS		300000U

/* section: types */
typedef struct refresh_key {
	resolver_cache_entry *entry;
	struct timespec due;
	size_t heap_index;
	struct refresh_key *next;
	uint32_t backoff_ms;
	bool interest;
	bool required;
	bool suspended;
} refresh_key;
/* The listener allocates this pool only when a route enables refresh. Touch slots on demand. Each live key holds one cache reference, bounding the pool by the cache entry limit. */
struct resolver_refresh {
	refresh_key *buckets[RESOLVER_CACHE_ENTRY_LIMIT];
	refresh_key *heap[RESOLVER_CACHE_ENTRY_LIMIT];
	refresh_key keys[RESOLVER_CACHE_ENTRY_LIMIT];
	size_t allocated;
	refresh_key *free_list;
	size_t heap_size;
	resolver_refresh_metrics metrics;
	struct timespec refill;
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

static void refresh_heap_move(resolver_refresh *state, size_t index, refresh_key *key) {
	state->heap[index] = key;
	key->heap_index = index;
}

static void refresh_heap_place(resolver_refresh *state, size_t index, refresh_key *key) {
	while (index > 0 && refresh_before(key, state->heap[(index - 1) / 2])) {
		size_t parent = (index - 1) / 2;
		refresh_heap_move(state, index, state->heap[parent]);
		index = parent;
	}
	while (2 * index + 1 < state->heap_size) {
		size_t child = 2 * index + 1;
		if (child + 1 < state->heap_size && refresh_before(state->heap[child + 1], state->heap[child])) {
			child++;
		}
		if (!refresh_before(state->heap[child], key)) {
			break;
		}
		refresh_heap_move(state, index, state->heap[child]);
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
	if (index < --state->heap_size) {
		refresh_heap_place(state, index, state->heap[state->heap_size]);
	}
}

static void refresh_heap_set(resolver_refresh *state, refresh_key *key, const struct timespec *due) {
	key->due = *due;
	size_t index = key->heap_index == SIZE_MAX ? state->heap_size++ : key->heap_index;
	refresh_heap_place(state, index, key);
}

static void refresh_next(resolver_refresh *state, refresh_key *key, const struct timespec *now) {
	struct timespec completed, expires, floor;
	key->backoff_ms = 0;
	key->suspended = false;
	if (!resolver_cache_entry_deadlines(key->entry, &completed, &expires)) {
		refresh_heap_set(state, key, now);
	} else if (!timeutil_add_milliseconds(&completed, REFRESH_MIN_MS, &floor)) {
		state->time_error = true;
	} else {
		refresh_heap_set(state, key, timeutil_compare(&floor, &expires) > 0 ? &floor : &expires);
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

static void refresh_retry(resolver_refresh *state, refresh_key *key, const struct timespec *now) {
	uint32_t base = key->backoff_ms == 0 ? REFRESH_MIN_MS : 2 * key->backoff_ms;
	key->backoff_ms = base < REFRESH_MAX_MS ? base : REFRESH_MAX_MS;
	uint64_t seed = resolver_cache_entry_id(key->entry) * UINT64_C(2654435761) + (uint64_t)now->tv_nsec;
	uint32_t delay = key->backoff_ms * (80U + (uint32_t)(seed % 41U)) / 100U;
	struct timespec due;
	if (!timeutil_add_milliseconds(now, delay < REFRESH_MIN_MS ? REFRESH_MIN_MS : delay > REFRESH_MAX_MS ? REFRESH_MAX_MS : delay, &due)) {
		state->time_error = true;
	} else {
		refresh_heap_set(state, key, &due);
	}
}

/* section: functions (exported) */
bool resolver_refresh_commit(resolver_refresh *state, resolver_supervisor *supervisor, const struct timespec *now, bool reload) {
	for (size_t i = 0; i < state->allocated; i++) {
		refresh_key *key = &state->keys[i];
		if (key->entry == NULL) {
			continue;
		}
		if (key->required) {
			key->required = false;
			if (reload && key->suspended) {
				refresh_next(state, key, now);
			}
			continue;
		}
		if (key->interest) {
			resolver_supervisor_release_status status = resolver_supervisor_entry_refresh_release(supervisor, key->entry, now);
			if (status != RESOLVER_SUPERVISOR_RELEASE_OK && status != RESOLVER_SUPERVISOR_RELEASE_SATISFIED) {
				errno = status == RESOLVER_SUPERVISOR_RELEASE_IO ? EIO : status == RESOLVER_SUPERVISOR_RELEASE_TIME ? EOVERFLOW : EINVAL;
				return false;
			}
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
			resolver_cache_entry_release(state->keys[i].entry);
		}
		free(state);
	}
}

void resolver_refresh_metrics_get(const resolver_refresh *state, const struct timespec *now, resolver_refresh_metrics *result) {
	*result = state == NULL ? (resolver_refresh_metrics){ 0 } : state->metrics;
	if (state != NULL) {
		for (size_t i = 0; i < state->heap_size; i++) {
			refresh_key *key = state->heap[i];
			if (timeutil_compare(&key->due, now) <= 0) {
				result->pending_current++;
			} else if (key->backoff_ms != 0) {
				result->backoff_current++;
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
		/* An atomic send may have waited for EPOLLOUT. Refill up to actual dispatch before charging it. */
		if (!refresh_refill(state, now)) {
			state->time_error = true;
		} else if (state->tokens != 0) {
			state->tokens--;
		}
		return;
	}
	if (key->interest && event != RESOLVER_SUPERVISOR_REFRESH_DEFERRED && event != RESOLVER_SUPERVISOR_REFRESH_PRESSURE) {
		uint64_t *counter = event == RESOLVER_SUPERVISOR_REFRESH_FAILED ? &state->metrics.failed_total : &state->metrics.completed_total;
		(void)metrics_counter_add(counter, 1, &state->metrics.saturation_total);
	}
	key->interest = false;
	key->suspended = false;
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
			refresh_heap_remove(state, key);
			key->backoff_ms = 0;
			key->suspended = true;
			break;
		case RESOLVER_SUPERVISOR_REFRESH_DISPATCHED:
			break;
	}
}

bool resolver_refresh_process(resolver_refresh *state, resolver_supervisor *supervisor, const struct timespec *now, struct timespec *deadline) {
	if (state->time_error || !refresh_refill(state, now)) {
		errno = EOVERFLOW;
		return false;
	}
	for (size_t calls = 0; state->heap_size != 0; calls++) {
		refresh_key *key = state->heap[0];
		if (calls == REFRESH_BATCH_LIMIT || timeutil_compare(&key->due, now) > 0) {
			refresh_deadline_reduce(deadline, &key->due);
			break;
		}
		/* Admission can dispatch or fail synchronously. Establish ownership before the observer runs. */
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
	refresh_key *key = refresh_find(state, entry);
	if (key == NULL) {
		if (state->free_list != NULL) {
			key = state->free_list;
			state->free_list = key->next;
		} else if (state->allocated < RESOLVER_CACHE_ENTRY_LIMIT) {
			key = &state->keys[state->allocated++];
		} else {
			errno = EINVAL;
			return false;
		}
		if (!resolver_cache_entry_retain(entry)) {
			key->next = state->free_list;
			state->free_list = key;
			errno = EINVAL;
			return false;
		}
		refresh_key **bucket = refresh_bucket(state, entry);
		*key = (refresh_key){ .entry = entry, .heap_index = SIZE_MAX, .next = *bucket };
		*bucket = key;
		state->metrics.entries_current++;
		refresh_next(state, key, now);
	}
	key->required = true;
	if (state->time_error) {
		errno = EOVERFLOW;
		return false;
	}
	return true;
}

bool resolver_refresh_unavailable(resolver_refresh *state, const resolver_cache_entry *entry, const struct timespec *now) {
	const refresh_key *key = refresh_find(state, entry);
	return key != NULL && (key->backoff_ms != 0 || key->suspended) && resolver_cache_entry_fresh_status(entry, now) != RESOLVER_CACHE_VIEW_FRESH_POSITIVE;
}
