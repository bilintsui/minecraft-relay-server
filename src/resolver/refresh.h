/*
 * resolver/refresh.h: Listener-owned proactive DNS scheduling
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_RESOLVER_REFRESH_H_INCLUDED_

#define _MRS_RESOLVER_REFRESH_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "cache.h"
#include "supervisor.h"

/* section: types */
typedef struct resolver_refresh resolver_refresh;
typedef struct {
	uint64_t backoff_current;
	uint64_t completed_total;
	uint64_t entries_current;
	uint64_t failed_total;
	uint64_t pending_current;
	uint64_t saturation_total;
	uint64_t transient_current;
} resolver_refresh_metrics;

/* section: functions (exported) */
/* Mark all eligible keys with require(), then commit once. Unmarked keys lose only the scheduler's interest. */
bool resolver_refresh_commit(resolver_refresh *state, resolver_supervisor *supervisor, const struct timespec *now);
resolver_refresh *resolver_refresh_create(void);
/* Destroy after detaching the supervisor or tearing it down, before destroying the cache. */
void resolver_refresh_destroy(resolver_refresh *state);
/* In a forked worker, release inherited storage without accessing the listener cache. */
void resolver_refresh_dispose_in_child(resolver_refresh *state);
void resolver_refresh_metrics_get(const resolver_refresh *state, const struct timespec *now, resolver_refresh_metrics *result);
void resolver_refresh_observe(void *context, resolver_cache_entry *entry, resolver_supervisor_refresh_event event, const struct timespec *now);
/* During reconciliation keep outstanding one-time lookups and cooldowns for eligible owner/target pairs. This never initiates work. */
void resolver_refresh_preserve(resolver_refresh *state, const resolver_cache_entry *owner, const resolver_cache_entry *entry);
/* Reduce a caller-supplied absolute deadline. A zero timespec means no deadline yet. */
bool resolver_refresh_process(resolver_refresh *state, resolver_supervisor *supervisor, const struct timespec *now, struct timespec *deadline);
bool resolver_refresh_require(resolver_refresh *state, resolver_cache_entry *entry, const struct timespec *now);
/* Request missing families after selection. A full window or local pressure simply skips this optional work. */
bool resolver_refresh_supplement(resolver_refresh *state, const resolver_cache_entry *owner, resolver_cache_entry *ipv4, resolver_cache_entry *ipv6, const struct timespec *now);
/* A failed or transient owner no longer keeps its expired dependencies alive. */
bool resolver_refresh_unavailable(resolver_refresh *state, const resolver_cache_entry *entry, const struct timespec *now);

#endif
