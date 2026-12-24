/*
 * listener_refresh_fault.c: Inject prewarm pressure and post-publication refresh failures
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* section: headers (project) */
#include "listener/generation.h"
#include "listener/refresh.h"
#include "resolver/cache.h"
#include "resolver/supervisor.h"
#include "route/generation_registry.h"

/* section: global variables */
static const char *publish_failure;

/* section: functions (exported) */
const char *__real_listener_generation_publish_error(route_generation_registry_publish_status status);
bool __real_listener_refresh_publish(struct listener_context *context, const struct timespec *now);
resolver_supervisor_schedule_status __real_resolver_supervisor_entry_schedule(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now);
route_generation_registry_publish_status __real_route_generation_registry_publish(route_generation_registry *registry, route_generation **next, resolver_supervisor *supervisor, const struct timespec *now);

const char *__wrap_listener_generation_publish_error(route_generation_registry_publish_status status) {
	/* The normal message exposes only errno. Check the typed status independently. */
	if (publish_failure != NULL) {
		route_generation_registry_publish_status expected = ROUTE_GENERATION_REGISTRY_PUBLISH_TIME;
		if (strcmp(publish_failure, "io") == 0) {
			expected = ROUTE_GENERATION_REGISTRY_PUBLISH_IO;
		} else if (strcmp(publish_failure, "invalid") == 0) {
			expected = ROUTE_GENERATION_REGISTRY_PUBLISH_BAD_ARGUMENT;
		}
		if (status != expected) {
			return "unexpected generation publication status";
		}
	}
	return __real_listener_generation_publish_error(status);
}

bool __wrap_listener_refresh_publish(struct listener_context *context, const struct timespec *now) {
	if (publish_failure == NULL) {
		return __real_listener_refresh_publish(context, now);
	}
	/* The registry failure must bypass this call entirely. Use a different error if it reaches us. */
	errno = strcmp(publish_failure, "time") == 0 ? EOVERFLOW : strcmp(publish_failure, "io") == 0 ? EIO : ENOMEM;
	return false;
}

resolver_supervisor_schedule_status __wrap_resolver_supervisor_entry_schedule(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	const char *pressure = getenv("MCRELAY_TEST_PREWARM_PRESSURE");
	if (pressure != NULL && strcmp(resolver_cache_entry_name(entry), "blocked.invalid") == 0) {
		return strcmp(pressure, "memory") == 0 ? RESOLVER_SUPERVISOR_SCHEDULE_MEMORY : RESOLVER_SUPERVISOR_SCHEDULE_LIMIT;
	}
	return __real_resolver_supervisor_entry_schedule(supervisor, entry, now);
}

route_generation_registry_publish_status __wrap_route_generation_registry_publish(route_generation_registry *registry, route_generation **next, resolver_supervisor *supervisor, const struct timespec *now) {
	bool replacing = route_generation_registry_active(registry) != NULL;
	route_generation_registry_publish_status status = __real_route_generation_registry_publish(registry, next, supervisor, now);
	if (replacing && status == ROUTE_GENERATION_REGISTRY_PUBLISH_OK) {
		publish_failure = getenv("MCRELAY_TEST_PUBLISH_FAILURE");
		if (publish_failure != NULL && strcmp(publish_failure, "registry") == 0) {
			return ROUTE_GENERATION_REGISTRY_PUBLISH_TIME;
		}
	}
	return status;
}
