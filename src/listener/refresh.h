/*
 * listener/refresh.h: Current-generation DNS refresh demand
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_LISTENER_REFRESH_H_INCLUDED_

#define _MRS_LISTENER_REFRESH_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <time.h>

/* section: headers (project) */
#include "../route/endpoint.h"
#include "../route/table.h"

/* section: types */
struct listener_context;

/* section: functions (exported) */
bool listener_refresh_prepare(struct listener_context *context, const route_table *routes);
bool listener_refresh_process(struct listener_context *context, const struct timespec *now, struct timespec *deadline);
bool listener_refresh_publish(struct listener_context *context, const struct timespec *now);
/* Update reservations without admitting new background lookups. */
bool listener_refresh_reconcile(struct listener_context *context, const struct timespec *now);
/* Register backup address lookups only after successful snapshot extraction from a ready waiter. */
bool listener_refresh_supplement(struct listener_context *context, const route_endpoint_snapshot *endpoint, const route_endpoint_progress *progress, const struct timespec *now);

#endif
