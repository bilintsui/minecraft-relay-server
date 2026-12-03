/*
 * listener/worker_results.h: Bounded worker completion reporting
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

#ifndef _MRS_LISTENER_WORKER_RESULTS_H_INCLUDED_

#define _MRS_LISTENER_WORKER_RESULTS_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

/* section: headers (project) */
#include "../connection/observation.h"
#include "metrics.h"

/* section: types */
typedef struct {
	pid_t pid;
	uint64_t id;
	bool received;
	bool exited;
} listener_worker_slot;

/* section: functions (exported) */
void listener_worker_results_collect(int fd, listener_worker_slot *slots, size_t count, listener_metrics_state *metrics);
void listener_worker_results_send(int fd, uint64_t id, const connection_result *result);

#endif
