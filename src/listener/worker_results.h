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
#include <time.h>

/* section: headers (project) */
#include "../connection/observation.h"
#include "../connection/setup_long.h"
#include "../route/table.h"
#include "metrics.h"

/* section: types */
typedef struct {
	connection_result observation;
	time_t disconnected_at;
	net_relay_error relay_error;
	uint32_t setup;
} listener_worker_result;
typedef struct {
	route_activity *activity;
	pid_t pid;
	uint64_t id;
	net_addrbundle client;
	connection_proxy_provenance proxy;
	char *log_filename;
	uint8_t log_level;
	listener_worker_result result;
	bool received;
	bool terminal_logged;
	bool exited;
	int wait_status;
} listener_worker_slot;

/* section: functions (exported) */
void listener_worker_results_collect(int fd, listener_worker_slot *slots, size_t count, listener_metrics_state *metrics);
void listener_worker_results_send(int fd, uint64_t id, const listener_worker_result *result);

#endif
