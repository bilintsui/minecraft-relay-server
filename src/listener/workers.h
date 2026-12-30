/*
 * listener/workers.h: Listener worker admission, fork handoff and reaping
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_LISTENER_WORKERS_H_INCLUDED_

#define _MRS_LISTENER_WORKERS_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

/* section: headers (project) */
#include "connection.h"
#include "events.h"
#include "socket.h"

/* section: defines */
#ifndef LISTENER_WORKER_TRIM_THRESHOLD_BYTES
#define LISTENER_WORKER_TRIM_THRESHOLD_BYTES	(1024U * 1024U)
#endif
#if LISTENER_WORKER_TRIM_THRESHOLD_BYTES < 0 || LISTENER_WORKER_TRIM_THRESHOLD_BYTES > SIZE_MAX
#error "The worker trim threshold must fit in size_t."
#endif

#ifdef __GLIBC_PREREQ
#define LISTENER_WORKER_TRIM_ENABLED	(__GLIBC_PREREQ(2, 33) && LISTENER_WORKER_TRIM_THRESHOLD_BYTES > 0)
#else
#define LISTENER_WORKER_TRIM_ENABLED	0
#endif

/* section: types */
struct listener_context;

/* section: functions (exported) */
void listener_workers_destroy(struct listener_context *context);
listener_connection_progress listener_workers_dispatch(listener_connection *connections, listener_connection *connection, listener_socket *listener, listener_events *events,
	pid_t listener_pid, struct listener_context *context, const struct timespec *now);
int listener_workers_reap(struct listener_context *context, bool stopping);
void listener_workers_session_init(struct listener_context *context);

#endif
