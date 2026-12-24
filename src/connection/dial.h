/*
 * connection/dial.h: Shared nonblocking backend connection attempts
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_CONNECTION_DIAL_H_INCLUDED_

#define _MRS_CONNECTION_DIAL_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "../route/endpoint.h"
#include "observation.h"

/* section: types */
typedef enum {
	CONNECTION_DIAL_WAIT,
	CONNECTION_DIAL_CONNECTED,
	CONNECTION_DIAL_FAILED
} connection_dial_status;
typedef int (*connection_dial_watch)(void *owner, size_t index, int fd, bool add);
typedef struct {
	const route_endpoint_snapshot *endpoint;
	connection_observation *observation;
	size_t *available;
	connection_dial_watch watch;
	void *owner;
	struct timespec deadline;
	struct timespec first;
	struct timespec next;
	struct timespec started[ROUTE_CANDIDATE_LIMIT];
	int sockets[ROUTE_CANDIDATE_LIMIT];
	unsigned int serial[ROUTE_CANDIDATE_LIMIT];
	bool watched[ROUTE_CANDIDATE_LIMIT];
	size_t pending;
	size_t launched;
	size_t target;
	bool stopped;
	int winner;
} connection_dial;

/* section: functions (exported) */
void connection_dial_cancel(connection_dial *dial, connection_connect_outcome reason);
bool connection_dial_init(connection_dial *dial, const route_endpoint_snapshot *endpoint, connection_observation *observation, unsigned int timeout_seconds);
/* Ready bits identify slots in the current target. Check the saved serial before setting a bit. A zero mask advances the launch timer. */
connection_dial_status connection_dial_step(connection_dial *dial, unsigned int ready);

#endif
