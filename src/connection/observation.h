/*
 * connection/observation.h: Completed backend connection and relay observations
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

#ifndef _MRS_CONNECTION_OBSERVATION_H_INCLUDED_

#define _MRS_CONNECTION_OBSERVATION_H_INCLUDED_

/* section: headers (library) */
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "../network.h"
#include "../route/candidates.h"

/* section: types */
typedef enum {
	CONNECTION_CONNECT_NONE,
	CONNECTION_CONNECT_OK,
	CONNECTION_CONNECT_REFUSED,
	CONNECTION_CONNECT_TIMEOUT,
	CONNECTION_CONNECT_ERROR,
	CONNECTION_CONNECT_CANCELLED,
	CONNECTION_CONNECT_PENDING
} connection_connect_outcome;
typedef enum {
	CONNECTION_RELAY_NONE,
	CONNECTION_RELAY_CLOSED,
	CONNECTION_RELAY_IDLE,
	CONNECTION_RELAY_ERROR,
	CONNECTION_RELAY_INTERRUPTED,
	CONNECTION_RELAY_ACTIVE
} connection_relay_outcome;
typedef struct {
	uint32_t family;
	uint32_t outcome;
	uint64_t elapsed_us;
} connection_attempt;
typedef struct {
	connection_attempt attempts[ROUTE_CANDIDATE_LIMIT];
	uint32_t count;
	uint16_t budget_limited;
	uint16_t client_cancelled;
	uint32_t relay;
	uint32_t local_reply_sent;
	uint64_t relay_us;
	net_relay_bytes bytes;
} connection_result;
typedef struct {
	connection_result result;
	struct timespec phase_start;
	size_t winner;
	uint64_t dial_ms;
} connection_observation;

/* section: functions (exported) */
void connection_observation_connect_begin(connection_observation *observation, sa_family_t family);
void connection_observation_connect_end(connection_observation *observation, connection_connect_outcome outcome);
connection_connect_outcome connection_observation_connect_error(int error);
void connection_observation_relay_begin(connection_observation *observation);
void connection_observation_relay_end(connection_observation *observation, connection_relay_outcome outcome);

#endif
