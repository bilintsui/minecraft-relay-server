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

/* section: defines */
#define CONNECTION_ATTEMPT_LIMIT	128U

#define CONNECTION_CONNECT_BOUNDS	4U
#define CONNECTION_CONNECT_BOUNDS_MS	{ 10U, 50U, 250U, 1000U }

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
	uint8_t outcomes[CONNECTION_CONNECT_PENDING];
	uint8_t within[CONNECTION_CONNECT_BOUNDS];
	uint8_t samples;
} connection_connect_totals;
typedef struct {
	/* Group wide fields to avoid alignment padding in each family's report. */
	uint64_t connect_sum_us[2];
	uint64_t relay_us;
	net_relay_bytes bytes;
	uint32_t count;
	connection_connect_totals connect[2];
	uint8_t attempted_targets;
	uint8_t winner_attempt;
	uint8_t winner_target;
	uint8_t srv_limited;
	uint8_t srv_unavailable;
	uint8_t budget_limited;
	uint8_t client_cancelled;
	uint8_t relay;
	uint8_t local_reply_sent;
} connection_result;
typedef struct {
	connection_result result;
	struct timespec phase_start;
	size_t winner;
	uint64_t dial_ms;
} connection_observation;

/* section: functions (exported) */
connection_connect_outcome connection_observation_connect_error(int error);
void connection_observation_relay_begin(connection_observation *observation);
void connection_observation_relay_end(connection_observation *observation, connection_relay_outcome outcome);

#endif
