/*
 * connection/observation.c: Measure completed connect and relay phases
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "../timeutil.h"

/* section: headers (self) */
#include "observation.h"

/* section: functions (local) */
static struct timespec observation_clock(void) {
	int saved_errno = errno;
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
		now.tv_sec = 0;
		now.tv_nsec = -1;
	}
	errno = saved_errno;
	return now;
}

static uint64_t observation_elapsed_us(const struct timespec *start) {
	struct timespec now = observation_clock();
	uint64_t ns;
	return timeutil_elapsed_ns(start, &now, &ns) ? ns / UINT64_C(1000) : UINT64_MAX;
}

/* section: functions (exported) */
void connection_observation_connect_begin(connection_observation *observation, sa_family_t family) {
	observation->result.count = 1;
	observation->result.attempts[0].family = family;
	observation->result.attempts[0].outcome = CONNECTION_CONNECT_PENDING;
	observation->phase_start = observation_clock();
}

void connection_observation_connect_end(connection_observation *observation, connection_connect_outcome outcome) {
	if (observation->result.attempts[0].outcome == CONNECTION_CONNECT_PENDING) {
		observation->result.attempts[0].elapsed_us = observation_elapsed_us(&observation->phase_start);
		observation->result.attempts[0].outcome = outcome;
		observation->dial_ms = observation->result.attempts[0].elapsed_us / 1000U;
	}
}

connection_connect_outcome connection_observation_connect_error(int error) {
	if (error == ECONNREFUSED) {
		return CONNECTION_CONNECT_REFUSED;
	}
	return error == ETIMEDOUT ? CONNECTION_CONNECT_TIMEOUT : CONNECTION_CONNECT_ERROR;
}

void connection_observation_relay_begin(connection_observation *observation) {
	observation->result.relay = CONNECTION_RELAY_ACTIVE;
	observation->phase_start = observation_clock();
}

void connection_observation_relay_end(connection_observation *observation, connection_relay_outcome outcome) {
	if (observation->result.relay == CONNECTION_RELAY_ACTIVE) {
		observation->result.relay_us = observation_elapsed_us(&observation->phase_start);
		observation->result.relay = outcome;
	}
}
