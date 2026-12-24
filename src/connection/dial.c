/*
 * connection/dial.c: Stagger same-target TCP attempts under one absolute deadline
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "../network.h"
#include "../route/candidates.h"
#include "../route/endpoint.h"
#include "../timeutil.h"

/* section: headers (self) */
#include "dial.h"

/* section: defines */
#ifndef CONNECTION_DIAL_DELAY_MS
#define CONNECTION_DIAL_DELAY_MS	250U
#endif
#define CONNECTION_DIAL_MIN_MS	10U

#if CONNECTION_DIAL_DELAY_MS < CONNECTION_DIAL_MIN_MS
#error "Connection attempts must start at least ten milliseconds apart."
#endif

/* section: functions (local) */
static void dial_complete(connection_dial *dial, size_t index, connection_connect_outcome outcome, const struct timespec *now) {
	static const unsigned int bounds_ms[CONNECTION_CONNECT_BOUNDS] = CONNECTION_CONNECT_BOUNDS_MS;
	connection_result *result = &dial->observation->result;
	size_t family = dial->endpoint->dial.items[index].family == AF_INET ? 0 : 1;
	connection_connect_totals *connect = &result->connect[family];
	connect->outcomes[outcome]++;
	uint64_t ns;
	if (timeutil_elapsed_ns(&dial->started[index], now, &ns)) {
		uint64_t us = ns / 1000U;
		result->connect_sum_us[family] += us;
		connect->samples++;
		for (size_t i = 0; i < CONNECTION_CONNECT_BOUNDS; i++) {
			connect->within[i] += us <= UINT64_C(1000) * bounds_ms[i];
		}
	}
	if (dial->sockets[index] < 0) {
		return;
	}
	int fd = dial->sockets[index];
	if (dial->watch != NULL && dial->watched[index]) {
		(void)dial->watch(dial->owner, index, fd, false);
	}
	if (--dial->pending > 0 && dial->available != NULL) {
		(*dial->available)++;
	}
	dial->sockets[index] = -1;
	if (outcome == CONNECTION_CONNECT_OK) {
		dial->winner = fd;
		dial->observation->winner = index;
		result->winner_attempt = (uint8_t)index;
		result->winner_target = 0;
	} else {
		close(fd);
	}
}

static connection_dial_status dial_finish(connection_dial *dial, connection_connect_outcome outcome, const struct timespec *now) {
	connection_observation *observation = dial->observation;
	for (size_t i = 0; i < observation->result.count; i++) {
		if (dial->sockets[i] >= 0) {
			dial_complete(dial, i, outcome, now);
		}
	}
	uint64_t ns;
	if (observation->result.count && timeutil_elapsed_ns(&dial->started[0], now, &ns)) {
		observation->dial_ms = ns / 1000000U;
	}
	return dial->winner >= 0 ? CONNECTION_DIAL_CONNECTED : CONNECTION_DIAL_FAILED;
}

static bool dial_local_limit(int error) {
	return error == EMFILE || error == ENFILE || error == ENOMEM || error == ENOBUFS;
}

/* A confirmed failure can advance the next start, but never bypass minimum spacing. */
static void dial_schedule(connection_dial *dial, unsigned int delay) {
	size_t count = dial->observation->result.count;
	if (count >= dial->limit || !timeutil_add_milliseconds(&dial->started[count - 1], delay, &dial->next) || timeutil_compare(&dial->next, &dial->deadline) > 0) {
		dial->next = dial->deadline;
	}
}

static connection_dial_status dial_start(connection_dial *dial, struct timespec now) {
	connection_result *result = &dial->observation->result;
	size_t index = result->count;
	if (dial->pending && dial->available != NULL && !*dial->available) {
		result->budget_limited = 1;
		/* A completion frees a slot and rearms the timer. Never spin waiting for quota. */
		dial->next = dial->deadline;
		return CONNECTION_DIAL_WAIT;
	}
	const net_addr *address = &dial->endpoint->dial.items[index];
	int fd = -1;
	net_connect_status status = net_connect_nonblocking(address, dial->endpoint->port, &fd);
	int error = errno;
	/* Preserve the initial family error even if socket creation fails. Only count additional sockets that started. */
	if (index > 0 && status == NET_CONNECT_INTERNAL && dial_local_limit(error)) {
		result->budget_limited = 1;
		dial->limit = index;
		dial->next = dial->deadline;
		return dial->pending ? CONNECTION_DIAL_WAIT : dial_finish(dial, CONNECTION_CONNECT_ERROR, &now);
	}
	dial->started[index] = now;
	if (index == 0) {
		result->attempted_targets = 1;
		result->winner_attempt = UINT8_MAX;
		result->winner_target = UINT8_MAX;
	}
	result->count++;
	if (fd >= 0) {
		dial->sockets[index] = fd;
		if (dial->pending++ > 0 && dial->available != NULL) {
			(*dial->available)--;
		}
	}
	bool timed = clock_gettime(CLOCK_MONOTONIC, &now) == 0;
	/* A synchronous failure has no live socket for dial_finish() to settle. Preserve its actual result even if the clock fails. */
	if (fd < 0) {
		dial_complete(dial, index, connection_observation_connect_error(error), timed ? &now : NULL);
	}
	if (!timed) {
		return dial_finish(dial, CONNECTION_CONNECT_ERROR, NULL);
	}
	/* Require the same absolute deadline for both immediate and readiness-based success. */
	if (timeutil_compare(&now, &dial->deadline) >= 0) {
		return dial_finish(dial, CONNECTION_CONNECT_TIMEOUT, &now);
	}
	if (status == NET_CONNECT_OK) {
		dial_complete(dial, index, CONNECTION_CONNECT_OK, &now);
		return dial_finish(dial, CONNECTION_CONNECT_CANCELLED, &now);
	}
	if (status == NET_CONNECT_PENDING) {
		if (dial->watch == NULL || dial->watch(dial->owner, index, fd, true) == 0) {
			dial->watched[index] = dial->watch != NULL;
			dial_schedule(dial, CONNECTION_DIAL_DELAY_MS);
			return CONNECTION_DIAL_WAIT;
		}
		dial_complete(dial, index, CONNECTION_CONNECT_ERROR, &now);
	}
	if (status == NET_CONNECT_PENDING || dial_local_limit(error)) {
		result->budget_limited |= index > 0 || result->count < dial->limit;
		dial->limit = result->count;
	}
	dial_schedule(dial, CONNECTION_DIAL_MIN_MS);
	return dial->pending || result->count < dial->limit ? CONNECTION_DIAL_WAIT : dial_finish(dial, CONNECTION_CONNECT_ERROR, &now);
}

/* section: functions (exported) */
void connection_dial_cancel(connection_dial *dial, connection_connect_outcome reason) {
	if (dial->pending) {
		struct timespec now;
		(void)dial_finish(dial, reason, clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? &now : NULL);
	}
}

bool connection_dial_init(connection_dial *dial, const route_endpoint_snapshot *endpoint, connection_observation *observation, unsigned int timeout_seconds) {
	observation->winner = SIZE_MAX;
	*dial = (connection_dial){ .endpoint = endpoint, .observation = observation, .limit = endpoint->dial.count, .winner = -1 };
	for (size_t i = 0; i < ROUTE_CANDIDATE_LIMIT; i++) {
		dial->sockets[i] = -1;
	}
	return dial->limit > 0 && dial->limit <= ROUTE_CANDIDATE_LIMIT && clock_gettime(CLOCK_MONOTONIC, &dial->next) == 0 && timeutil_add_seconds(&dial->next, timeout_seconds, &dial->deadline);
}

connection_dial_status connection_dial_step(connection_dial *dial, unsigned int ready) {
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
		return dial_finish(dial, CONNECTION_CONNECT_ERROR, NULL);
	}
	if (timeutil_compare(&now, &dial->deadline) >= 0) {
		return dial_finish(dial, CONNECTION_CONNECT_TIMEOUT, &now);
	}
	connection_result *result = &dial->observation->result;
	for (size_t i = 0; i < result->count; i++) {
		if (!(ready & (1U << i)) || dial->sockets[i] < 0) {
			continue;
		}
		net_connect_status status = net_connect_nonblocking_complete(dial->sockets[i]);
		int error = errno;
		if (status == NET_CONNECT_OK) {
			dial_complete(dial, i, CONNECTION_CONNECT_OK, &now);
			return dial_finish(dial, CONNECTION_CONNECT_CANCELLED, &now);
		}
		if (dial_local_limit(error)) {
			result->budget_limited |= result->count < dial->limit;
			dial->limit = result->count;
		}
		dial_complete(dial, i, connection_observation_connect_error(error), &now);
		dial_schedule(dial, CONNECTION_DIAL_MIN_MS);
	}
	if (result->count == dial->limit && !dial->pending) {
		return dial_finish(dial, CONNECTION_CONNECT_ERROR, &now);
	}
	/* epoll dispatches all collected completions before its timer pass. */
	if (ready == 0 && result->count < dial->limit && timeutil_compare(&now, &dial->next) >= 0) {
		return dial_start(dial, now);
	}
	return CONNECTION_DIAL_WAIT;
}
