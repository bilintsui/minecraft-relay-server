/*
 * connection/dial.c: Race addresses within serial targets under one absolute deadline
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
static const route_candidates *dial_candidates(const connection_dial *dial) {
	return dial->target ? &dial->endpoint->backups[dial->target - 1].dial : &dial->endpoint->dial;
}

static void dial_complete(connection_dial *dial, size_t index, connection_connect_outcome outcome, const struct timespec *now) {
	static const unsigned int bounds_ms[CONNECTION_CONNECT_BOUNDS] = CONNECTION_CONNECT_BOUNDS_MS;
	connection_result *result = &dial->observation->result;
	size_t family = dial_candidates(dial)->items[index].family == AF_INET ? 0 : 1;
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
		dial->watched[index] = false;
	}
	if (--dial->pending > 0 && dial->available != NULL) {
		(*dial->available)++;
	}
	dial->sockets[index] = -1;
	if (outcome == CONNECTION_CONNECT_OK) {
		dial->winner = fd;
		dial->observation->winner = index;
		result->winner_attempt = (uint8_t)(dial->serial[index] - 1);
		result->winner_target = (uint8_t)dial->target;
	} else {
		close(fd);
	}
}

static connection_dial_status dial_finish(connection_dial *dial, connection_connect_outcome outcome, const struct timespec *now) {
	connection_observation *observation = dial->observation;
	dial->stopped = true;
	for (size_t i = 0; i < dial->launched; i++) {
		if (dial->sockets[i] >= 0) {
			dial_complete(dial, i, outcome, now);
		}
	}
	uint64_t ns;
	if (observation->result.count && timeutil_elapsed_ns(&dial->first, now, &ns)) {
		observation->dial_ms = ns / 1000000U;
	}
	return dial->winner >= 0 ? CONNECTION_DIAL_CONNECTED : CONNECTION_DIAL_FAILED;
}

static bool dial_has_more(const connection_dial *dial) {
	return dial->launched < dial_candidates(dial)->count || dial->target < dial->endpoint->backup_count;
}

static bool dial_local_limit(int error) {
	return error == EMFILE || error == ENFILE || error == ENOMEM || error == ENOBUFS || error == EADDRNOTAVAIL;
}

/* A confirmed failure can advance the next start, but never bypass minimum spacing, even across targets. */
static connection_dial_status dial_schedule(connection_dial *dial, const struct timespec *now, unsigned int delay) {
	connection_result *result = &dial->observation->result;
	bool more = dial_has_more(dial);
	if (!dial->pending && (dial->stopped || !more || result->count >= CONNECTION_ATTEMPT_LIMIT)) {
		struct timespec earliest;
		if (!dial->stopped && timeutil_add_milliseconds(&dial->started[dial->launched - 1], CONNECTION_DIAL_MIN_MS, &earliest) && timeutil_compare(&earliest, &dial->deadline) < 0) {
			result->srv_unavailable = !more && dial->endpoint->srv_failover && dial->endpoint->srv_missing && result->count < CONNECTION_ATTEMPT_LIMIT;
			result->srv_limited = more;
		}
		return dial_finish(dial, CONNECTION_CONNECT_ERROR, now);
	}
	if (dial->stopped || result->count >= CONNECTION_ATTEMPT_LIMIT || (dial->pending && dial->launched == dial_candidates(dial)->count)
		|| !timeutil_add_milliseconds(&dial->started[dial->launched - 1], delay, &dial->next) || timeutil_compare(&dial->next, &dial->deadline) > 0) {
		dial->next = dial->deadline;
	}
	return CONNECTION_DIAL_WAIT;
}

/* A family-specific socket failure may leave the next candidate usable. A failed getsockopt call is handled separately. */
static bool dial_socket_recoverable(int error) {
	return error == EAFNOSUPPORT || error == EPROTONOSUPPORT || error == EACCES || error == EPERM;
}

static connection_dial_status dial_start(connection_dial *dial, struct timespec now) {
	connection_result *result = &dial->observation->result;
	if (dial->launched == dial_candidates(dial)->count) {
		dial->target++;
		dial->launched = 0;
	}
	size_t index = dial->launched;
	if (dial->pending && dial->available != NULL && !*dial->available) {
		result->budget_limited = 1;
		/* A completion frees a slot and rearms the timer. Never spin waiting for quota. */
		dial->next = dial->deadline;
		return CONNECTION_DIAL_WAIT;
	}
	const net_addr *address = &dial_candidates(dial)->items[index];
	in_port_t port = dial->target ? dial->endpoint->backups[dial->target - 1].port : dial->endpoint->port;
	int fd = -1;
	net_connect_status status = net_connect_nonblocking(address, port, &fd);
	int error = errno;
	/* Preserve the initial family error even if socket creation fails. Only count additional sockets that started. */
	if (result->count && status == NET_CONNECT_INTERNAL && dial_local_limit(error)) {
		result->budget_limited = 1;
		dial->stopped = true;
		dial->next = dial->deadline;
		return dial->pending ? CONNECTION_DIAL_WAIT : dial_finish(dial, CONNECTION_CONNECT_ERROR, &now);
	}
	dial->started[index] = now;
	if (!result->count) {
		dial->first = now;
		result->winner_attempt = UINT8_MAX;
		result->winner_target = UINT8_MAX;
	}
	if (!index) {
		result->attempted_targets++;
	}
	dial->launched++;
	dial->serial[index] = ++result->count;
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
			return dial_schedule(dial, &now, CONNECTION_DIAL_DELAY_MS);
		}
		error = errno;
		dial_complete(dial, index, CONNECTION_CONNECT_ERROR, &now);
	}
	if (status == NET_CONNECT_PENDING || dial_local_limit(error)) {
		result->budget_limited |= dial_local_limit(error) && (result->count > 1 || dial_has_more(dial));
		dial->stopped = true;
	} else if (status == NET_CONNECT_BAD_ARGUMENT || (status == NET_CONNECT_INTERNAL && !dial_socket_recoverable(error))) {
		dial->stopped = true;
	}
	return dial_schedule(dial, &now, CONNECTION_DIAL_MIN_MS);
}

/* section: functions (exported) */
void connection_dial_cancel(connection_dial *dial, connection_connect_outcome reason) {
	if (dial->pending || (dial->observation && !dial->stopped)) {
		struct timespec now;
		(void)dial_finish(dial, reason, clock_gettime(CLOCK_MONOTONIC, &now) == 0 ? &now : NULL);
	}
}

bool connection_dial_init(connection_dial *dial, const route_endpoint_snapshot *endpoint, connection_observation *observation, unsigned int timeout_seconds) {
	observation->winner = SIZE_MAX;
	*dial = (connection_dial){ .endpoint = endpoint, .observation = observation, .winner = -1 };
	for (size_t i = 0; i < ROUTE_CANDIDATE_LIMIT; i++) {
		dial->sockets[i] = -1;
	}
	if (!endpoint->dial.count || endpoint->dial.count > ROUTE_CANDIDATE_LIMIT || endpoint->backup_count >= DNS_SRV_RECORD_LIMIT
		|| (endpoint->backup_count && (!endpoint->srv_failover || !endpoint->backups))) {
		return false;
	}
	for (size_t i = 0; i < endpoint->backup_count; i++) {
		if (!endpoint->backups[i].dial.count || endpoint->backups[i].dial.count > ROUTE_CANDIDATE_LIMIT) {
			return false;
		}
	}
	return clock_gettime(CLOCK_MONOTONIC, &dial->next) == 0 && timeutil_add_seconds(&dial->next, timeout_seconds, &dial->deadline);
}

connection_dial_status connection_dial_step(connection_dial *dial, unsigned int ready) {
	if (dial->stopped && !dial->pending) {
		return dial->winner >= 0 ? CONNECTION_DIAL_CONNECTED : CONNECTION_DIAL_FAILED;
	}
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
		return dial_finish(dial, CONNECTION_CONNECT_ERROR, NULL);
	}
	if (timeutil_compare(&now, &dial->deadline) >= 0) {
		return dial_finish(dial, CONNECTION_CONNECT_TIMEOUT, &now);
	}
	bool failed = false;
	for (size_t i = 0; i < dial->launched; i++) {
		if (!(ready & (1U << i)) || dial->sockets[i] < 0) {
			continue;
		}
		net_connect_status status = net_connect_nonblocking_complete(dial->sockets[i]);
		int error = errno;
		if (status == NET_CONNECT_OK) {
			if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
				return dial_finish(dial, CONNECTION_CONNECT_ERROR, NULL);
			}
			if (timeutil_compare(&now, &dial->deadline) >= 0) {
				return dial_finish(dial, CONNECTION_CONNECT_TIMEOUT, &now);
			}
			dial_complete(dial, i, CONNECTION_CONNECT_OK, &now);
			return dial_finish(dial, CONNECTION_CONNECT_CANCELLED, &now);
		}
		if (status != NET_CONNECT_FAILURE) {
			dial->stopped = true;
		} else if (dial_local_limit(error)) {
			dial->observation->result.budget_limited |= dial_has_more(dial);
			dial->stopped = true;
		}
		dial_complete(dial, i, status == NET_CONNECT_FAILURE ? connection_observation_connect_error(error) : CONNECTION_CONNECT_ERROR, &now);
		failed = true;
	}
	if (failed) {
		return dial_schedule(dial, &now, CONNECTION_DIAL_MIN_MS);
	}
	/* epoll dispatches all collected completions before its timer pass. */
	if (ready == 0 && timeutil_compare(&now, &dial->next) >= 0) {
		return dial_start(dial, now);
	}
	return CONNECTION_DIAL_WAIT;
}
