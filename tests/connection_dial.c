/*
 * tests/connection_dial.c: Deterministic dial scheduling and descriptor ownership
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "connection/dial.h"
#include "network.h"

/* section: defines */
#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

/* section: global variables */
static bool clock_failed;
static int completion_error;
static bool immediate_success;
static long launch_delay;
static int launch_error;
static long milliseconds;
static int registration_error;
static int socket_error;
static bool stop_clock;
static size_t watched;

/* section: functions (local) */
static int watch_change(void *owner, size_t index, int fd, bool add) {
	(void)owner;
	(void)index;
	if (fcntl(fd, F_GETFD) == -1) {
		return -1;
	}
	if (add) {
		if (registration_error) {
			errno = registration_error;
			return -1;
		}
		watched++;
	} else {
		watched--;
	}
	return 0;
}

static int test_initial_limits(void) {
	const int errors[] = { EMFILE, ENFILE, ENOMEM, ENOBUFS };
	for (size_t count = 1; count <= 2; count++) {
		route_endpoint_snapshot endpoint = { .dial.count = count, .port = 25565 };
		endpoint.dial.items[0].family = AF_INET;
		for (size_t i = 0; i < 6; i++) {
			connection_dial dial;
			connection_observation observation = { 0 };
			socket_error = i < 4 ? errors[i] : 0;
			launch_error = i == 4 ? ENOBUFS : 0;
			registration_error = i == 5 ? ENOMEM : 0;
			CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
			dial.watch = watch_change;
			CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_FAILED);
			CHECK(observation.result.count == 1 && observation.result.budget_limited == (count > 1));
			CHECK(observation.result.connect[0].outcomes[CONNECTION_CONNECT_ERROR] == 1);
			CHECK(!dial.pending && !watched && dial.sockets[0] < 0 && dial.winner < 0);
		}
	}
	registration_error = 0;
	return 0;
}

static int test_launch_timing(void) {
	route_endpoint_snapshot endpoint = { .dial.count = 2, .port = 25565 };
	endpoint.dial.items[0].family = AF_INET6;
	endpoint.dial.items[1].family = AF_INET;
	for (int scenario = 0; scenario < 4; scenario++) {
		connection_observation observation = { 0 };
		connection_dial dial;
		size_t available = 1;
		CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
		dial.available = &available;
		dial.watch = watch_change;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT);
		milliseconds = 250;
		stop_clock = scenario == 0;
		immediate_success = scenario >= 2;
		launch_error = immediate_success ? 0 : ECONNREFUSED;
		launch_delay = scenario == 3 ? 4749 : 4750;
		connection_dial_status status = connection_dial_step(&dial, 0);
		CHECK(observation.result.count == 2 && !dial.pending && available == 1 && !watched);
		const connection_connect_totals *attempts = observation.result.connect;
		CHECK(attempts[0].samples == !stop_clock && observation.result.connect_sum_us[0] == (stop_clock ? 0 : (uint64_t)launch_delay * 1000U));
		if (scenario == 3) {
			CHECK(status == CONNECTION_DIAL_CONNECTED && close(dial.winner) == 0);
			CHECK(attempts[1].outcomes[CONNECTION_CONNECT_CANCELLED] == 1 && attempts[0].outcomes[CONNECTION_CONNECT_OK] == 1);
		} else {
			CHECK(status == CONNECTION_DIAL_FAILED && dial.winner < 0);
			CHECK(attempts[1].outcomes[stop_clock ? CONNECTION_CONNECT_ERROR : CONNECTION_CONNECT_TIMEOUT] == 1);
			CHECK(attempts[0].outcomes[immediate_success ? CONNECTION_CONNECT_TIMEOUT : CONNECTION_CONNECT_REFUSED] == 1);
			CHECK(attempts[1].samples == !stop_clock && observation.result.connect_sum_us[1] == (stop_clock ? 0 : 5000000U));
		}
		clock_failed = immediate_success = stop_clock = false;
		launch_delay = milliseconds = 0;
		launch_error = 0;
	}
	return 0;
}

/* section: functions (exported) */
int __wrap_clock_gettime(clockid_t clock, struct timespec *now) {
	(void)clock;
	if (clock_failed) {
		errno = EIO;
		return -1;
	}
	*now = (struct timespec){ .tv_sec = milliseconds / 1000, .tv_nsec = milliseconds % 1000 * 1000000 };
	return 0;
}

net_connect_status net_connect_nonblocking(const net_addr *address, in_port_t port, int *fd) {
	(void)address;
	(void)port;
	milliseconds += launch_delay;
	clock_failed = stop_clock;
	if (socket_error || launch_error) {
		errno = socket_error ? socket_error : launch_error;
		return socket_error ? NET_CONNECT_INTERNAL : NET_CONNECT_FAILURE;
	}
	*fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
	return *fd < 0 ? NET_CONNECT_INTERNAL : (immediate_success ? NET_CONNECT_OK : NET_CONNECT_PENDING);
}

net_connect_status net_connect_nonblocking_complete(int fd) {
	(void)fd;
	errno = completion_error;
	return completion_error ? NET_CONNECT_FAILURE : NET_CONNECT_OK;
}

/* section: functions (entry point) */
int main(void) {
	CHECK(test_initial_limits() == 0);
	CHECK(test_launch_timing() == 0);
	route_endpoint_snapshot endpoint = { .dial.count = 4, .port = 25565 };
	for (size_t i = 0; i < endpoint.dial.count; i++) {
		endpoint.dial.items[i].family = i % 2 ? AF_INET : AF_INET6;
	}
	connection_dial dial;
	connection_observation observation = { 0 };
	size_t available = 3;
	CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
	dial.available = &available;
	dial.watch = watch_change;
	CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT);
	milliseconds = 249;
	CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && observation.result.count == 1);
	milliseconds = 250;
	CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && watched == 2 && available == 2);
	completion_error = ECONNREFUSED;
	CHECK(connection_dial_step(&dial, 2) == CONNECTION_DIAL_WAIT && available == 3);
	milliseconds = 259;
	CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && observation.result.count == 2);
	milliseconds = 260;
	launch_error = ENETUNREACH;
	CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && observation.result.count == 3);
	CHECK(connection_dial_step(&dial, 2) == CONNECTION_DIAL_WAIT && dial.pending == 1 && watched == 1);
	milliseconds = 270;
	CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && dial.pending == 1 && watched == 1);
	milliseconds = 1200;
	completion_error = 0;
	CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_CONNECTED && observation.winner == 0 && observation.dial_ms == 1200);
	CHECK(watched == 0 && available == 3 && observation.result.connect_sum_us[1] == 1200000 && close(dial.winner) == 0);

	for (int scenario = 0; scenario < 5; scenario++) {
		observation = (connection_observation){ 0 };
		milliseconds = launch_error = 0;
		available = scenario == 0 ? 0 : 3;
		CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
		dial.available = &available;
		dial.watch = watch_change;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT);
		milliseconds = 250;
		socket_error = scenario == 1 ? EMFILE : 0;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT);
		socket_error = 0;
		if (scenario <= 1) {
			CHECK(observation.result.count == 1);
			CHECK(dial.pending == 1 && observation.result.budget_limited && dial.next.tv_sec == 5);
			if (scenario == 0) {
				completion_error = ECONNREFUSED;
				CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_WAIT);
				completion_error = 0;
				CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && observation.result.count == 2);
			}
			CHECK(connection_dial_step(&dial, scenario == 0 ? 2 : 1) == CONNECTION_DIAL_CONNECTED && close(dial.winner) == 0);
		} else {
			milliseconds = 900;
			CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && dial.pending == 3);
			milliseconds = 1150;
			CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && dial.pending == 4 && available == 0);
			if (scenario == 2) {
				CHECK(connection_dial_step(&dial, 6) == CONNECTION_DIAL_CONNECTED && observation.winner == 1 && close(dial.winner) == 0);
				CHECK(observation.result.connect[1].outcomes[CONNECTION_CONNECT_CANCELLED] == 2);
			} else if (scenario == 3) {
				milliseconds = 5000;
				CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_FAILED && observation.result.connect[1].outcomes[CONNECTION_CONNECT_TIMEOUT] == 2);
			} else {
				connection_dial_cancel(&dial, CONNECTION_CONNECT_CANCELLED);
			}
			CHECK(available == 3);
		}
		CHECK(!watched && !dial.pending);
	}
	return 0;
}
