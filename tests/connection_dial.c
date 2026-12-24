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
static long completion_delay;
static int completion_error;
static bool completion_internal;
static bool immediate_success;
static in_port_t last_port;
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

static int test_srv_cutoff(void) {
	route_endpoint_snapshot endpoint = { .port = 25565, .dial = { .count = 1, .items[0].family = AF_INET }, .srv_failover = true, .srv_missing = true };
	for (int elapsed = 4989; elapsed <= 4991; elapsed++) {
		connection_observation observation = { 0 };
		connection_dial dial;
		CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
		milliseconds = elapsed;
		launch_error = ECONNREFUSED;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_FAILED);
		CHECK(observation.result.srv_unavailable == (elapsed < 4990) && !observation.result.srv_limited);
		milliseconds = launch_error = 0;
	}
	return 0;
}

static int test_srv_limits(void) {
	static const struct {
		unsigned int targets, addresses, winner;
		bool missing, limited;
	} cases[] = {
		{ 3, 1, 1, true, false },
		{ 3, 1, 3, true, false },
		{ 2, 4, 4, false, false },
		{ 2, 4, 5, false, false },
		{ 33, 4, 65, true, false },
		{ 33, 4, 128, false, false },
		{ 128, 1, 128, false, false },
		{ 128, 1, 0, false, false },
		{ 32, 4, 0, false, false },
		{ 32, 4, 0, true, false },
		{ 33, 4, 0, true, true },
		{ 1, 1, 0, true, false },
		{ 2, 1, 0, true, false }
	};
	route_endpoint_target backups[DNS_SRV_RECORD_LIMIT - 1] = { 0 };
	for (size_t k = 0; k < sizeof(cases) / sizeof(cases[0]); k++) {
		const unsigned int width = cases[k].addresses;
		const unsigned int winner = cases[k].winner;
		route_endpoint_snapshot endpoint = {
			.port = 25600, .dial.count = width, .srv_failover = true, .srv_missing = cases[k].missing, .backup_count = cases[k].targets - 1, .backups = backups
		};
		for (size_t i = 0; i < width; i++) {
			endpoint.dial.items[i].family = AF_INET;
		}
		for (size_t i = 0; i < endpoint.backup_count; i++) {
			backups[i].port = endpoint.port + i + 1;
			backups[i].dial = endpoint.dial;
		}
		connection_observation observation = { 0 };
		connection_dial dial;
		const connection_result *result = &observation.result;
		unsigned int starts = winner ? winner : (cases[k].limited ? 128 : width * cases[k].targets);
		CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
		for (unsigned int i = 1; i <= starts; i++) {
			if (i > 1) {
				milliseconds += 9;
				CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && result->count == i - 1);
				milliseconds++;
			}
			/* Even the 128th start may stay pending and win. */
			launch_error = i == 128 || i == winner ? 0 : ECONNREFUSED;
			immediate_success = i == winner && i != 128;
			connection_dial_status status = connection_dial_step(&dial, 0);
			size_t slot = (i - 1) % width;
			CHECK(result->count == i && result->attempted_targets == 1 + (i - 1) / width && last_port == endpoint.port + (i - 1) / width);
			CHECK(dial.serial[slot] == i && dial.launched == slot + 1);
			if (i == 128) {
				CHECK(status == CONNECTION_DIAL_WAIT && !result->srv_limited && dial.pending == 1);
				milliseconds += 50;
				completion_error = winner ? 0 : ECONNREFUSED;
				status = connection_dial_step(&dial, 1U << slot);
			}
			CHECK(status == (i != starts ? CONNECTION_DIAL_WAIT : winner ? CONNECTION_DIAL_CONNECTED : CONNECTION_DIAL_FAILED));
		}
		CHECK(observation.dial_ms == (uint64_t)milliseconds && !dial.pending && !result->budget_limited);
		CHECK(result->srv_limited == cases[k].limited && result->srv_unavailable == (cases[k].missing && !winner && starts < CONNECTION_ATTEMPT_LIMIT));
		CHECK(result->connect[0].samples == starts && result->connect[0].outcomes[CONNECTION_CONNECT_REFUSED] == starts - !!winner);
		if (winner) {
			CHECK(result->winner_attempt == winner - 1 && result->winner_target == (winner - 1) / width && observation.winner == (winner - 1) % width);
			CHECK(close(dial.winner) == 0);
		} else {
			CHECK(result->winner_attempt == UINT8_MAX && result->winner_target == UINT8_MAX && observation.winner == SIZE_MAX);
		}
		milliseconds = launch_error = completion_error = 0;
		immediate_success = false;
	}
	return 0;
}

static int test_srv_pending(void) {
	route_endpoint_target backup = { .port = 25566, .dial = { .count = 1, .items[0].family = AF_INET } };
	route_endpoint_snapshot endpoint = {
		.port = 25565, .dial = { .count = 2, .items = { { .family = AF_INET6 }, { .family = AF_INET } } },
		.srv_failover = true, .srv_missing = true, .backups = &backup, .backup_count = 1
	};
	for (int scenario = 0; scenario < 7; scenario++) {
		connection_observation observation = { 0 };
		connection_dial dial;
		size_t available = 1;
		CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
		dial.watch = watch_change;
		dial.available = &available;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && dial.pending == 1);
		milliseconds = 250;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && dial.pending == 2 && !available);
		completion_error = scenario == 6 ? EADDRNOTAVAIL : ECONNREFUSED;
		CHECK(connection_dial_step(&dial, 2) == CONNECTION_DIAL_WAIT && available == 1);
		milliseconds = 1200;
		CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && observation.result.count == 2 && watched == 1);
		completion_error = 0;
		if (scenario == 0 || scenario == 6) {
			CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_CONNECTED && observation.dial_ms == 1200 && close(dial.winner) == 0);
			CHECK(observation.result.budget_limited == (scenario == 6));
		} else if (scenario == 1) {
			completion_error = EPERM;
			CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_WAIT && !dial.pending && !watched);
			CHECK(connection_dial_step(&dial, 0) == CONNECTION_DIAL_WAIT && dial.pending == 1 && dial.serial[0] == 3 && last_port == backup.port);
			completion_error = 0;
			CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_CONNECTED && close(dial.winner) == 0);
			CHECK(observation.result.winner_target == 1 && observation.result.winner_attempt == 2 && observation.winner == 0);
			CHECK(observation.result.connect[0].outcomes[CONNECTION_CONNECT_OK] == 1 && observation.result.connect[1].outcomes[CONNECTION_CONNECT_ERROR] == 1);
		} else if (scenario == 2) {
			connection_dial_cancel(&dial, CONNECTION_CONNECT_CANCELLED);
			CHECK(observation.result.connect[1].outcomes[CONNECTION_CONNECT_CANCELLED] == 1);
		} else {
			milliseconds = scenario == 3 ? 5000 : 4999;
			completion_delay = scenario == 4;
			completion_internal = scenario == 5;
			completion_error = completion_internal ? EPERM : 0;
			CHECK(connection_dial_step(&dial, 1) == CONNECTION_DIAL_FAILED);
			CHECK(observation.result.connect[1].outcomes[completion_internal ? CONNECTION_CONNECT_ERROR : CONNECTION_CONNECT_TIMEOUT] == 1);
		}
		CHECK(!watched && !dial.pending && available == 1 && !observation.result.srv_unavailable && !observation.result.srv_limited);
		CHECK(observation.result.attempted_targets == (scenario == 1 ? 2 : 1));
		milliseconds = completion_delay = completion_error = 0;
		completion_internal = false;
	}
	return 0;
}

static int test_srv_policy(void) {
	const int recoverable[] = { EAFNOSUPPORT, EPROTONOSUPPORT, EACCES, EPERM };
	route_endpoint_target backup = { .port = 25566, .dial = { .count = 1, .items[0].family = AF_INET } };
	route_endpoint_snapshot endpoint = {
		.port = 25565, .dial = { .count = 1, .items[0].family = AF_INET6 }, .srv_failover = true, .srv_missing = true, .backups = &backup, .backup_count = 1
	};
	for (size_t i = 0; i < 7; i++) {
		connection_observation observation = { 0 };
		connection_dial dial;
		CHECK(connection_dial_init(&dial, &endpoint, &observation, 5));
		socket_error = i < 4 ? recoverable[i] : 0;
		launch_error = i == 4 ? EACCES : i == 5 ? EADDRNOTAVAIL : EPERM;
		connection_dial_status status = connection_dial_step(&dial, 0);
		if (i == 5) {
			CHECK(status == CONNECTION_DIAL_FAILED && observation.result.budget_limited);
		} else {
			CHECK(status == CONNECTION_DIAL_WAIT && !dial.pending);
			socket_error = i == 6 ? EMFILE : 0;
			launch_error = 0;
			immediate_success = true;
			milliseconds = 10;
			status = connection_dial_step(&dial, 0);
			if (i == 6) {
				CHECK(status == CONNECTION_DIAL_FAILED && observation.result.budget_limited && observation.result.attempted_targets == 1 && observation.result.count == 1);
			} else {
				CHECK(status == CONNECTION_DIAL_CONNECTED && observation.result.winner_target == 1 && close(dial.winner) == 0);
			}
		}
		CHECK(!observation.result.srv_unavailable && !observation.result.srv_limited);
		milliseconds = socket_error = launch_error = 0;
		immediate_success = false;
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
	last_port = port;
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
	milliseconds += completion_delay;
	errno = completion_error;
	if (completion_internal) {
		return NET_CONNECT_INTERNAL;
	}
	return completion_error ? NET_CONNECT_FAILURE : NET_CONNECT_OK;
}

/* section: functions (entry point) */
int main(void) {
	CHECK(test_initial_limits() == 0);
	CHECK(test_launch_timing() == 0);
	CHECK(test_srv_cutoff() == 0);
	CHECK(test_srv_limits() == 0);
	CHECK(test_srv_pending() == 0);
	CHECK(test_srv_policy() == 0);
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
