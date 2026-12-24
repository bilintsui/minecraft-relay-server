/*
 * worker_results.c: Worker completion delivery and bounded loss accounting
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "listener/worker_results.h"

/* section: defines */
#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #condition); return 1; } } while (0)

/* section: functions (local) */
static int test_aggregate_validation(void) {
	listener_metrics_state metrics = { 0 };
	const listener_metrics_session *session = &metrics.route[LISTENER_METRICS_REQUEST_WORKER].session;
	connection_result result = {
		.count = 2, .attempted_targets = 1,
		.connect[0] = { .outcomes = { [CONNECTION_CONNECT_OK] = 1, [CONNECTION_CONNECT_CANCELLED] = 1 }, .samples = 2, .within = { 0, 1, 1, 2 } },
		.connect_sum_us[0] = 300000
	};
	connection_result invalid[] = { result, result, result, result, result, result, result, result, result };
	invalid[0].winner_attempt = 2;
	invalid[1].winner_target = 1;
	invalid[2].connect[0].within[1] = 2;
	invalid[3].connect[0].within[3] = 3;
	invalid[4].connect[0].samples = 3;
	invalid[5].connect_sum_us[0] = 260001;
	invalid[6].connect_sum_us[0] = 1050001;
	invalid[7].connect[1].outcomes[CONNECTION_CONNECT_ERROR] = UINT8_MAX;
	invalid[8].connect[1].outcomes[CONNECTION_CONNECT_NONE] = 1;
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		CHECK(!listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, &invalid[i]));
	}
	CHECK(!session->dial_multiple && !session->connect[0].samples);
	/* The same family totals can describe two different winners. */
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, &result));
	CHECK(session->dial_multiple == 1 && !session->dial_fallback_ok);
	result.winner_attempt = 1;
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, &result));
	CHECK(session->dial_multiple == 2 && session->dial_fallback_ok == 1);
	return 0;
}

static int test_listener_only_results(int fds[2]) {
	listener_metrics_state metrics = { 0 };
	listener_worker_slot slot = { .id = 1 };
	const connection_result listener_only[] = {
		{ .count = 1, .attempted_targets = 1, .winner_attempt = UINT8_MAX, .winner_target = UINT8_MAX, .connect[0].outcomes[CONNECTION_CONNECT_CANCELLED] = 1 },
		{ .count = 1, .attempted_targets = 1, .connect[0].outcomes[CONNECTION_CONNECT_OK] = 1, .relay = CONNECTION_RELAY_INTERRUPTED, .relay_us = 13 }
	};
	for (size_t i = 0; i < sizeof(listener_only) / sizeof(listener_only[0]); i++) {
		listener_worker_result result = {
			.observation = listener_only[i],
			.setup = listener_only[i].relay == CONNECTION_RELAY_NONE ? CONNECTION_SETUP_LONG_ABORTED : CONNECTION_SETUP_LONG_GAME
		};
		listener_worker_results_send(fds[1], slot.id, &result);
		listener_worker_results_collect(fds[0], &slot, 1, &metrics);
		CHECK(!slot.received && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == i + 1);
		CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_SHORT, &listener_only[i]));
	}
	const listener_metrics_session *worker = &metrics.route[LISTENER_METRICS_REQUEST_WORKER].session;
	const listener_metrics_session *short_session = &metrics.route[LISTENER_METRICS_REQUEST_SHORT].session;
	CHECK(worker->connect[0].samples == 0 && worker->relay_samples == 0 && metrics.worker_reports[LISTENER_WORKER_REPORT_RECEIVED] == 0);
	CHECK(short_session->connect[0].outcomes[CONNECTION_CONNECT_CANCELLED] == 1 && short_session->relay[CONNECTION_RELAY_INTERRUPTED] == 1);
	listener_worker_result aborted = { .observation = listener_only[0], .setup = CONNECTION_SETUP_LONG_REJECTED };
	aborted.observation.client_cancelled = 1;
	listener_worker_results_send(fds[1], slot.id, &aborted);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(!slot.received);
	aborted.setup = CONNECTION_SETUP_LONG_ABORTED;
	listener_worker_results_send(fds[1], slot.id, &aborted);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(slot.received && worker->connect[0].outcomes[CONNECTION_CONNECT_CANCELLED] == 1);
	return 0;
}

static int test_racing_results(int fds[2]) {
	listener_metrics_state metrics = { 0 };
	listener_worker_slot slot = { .id = 1 };
	listener_worker_result result = {
		.observation = {
			.count = 4, .attempted_targets = 1, .winner_attempt = 3, .budget_limited = 1, .relay = CONNECTION_RELAY_CLOSED,
			.connect = {
				{ .outcomes = { [CONNECTION_CONNECT_REFUSED] = 1, [CONNECTION_CONNECT_OK] = 1 }, .samples = 2, .within = { 2, 2, 2, 2 } },
				{ .outcomes = { [CONNECTION_CONNECT_CANCELLED] = 2 }, .samples = 2, .within = { 1, 1, 1, 2 } }
			},
			.connect_sum_us = { 6, 260010 }
		},
		.setup = CONNECTION_SETUP_LONG_GAME
	};
	const listener_metrics_session *session = &metrics.route[LISTENER_METRICS_REQUEST_WORKER].session;
	result.observation.count = 5;
	listener_worker_results_send(fds[1], 1, &result);
	result.observation.count = 4;
	result.observation.connect[1].outcomes[CONNECTION_CONNECT_CANCELLED]--;
	result.observation.connect[1].outcomes[CONNECTION_CONNECT_OK]++;
	listener_worker_results_send(fds[1], 1, &result);
	for (int i = 0; i < 2; i++) {
		listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	}
	CHECK(!slot.received && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 2 && !session->connect[0].samples && !session->connect[1].samples);
	result.observation.connect[1].outcomes[CONNECTION_CONNECT_CANCELLED]++;
	result.observation.connect[1].outcomes[CONNECTION_CONNECT_OK]--;
	listener_worker_results_send(fds[1], 1, &result);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(slot.received && session->dial_multiple == 1 && session->dial_fallback_ok == 1 && session->dial_budget_limited == 1);
	CHECK(session->connect[1].outcomes[CONNECTION_CONNECT_CANCELLED] == 2 && session->connect[0].samples == 2 && session->relay_samples == 1);
	return 0;
}

static int test_result_timestamps(int fds[2]) {
	listener_metrics_state metrics = { 0 };
	listener_worker_slot slot = { .id = 1 };
	listener_worker_result result = { .disconnected_at = 1, .setup = CONNECTION_SETUP_LONG_ABORTED };
	listener_worker_results_send(fds[1], slot.id, &result);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(!slot.received && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 1);

	result = (listener_worker_result){
		.observation = { .count = 1, .attempted_targets = 1, .connect[0].outcomes[CONNECTION_CONNECT_OK] = 1, .relay = CONNECTION_RELAY_CLOSED },
		.disconnected_at = (time_t)-2,
		.setup = CONNECTION_SETUP_LONG_GAME
	};
	listener_worker_results_send(fds[1], slot.id, &result);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(!slot.received && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 2);
	CHECK(metrics.route[LISTENER_METRICS_REQUEST_WORKER].session.relay[CONNECTION_RELAY_CLOSED] == 0);

	result.disconnected_at = (time_t)-1;
	listener_worker_results_send(fds[1], slot.id, &result);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(slot.received && slot.result.disconnected_at == (time_t)-1 && metrics.worker_reports[LISTENER_WORKER_REPORT_RECEIVED] == 1);
	return 0;
}

static int test_srv_results(int fds[2]) {
	listener_metrics_state metrics = { 0 };
	listener_worker_slot slot = { .id = 123 };
	const listener_metrics_session *session = &metrics.route[LISTENER_METRICS_REQUEST_WORKER].session;
	listener_worker_result result = {
		.observation = {
			.count = 128, .attempted_targets = 32, .winner_attempt = 124, .winner_target = 31,
			.connect[1] = { .outcomes = { [CONNECTION_CONNECT_OK] = 1, [CONNECTION_CONNECT_REFUSED] = 124, [CONNECTION_CONNECT_CANCELLED] = 3 }, .samples = 128, .within = { 128, 128, 128, 128 } },
			.connect_sum_us[1] = 1280000
		},
		.setup = CONNECTION_SETUP_LONG_REJECTED
	};
	connection_result *r = &result.observation;
	connection_result invalid[] = { *r, *r, *r, *r, *r, *r, *r, *r };
	invalid[0].count = 129;
	invalid[0].attempted_targets++;
	invalid[0].winner_target++;
	invalid[0].winner_attempt++;
	invalid[0].connect[1].outcomes[CONNECTION_CONNECT_REFUSED]++;
	invalid[1].attempted_targets--;
	invalid[2].winner_attempt--;
	invalid[3].winner_target--;
	invalid[4].srv_limited = 1;
	invalid[5].srv_unavailable = 1;
	invalid[6].connect_sum_us[1]++;
	invalid[7].attempted_targets = 128;
	invalid[7].winner_attempt = invalid[7].winner_target = 127;
	for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
		CHECK(!listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, &invalid[i]));
	}
	CHECK(!session->srv_failover_started && !session->connect[1].samples);
	/* An aborted worker can only report attempts if the client cancelled during dialing. */
	result.setup = CONNECTION_SETUP_LONG_ABORTED;
	listener_worker_results_send(fds[1], slot.id, &result);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(!slot.received && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 1 && !session->srv_failover_ok);
	/* A successful TCP fallback counts even if the later handshake rewrite is rejected. */
	result.setup = CONNECTION_SETUP_LONG_REJECTED;
	listener_worker_results_send(fds[1], slot.id, &result);
	listener_worker_results_collect(fds[0], &slot, 1, &metrics);
	CHECK(slot.received && session->srv_failover_started == 1 && session->srv_failover_ok == 1 && session->dial_fallback_ok == 1 && session->dial_multiple == 1);
	CHECK(session->connect[1].samples == 128 && session->connect[1].sum_us == 1280000 && session->connect[1].outcomes[CONNECTION_CONNECT_CANCELLED] == 3);
	r->winner_target = r->winner_attempt = UINT8_MAX;
	r->connect[1].outcomes[CONNECTION_CONNECT_OK] = r->connect[1].outcomes[CONNECTION_CONNECT_CANCELLED] = 0;
	r->connect[1].outcomes[CONNECTION_CONNECT_REFUSED] = 128;
	r->srv_limited = 1;
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, r));
	r->srv_unavailable = 1;
	CHECK(!listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, r));
	r->srv_limited = 0;
	CHECK(!listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, r));
	r->count = r->connect[1].samples = r->connect[1].outcomes[CONNECTION_CONNECT_REFUSED] = 127;
	memset(r->connect[1].within, 127, sizeof(r->connect[1].within));
	r->connect_sum_us[1] = 1270000;
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, r));
	r->srv_unavailable = 0;
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, r));
	CHECK(session->srv_failover_started == 4 && session->srv_failover_ok == 1 && session->srv_failover_limited == 1 && session->srv_failover_unavailable == 1);
	CHECK(session->connect[1].outcomes[CONNECTION_CONNECT_REFUSED] == 506 && session->connect[1].samples == 510 && session->connect[1].within[0] == 510);
	*r = (connection_result){
		.count = 1, .attempted_targets = 1, .winner_attempt = UINT8_MAX, .winner_target = UINT8_MAX, .connect[0].outcomes[CONNECTION_CONNECT_ERROR] = 1, .srv_unavailable = 1
	};
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_SHORT, r));
	const listener_metrics_session *short_session = &metrics.route[LISTENER_METRICS_REQUEST_SHORT].session;
	CHECK(!short_session->srv_failover_started && !short_session->srv_failover_ok && short_session->srv_failover_unavailable == 1);
	r->srv_unavailable = 0;
	r->srv_limited = 1;
	CHECK(!listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_SHORT, r));
	return 0;
}

/* section: functions (entry point) */
int main(void) {
	int fds[2];
	CHECK(socketpair(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, fds) == 0);
	CHECK(test_aggregate_validation() == 0);
	CHECK(test_listener_only_results(fds) == 0);
	CHECK(test_racing_results(fds) == 0);
	CHECK(test_result_timestamps(fds) == 0);
	CHECK(test_srv_results(fds) == 0);
	listener_metrics_state metrics = { 0 };
	listener_worker_slot slots[] = { { .id = 1 }, { .id = 2 }, { .id = 3 }, { .id = 4 } };
	listener_worker_result result = {
		.observation = {
			.count = 1, .attempted_targets = 1, .connect[1] = { .outcomes = { [CONNECTION_CONNECT_OK] = 1 }, .samples = 1, .within = { 1, 1, 1, 1 } },
			.connect_sum_us[1] = 71, .relay = CONNECTION_RELAY_ERROR, .relay_us = 82, .bytes = { .to_client = 13, .to_upstream = 17 }
		},
		.disconnected_at = 1800000000,
		.relay_error = { .number = ECONNRESET, .side = NET_RELAY_SIDE_UPSTREAM, .operation = NET_RELAY_OP_RECV },
		.setup = CONNECTION_SETUP_LONG_TRANSFER
	};
	errno = EDOM;
	listener_worker_results_send(fds[1], 1, &result);
	listener_worker_results_send(fds[1], 1, &result);
	listener_worker_results_send(fds[1], 99, &result);
	CHECK(send(fds[1], "x", 1, 0) == 1);
	listener_worker_results_collect(fds[0], slots, 4, &metrics);
	CHECK(errno == EDOM && slots[0].received && !slots[1].received);
	CHECK(slots[0].result.setup == CONNECTION_SETUP_LONG_TRANSFER && slots[0].result.disconnected_at == 1800000000 && slots[0].result.relay_error.number == ECONNRESET);
	CHECK(slots[0].result.relay_error.side == NET_RELAY_SIDE_UPSTREAM && slots[0].result.relay_error.operation == NET_RELAY_OP_RECV);
	CHECK(metrics.worker_reports[LISTENER_WORKER_REPORT_RECEIVED] == 1 && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 3);
	const listener_metrics_session *session = &metrics.route[LISTENER_METRICS_REQUEST_WORKER].session;
	CHECK(session->connect[1].outcomes[CONNECTION_CONNECT_OK] == 1 && session->connect[1].sum_us == 71 && session->connect[1].samples == 1);
	CHECK(session->relay[CONNECTION_RELAY_ERROR] == 1 && session->relay_sum_us == 82 && session->bytes.to_upstream == 17 && session->bytes.to_client == 13);
	CHECK(metrics.route[LISTENER_METRICS_REQUEST_SHORT].session.relay_samples == 0);
	char oversized[256] = { 0 };
	CHECK(send(fds[1], oversized, sizeof(oversized), 0) == sizeof(oversized));
	result.observation.relay = CONNECTION_RELAY_ACTIVE;
	result.relay_error = (net_relay_error){ 0 };
	listener_worker_results_send(fds[1], 2, &result);
	result.observation.relay = CONNECTION_RELAY_CLOSED;
	result.relay_error.number = ECONNRESET;
	listener_worker_results_send(fds[1], 2, &result);
	result.relay_error.number = 0;
	result.setup = CONNECTION_SETUP_LONG_REJECTED;
	listener_worker_results_send(fds[1], 2, &result);
	listener_worker_results_collect(fds[0], slots, 4, &metrics);
	CHECK(!slots[1].received && metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 7);
	CHECK(session->connect[1].within[0] == 1 && session->connect[1].within[3] == 1);
	result = (listener_worker_result){
		.observation = {
			.count = 1, .attempted_targets = 1, .winner_attempt = UINT8_MAX, .winner_target = UINT8_MAX, .connect[0].outcomes[CONNECTION_CONNECT_REFUSED] = 1
		},
		.setup = CONNECTION_SETUP_LONG_REJECTED
	};
	listener_worker_results_send(fds[1], 2, &result);
	listener_worker_results_collect(fds[0], slots, 4, &metrics);
	CHECK(slots[1].received && session->connect[0].outcomes[CONNECTION_CONNECT_REFUSED] == 1 && session->connect[0].samples == 0);
	CHECK(metrics.worker_reports[LISTENER_WORKER_REPORT_INVALID] == 7);
	/* Inclusive family buckets use the observed microseconds, including failed attempts. */
	result.observation.connect[0].samples = 1;
	result.observation.connect[0].within[2] = result.observation.connect[0].within[3] = 1;
	result.observation.connect_sum_us[0] = 250000;
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, &result.observation));
	result.observation.connect[0].within[2] = 0;
	result.observation.connect_sum_us[0]++;
	CHECK(listener_metrics_connection_result_record(&metrics, LISTENER_METRICS_REQUEST_WORKER, &result.observation));
	CHECK(session->connect[0].within[1] == 0 && session->connect[0].within[2] == 1 && session->connect[0].within[3] == 2);
	/* Fill the queue with real-sized reports without relying on a particular kernel queue capacity. */
	listener_worker_results_send(fds[1], 4, &result);
	ssize_t frame_size = recv(fds[0], oversized, sizeof(oversized), MSG_DONTWAIT | MSG_TRUNC);
	CHECK(frame_size > 0 && frame_size <= 120);
	int capacity = 4096;
	CHECK(setsockopt(fds[1], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof(capacity)) == 0);
	CHECK(send(fds[1], oversized, (size_t)frame_size, MSG_DONTWAIT) == frame_size);
	while (send(fds[1], oversized, (size_t)frame_size, MSG_DONTWAIT) == frame_size) {}
	CHECK(errno == EAGAIN || errno == EWOULDBLOCK);
	listener_worker_results_send(fds[1], 3, &result);
	while (recv(fds[0], oversized, sizeof(oversized), MSG_DONTWAIT | MSG_PEEK) > 0) {
		listener_worker_results_collect(fds[0], slots, 4, &metrics);
	}
	CHECK(!slots[2].received && slots[3].received);
	listener_worker_results_send(fds[1], 3, &result);
	listener_worker_results_collect(fds[0], slots, 4, &metrics);
	CHECK(slots[2].received);
	close(fds[0]);
	listener_worker_results_send(fds[1], 4, &result);
	close(fds[1]);
	return 0;
}
