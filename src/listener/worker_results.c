/*
 * listener/worker_results.c: One nonblocking result datagram per completed worker
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdint.h>
#include <sys/socket.h>

/* section: headers (self) */
#include "worker_results.h"

/* section: types */
/* Both ends belong to the same forked executable. The monotonically assigned ID outlives PID reuse. */
typedef struct {
	uint64_t id;
	connection_result result;
} listener_worker_message;

/* section: functions (exported) */
void listener_worker_results_collect(int fd, listener_worker_slot *slots, size_t count, listener_metrics_state *metrics) {
	if (fd < 0) {
		return;
	}
	int saved_errno = errno;
	/* A worker sends at most once and retains its registration through this drain. */
	for (size_t packet = 0; packet < count; packet++) {
		listener_worker_message message;
		ssize_t n;
		do {
			n = recv(fd, &message, sizeof(message), MSG_DONTWAIT | MSG_TRUNC);
		} while (n < 0 && errno == EINTR);
		if (n < 0) {
			break;
		}
		listener_worker_slot *owner = NULL;
		if ((size_t)n == sizeof(message) && message.id != 0) {
			for (size_t i = 0; i < count; i++) {
				if (slots[i].id == message.id) {
					owner = &slots[i];
					break;
				}
			}
		}
		if (owner != NULL && !owner->received && listener_metrics_connection_result_record(metrics, LISTENER_METRICS_REQUEST_WORKER, &message.result)) {
			owner->received = true;
			listener_metrics_worker_report_record(metrics, LISTENER_WORKER_REPORT_RECEIVED);
		} else {
			listener_metrics_worker_report_record(metrics, LISTENER_WORKER_REPORT_INVALID);
		}
	}
	errno = saved_errno;
}

void listener_worker_results_send(int fd, uint64_t id, const connection_result *result) {
	if (fd >= 0 && id != 0) {
		int saved_errno = errno;
		listener_worker_message message = { .id = id, .result = *result };
		ssize_t n;
		do {
			n = send(fd, &message, sizeof(message), MSG_DONTWAIT | MSG_NOSIGNAL);
		} while (n < 0 && errno == EINTR);
		errno = saved_errno;
	}
}
