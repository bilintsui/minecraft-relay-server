/*
 * listener/workers.c: Listener worker admission, fork handoff and reaping
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <inttypes.h>
#include <malloc.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <systemd/sd-id128.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "../connection/setup_long.h"
#include "../define/exitcode.h"
#include "../log.h"
#include "../network.h"
#include "../process.h"
#include "../resolver/cache.h"
#include "../resolver/refresh.h"
#include "../resolver/supervisor.h"
#include "../route/endpoint.h"
#include "../timeutil.h"
#include "connection.h"
#include "context.h"
#include "events.h"
#include "generation.h"
#include "metrics.h"
#include "short.h"
#include "socket.h"
#include "worker_results.h"

/* section: headers (self) */
#include "workers.h"

/* section: defines */
#ifndef LISTENER_WORKER_LOG_INTERVAL_SEC
#define LISTENER_WORKER_LOG_INTERVAL_SEC	10
#endif
#define LISTENER_WORKER_LOG_FIELDS_SIZE	128U

#define LISTENER_WORKER_PROCESS_NAME	"worker"

/* section: types */
typedef enum {
	LISTENER_WORKER_PARENT_READY,
	LISTENER_WORKER_PARENT_EXITED,
	LISTENER_WORKER_PARENT_ERROR
} listener_worker_parent_status;

/* section: functions (local) */
static void listener_worker_log_fields(const listener_workers *workers, pid_t pid, uint64_t id, char fields[LISTENER_WORKER_LOG_FIELDS_SIZE]) {
	if (workers->session_instance[0] == '\0' || id == 0) {
		snprintf(fields, LISTENER_WORKER_LOG_FIELDS_SIZE, "worker_pid: %jd, ", (intmax_t)pid);
	} else {
		snprintf(fields, LISTENER_WORKER_LOG_FIELDS_SIZE, "worker_pid: %jd, session: %s/%" PRIu64 ", ", (intmax_t)pid, workers->session_instance, id);
	}
}

static const char *listener_worker_log_filename(const listener_worker_slot *slot) {
	return slot->log_filename == NULL ? MKSYS_NOLOGFILE : slot->log_filename;
}

static void listener_worker_log_disconnect(const listener_context *context, const listener_worker_slot *slot) {
	static const char *const operations[NET_RELAY_OP_COUNT] = {
		[NET_RELAY_OP_VALIDATE] = "validate",
		[NET_RELAY_OP_CLOCK_GETTIME] = "clock_gettime",
		[NET_RELAY_OP_FCNTL] = "fcntl",
		[NET_RELAY_OP_POLL] = "poll",
		[NET_RELAY_OP_POLL_EVENT] = "poll_event",
		[NET_RELAY_OP_RECV] = "recv",
		[NET_RELAY_OP_SEND] = "send",
		[NET_RELAY_OP_SHUTDOWN] = "shutdown"
	};
	const listener_worker_result *result = &slot->result;
	const connection_result *observation = &result->observation;
	const net_relay_error *failure = &result->relay_error;
	bool error = observation->relay == CONNECTION_RELAY_ERROR;
	const char *reason = error ? "error" : (observation->relay == CONNECTION_RELAY_IDLE ? "idle" : "closed");
	const char *type = result->setup == CONNECTION_SETUP_LONG_TRANSFER ? "transfer" : "game";
	char errno_field[48] = "", side_field[24] = "", operation_field[40] = "", pending_field[48] = "";
	const char *eof_field = "";
	if (failure->number > 0) {
		const char *name = strerrorname_np(failure->number);
		if (name == NULL) {
			snprintf(errno_field, sizeof(errno_field), ", errno: %d", failure->number);
		} else {
			snprintf(errno_field, sizeof(errno_field), ", errno: %s", name);
		}
	}
	if (failure->side != NET_RELAY_SIDE_NONE) {
		snprintf(side_field, sizeof(side_field), ", side: %s", failure->side == NET_RELAY_SIDE_CLIENT ? "client" : "upstream");
		eof_field = failure->read_eof ? ", read_eof: true" : ", read_eof: false";
	}
	if (operations[failure->operation] != NULL) {
		snprintf(operation_field, sizeof(operation_field), ", operation: %s", operations[failure->operation]);
	}
	if (failure->pending_bytes != 0) {
		snprintf(pending_field, sizeof(pending_field), ", pending_bytes: %zu", failure->pending_bytes);
	}
	char elapsed[40] = "", relay_fields[128];
	if (observation->relay_us != UINT64_MAX) {
		snprintf(elapsed, sizeof(elapsed), ", relay_ms: %" PRIu64, observation->relay_us / UINT64_C(1000));
	}
	snprintf(relay_fields, sizeof(relay_fields), "%s, bytes_to_client: %" PRIu64 ", bytes_to_upstream: %" PRIu64, elapsed, observation->bytes.to_client, observation->bytes.to_upstream);
	char fields[LISTENER_WORKER_LOG_FIELDS_SIZE];
	listener_worker_log_fields(&context->workers, slot->pid, slot->id, fields);
	char details[LISTENER_WORKER_LOG_FIELDS_SIZE + 256U + sizeof(relay_fields)];
	snprintf(details, sizeof(details), "type: %s, %sstatus: disconnect, reason: %s%s%s%s%s%s%s", type, fields, reason, errno_field, side_field, operation_field, eof_field, pending_field, relay_fields);
	connection_setup_log_record_at(listener_worker_log_filename(slot), slot->log_level, error ? MKSYS_LEVEL_WARNING : MKSYS_LEVEL_INFORMATION,
		&slot->proxy, &slot->client, result->disconnected_at, details
	);
}

static void listener_worker_log_exit(const listener_context *context, const listener_worker_slot *slot, time_t reaped_at, bool stopping) {
	char fields[LISTENER_WORKER_LOG_FIELDS_SIZE];
	listener_worker_log_fields(&context->workers, slot->pid, slot->id, fields);
	char details[256];
	mksys_level level = MKSYS_LEVEL_WARNING;
	if (slot->wait_status < 0) {
		snprintf(details, sizeof(details), "%sstatus: worker_exit, reason: unknown", fields);
	} else if (WIFSIGNALED(slot->wait_status)) {
		int signum = WTERMSIG(slot->wait_status);
		const char *name = sigabbrev_np(signum);
		level = stopping && (signum == SIGTERM || signum == SIGINT) ? MKSYS_LEVEL_INFORMATION : MKSYS_LEVEL_WARNING;
		if (name == NULL) {
			snprintf(details, sizeof(details), "%sstatus: worker_exit, signal: %d", fields, signum);
		} else {
			snprintf(details, sizeof(details), "%sstatus: worker_exit, signal: SIG%s", fields, name);
		}
	} else {
		int code = WEXITSTATUS(slot->wait_status);
		level = code == EXITCODE_OK ? MKSYS_LEVEL_INFORMATION : MKSYS_LEVEL_WARNING;
		snprintf(details, sizeof(details), "%sstatus: worker_exit, exit_code: %d", fields, code);
	}
	connection_setup_log_record_at(listener_worker_log_filename(slot), slot->log_level, level, &slot->proxy, &slot->client, reaped_at, details);
}

static listener_worker_parent_status listener_worker_parent_attach(pid_t listener_pid, const sigset_t *signal_mask, const connection_setup_snapshot *snapshot) {
	if (prctl(PR_SET_PDEATHSIG, SIGTERM) == -1) {
		CONNECTION_SETUP_LOG(snapshot, MKSYS_LEVEL_WARNING, "Cannot configure worker parent-death signal: %s", strerror(errno));
		return LISTENER_WORKER_PARENT_ERROR;
	}
	if (getppid() != listener_pid) {
		return LISTENER_WORKER_PARENT_EXITED;
	}
	if (process_child_signals_restore(signal_mask) == -1) {
		CONNECTION_SETUP_LOG(snapshot, MKSYS_LEVEL_WARNING, "Cannot restore worker signal state: %s", strerror(errno));
		return LISTENER_WORKER_PARENT_ERROR;
	}
	return LISTENER_WORKER_PARENT_READY;
}

static void listener_worker_refusal_log(listener_context *context) {
	listener_workers *workers = &context->workers;
	struct timespec now;
	if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
		return;
	}
	struct timespec next_log;
	if (workers->refusal_logged && timeutil_add_seconds(&workers->refusal_logged_at, LISTENER_WORKER_LOG_INTERVAL_SEC, &next_log) && timeutil_compare(&now, &next_log) < 0) {
		return;
	}
	LISTENER_LOG(context, MKSYS_LEVEL_WARNING, "Worker process limit reached; refusing a new LOGIN or TRANSFER connection until a worker exits.");
	workers->refusal_logged = true;
	workers->refusal_logged_at = now;
}

#if LISTENER_WORKER_TRIM_ENABLED
/* Discard free pages inherited from the listener once the initial payload is on its way. */
static void listener_worker_trim_heap(void) {
	if (mallinfo2().fordblks >= LISTENER_WORKER_TRIM_THRESHOLD_BYTES) {
		malloc_trim(0);
	}
}
#endif

static exit_code listener_worker_run(listener_connection *connection, net_addrbundle client, const connection_setup_snapshot *snapshot, listener_socket *listener,
	listener_events *events, pid_t listener_pid, listener_context *context, uint64_t id) {
	int client_fd = connection->socket_fd;
	if (prctl(PR_SET_NAME, LISTENER_WORKER_PROCESS_NAME) == -1) {
		CONNECTION_SETUP_LOG(snapshot, MKSYS_LEVEL_WARNING, "Cannot set worker process name: %s", strerror(errno));
	}
	if (context->workers.result_fds[0] >= 0) {
		close(context->workers.result_fds[0]);
	}
	listener_events_dispose_in_child(events);
	listener_socket_close(listener);
	/* The listener mapping is absent in this child. Only dispose of inherited heap objects. */
	context->dns_cache = NULL;
	resolver_supervisor_dispose_in_child(context->resolver);
	context->resolver = NULL;
	resolver_refresh_dispose_in_child(context->refresh);
	context->refresh = NULL;
	listener_worker_parent_status parent = listener_worker_parent_attach(listener_pid, &events->previous_signal_mask, snapshot);
	/* Worker-slot activities live on listener-only pages. Drop the inherited generation wrappers without touching those slots. */
	listener_generation_dispose_in_child(context);
	if (parent != LISTENER_WORKER_PARENT_READY) {
		return parent == LISTENER_WORKER_PARENT_EXITED ? EXITCODE_OK : EXITCODE_INTERNAL;
	}
	connection_observation observation = { 0 };
	uint8_t seed[CONNECTION_SETUP_LONG_PENDING_MAX];
	size_t seed_size;
	int socket_outbound;
	char fields[LISTENER_WORKER_LOG_FIELDS_SIZE];
	listener_worker_log_fields(&context->workers, getpid(), id, fields);
	connection_setup_long_request request = { .snapshot = snapshot, .source = &client, .log_fields = fields };
	connection_setup_long_status setup_status = connection_setup_long_prepared(client_fd, &socket_outbound, &request,
		connection->inbound, connection->inbound_size, seed, &seed_size, &observation);
	route_endpoint_snapshot_destroy(&connection->endpoint);
	listener_worker_result result = { .setup = setup_status };
	if (setup_status == CONNECTION_SETUP_LONG_GAME || setup_status == CONNECTION_SETUP_LONG_TRANSFER) {
		void (*on_seed_sent)(void) = NULL;
#if LISTENER_WORKER_TRIM_ENABLED
		on_seed_sent = listener_worker_trim_heap;
#endif
		connection_observation_relay_begin(&observation);
		net_relay_status status = net_relay(client_fd, socket_outbound, seed, seed_size, on_seed_sent, &observation.result.bytes, &result.relay_error);
		time_t disconnected_at = time(NULL);
		result.disconnected_at = disconnected_at < 0 ? (time_t)-1 : disconnected_at;
		connection_relay_outcome outcome = status == NET_RELAY_CLOSED ? CONNECTION_RELAY_CLOSED : (status == NET_RELAY_IDLE ? CONNECTION_RELAY_IDLE : CONNECTION_RELAY_ERROR);
		connection_observation_relay_end(&observation, outcome);
	}
	result.observation = observation.result;
	listener_worker_results_send(context->workers.result_fds[1], id, &result);
	return EXITCODE_OK;
}

/* section: functions (exported) */
void listener_workers_destroy(listener_context *context) {
	listener_workers *workers = &context->workers;
	for (size_t i = 0; i < workers->count; i++) {
		route_activity_worker_remove(workers->slots[i].activity, NULL);
		free(workers->slots[i].log_filename);
	}
	for (size_t i = 0; i < 2; i++) {
		if (workers->result_fds[i] >= 0) {
			close(workers->result_fds[i]);
		}
	}
}

listener_connection_progress listener_workers_dispatch(listener_connection *connections, listener_connection *connection, listener_socket *listener, listener_events *events,
	pid_t listener_pid, listener_context *context, const struct timespec *now) {
	if (!route_storage_fork_allowed(&context->activity_pool.storage)) {
		listener_generation_storage_fatal(context);
		return LISTENER_CONNECTION_FATAL;
	}
	if (context->workers.count >= LISTENER_WORKER_LIMIT) {
		listener_metrics_worker_capacity_refusal_record(&context->metrics);
		listener_worker_refusal_log(context);
		return listener_short_refuse(connection, events, &context->metrics, context->resolver, now);
	}
	connection_setup_snapshot snapshot;
	if (!listener_connection_snapshot_prepare(connection, context->working_directory, &snapshot)) {
		LISTENER_LOG(context, MKSYS_LEVEL_WARNING, "Cannot prepare a self-contained worker handoff.");
		connection->closing = true;
		return LISTENER_CONNECTION_PENDING;
	}
	/* The registry retains the active or retired table through this dispatch, including route release. */
	route_activity *activity = connection->activity;
	if (!listener_connection_route_release(connection, &context->metrics, context->resolver, now)) {
		return LISTENER_CONNECTION_FATAL;
	}
	char *log_filename = NULL;
	if (snapshot.log_filename[0] != '\0') {
		log_filename = strdup(snapshot.log_filename);
		if (log_filename == NULL) {
			LISTENER_LOG(context, MKSYS_LEVEL_WARNING, "Cannot retain the worker log pathname: %s", strerror(errno));
			connection->closing = true;
			return LISTENER_CONNECTION_PENDING;
		}
	}
	uint64_t id = context->workers.last_id == UINT64_MAX ? 0 : ++context->workers.last_id;
	net_addrbundle client = listener_connection_client(connection);
	pid_t worker_pid = fork();
	if (worker_pid > 0) {
		/* The handshake already activated this route. Its inactivity timer will observe any live workers. */
		route_activity_worker_add(activity);
		context->workers.slots[context->workers.count] = (listener_worker_slot){
			.activity = activity,
			.pid = worker_pid,
			.id = id,
			.client = client,
			.proxy = snapshot.proxy,
			.log_filename = log_filename,
			.log_level = snapshot.log_level
		};
		context->workers.count++;
		listener_metrics_worker_add(&context->metrics);
		connection->closing = true;
		return LISTENER_CONNECTION_PENDING;
	}
	if (worker_pid < 0) {
		int saved_errno = errno;
		free(log_filename);
		listener_metrics_worker_fork_failure_record(&context->metrics);
		connection->closing = true;
		LISTENER_LOG(context, MKSYS_LEVEL_WARNING, "Cannot create worker process: %s", strerror(saved_errno));
		listener_backoff();
		return LISTENER_CONNECTION_PENDING;
	}
	free(log_filename);
	log_file_follow(NULL);
	listener_connections_close_except(connections, connection);
	_exit(listener_worker_run(connection, client, &snapshot, listener, events, listener_pid, context, id));
}

int listener_workers_reap(listener_context *context, bool stopping) {
	listener_workers *workers = &context->workers;
	int error = 0;
	/* Mark exited children before draining: every result they could send is now queued. */
	for (size_t index = 0; index < workers->count; index++) {
		listener_worker_slot *slot = &workers->slots[index];
		pid_t result;
		int status;
		do {
			result = waitpid(slot->pid, &status, WNOHANG);
		} while (result == -1 && errno == EINTR);
		if (result == -1) {
			if (errno != ECHILD) {
				error = errno;
				break;
			}
			slot->exited = true;
			slot->wait_status = -1;
		} else if (result == slot->pid && (WIFEXITED(status) || WIFSIGNALED(status))) {
			slot->exited = true;
			slot->wait_status = status;
		}
	}
	time_t reaped_at = time(NULL);
	listener_worker_results_collect(workers->result_fds[0], workers->slots, workers->count, &context->metrics);
	for (size_t index = 0; index < workers->count;) {
		listener_worker_slot *slot = &workers->slots[index];
		if (slot->received && !slot->terminal_logged && slot->result.observation.relay != CONNECTION_RELAY_NONE) {
			listener_worker_log_disconnect(context, slot);
			slot->terminal_logged = true;
		}
		if (!slot->exited) {
			index++;
			continue;
		}
		bool exited_cleanly = slot->wait_status >= 0 && WIFEXITED(slot->wait_status) && WEXITSTATUS(slot->wait_status) == EXITCODE_OK;
		bool setup_concluded = slot->received && (slot->result.setup == CONNECTION_SETUP_LONG_REJECTED || (slot->result.setup == CONNECTION_SETUP_LONG_ABORTED && exited_cleanly));
		if (!slot->terminal_logged && !setup_concluded) {
			listener_worker_log_exit(context, slot, reaped_at, stopping);
		}
		if (!slot->received) {
			listener_metrics_worker_report_record(&context->metrics, LISTENER_WORKER_REPORT_MISSING);
		}
		if (slot->activity != NULL) {
			if (slot->activity->tracks_activity && slot->activity->workers == 1) {
				context->refresh_dirty = true;
			}
			struct timespec now;
			if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
				error = errno;
				route_activity_worker_remove(slot->activity, NULL);
			} else {
				route_activity_worker_remove(slot->activity, &now);
			}
		}
		free(slot->log_filename);
		workers->count--;
		if (index != workers->count) {
			*slot = workers->slots[workers->count];
		}
		listener_metrics_worker_remove(&context->metrics);
	}
	if (error != 0) {
		errno = error;
		return -1;
	}
	return 0;
}

void listener_workers_session_init(listener_context *context) {
	sd_id128_t instance;
	int result = sd_id128_randomize(&instance);
	if (result < 0) {
		LISTENER_LOG(context, MKSYS_LEVEL_WARNING, "Cannot assign a listener session UUID: %s", strerror(-result));
		return;
	}
	snprintf(context->workers.session_instance, sizeof(context->workers.session_instance), SD_ID128_UUID_FORMAT_STR, SD_ID128_FORMAT_VAL(instance));
}
