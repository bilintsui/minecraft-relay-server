/*
 * resolver_supervisor.c: Tests for resolver helper supervision
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "resolver/cache.h"
#include "resolver/dns.h"
#include "resolver/helper.h"
#include "resolver/ipc.h"
#include "resolver/refresh.h"
#include "resolver/supervisor.h"
#include "timeutil.h"

/* section: defines */
/* assertion */
#define CHECK(condition, message) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s (errno=%d)\n", message, errno); \
			goto cleanup; \
		} \
	} while (0)

/* fake helper */
#define SUPERVISOR_TEST_HELPER_LIMIT	64
#define SUPERVISOR_TEST_JITTER_QUERY_DOMAIN	UINT8_C(0x51)
#define SUPERVISOR_TEST_PROCESS_BASE	10000
#define SUPERVISOR_TEST_PROCESS_NAME_CAPACITY	16U

/* hash */
#define SUPERVISOR_TEST_FNV_OFFSET	UINT64_C(14695981039346656037)
#define SUPERVISOR_TEST_FNV_PRIME	UINT64_C(1099511628211)

/* section: types */
typedef struct {
	bool active;
	bool close_on_sigterm;
	int last_signal;
	int peer_fd;
	pid_t process_id;
	char process_name[SUPERVISOR_TEST_PROCESS_NAME_CAPACITY];
	int supervisor_fd;
	size_t wait_count;
} supervisor_test_helper;

/* section: global variables */
static bool supervisor_cache_fail;
static size_t supervisor_calloc_failures;
static size_t supervisor_calloc_skip;
static bool supervisor_clock_controlled;
static size_t supervisor_clock_failures;
static size_t supervisor_clock_reads;
static long supervisor_clock_step;
static struct timespec supervisor_clock_value;
static size_t supervisor_entry_retain_failures;
static size_t supervisor_epoll_failures;
static size_t supervisor_helper_count;
static supervisor_test_helper supervisor_helpers[SUPERVISOR_TEST_HELPER_LIMIT];
static bool supervisor_send_blocked;
static size_t supervisor_start_failures;
static size_t supervisor_timer_failures;
static bool supervisor_use_real_helper;

/* section: functions (local) */
static resolver_cache_entry *supervisor_cache_entry_create(resolver_cache *cache, const char *name, uint16_t query_type) {
	resolver_cache_entry *entry = NULL;
	return resolver_cache_entry_acquire(cache, name, query_type, &entry) == RESOLVER_CACHE_ACQUIRE_OK ? entry : NULL;
}

static void supervisor_completion_clear(resolver_supervisor_completion *completion) {
	resolver_supervisor_completion_destroy(completion);
}

static supervisor_test_helper *supervisor_fake_find(pid_t process_id) {
	for (size_t index = 0; index < supervisor_helper_count; index++) {
		if (supervisor_helpers[index].process_id == process_id) {
			return &supervisor_helpers[index];
		}
	}
	return NULL;
}

static int supervisor_fake_peer(const resolver_supervisor *supervisor, size_t helper_index) {
	resolver_supervisor_helper_view view;
	if (!resolver_supervisor_helper_view_get(supervisor, helper_index, &view)) {
		return -1;
	}
	supervisor_test_helper *helper = supervisor_fake_find(view.process_id);
	return helper == NULL ? -1 : helper->peer_fd;
}

static void supervisor_fake_reset(void) {
	for (size_t index = 0; index < supervisor_helper_count; index++) {
		if (supervisor_helpers[index].peer_fd != -1) {
			close(supervisor_helpers[index].peer_fd);
		}
	}
	memset(supervisor_helpers, 0, sizeof(supervisor_helpers));
	for (size_t index = 0; index < SUPERVISOR_TEST_HELPER_LIMIT; index++) {
		supervisor_helpers[index].peer_fd = -1;
		supervisor_helpers[index].supervisor_fd = -1;
	}
	supervisor_cache_fail = false;
	supervisor_calloc_failures = 0;
	supervisor_calloc_skip = 0;
	supervisor_clock_controlled = false;
	supervisor_clock_failures = 0;
	supervisor_clock_reads = 0;
	supervisor_clock_step = 0;
	memset(&supervisor_clock_value, 0, sizeof(supervisor_clock_value));
	supervisor_entry_retain_failures = 0;
	supervisor_epoll_failures = 0;
	supervisor_helper_count = 0;
	supervisor_send_blocked = false;
	supervisor_start_failures = 0;
	supervisor_timer_failures = 0;
	supervisor_use_real_helper = false;
}

static uint64_t supervisor_hash_byte(uint64_t hash, uint8_t value) {
	return (hash ^ value) * SUPERVISOR_TEST_FNV_PRIME;
}

static uint64_t supervisor_hash_u64(uint64_t hash, uint64_t value) {
	for (unsigned int shift = 56; ; shift -= 8) {
		hash = supervisor_hash_byte(hash, (uint8_t)(value >> shift));
		if (shift == 0) {
			return hash;
		}
	}
}

static bool supervisor_helper_exit(resolver_supervisor *supervisor, size_t helper_index, struct timespec *now) {
	resolver_supervisor_helper_view view;
	if (!resolver_supervisor_helper_view_get(supervisor, helper_index, &view)) {
		return false;
	}
	supervisor_test_helper *helper = supervisor_fake_find(view.process_id);
	if (helper == NULL || helper->peer_fd == -1 || close(helper->peer_fd) == -1) {
		return false;
	}
	helper->peer_fd = -1;
	if (resolver_supervisor_events_process(supervisor, now) != RESOLVER_SUPERVISOR_EVENT_OK || !resolver_supervisor_helper_view_get(supervisor, helper_index, &view)) {
		return false;
	}
	for (size_t retry = 0; view.state == RESOLVER_SUPERVISOR_HELPER_BACKOFF && retry < 3; retry++) {
		*now = view.next_event_at;
		if (resolver_supervisor_events_process(supervisor, now) != RESOLVER_SUPERVISOR_EVENT_OK || !resolver_supervisor_helper_view_get(supervisor, helper_index, &view)) {
			return false;
		}
	}
	return view.state == RESOLVER_SUPERVISOR_HELPER_IDLE && supervisor_fake_peer(supervisor, helper_index) != -1;
}

static bool supervisor_packet_send(int socket_fd, const void *packet, size_t packet_size) {
	ssize_t sent;
	do {
		sent = send(socket_fd, packet, packet_size, MSG_NOSIGNAL);
	} while (sent == -1 && errno == EINTR);
	return sent == (ssize_t)packet_size;
}

static bool supervisor_request_receive(int socket_fd, resolver_ipc_request *request) {
	uint8_t packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	ssize_t received;
	do {
		received = recv(socket_fd, packet, sizeof(packet), 0);
	} while (received == -1 && errno == EINTR);
	return received > 0 && resolver_ipc_request_decode(packet, (size_t)received, request) == RESOLVER_IPC_CODEC_OK;
}

static bool supervisor_response_address_begin(int socket_fd, const resolver_ipc_request *request, const struct timespec *completed_at) {
	resolver_ipc_response_begin begin = {
		.completed_at = *completed_at,
		.query_class = request->query_class,
		.query_id = request->query_id,
		.query_type = request->query_type,
		.rcode = ns_r_noerror,
		.record_count = 1,
		.status = RESOLVER_IPC_LOOKUP_OK
	};
	snprintf(begin.canonical_name, sizeof(begin.canonical_name), "%s", request->query_name);
	snprintf(begin.question_name, sizeof(begin.question_name), "%s", request->query_name);
	uint8_t packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	size_t packet_size;
	return resolver_ipc_response_begin_encode(&begin, packet, sizeof(packet), &packet_size) == RESOLVER_IPC_CODEC_OK && supervisor_packet_send(socket_fd, packet, packet_size);
}

static bool supervisor_response_address_send(int socket_fd, const resolver_ipc_request *request, const struct timespec *completed_at, uint32_t ttl) {
	if (!supervisor_response_address_begin(socket_fd, request, completed_at)) {
		return false;
	}
	uint8_t packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	size_t packet_size;
	resolver_ipc_response_address address = {
		.index = 0,
		.query_id = request->query_id,
		.record = {
			.address = { .family = request->query_type == ns_t_a ? AF_INET : AF_INET6 },
			.effective_ttl = ttl,
			.record_ttl = ttl
		}
	};
	if (request->query_type == ns_t_a) {
		address.record.address.addr.v4 = htonl(UINT32_C(0xC0000201));
	} else {
		address.record.address.addr.v6[15] = 1;
	}
	if (resolver_ipc_response_address_encode(&address, packet, sizeof(packet), &packet_size) != RESOLVER_IPC_CODEC_OK || !supervisor_packet_send(socket_fd, packet, packet_size)) {
		return false;
	}
	resolver_ipc_response_end end = { .query_id = request->query_id, .record_count = 1 };
	return resolver_ipc_response_end_encode(&end, packet, sizeof(packet), &packet_size) == RESOLVER_IPC_CODEC_OK && supervisor_packet_send(socket_fd, packet, packet_size);
}

static bool supervisor_response_negative_send(int socket_fd, const resolver_ipc_request *request, const struct timespec *completed_at) {
	resolver_ipc_response_begin begin = {
		.canonical_name = "negative.supervisor.test",
		.completed_at = *completed_at,
		.negative = {
			.effective_ttl = 15,
			.minimum = 15,
			.owner = "supervisor.test",
			.record_ttl = 30,
			.valid = true
		},
		.question_name = "negative.supervisor.test",
		.query_class = request->query_class,
		.query_id = request->query_id,
		.query_type = request->query_type,
		.rcode = ns_r_noerror,
		.status = RESOLVER_IPC_LOOKUP_NODATA
	};
	uint8_t packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	size_t packet_size;
	if (strcmp(request->query_name, begin.question_name) != 0 || resolver_ipc_response_begin_encode(&begin, packet, sizeof(packet), &packet_size) != RESOLVER_IPC_CODEC_OK
		|| !supervisor_packet_send(socket_fd, packet, packet_size)) {
		return false;
	}
	resolver_ipc_response_end end = { .query_id = request->query_id };
	return resolver_ipc_response_end_encode(&end, packet, sizeof(packet), &packet_size) == RESOLVER_IPC_CODEC_OK && supervisor_packet_send(socket_fd, packet, packet_size);
}

static bool supervisor_response_srv_send(int socket_fd, const resolver_ipc_request *request, const struct timespec *completed_at, uint32_t ttl) {
	resolver_ipc_response_begin begin = {
		.completed_at = *completed_at,
		.query_class = request->query_class,
		.query_id = request->query_id,
		.query_type = request->query_type,
		.rcode = ns_r_noerror,
		.record_count = 1,
		.status = RESOLVER_IPC_LOOKUP_OK
	};
	snprintf(begin.canonical_name, sizeof(begin.canonical_name), "%s", request->query_name);
	snprintf(begin.question_name, sizeof(begin.question_name), "%s", request->query_name);
	uint8_t packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	size_t packet_size;
	if (resolver_ipc_response_begin_encode(&begin, packet, sizeof(packet), &packet_size) != RESOLVER_IPC_CODEC_OK || !supervisor_packet_send(socket_fd, packet, packet_size)) {
		return false;
	}
	resolver_ipc_response_srv record = {
		.index = 0,
		.query_id = request->query_id,
		.record = {
			.effective_ttl = ttl,
			.port = 25565,
			.priority = 10,
			.record_ttl = ttl,
			.target = "backend.supervisor.test",
			.weight = 20
		}
	};
	if (resolver_ipc_response_srv_encode(&record, packet, sizeof(packet), &packet_size) != RESOLVER_IPC_CODEC_OK || !supervisor_packet_send(socket_fd, packet, packet_size)) {
		return false;
	}
	resolver_ipc_response_end end = { .query_id = request->query_id, .record_count = 1 };
	return resolver_ipc_response_end_encode(&end, packet, sizeof(packet), &packet_size) == RESOLVER_IPC_CODEC_OK && supervisor_packet_send(socket_fd, packet, packet_size);
}

static bool supervisor_response_temporary_send(int socket_fd, const resolver_ipc_request *request, const struct timespec *completed_at) {
	resolver_ipc_response_begin begin = {
		.completed_at = *completed_at,
		.query_class = request->query_class,
		.query_id = request->query_id,
		.query_type = request->query_type,
		.rcode = ns_r_servfail,
		.status = RESOLVER_IPC_LOOKUP_TEMPORARY_ERROR
	};
	snprintf(begin.question_name, sizeof(begin.question_name), "%s", request->query_name);
	uint8_t packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	size_t packet_size;
	if (resolver_ipc_response_begin_encode(&begin, packet, sizeof(packet), &packet_size) != RESOLVER_IPC_CODEC_OK || !supervisor_packet_send(socket_fd, packet, packet_size)) {
		return false;
	}
	resolver_ipc_response_end end = { .query_id = request->query_id };
	return resolver_ipc_response_end_encode(&end, packet, sizeof(packet), &packet_size) == RESOLVER_IPC_CODEC_OK && supervisor_packet_send(socket_fd, packet, packet_size);
}

static uint64_t supervisor_retry_delay_expected(uint64_t entry_id, uint64_t retry_count) {
	uint64_t hash = supervisor_hash_byte(SUPERVISOR_TEST_FNV_OFFSET, SUPERVISOR_TEST_JITTER_QUERY_DOMAIN);
	hash = supervisor_hash_u64(hash, entry_id);
	hash = supervisor_hash_u64(hash, retry_count);
	int percentage = (int)(hash % (uint64_t)(RESOLVER_SUPERVISOR_JITTER_PERCENT * 2 + 1)) - RESOLVER_SUPERVISOR_JITTER_PERCENT;
	uint64_t base = RESOLVER_SUPERVISOR_QUERY_RETRY_INITIAL_MS;
	for (uint64_t index = 1; index < retry_count && base < RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS; index++) {
		base = base > RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS / 2U ? RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS : base * 2U;
	}
	uint64_t delay = base * (uint64_t)(100 + percentage) / 100U;
	return delay < RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS ? delay : RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS;
}

static void supervisor_refresh_notify(void *context, resolver_cache_entry *entry, resolver_supervisor_refresh_event event, const struct timespec *now) {
	(void)entry;
	(void)now;
	size_t *counts = context;
	counts[event]++;
}

static bool supervisor_refresh_owner(resolver_cache_entry *owner, const struct timespec *now) {
	dns_srv_result result = { .record_count = 6 };
	result.records = calloc(result.record_count, sizeof(*result.records));
	if (result.records == NULL) {
		return false;
	}
	snprintf(result.question_name, sizeof(result.question_name), "%s", resolver_cache_entry_name(owner));
	snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", result.question_name);
	for (size_t i = 0; i < result.record_count; i++) {
		result.records[i] = (dns_srv_record){ .port = 25565, .effective_ttl = 300, .record_ttl = 300 };
		if (i == 0) {
			strcpy(result.records[i].target, "negative.supervisor.test");
		} else {
			snprintf(result.records[i].target, sizeof(result.records[i].target), "key%zu.refresh.test", i);
		}
	}
	resolver_cache_publish_status status = resolver_cache_entry_publish_srv(owner, DNS_SRV_LOOKUP_OK, now, &result);
	dns_srv_result_destroy(&result);
	return status == RESOLVER_CACHE_PUBLISH_STORED;
}

static bool supervisor_spawn_allowed(void *data) {
	return *(bool *)data;
}

static bool supervisor_test_arguments(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 100 };
	struct timespec invalid_time = { .tv_sec = -1 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	CHECK(resolver_supervisor_create(NULL, &now) == NULL && resolver_supervisor_create(&signal_mask, &invalid_time) == NULL, "invalid supervisor creation arguments were accepted");
	bool allowed = false;
	supervisor_start_failures = RESOLVER_SUPERVISOR_HELPER_COUNT;
	supervisor = resolver_supervisor_create_guarded(&signal_mask, &now, supervisor_spawn_allowed, &allowed);
	CHECK(supervisor == NULL && errno == ECANCELED && supervisor_start_failures == RESOLVER_SUPERVISOR_HELPER_COUNT, "initial helper guard bypassed");
	allowed = true;
	supervisor = resolver_supervisor_create_guarded(&signal_mask, &now, supervisor_spawn_allowed, &allowed);
	CHECK(supervisor && !supervisor_start_failures, "guarded supervisor setup failed");
	allowed = false;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_IO, "helper guard refusal entered backoff");
	allowed = true;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_IO, "helper guard refusal was retried");
	resolver_supervisor_destroy(supervisor);
	supervisor_fake_reset();
	supervisor_start_failures = RESOLVER_SUPERVISOR_HELPER_COUNT;
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "arguments.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL, "argument-test state could not be created");
	CHECK(resolver_supervisor_event_fd(supervisor) >= 0 && resolver_supervisor_helper_count(supervisor) == RESOLVER_SUPERVISOR_HELPER_COUNT
		&& resolver_supervisor_job_count(supervisor) == 0, "supervisor creation state was invalid");
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper_view helper_view;
		CHECK(resolver_supervisor_helper_view_get(supervisor, helper_index, &helper_view) && helper_view.state == RESOLVER_SUPERVISOR_HELPER_BACKOFF
			&& helper_view.failure_count == 1, "initial helper-start failure was not retained as degraded state");
		resolver_supervisor_observation observation;
		CHECK(resolver_supervisor_observation_take(supervisor, &observation) && observation.type == RESOLVER_SUPERVISOR_OBSERVATION_DEGRADED
			&& observation.data.degraded.slot == helper_index && observation.data.degraded.cycle_id == 1 && observation.data.degraded.process_id == 0
			&& observation.data.degraded.failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN && observation.data.degraded.failure_count == 1
			&& observation.data.degraded.backoff_milliseconds == 0, "initial spawn-failure observation was invalid");
	}
	CHECK(!resolver_supervisor_observation_take(supervisor, &(resolver_supervisor_observation){ 0 }), "unexpected initial helper observation remained queued");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "initial helper-start failures were not retried");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics)
		&& metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN] == RESOLVER_SUPERVISOR_HELPER_COUNT
		&& metrics.helper.spawn_attempt == RESOLVER_SUPERVISOR_HELPER_COUNT * 2U && metrics.helper.spawn_success == RESOLVER_SUPERVISOR_HELPER_COUNT
		&& metrics.helper.observation_dropped == 0 && metrics.helper.state_current[RESOLVER_SUPERVISOR_HELPER_IDLE] == RESOLVER_SUPERVISOR_HELPER_COUNT,
		"initial helper spawn metrics were incorrect");
	CHECK(resolver_supervisor_entry_schedule(NULL, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT
		&& resolver_supervisor_entry_schedule(supervisor, NULL, &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT
		&& resolver_supervisor_entry_schedule_interactive(NULL, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT
		&& resolver_supervisor_entry_schedule_interactive(supervisor, NULL, &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT, "invalid schedule arguments were accepted");
	CHECK(resolver_supervisor_entry_background_release(NULL, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT
		&& resolver_supervisor_entry_background_release(supervisor, NULL, &now) == RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT
		&& resolver_supervisor_entry_background_release(supervisor, entry, NULL) == RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT
		&& resolver_supervisor_entry_interactive_release(NULL, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT
		&& resolver_supervisor_entry_interactive_release(supervisor, NULL, &now) == RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT,
		"invalid interest release was accepted");
	CHECK(resolver_supervisor_entry_background_release(supervisor, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_SATISFIED
		&& resolver_supervisor_entry_interactive_release(supervisor, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_SATISFIED,
		"release after an already satisfied or absent job was rejected");
	CHECK(resolver_supervisor_entry_background_release(supervisor, entry, &invalid_time) == RESOLVER_SUPERVISOR_RELEASE_TIME, "invalid release timestamp was accepted");
	CHECK(resolver_supervisor_events_process(supervisor, &invalid_time) == RESOLVER_SUPERVISOR_EVENT_TIME, "invalid event timestamp was accepted");
	CHECK(!resolver_supervisor_completion_take(supervisor, &completion) && !resolver_supervisor_helper_view_get(supervisor, RESOLVER_SUPERVISOR_HELPER_COUNT, &(resolver_supervisor_helper_view){ 0 }),
		"invalid supervisor inspection succeeded");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_cache_entry_release(entry);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_attempt_failures(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 150 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[2] = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entries[0] = supervisor_cache_entry_create(cache, "exit-failure.supervisor.test", ns_t_a);
	entries[1] = supervisor_cache_entry_create(cache, "io-failure.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entries[0] != NULL && entries[1] != NULL, "attempt-failure test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "exit-failure job could not be scheduled");
	resolver_supervisor_helper_view helper_view;
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper_view), "exit-failure helper could not be inspected");
	supervisor_test_helper *failed_helper = supervisor_fake_find(helper_view.process_id);
	int peer_fd = failed_helper == NULL ? -1 : failed_helper->peer_fd;
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request) && close(peer_fd) == 0, "exit-failure helper could not be closed");
	failed_helper->peer_fd = -1;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "exit-failure event could not be processed");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
		&& resolver_supervisor_entry_cancel(supervisor, entries[0], &now), "exit-failure job did not retry or could not be cancelled");
	supervisor_epoll_failures = 1;
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[1], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, entries[1], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT,
		"post-dispatch epoll failure did not enter retry wait");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics), "attempt-failure metrics could not be read");
	const resolver_supervisor_metrics_attempt *attempt = &metrics.attempt[METRICS_QUERY_TYPE_A];
	CHECK(attempt->dispatched == 2 && attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT] == 1
		&& attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_IO] == 1 && attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] == 0
		&& attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT] == 0 && attempt->retry_scheduled == 2
		&& metrics.attempt_duration[METRICS_QUERY_TYPE_A].count == 2 && metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT] == 1
		&& metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_IO] == 1,
		"exit or IO attempt-failure metrics were incorrect");
	CHECK(resolver_supervisor_entry_cancel(supervisor, entries[1], &now), "IO-failure retry could not be cancelled");
	test_result = true;

cleanup:
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < 2; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_capacity(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 200 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[RESOLVER_SUPERVISOR_JOB_LIMIT + 1U];
	size_t background_limit = RESOLVER_SUPERVISOR_JOB_LIMIT - RESOLVER_SUPERVISOR_INTERACTIVE_RESERVE;
	memset(entries, 0, sizeof(entries));
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	CHECK(supervisor != NULL && cache != NULL, "capacity-test state could not be created");
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_JOB_LIMIT + 1U; index++) {
		char name[64];
		snprintf(name, sizeof(name), "capacity-%zu.supervisor.test", index);
		entries[index] = supervisor_cache_entry_create(cache, name, ns_t_a);
		CHECK(entries[index] != NULL, "capacity-test cache entry could not be created");
	}
	for (size_t index = 0; index < background_limit; index++) {
		CHECK(resolver_supervisor_entry_schedule(supervisor, entries[index], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "capacity-test job could not be scheduled");
	}
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_job_count(supervisor) == background_limit
		&& resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.background_interest_count == 2
		&& resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT
		&& resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.background_interest_count == 2
		&& resolver_supervisor_entry_schedule(supervisor, entries[background_limit], &now) == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT,
		"background capacity, coalescing, or interest overflow was not enforced");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entries[background_limit], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_job_count(supervisor) == RESOLVER_SUPERVISOR_JOB_LIMIT
		&& resolver_supervisor_entry_schedule_interactive(supervisor, entries[RESOLVER_SUPERVISOR_JOB_LIMIT], &now) == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT,
		"interactive reserve was not available above the background boundary");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_schedule_interactive(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE
		&& job_view.interactive_interest_count == 2
		&& resolver_supervisor_entry_schedule_interactive(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT
		&& resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.interactive_interest_count == 2
		&& resolver_supervisor_entry_interactive_release(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_interactive_release(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_RELEASE_OK,
		"existing-key interactive coalescing did not bypass admission, enforce interest overflow, or release cleanly");
	CHECK(resolver_supervisor_entry_cancel(supervisor, entries[background_limit], &now)
		&& resolver_supervisor_entry_schedule_interactive(supervisor, entries[RESOLVER_SUPERVISOR_JOB_LIMIT], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED,
		"cancelled interactive capacity was not reusable");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.jobs_current == RESOLVER_SUPERVISOR_JOB_LIMIT
		&& metrics.jobs_high_water == RESOLVER_SUPERVISOR_JOB_LIMIT && metrics.jobs_state_current[RESOLVER_SUPERVISOR_JOB_DISPATCHED] == RESOLVER_SUPERVISOR_HELPER_COUNT
		&& metrics.jobs_state_current[RESOLVER_SUPERVISOR_JOB_QUEUED] == RESOLVER_SUPERVISOR_JOB_LIMIT - RESOLVER_SUPERVISOR_HELPER_COUNT
		&& metrics.queue_current[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND] == 1 && metrics.queue_current[RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE] == 1,
		"supervisor capacity gauges were incorrect");
	const resolver_supervisor_metrics_schedule *background = &metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A];
	const resolver_supervisor_metrics_schedule *interactive = &metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE][METRICS_QUERY_TYPE_A];
	CHECK(background->limit_interest_count == 1 && background->limit_background_admission == 1 && background->limit_total_admission == 0
		&& interactive->limit_interest_count == 1 && interactive->limit_background_admission == 0 && interactive->limit_total_admission == 1,
		"supervisor admission or interest-limit reasons were incorrect");
	test_result = true;

cleanup:
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_JOB_LIMIT + 1U; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_child_dispose(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 275 };
	supervisor_fake_reset();
	resolver_supervisor_dispose_in_child(NULL);
	resolver_refresh_dispose_in_child(NULL);
	resolver_supervisor *supervisor = resolver_supervisor_create(&signal_mask, &now);
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_refresh *state = resolver_refresh_create();
	resolver_cache_entry *owner = supervisor_cache_entry_create(cache, "_minecraft._tcp.srv.test", ns_t_srv);
	resolver_cache_entry *a = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_a);
	resolver_cache_entry *aaaa = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_aaaa);
	resolver_cache_entry *third = supervisor_cache_entry_create(cache, "third.supervisor.test", ns_t_a);
	resolver_cache_entry *queued = supervisor_cache_entry_create(cache, "queued.supervisor.test", ns_t_a);
	resolver_supervisor_completion completion = { 0 };
	CHECK(supervisor && cache && state && owner && a && aaaa && third && queued && supervisor_refresh_owner(owner, &now), "child-disposal fixture failed");
	CHECK(resolver_refresh_supplement(state, owner, a, aaaa, &now), "child-disposal supplement failed");
	CHECK(resolver_supervisor_entry_schedule(supervisor, a, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule(supervisor, aaaa, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "child-disposal jobs could not be scheduled");
	int first = supervisor_fake_peer(supervisor, 0), second = supervisor_fake_peer(supervisor, 1);
	resolver_ipc_request request;
	CHECK(supervisor_request_receive(first, &request) && supervisor_response_address_send(first, &request, &now, 0)
		&& supervisor_request_receive(second, &request) && supervisor_response_address_begin(second, &request, &now)
		&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "child-disposal response processing failed");
	resolver_supervisor_job_view job;
	CHECK(resolver_supervisor_entry_view(supervisor, a, &job) && job.state == RESOLVER_SUPERVISOR_JOB_COMPLETE
		&& resolver_supervisor_entry_view(supervisor, aaaa, &job) && job.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "missing transient completion or partial assembly");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, third, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule_interactive(supervisor, queued, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, queued, &job) && job.state == RESOLVER_SUPERVISOR_JOB_QUEUED, "missing queued job");
	/* Child teardown must work even if fork excluded the cache mapping. The listener retains all four jobs and both refresh requests. */
	pid_t worker = fork();
	CHECK(worker != -1, "cannot fork disposal worker");
	if (worker == 0) {
		resolver_supervisor_dispose_in_child(supervisor);
		resolver_refresh_dispose_in_child(state);
		for (size_t i = 0; i < RESOLVER_SUPERVISOR_HELPER_COUNT; i++) {
			struct pollfd fd = { .fd = supervisor_helpers[i].supervisor_fd, .events = POLLIN };
			if (poll(&fd, 1, 0) != 1 || !(fd.revents & POLLNVAL) || supervisor_helpers[i].last_signal || supervisor_helpers[i].wait_count) {
				_exit(EXIT_FAILURE);
			}
		}
		_exit(EXIT_SUCCESS);
	}
	siginfo_t info;
	CHECK(waitid(P_PID, (id_t)worker, &info, WEXITED) == 0 && info.si_code == CLD_EXITED && info.si_status == EXIT_SUCCESS, "worker failed to dispose of inherited resources");
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.entries_current == 2 && resolver_supervisor_job_count(supervisor) == 4 && resolver_supervisor_completion_take(supervisor, &completion)
		&& completion.entry == a && completion.publication == RESOLVER_CACHE_PUBLISH_TRANSIENT, "parent lost completion or refresh state after fork");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_refresh_destroy(state);
	resolver_cache_entry_release(queued);
	resolver_cache_entry_release(third);
	resolver_cache_entry_release(owner);
	resolver_cache_entry_release(a);
	resolver_cache_entry_release(aaaa);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_helper_observation(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 450 };
	struct timespec first_degraded_at = { 0 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	CHECK(supervisor != NULL && cache != NULL, "helper-observation test state could not be created");
	CHECK(supervisor_helper_exit(supervisor, 0, &now), "first helper degradation could not be generated");
	resolver_supervisor_observation observation;
	CHECK(resolver_supervisor_observation_take(supervisor, &observation) && observation.type == RESOLVER_SUPERVISOR_OBSERVATION_DEGRADED
		&& observation.data.degraded.slot == 0 && observation.data.degraded.cycle_id == 1 && observation.data.degraded.process_id > 0
		&& observation.data.degraded.failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT && observation.data.degraded.failure_count == 1
		&& observation.data.degraded.backoff_milliseconds == 0, "first helper degradation observation was invalid");
	first_degraded_at = observation.data.degraded.observed_at;
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT; index++) {
		char name[64];
		snprintf(name, sizeof(name), "observation-recovery-%zu.supervisor.test", index);
		resolver_cache_entry *entry = supervisor_cache_entry_create(cache, name, ns_t_a);
		CHECK(entry != NULL && resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "helper-observation recovery job could not be scheduled");
		int peer_fd = supervisor_fake_peer(supervisor, 0);
		resolver_ipc_request request;
		CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request) && supervisor_response_address_send(peer_fd, &request, &now, 10)
			&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion),
			"helper-observation recovery response did not complete");
		supervisor_completion_clear(&completion);
		resolver_cache_entry_release(entry);
	}
	CHECK(resolver_supervisor_observation_take(supervisor, &observation) && observation.type == RESOLVER_SUPERVISOR_OBSERVATION_RECOVERED
		&& observation.data.recovered.slot == 0 && observation.data.recovered.cycle_id == 1 && observation.data.recovered.process_id > 0
		&& observation.data.recovered.recovery == RESOLVER_SUPERVISOR_HELPER_RECOVERY_SUCCESS_STREAK && observation.data.recovered.failure_count == 1
		&& observation.data.recovered.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT
		&& observation.data.recovered.degraded_at.tv_sec == first_degraded_at.tv_sec && observation.data.recovered.degraded_at.tv_nsec == first_degraded_at.tv_nsec
		&& observation.data.recovered.observed_at.tv_sec == first_degraded_at.tv_sec && observation.data.recovered.observed_at.tv_nsec == first_degraded_at.tv_nsec,
		"success-streak recovery observation was not self-contained");
	CHECK(!resolver_supervisor_observation_take(supervisor, &observation), "unexpected observation remained after first recovery");
	CHECK(supervisor_helper_exit(supervisor, 0, &now), "second helper degradation cycle could not start");
	for (size_t failure_index = 1; failure_index < RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY; failure_index++) {
		if (failure_index + 1U == RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY) {
			supervisor_start_failures = 1;
		}
		CHECK(supervisor_helper_exit(supervisor, 0, &now), "helper observation ring could not be filled");
	}
	resolver_supervisor_helper_view helper_view;
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper_view) && helper_view.failure_count == RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY + 1U
		&& helper_view.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN, "repeated helper failures did not preserve the degradation cycle");
	now = helper_view.next_event_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "stable helper recovery could not be processed");
	for (uint64_t failure_count = 3; failure_count <= RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY + 1U; failure_count++) {
		CHECK(resolver_supervisor_observation_take(supervisor, &observation) && observation.type == RESOLVER_SUPERVISOR_OBSERVATION_DEGRADED
			&& observation.data.degraded.slot == 0 && observation.data.degraded.cycle_id == 2 && observation.data.degraded.failure_count == failure_count,
			"helper observation FIFO order was incorrect after overflow");
		if (failure_count == RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY + 1U) {
			CHECK(observation.data.degraded.failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN && observation.data.degraded.process_id == 0,
				"pre-fork spawn failure was not normalized in the degradation event");
		}
	}
	CHECK(resolver_supervisor_observation_take(supervisor, &observation) && observation.type == RESOLVER_SUPERVISOR_OBSERVATION_RECOVERED
		&& observation.data.recovered.slot == 0 && observation.data.recovered.cycle_id == 2
		&& observation.data.recovered.recovery == RESOLVER_SUPERVISOR_HELPER_RECOVERY_STABLE_UPTIME
		&& observation.data.recovered.failure_count == RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY + 1U
		&& observation.data.recovered.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN
		&& observation.data.recovered.degraded_at.tv_sec == first_degraded_at.tv_sec && observation.data.recovered.degraded_at.tv_nsec == first_degraded_at.tv_nsec,
		"stable recovery did not retain the dropped degradation event's cycle state");
	CHECK(!resolver_supervisor_observation_take(supervisor, &observation), "helper observation ring did not drain completely");
	CHECK(supervisor_helper_exit(supervisor, 0, &now) && resolver_supervisor_helper_view_get(supervisor, 0, &helper_view), "post-identifier-exhaustion helper failure affected business recovery");
	now = helper_view.next_event_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && !resolver_supervisor_observation_take(supervisor, &observation),
		"exhausted helper cycle identifier emitted an observation");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT] == 34
		&& metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN] == 1 && metrics.helper.spawn_attempt == 37 && metrics.helper.spawn_success == 36
		&& metrics.helper.recovery[RESOLVER_SUPERVISOR_HELPER_RECOVERY_SUCCESS_STREAK] == 1
		&& metrics.helper.recovery[RESOLVER_SUPERVISOR_HELPER_RECOVERY_STABLE_UPTIME] == 2 && metrics.helper.observation_dropped == 4
		&& resolver_supervisor_observation_dropped(supervisor) == metrics.helper.observation_dropped
		&& metrics.helper.state_current[RESOLVER_SUPERVISOR_HELPER_IDLE] == RESOLVER_SUPERVISOR_HELPER_COUNT,
		"helper lifecycle metrics or identifier-exhaustion drops were incorrect");
	CHECK(resolver_supervisor_shutdown(supervisor, &now), "helper-observation supervisor could not shut down");
	resolver_supervisor_metrics_snapshot shutdown_metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &shutdown_metrics)
		&& shutdown_metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT] == metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT]
		&& shutdown_metrics.helper.observation_dropped == metrics.helper.observation_dropped && !resolver_supervisor_observation_take(supervisor, &observation),
		"shutdown generated a helper degradation observation or failure metric");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_real_process(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now;
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor_use_real_helper = true;
	CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0, "real-helper start time could not be read");
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "real-process.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL, "real-helper test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "real-helper job could not be scheduled");
	struct pollfd descriptor = { .fd = resolver_supervisor_event_fd(supervisor), .events = POLLIN };
	bool completed = false;
	for (int attempt = 0; attempt < 50 && !completed; attempt++) {
		int poll_result;
		do {
			poll_result = poll(&descriptor, 1, 100);
		} while (poll_result == -1 && errno == EINTR);
		CHECK(poll_result >= 0, "real-helper supervisor event source could not be polled");
		if (poll_result == 0) {
			continue;
		}
		CHECK((descriptor.revents & POLLIN) && clock_gettime(CLOCK_MONOTONIC, &now) == 0
			&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "real helper event could not be processed");
		completed = resolver_supervisor_completion_take(supervisor, &completion);
	}
	CHECK(completed && completion.publication == RESOLVER_CACHE_PUBLISH_STORED && completion.response.status == RESOLVER_IPC_LOOKUP_OK, "real helper response did not complete end to end");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_refresh(void) {
	bool test_result = false;
	sigset_t mask;
	sigemptyset(&mask);
	struct timespec now = { .tv_sec = 300 };
	supervisor_fake_reset();
	resolver_supervisor *supervisor = resolver_supervisor_create(&mask, &now);
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_cache_entry *a = supervisor_cache_entry_create(cache, "a.refresh.test", ns_t_a);
	resolver_cache_entry *b = supervisor_cache_entry_create(cache, "b.refresh.test", ns_t_a);
	resolver_cache_entry *c = supervisor_cache_entry_create(cache, "c.refresh.test", ns_t_a);
	resolver_supervisor_completion completion = { 0 };
	resolver_supervisor_job_view view;
	resolver_supervisor_schedule_status status;
	size_t counts[RESOLVER_SUPERVISOR_REFRESH_TRANSIENT + 1] = { 0 };
	CHECK(supervisor && a && b && c, "refresh fixture failed");
	resolver_supervisor_refresh_observe(supervisor, supervisor_refresh_notify, counts);
	CHECK(!resolver_supervisor_entry_schedule_refresh(supervisor, a, &now, false, &status), "refresh started without a token");
	CHECK(resolver_supervisor_entry_schedule_refresh(supervisor, a, &now, true, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "pure refresh failed");
	CHECK(!resolver_supervisor_entry_schedule_refresh(supervisor, b, &now, true, &status) && resolver_supervisor_job_count(supervisor) == 1, "refresh claimed the last idle helper");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, a, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED, "interactive join failed");
	CHECK(resolver_supervisor_entry_view(supervisor, a, &view) && view.refresh_interest_count == 1 && view.background_interest_count == 0 && view.interactive_interest_count == 1,
		"interest classes conflated");
	CHECK(resolver_supervisor_entry_interactive_release(supervisor, a, &now) == RESOLVER_SUPERVISOR_RELEASE_OK && resolver_supervisor_entry_view(supervisor, a, &view)
		&& view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED && !view.orphaned, "in-flight downgrade lost refresh interest");
	resolver_ipc_request request;
	int peer = supervisor_fake_peer(supervisor, 0);
	CHECK(supervisor_request_receive(peer, &request) && supervisor_response_temporary_send(peer, &request, &now), "temporary response failed");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && !resolver_supervisor_completion_take(supervisor, &completion)
		&& resolver_supervisor_job_count(supervisor) == 0 && counts[RESOLVER_SUPERVISOR_REFRESH_FAILED] == 1, "pure retry leaked into supervisor");
	CHECK(resolver_supervisor_entry_schedule(supervisor, a, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& !resolver_supervisor_entry_schedule_refresh(supervisor, b, &now, true, &status), "busy helper did not block a new refresh");
	CHECK(resolver_supervisor_entry_schedule_refresh(supervisor, a, &now, false, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED, "refresh could not coalesce");
	CHECK(supervisor_request_receive(peer, &request) && supervisor_response_temporary_send(peer, &request, &now), "mixed response failed");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_entry_view(supervisor, a, &view)
		&& view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT, "mixed retry lost");
	CHECK(resolver_supervisor_entry_background_release(supervisor, a, &now) == RESOLVER_SUPERVISOR_RELEASE_OK && resolver_supervisor_job_count(supervisor) == 0
		&& counts[RESOLVER_SUPERVISOR_REFRESH_FAILED] == 2, "downgraded retry retained");
	supervisor_send_blocked = true;
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, a, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule(supervisor, b, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule_interactive(supervisor, c, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "could not block both helpers");
	CHECK(resolver_supervisor_entry_schedule_refresh(supervisor, a, &now, true, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_schedule_refresh(supervisor, c, &now, true, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED, "unsent coalescing failed");
	CHECK(resolver_supervisor_entry_interactive_release(supervisor, c, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_interactive_release(supervisor, a, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& counts[RESOLVER_SUPERVISOR_REFRESH_DEFERRED] == 2 && resolver_supervisor_job_count(supervisor) == 1, "unsent downgrade was dispatched or treated as failure");
	CHECK(resolver_supervisor_entry_background_release(supervisor, b, &now) == RESOLVER_SUPERVISOR_RELEASE_OK, "blocked helper cleanup failed");
	supervisor_send_blocked = false;
	CHECK(resolver_supervisor_entry_schedule_refresh(supervisor, a, &now, true, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "second pure refresh failed");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.interests_refresh_current == 1 && metrics.jobs_priority_current[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND] == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].refresh_started == 2
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].refresh_coalesced == 3
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE][METRICS_QUERY_TYPE_A].refresh_joined == 1, "incorrect schedule subsets");
	CHECK(supervisor_request_receive(peer, &request) && supervisor_response_address_send(peer, &request, &now, 300)
		&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "refresh reply failed");
	CHECK(resolver_supervisor_completion_take(supervisor, &completion) && completion.refresh_only && counts[RESOLVER_SUPERVISOR_REFRESH_STORED] == 1
		&& counts[RESOLVER_SUPERVISOR_REFRESH_DISPATCHED] == 2, "pure completion lost or duplicated");
	/* Losing a helper on opposite sides of the atomic send must yield distinct outcomes. */
	memset(counts, 0, sizeof(counts));
	uint64_t dispatched = metrics.attempt[METRICS_QUERY_TYPE_A].dispatched;
	supervisor_send_blocked = true;
	CHECK(resolver_supervisor_entry_schedule_refresh(supervisor, b, &now, true, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, b, &view) && view.state == RESOLVER_SUPERVISOR_JOB_SENDING, "refresh did not block before send");
	CHECK(supervisor_helper_exit(supervisor, 0, &now) && resolver_supervisor_job_count(supervisor) == 0, "unsent refresh survived helper loss");
	CHECK(counts[RESOLVER_SUPERVISOR_REFRESH_DEFERRED] == 1 && !counts[RESOLVER_SUPERVISOR_REFRESH_FAILED] && !counts[RESOLVER_SUPERVISOR_REFRESH_DISPATCHED]
		&& resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.attempt[METRICS_QUERY_TYPE_A].dispatched == dispatched, "unsent refresh counted as an attempt or failure");
	supervisor_send_blocked = false;
	CHECK(resolver_supervisor_entry_schedule_refresh(supervisor, b, &now, true, &status) && status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& supervisor_request_receive(supervisor_fake_peer(supervisor, 0), &request), "deferred refresh did not dispatch on the replacement helper");
	CHECK(supervisor_helper_exit(supervisor, 0, &now) && resolver_supervisor_job_count(supervisor) == 0 && counts[RESOLVER_SUPERVISOR_REFRESH_DEFERRED] == 1
		&& counts[RESOLVER_SUPERVISOR_REFRESH_FAILED] == 1 && counts[RESOLVER_SUPERVISOR_REFRESH_DISPATCHED] == 1, "dispatched refresh lost its helper failure");
	test_result = true;
cleanup:
	supervisor_send_blocked = false;
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(a);
	resolver_cache_entry_release(b);
	resolver_cache_entry_release(c);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_refresh_backoff(void) {
	bool test_result = false;
	struct timespec now = { .tv_sec = 600 };
	sigset_t mask;
	sigemptyset(&mask);
	supervisor_fake_reset();
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_supervisor *supervisor = resolver_supervisor_create(&mask, &now);
	resolver_refresh *state = resolver_refresh_create();
	resolver_cache_entry *entry = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_a);
	resolver_supervisor_completion completion = { 0 };
	CHECK(cache && state && supervisor && entry, "refresh backoff fixture failed");
	resolver_supervisor_refresh_observe(supervisor, resolver_refresh_observe, state);
	CHECK(resolver_refresh_require(state, entry, &now) && resolver_refresh_commit(state, supervisor, &now), "refresh commitment failed");
	resolver_refresh_metrics metrics;
	struct timespec deadline = { 0 };
	/* Fail job allocation, then fail assembly creation after the job was allocated. Neither sends a DNS request. */
	for (size_t skip = 0; skip < 2; skip++) {
		supervisor_calloc_skip = skip;
		supervisor_calloc_failures = 1;
		deadline = (struct timespec){ 0 };
		CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && resolver_supervisor_job_count(supervisor) == 0 && deadline.tv_sec == now.tv_sec + 1, "resource delay lost");
		resolver_refresh_metrics_get(state, &now, &metrics);
		CHECK(!metrics.failed_total && !metrics.completed_total && !metrics.backoff_current, "local pressure counted as an outcome");
		now = deadline;
	}
	int peer = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	for (unsigned i = 0; i < 9; i++) {
		deadline = (struct timespec){ 0 };
		CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request), "refresh retry not sent");
		CHECK(supervisor_response_temporary_send(peer, &request, &now) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "retry failure missing");
		CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && !resolver_supervisor_job_count(supervisor), "retry leaked a job");
		uint64_t elapsed;
		unsigned base = i < 6 ? 5U << i : 300U;
		CHECK(timeutil_elapsed_ns(&now, &deadline, &elapsed) && elapsed >= (i == 0 ? 5 : base * 8 / 10) * UINT64_C(1000000000)
			&& elapsed <= (base == 300 ? 300 : base * 12 / 10) * UINT64_C(1000000000), "refresh backoff outside jitter bounds");
		now = deadline;
	}
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request) && supervisor_response_negative_send(peer, &request, &now)
		&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion), "negative refresh failed");
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && deadline.tv_sec == now.tv_sec + 15 && deadline.tv_nsec == now.tv_nsec, "negative TTL not respected");
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.failed_total == 9 && metrics.completed_total == 1 && !metrics.backoff_current, "refresh retry accounting incorrect");
	test_result = true;
cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_refresh_destroy(state);
	resolver_cache_entry_release(entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_refresh_budget(void) {
	bool test_result = false;
	struct timespec now = { .tv_sec = 500 };
	sigset_t mask;
	sigemptyset(&mask);
	supervisor_fake_reset();
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_supervisor *supervisor = resolver_supervisor_create(&mask, &now);
	resolver_refresh *state = resolver_refresh_create();
	resolver_cache_entry *entries[10] = { 0 };
	resolver_supervisor_completion completion = { 0 };
	CHECK(cache && state && supervisor, "budget fixture failed");
	resolver_supervisor_refresh_observe(supervisor, resolver_refresh_observe, state);
	for (size_t i = 0; i < 10; i++) {
		char name[64];
		snprintf(name, sizeof(name), "key%zu.refresh.test", i);
		entries[i] = supervisor_cache_entry_create(cache, name, ns_t_a);
		CHECK(entries[i] && resolver_refresh_require(state, entries[i], &now) && resolver_refresh_require(state, entries[i], &now), "duplicate requirement failed");
	}
	CHECK(resolver_refresh_commit(state, supervisor, &now), "budget commit failed");
	struct timespec deadline = { 0 };
	for (size_t i = 0; i < 10; i++) {
		deadline = (struct timespec){ 0 };
		if (i >= 8) {
			CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && resolver_supervisor_job_count(supervisor) == 0
				&& deadline.tv_sec == 500 && deadline.tv_nsec == now.tv_nsec + 250000000, "burst or token spacing incorrect");
			now = deadline;
			deadline = (struct timespec){ 0 };
		}
		CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && resolver_supervisor_job_count(supervisor) == 1, "scheduler did not start one job");
		int peer = supervisor_fake_peer(supervisor, 0);
		resolver_ipc_request request;
		CHECK(supervisor_request_receive(peer, &request) && supervisor_response_address_send(peer, &request, &now, i == 0 ? 1 : i == 1 ? 0 : 300), "budget response failed");
		CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
			&& completion.entry == entries[i], "incorrect budget completion order");
		supervisor_completion_clear(&completion);
	}
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && deadline.tv_sec == 505 && deadline.tv_nsec == 0, "minimum interval lost");
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.entries_current == 10 && metrics.pending_current == 0 && metrics.completed_total == 10 && metrics.failed_total == 0, "refresh counters incorrect");
	now = deadline;
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && resolver_supervisor_job_count(supervisor) == 1, "expired key not scheduled");
	int peer = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(supervisor_request_receive(peer, &request) && !strcmp(request.query_name, "key0.refresh.test") && supervisor_response_temporary_send(peer, &request, &now)
		&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "retry notification failed");
	/* By six seconds the zero-TTL key must retry on its own, before the failed key. */
	now.tv_sec++;
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request) && !strcmp(request.query_name, "key1.refresh.test"),
		"transient key did not recover during idle");
	CHECK(supervisor_response_address_send(peer, &request, &now, 0) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_completion_take(supervisor, &completion) && completion.publication == RESOLVER_CACHE_PUBLISH_TRANSIENT, "second transient reply missing");
	supervisor_completion_clear(&completion);
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && deadline.tv_sec >= 510 && deadline.tv_sec <= 511, "retry outside first jitter window");
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.failed_total == 1 && metrics.backoff_current == 1 && resolver_supervisor_job_count(supervisor) == 0, "incorrect failure accounting");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& supervisor_request_receive(peer, &request) && supervisor_response_address_send(peer, &request, &now, 15)
		&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion), "client inherited refresh delay");
	supervisor_completion_clear(&completion);
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && deadline.tv_sec == 521, "demand success did not reset backoff");
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_require(state, entries[1], &now) && resolver_refresh_commit(state, supervisor, &now) && resolver_refresh_process(state, supervisor, &now, &deadline)
		&& !resolver_supervisor_job_count(supervisor) && deadline.tv_sec >= 530 && deadline.tv_sec <= 542, "reconciliation reset the second transient stage");
	now = deadline;
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && resolver_supervisor_job_count(supervisor) == 1, "second recheck missed");
	CHECK(resolver_refresh_commit(state, supervisor, &now), "demand release failed");
	resolver_supervisor_job_view view;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[1], &view) && view.orphaned, "last refresh interest did not orphan dispatched job");
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.entries_current == 0 && metrics.backoff_current == 0 && metrics.pending_current == 0, "keys retained after removal");
	test_result = true;
cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_refresh_destroy(state);
	for (size_t i = 0; i < 10; i++) {
		resolver_cache_entry_release(entries[i]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_refresh_complete(void) {
	bool test_result = false;
	struct timespec now = { .tv_sec = 700 };
	sigset_t mask;
	sigemptyset(&mask);
	supervisor_fake_reset();
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_supervisor *supervisor = resolver_supervisor_create(&mask, &now);
	resolver_refresh *state = resolver_refresh_create();
	resolver_cache_entry *failed = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_a);
	resolver_cache_entry *other = supervisor_cache_entry_create(cache, "other.refresh.test", ns_t_a);
	resolver_supervisor_completion completion = { 0 };
	CHECK(cache && state && supervisor && failed && other, "pending completion fixture failed");
	resolver_supervisor_refresh_observe(supervisor, resolver_refresh_observe, state);
	struct timespec deadline = { 0 };
	CHECK(resolver_refresh_require(state, failed, &now) && resolver_refresh_commit(state, supervisor, &now) && resolver_refresh_process(state, supervisor, &now, &deadline),
		"initial refresh failed");
	CHECK(!resolver_refresh_unavailable(state, failed, &now), "in-flight renewal dropped dependencies");
	int peer = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(supervisor_request_receive(peer, &request) && supervisor_response_negative_send(peer, &request, &now), "negative response failed");
	/* Fail cache publication and defer consumption of the completion until the first retry becomes due. */
	supervisor_cache_fail = true;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_refresh_process(state, supervisor, &now, &deadline)
		&& deadline.tv_sec >= 705 && deadline.tv_sec <= 706, "failed publication did not back off");
	now = deadline;
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_require(state, failed, &now) && resolver_refresh_require(state, other, &now) && resolver_refresh_commit(state, supervisor, &now), "second key setup failed");
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && timeutil_compare(&deadline, &now) > 0 && resolver_supervisor_job_count(supervisor) == 2,
		"pending completion lost the next wakeup or blocked another due key");
	CHECK(supervisor_request_receive(peer, &request) && strcmp(request.query_name, "other.refresh.test") == 0, "wrong key dispatched");
	CHECK(resolver_supervisor_completion_take(supervisor, &completion) && completion.entry == failed && completion.publication == RESOLVER_CACHE_PUBLISH_MEMORY, "pending result lost");
	supervisor_completion_clear(&completion);
	CHECK(supervisor_response_address_send(peer, &request, &now, 0) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "transient reply failed");
	now = deadline;
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request) && strcmp(request.query_name, "negative.supervisor.test") == 0,
		"delayed retry did not resume after completion consumption");
	CHECK(supervisor_response_temporary_send(peer, &request, &now) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "second failure missing");
	uint64_t elapsed;
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && timeutil_elapsed_ns(&now, &deadline, &elapsed)
		&& elapsed >= UINT64_C(4000000000) && elapsed <= UINT64_C(5000000000), "pending transient completion lost its original recheck");
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.failed_total == 2 && metrics.completed_total == 1 && metrics.backoff_current == 1 && !metrics.pending_current, "pending completion counted twice");
	CHECK(resolver_refresh_unavailable(state, failed, &now) && resolver_refresh_unavailable(state, other, &now), "failed or transient owner retained dependencies");
	CHECK(resolver_supervisor_completion_take(supervisor, &completion) && completion.entry == other && completion.publication == RESOLVER_CACHE_PUBLISH_TRANSIENT
		&& !resolver_supervisor_job_count(supervisor), "transient completion lost");
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_require(state, failed, &now) && resolver_refresh_commit(state, supervisor, &now) && resolver_refresh_process(state, supervisor, &now, &deadline)
		&& timeutil_elapsed_ns(&now, &deadline, &elapsed) && elapsed >= UINT64_C(8000000000) && elapsed <= UINT64_C(12000000000), "pending completion reset failure backoff");
	test_result = true;
cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_refresh_destroy(state);
	resolver_cache_entry_release(failed);
	resolver_cache_entry_release(other);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_refresh_supplement(void) {
	bool test_result = false;
	struct timespec now = { .tv_sec = 800 }, deadline = { 0 };
	sigset_t mask;
	sigemptyset(&mask);
	supervisor_fake_reset();
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_supervisor *supervisor = resolver_supervisor_create(&mask, &now);
	resolver_refresh *state = resolver_refresh_create();
	resolver_cache_entry *owner = supervisor_cache_entry_create(cache, "_minecraft._tcp.srv.test", ns_t_srv);
	resolver_cache_entry *a = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_a);
	resolver_cache_entry *aaaa = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_aaaa);
	resolver_supervisor_completion completion = { 0 };
	CHECK(cache && state && supervisor && owner && a && aaaa && supervisor_refresh_owner(owner, &now), "supplement fixture failed");
	resolver_supervisor_refresh_observe(supervisor, resolver_refresh_observe, state);
	int peer = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	resolver_refresh_metrics metrics;
	resolver_cache_view view;
	CHECK(resolver_refresh_supplement(state, owner, a, aaaa, &now) && resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request)
		&& request.query_type == ns_t_a && supervisor_response_address_send(peer, &request, &now, 1), "short TTL supplement failed");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion), "short TTL result missing");
	supervisor_completion_clear(&completion);
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request) && request.query_type == ns_t_aaaa
		&& supervisor_response_address_send(peer, &request, &now, 0), "transient supplement failed");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
		&& completion.publication == RESOLVER_CACHE_PUBLISH_TRANSIENT, "transient completion missing");
	supervisor_completion_clear(&completion);
	now.tv_sec += 4;
	CHECK(resolver_cache_entry_view(a, &now, &view) && view.status == RESOLVER_CACHE_VIEW_EMPTY, "did not evict expired payload");
	resolver_refresh_preserve(state, owner, a);
	resolver_refresh_preserve(state, owner, aaaa);
	CHECK(resolver_refresh_commit(state, supervisor, &now) && resolver_refresh_supplement(state, owner, a, aaaa, &now)
		&& resolver_refresh_process(state, supervisor, &now, &deadline) && !resolver_supervisor_job_count(supervisor) && !deadline.tv_sec, "background floor lost or self-armed");
	now.tv_sec++;
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && !resolver_supervisor_job_count(supervisor) && !deadline.tv_sec, "idle supplement renewed");
	CHECK(resolver_refresh_supplement(state, owner, a, aaaa, &now) && resolver_refresh_process(state, supervisor, &now, &deadline) && supervisor_request_receive(peer, &request)
		&& request.query_type == ns_t_a && supervisor_response_negative_send(peer, &request, &now), "negative supplement failed");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion), "negative result missing");
	supervisor_completion_clear(&completion);
	for (unsigned i = 0; i < 2; i++) {
		CHECK(resolver_refresh_supplement(state, owner, a, aaaa, &now) && resolver_refresh_process(state, supervisor, &now, &deadline)
			&& resolver_supervisor_job_count(supervisor) == 1 && supervisor_request_receive(peer, &request) && request.query_type == ns_t_aaaa, "negative family re-queried or missing retry");
		CHECK(supervisor_response_temporary_send(peer, &request, &now) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "failure not observed");
		resolver_refresh_preserve(state, owner, aaaa);
		CHECK(resolver_refresh_commit(state, supervisor, &now), "reconcile dropped cooldown");
		now.tv_sec += i == 0 ? 4 : 7;
		CHECK(resolver_refresh_supplement(state, owner, a, aaaa, &now) && resolver_refresh_process(state, supervisor, &now, &deadline)
			&& !resolver_supervisor_job_count(supervisor) && !deadline.tv_sec, "lost passive backoff or failure streak");
		resolver_refresh_metrics_get(state, &now, &metrics);
		CHECK(metrics.entries_current == 1 && metrics.backoff_current == 1 && !metrics.pending_current && metrics.failed_total == i + 1 && metrics.completed_total == 3, "cooldown counters incorrect");
		now.tv_sec += 2;
	}
	now.tv_sec += 60;
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(!metrics.backoff_current && !metrics.pending_current && resolver_refresh_process(state, supervisor, &now, &deadline)
		&& !resolver_supervisor_job_count(supervisor) && !deadline.tv_sec, "passive cooldown became pending");
	CHECK(resolver_refresh_supplement(state, owner, a, aaaa, &now) && resolver_refresh_require(state, a, &now), "periodic overlap failed");
	resolver_refresh_preserve(state, owner, a);
	CHECK(resolver_refresh_commit(state, supervisor, &now) && resolver_refresh_process(state, supervisor, &now, &deadline)
		&& supervisor_request_receive(peer, &request) && request.query_type == ns_t_a, "retargeted reservation survived");
	CHECK(supervisor_response_temporary_send(peer, &request, &now) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_refresh_process(state, supervisor, &now, &deadline) && deadline.tv_sec >= now.tv_sec + 5, "periodic retry was lost");
	resolver_refresh_preserve(state, owner, a);
	deadline = (struct timespec){ 0 };
	CHECK(resolver_refresh_commit(state, supervisor, &now) && resolver_refresh_process(state, supervisor, &now, &deadline) && !deadline.tv_sec, "periodic retry survived deactivation");
	test_result = true;
cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_refresh_destroy(state);
	resolver_cache_entry_release(a);
	resolver_cache_entry_release(aaaa);
	resolver_cache_entry_release(owner);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_refresh_window(void) {
	bool test_result = false;
	struct timespec now = { .tv_sec = 900 }, deadline = { 0 };
	sigset_t mask;
	sigemptyset(&mask);
	supervisor_fake_reset();
	resolver_cache *cache = resolver_cache_create(NULL);
	resolver_supervisor *supervisor = resolver_supervisor_create(&mask, &now);
	resolver_refresh *state = resolver_refresh_create();
	resolver_cache_entry *owners[] = {
		supervisor_cache_entry_create(cache, "_minecraft._tcp.one.test", ns_t_srv),
		supervisor_cache_entry_create(cache, "_minecraft._tcp.two.test", ns_t_srv)
	};
	resolver_cache_entry *entries[10] = { 0 };
	resolver_supervisor_completion completion = { 0 };
	CHECK(cache && state && supervisor && owners[0] && owners[1] && supervisor_refresh_owner(owners[0], &now) && supervisor_refresh_owner(owners[1], &now), "window fixture failed");
	resolver_supervisor_refresh_observe(supervisor, resolver_refresh_observe, state);
	for (size_t i = 0; i < 10; i++) {
		char name[64];
		snprintf(name, sizeof(name), "key%zu.refresh.test", i / 2 + 1);
		entries[i] = supervisor_cache_entry_create(cache, name, i % 2 == 0 ? ns_t_a : ns_t_aaaa);
		CHECK(entries[i], "window entry missing");
	}
	resolver_refresh_metrics metrics;
	supervisor_calloc_failures = 2;
	CHECK(resolver_refresh_supplement(state, owners[0], entries[0], entries[1], &now), "allocation pressure rejected snapshot");
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(!metrics.entries_current, "failed registration leaked a slot");
	for (size_t round = 0; round < 32; round++) {
		for (size_t i = 0; i < 10; i += 2) {
			CHECK(resolver_refresh_supplement(state, owners[0], entries[i], entries[i + 1], &now), "concurrent request failed");
		}
		CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && resolver_supervisor_job_count(supervisor) == 1, "multiple pure lookups dispatched");
	}
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.entries_current == 8 && metrics.pending_current == 7, "concurrent requests exceeded shared window");
	int peer = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	for (size_t i = 0; i < 2; i++) {
		CHECK(supervisor_request_receive(peer, &request) && supervisor_response_address_send(peer, &request, &now, 300)
			&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
			&& completion.entry == entries[i], "window completion missing");
		supervisor_completion_clear(&completion);
		if (i == 0) {
			CHECK(resolver_refresh_supplement(state, owners[0], entries[8], entries[9], &now), "partial window refill failed");
		}
		CHECK(resolver_refresh_process(state, supervisor, &now, &deadline), "window progress failed");
		resolver_refresh_metrics_get(state, &now, &metrics);
		CHECK(metrics.entries_current == 7 - i, "partially active name released or window filled without demand");
	}
	CHECK(resolver_refresh_supplement(state, owners[0], entries[8], entries[9], &now) && resolver_refresh_supplement(state, owners[1], entries[2], entries[3], &now), "window did not advance");
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.entries_current == 8 && metrics.pending_current == 7, "owners failed to share a key");
	resolver_refresh_preserve(state, owners[1], entries[2]);
	resolver_refresh_preserve(state, owners[1], entries[3]);
	CHECK(resolver_refresh_commit(state, supervisor, &now), "owner removal failed");
	resolver_supervisor_job_view job;
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(metrics.entries_current == 2 && metrics.pending_current == 1 && resolver_supervisor_entry_view(supervisor, entries[2], &job)
		&& !job.orphaned && job.refresh_interest_count == 1, "remaining owner lost shared job");
	CHECK(resolver_refresh_commit(state, supervisor, &now) && resolver_supervisor_entry_view(supervisor, entries[2], &job) && job.orphaned, "last owner did not orphan dispatched job");
	CHECK(resolver_refresh_supplement(state, owners[0], entries[4], entries[5], &now), "expired owner fixture failed");
	now.tv_sec += 300;
	CHECK(resolver_refresh_process(state, supervisor, &now, &deadline) && !deadline.tv_sec, "expired owner armed refresh");
	resolver_refresh_metrics_get(state, &now, &metrics);
	CHECK(!metrics.entries_current, "expired SRV owner left queued work");
	test_result = true;
cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_refresh_destroy(state);
	for (size_t i = 0; i < 10; i++) {
		resolver_cache_entry_release(entries[i]);
	}
	resolver_cache_entry_release(owners[0]);
	resolver_cache_entry_release(owners[1]);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_release_io(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 390 };
	resolver_supervisor *epoll_supervisor = NULL;
	resolver_supervisor *timer_supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *epoll_entry = NULL;
	resolver_cache_entry *timer_entry = NULL;
	supervisor_fake_reset();
	epoll_supervisor = resolver_supervisor_create(&signal_mask, &now);
	timer_supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	epoll_entry = supervisor_cache_entry_create(cache, "release-epoll-io.supervisor.test", ns_t_a);
	timer_entry = supervisor_cache_entry_create(cache, "release-timer-io.supervisor.test", ns_t_a);
	CHECK(epoll_supervisor != NULL && timer_supervisor != NULL && cache != NULL && epoll_entry != NULL && timer_entry != NULL, "release-IO test state could not be created");
	supervisor_send_blocked = true;
	CHECK(resolver_supervisor_entry_schedule(epoll_supervisor, epoll_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "epoll-failure release job could not be scheduled");
	supervisor_send_blocked = false;
	CHECK(resolver_supervisor_entry_schedule(timer_supervisor, timer_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "timer-failure release job could not be scheduled");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(epoll_supervisor, epoll_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_SENDING, "epoll-failure release job did not enter SENDING");
	supervisor_epoll_failures = 1;
	CHECK(resolver_supervisor_entry_background_release(epoll_supervisor, epoll_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_IO
		&& !resolver_supervisor_entry_view(epoll_supervisor, epoll_entry, &job_view), "SENDING release did not report epoll failure after consuming ownership");
	CHECK(resolver_supervisor_entry_view(timer_supervisor, timer_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "timer-failure release job was not dispatched");
	supervisor_timer_failures = 1;
	CHECK(resolver_supervisor_entry_background_release(timer_supervisor, timer_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_IO
		&& resolver_supervisor_entry_view(timer_supervisor, timer_entry, &job_view) && job_view.orphaned && job_view.background_interest_count == 0,
		"DISPATCHED release did not report timer failure after consuming ownership");
	test_result = true;

cleanup:
	resolver_supervisor_destroy(epoll_supervisor);
	resolver_supervisor_destroy(timer_supervisor);
	resolver_cache_entry_release(epoll_entry);
	resolver_cache_entry_release(timer_entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_response_clock_case(const struct timespec *completed_at, const struct timespec *reading, bool fail, resolver_supervisor_event_status expected_event,
	resolver_supervisor_helper_failure expected_failure, size_t expected_reads) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 800 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_supervisor_completion completion = { 0 };

	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "response-clock.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL, "response-clock state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "response-clock job could not be dispatched");
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "response-clock request was not received");
	CHECK(supervisor_response_address_send(peer_fd, &request, completed_at, 30), "response-clock response could not be sent");
	supervisor_clock_controlled = true;
	supervisor_clock_failures = fail ? 1 : 0;
	supervisor_clock_value = *reading;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == expected_event, "response-clock processing returned the wrong local time status");
	bool expect_completion = expected_event == RESOLVER_SUPERVISOR_EVENT_OK && expected_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE;
	CHECK(supervisor_clock_reads == expected_reads && resolver_supervisor_completion_take(supervisor, &completion) == expect_completion,
		"response-clock validation published incorrectly or sampled the clock unnecessarily");
	if (expect_completion) {
		CHECK(completion.publication == RESOLVER_CACHE_PUBLISH_STORED && completion.response.completed_at.tv_sec == completed_at->tv_sec
			&& completion.response.completed_at.tv_nsec == completed_at->tv_nsec, "response-clock validation changed a trusted completion");
	}
	resolver_supervisor_helper_view helper;
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper), "response-clock helper could not be inspected");
	if (expected_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE) {
		CHECK(helper.failure_count == 0 && supervisor_helper_count == RESOLVER_SUPERVISOR_HELPER_COUNT, "valid completion or local clock failure was blamed on the helper");
	} else {
		CHECK(helper.failure_count == 1 && helper.last_failure == expected_failure, "invalid completion did not follow its existing protocol/timeout failure path");
	}
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_response_clock(void) {
	const struct {
		const char *name;
		struct timespec completed_at;
		struct timespec reading;
		bool fail;
		resolver_supervisor_event_status expected_event;
		resolver_supervisor_helper_failure expected_failure;
		size_t expected_reads;
	} cases[] = {
		{
			"clock syscall failure", { 800, 10000000 }, { 800, 20000000 }, true,
			RESOLVER_SUPERVISOR_EVENT_TIME, RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE, 1
		},
		{
			"invalid clock sample", { 800, 10000000 }, { 800, 1000000000L }, false,
			RESOLVER_SUPERVISOR_EVENT_TIME, RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE, 1
		},
		{
			"backward clock sample", { 800, 10000000 }, { 799, 999999999 }, false,
			RESOLVER_SUPERVISOR_EVENT_TIME, RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE, 1
		},
		{
			"completion after actual receipt time", { 800, 20000000 }, { 800, 10000000 }, false,
			RESOLVER_SUPERVISOR_EVENT_OK, RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL, 1
		},
		{
			"completion before dispatch", { 799, 999999999 }, { 800, 20000000 }, false,
			RESOLVER_SUPERVISOR_EVENT_OK, RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL, 0
		},
		{
			"completion beyond deadline", { 811, 0 }, { 900, 0 }, false,
			RESOLVER_SUPERVISOR_EVENT_OK, RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT, 0
		},
		{
			"completion at deadline", { 810, 0 }, { 810, 0 }, false,
			RESOLVER_SUPERVISOR_EVENT_OK, RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE, 1
		},
		{
			"completion at receipt time", { 800, 10000000 }, { 800, 10000000 }, false,
			RESOLVER_SUPERVISOR_EVENT_OK, RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE, 1
		},
		{
			"completion at dispatch and batch time", { 800, 0 }, { 800, 20000000 }, true,
			RESOLVER_SUPERVISOR_EVENT_OK, RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE, 0
		}
	};
	for (size_t index = 0; index < sizeof(cases) / sizeof(cases[0]); index++) {
		if (!supervisor_test_response_clock_case(&cases[index].completed_at, &cases[index].reading, cases[index].fail, cases[index].expected_event,
			cases[index].expected_failure, cases[index].expected_reads)) {
			fprintf(stderr, "response-clock case failed: %s\n", cases[index].name);
			return false;
		}
	}
	return true;
}

static bool supervisor_test_shutdown_release_case(bool stopping, bool sending, bool queued, bool background, int signal_number) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 650 };
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[3] = { 0 };
	resolver_supervisor *supervisor = NULL;
	supervisor_fake_reset();
	cache = resolver_cache_create(NULL);
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	CHECK(cache != NULL && supervisor != NULL, "shutdown-release state could not be created");
	for (size_t index = 0; index < 3; index++) {
		char name[64];
		snprintf(name, sizeof(name), "shutdown-release-%zu.supervisor.test", index);
		entries[index] = supervisor_cache_entry_create(cache, name, ns_t_a);
		CHECK(entries[index] != NULL, "shutdown-release cache entry could not be created");
	}
	supervisor_send_blocked = sending;
	for (size_t index = 0; index < 2; index++) {
		resolver_supervisor_schedule_status status = background ? resolver_supervisor_entry_schedule(supervisor, entries[index], &now)
			: resolver_supervisor_entry_schedule_interactive(supervisor, entries[index], &now);
		CHECK(status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "shutdown-release helper job could not be scheduled");
	}
	if (queued) {
		CHECK(resolver_supervisor_entry_schedule(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "shutdown-release queued job could not be scheduled");
	}
	resolver_supervisor_job_view job;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[0], &job)
		&& job.state == (sending ? RESOLVER_SUPERVISOR_JOB_SENDING : RESOLVER_SUPERVISOR_JOB_DISPATCHED), "shutdown-release initial job state was incorrect");
	if (stopping) {
		for (size_t index = 0; index < RESOLVER_SUPERVISOR_HELPER_COUNT; index++) {
			resolver_supervisor_helper_view helper;
			CHECK(resolver_supervisor_helper_view_get(supervisor, index, &helper) && kill(helper.process_id, signal_number) == 0, "shutdown-release helper peer could not be closed");
		}
		resolver_supervisor_shutdown_prepare(NULL);
		resolver_supervisor_shutdown_prepare(supervisor);
		resolver_supervisor_shutdown_prepare(supervisor);
		CHECK(!resolver_supervisor_shutdown_complete(supervisor), "shutdown preparation completed shutdown prematurely");
		CHECK(resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT
			&& resolver_supervisor_entry_schedule_interactive(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT
			&& resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_BAD_ARGUMENT,
			"shutdown preparation allowed new scheduling or normal event processing");
	}
	supervisor_send_blocked = false;
	resolver_supervisor_release_status released = background ? resolver_supervisor_entry_background_release(supervisor, entries[0], &now)
		: resolver_supervisor_entry_interactive_release(supervisor, entries[0], &now);
	CHECK(released == RESOLVER_SUPERVISOR_RELEASE_OK, "shutdown-release interest could not be released");
	if (queued) {
		CHECK(resolver_supervisor_entry_view(supervisor, entries[2], &job)
			&& job.state == (stopping ? RESOLVER_SUPERVISOR_JOB_QUEUED : RESOLVER_SUPERVISOR_JOB_DISPATCHED), "interest release dispatched work during shutdown or stalled normal dispatch");
		if (!stopping) {
			resolver_ipc_request request;
			CHECK(supervisor_request_receive(supervisor_fake_peer(supervisor, 0), &request), "normal interest release did not send the queued request");
		}
	}
	CHECK(resolver_supervisor_shutdown(supervisor, &now) && resolver_supervisor_shutdown(supervisor, &now), "shutdown-release orderly shutdown could not start");
	resolver_supervisor_shutdown_prepare(supervisor);
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_shutdown_complete(supervisor),
		"shutdown-release helpers did not finish orderly shutdown");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && supervisor_helper_count == RESOLVER_SUPERVISOR_HELPER_COUNT && metrics.jobs_current == 0,
		"shutdown-release leaked jobs or restarted a helper");
	for (size_t failure = 0; failure < RESOLVER_SUPERVISOR_HELPER_FAILURE_COUNT; failure++) {
		CHECK(metrics.helper.failure[failure] == 0 && metrics.attempt[METRICS_QUERY_TYPE_A].failure[failure] == 0, "shutdown release recorded a helper or attempt failure");
	}
	resolver_supervisor_observation observation;
	CHECK(!resolver_supervisor_observation_take(supervisor, &observation), "shutdown release generated a helper observation");
	test_result = true;

cleanup:
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < 3; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_shutdown_release(void) {
	const int signals[] = { SIGINT, SIGTERM };
	for (size_t index = 0; index < sizeof(signals) / sizeof(signals[0]); index++) {
		for (unsigned int background = 0; background < 2; background++) {
			for (unsigned int sending = 0; sending < 2; sending++) {
				for (unsigned int queued = 0; queued < 2; queued++) {
					if (!supervisor_test_shutdown_release_case(true, sending != 0, queued != 0, background != 0, signals[index])) {
						return false;
					}
				}
			}
			if (!supervisor_test_shutdown_release_case(false, true, true, background != 0, signals[index])) {
				return false;
			}
		}
	}
	return true;
}

static struct timespec supervisor_time_add(const struct timespec *source, time_t seconds, long nanoseconds) {
	struct timespec result = {
		.tv_sec = source->tv_sec + seconds,
		.tv_nsec = source->tv_nsec + nanoseconds
	};
	while (result.tv_nsec >= 1000000000L) {
		result.tv_sec++;
		result.tv_nsec -= 1000000000L;
	}
	return result;
}

static bool supervisor_test_cancel(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 250 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "cancel.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL, "cancel-test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "cancel-test job could not be scheduled");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
		&& resolver_supervisor_entry_cancel(supervisor, entry, &now)
		&& resolver_supervisor_entry_background_release(supervisor, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_view(supervisor, entry, &job_view) && job_view.orphaned,
		"cancelled dispatched job could not become zero-interest orphaned work");
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "cancel-test request was not received");
	struct timespec completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 30), "cancel-test response could not be sent");
	now = completed_at;
	resolver_cache_view cache_view;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_job_count(supervisor) == 0
		&& !resolver_supervisor_completion_take(supervisor, &completion) && resolver_cache_entry_view(entry, &now, &cache_view)
		&& cache_view.status == RESOLVER_CACHE_VIEW_EMPTY, "cancel-then-orphan response was not drained and discarded");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, entry, &job_view), "orphan-then-cancel job could not be scheduled");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request)
		&& resolver_supervisor_entry_background_release(supervisor, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_cancel(supervisor, entry, &now), "orphaned job could not be cancelled");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 30), "orphan-then-cancel response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_job_count(supervisor) == 0
		&& !resolver_supervisor_completion_take(supervisor, &completion) && resolver_cache_entry_view(entry, &now, &cache_view)
		&& cache_view.status == RESOLVER_CACHE_VIEW_EMPTY, "orphan-then-cancel response was not discarded");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, entry, &job_view), "cancelled orphan reclaim job could not be scheduled");
	uint64_t query_id = job_view.query_id;
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request)
		&& resolver_supervisor_entry_background_release(supervisor, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_cancel(supervisor, entry, &now)
		&& resolver_supervisor_entry_schedule_interactive(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, entry, &job_view) && !job_view.orphaned && job_view.query_id == query_id
		&& job_view.interactive_interest_count == 1, "cancelled orphan was not reclaimed in place");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 30), "reclaimed cancel-test response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
		&& resolver_cache_entry_view(entry, &now, &cache_view) && cache_view.status == RESOLVER_CACHE_VIEW_FRESH_POSITIVE,
		"reclaimed cancelled orphan did not restore normal completion semantics");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.attempt[METRICS_QUERY_TYPE_A].dispatched == 3
		&& metrics.attempt[METRICS_QUERY_TYPE_A].response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1
		&& metrics.attempt[METRICS_QUERY_TYPE_A].orphan_response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 0
		&& metrics.attempt[METRICS_QUERY_TYPE_A].completion_enqueued == 1 && metrics.attempt[METRICS_QUERY_TYPE_A].completion_taken == 1,
		"test-only cancellation contaminated response or orphan metrics");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_completion(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 300 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_cache_entry *negative_entry = NULL;
	resolver_cache_entry *srv_entry = NULL;
	resolver_cache_entry *zero_entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "positive.supervisor.test", ns_t_a);
	negative_entry = supervisor_cache_entry_create(cache, "negative.supervisor.test", ns_t_a);
	srv_entry = supervisor_cache_entry_create(cache, "_minecraft._tcp.supervisor.test", ns_t_srv);
	zero_entry = supervisor_cache_entry_create(cache, "zero.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL && negative_entry != NULL && srv_entry != NULL && zero_entry != NULL, "completion-test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "positive job could not be scheduled");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "positive job was not dispatched");
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "positive request was not received");
	struct timespec completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 30), "positive response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_FRESH, "positive response was not published");
	CHECK(resolver_supervisor_completion_take(supervisor, &completion) && completion.entry == entry && completion.publication == RESOLVER_CACHE_PUBLISH_STORED
		&& completion.response.status == RESOLVER_IPC_LOOKUP_OK, "stored completion was not preserved");
	supervisor_completion_clear(&completion);
	CHECK(resolver_supervisor_entry_schedule(supervisor, negative_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "negative job could not be scheduled");
	CHECK(resolver_supervisor_entry_view(supervisor, negative_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "negative job was not dispatched");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "negative request was not received");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_negative_send(peer_fd, &request, &completed_at), "negative response could not be sent");
	now = completed_at;
	resolver_cache_view cache_view;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
		&& completion.publication == RESOLVER_CACHE_PUBLISH_STORED && completion.response.status == RESOLVER_IPC_LOOKUP_NODATA
		&& resolver_cache_entry_view(negative_entry, &now, &cache_view) && cache_view.status == RESOLVER_CACHE_VIEW_FRESH_NODATA, "authoritative negative response was not published");
	supervisor_completion_clear(&completion);
	CHECK(resolver_supervisor_entry_schedule(supervisor, zero_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "TTL-zero job could not be scheduled");
	CHECK(resolver_supervisor_entry_view(supervisor, zero_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "TTL-zero job was not dispatched");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "TTL-zero request was not received");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 0), "TTL-zero response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_entry_schedule(supervisor, zero_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE
		&& resolver_supervisor_entry_schedule_interactive(supervisor, zero_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE
		&& resolver_supervisor_entry_view(supervisor, zero_entry, &job_view) && job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND
		&& job_view.interactive_interest_count == 0, "TTL-zero completion was not coalescible without retaining interactive interest");
	CHECK(resolver_supervisor_completion_take(supervisor, &completion) && completion.publication == RESOLVER_CACHE_PUBLISH_TRANSIENT
		&& completion.response.payload.address.address_count == 1, "TTL-zero transient payload was not transferred");
	supervisor_completion_clear(&completion);
	CHECK(resolver_supervisor_entry_schedule(supervisor, srv_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "SRV job could not be scheduled");
	CHECK(resolver_supervisor_entry_view(supervisor, srv_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "SRV job was not dispatched");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request) && request.query_type == ns_t_srv, "SRV request was not received");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_srv_send(peer_fd, &request, &completed_at, 20), "SRV response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
		&& completion.publication == RESOLVER_CACHE_PUBLISH_STORED && completion.response.query_type == ns_t_srv, "SRV response was not published");
	supervisor_completion_clear(&completion);
	CHECK(resolver_supervisor_entry_schedule(supervisor, zero_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "later TTL-zero request did not start a new lookup");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	resolver_cache_entry_release(negative_entry);
	resolver_cache_entry_release(srv_entry);
	resolver_cache_entry_release(zero_entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_interest_release(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 325 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[4] = { 0 };
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entries[0] = supervisor_cache_entry_create(cache, "release-retry.supervisor.test", ns_t_a);
	entries[1] = supervisor_cache_entry_create(cache, "release-sending-a.supervisor.test", ns_t_a);
	entries[2] = supervisor_cache_entry_create(cache, "release-sending-b.supervisor.test", ns_t_a);
	entries[3] = supervisor_cache_entry_create(cache, "release-queued.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entries[0] != NULL && entries[1] != NULL && entries[2] != NULL && entries[3] != NULL, "interest-release test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "retry-wait release job could not be scheduled");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.background_interest_count == 1
		&& job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED, "retry-wait release job was not dispatched with one background interest");
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "retry-wait release request was not received");
	struct timespec completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_temporary_send(peer_fd, &request, &completed_at), "retry-wait release response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
		&& resolver_supervisor_entry_background_release(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& !resolver_supervisor_entry_view(supervisor, entries[0], &job_view), "last retry-wait interest did not destroy the job");
	supervisor_send_blocked = true;
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[1], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule(supervisor, entries[3], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED,
		"sending and queued release jobs could not be scheduled");
	supervisor_send_blocked = false;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[1], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_SENDING
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_SENDING
		&& resolver_supervisor_entry_view(supervisor, entries[3], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_QUEUED,
		"blocked sends did not produce the expected SENDING and QUEUED states");
	CHECK(resolver_supervisor_entry_background_release(supervisor, entries[3], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& !resolver_supervisor_entry_view(supervisor, entries[3], &job_view), "last queued interest did not destroy the job");
	CHECK(resolver_supervisor_entry_background_release(supervisor, entries[1], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& !resolver_supervisor_entry_view(supervisor, entries[1], &job_view)
		&& resolver_supervisor_entry_background_release(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& !resolver_supervisor_entry_view(supervisor, entries[2], &job_view), "last sending interest did not detach and destroy the jobs");
	CHECK(!resolver_supervisor_completion_take(supervisor, &completion) && resolver_supervisor_job_count(supervisor) == 0, "released work left a completion or live job behind");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.jobs_current == 0
		&& metrics.attempt[METRICS_QUERY_TYPE_A].dispatched == 1
		&& metrics.attempt[METRICS_QUERY_TYPE_A].response[RESOLVER_SUPERVISOR_DNS_OUTCOME_TEMPORARY] == 1
		&& metrics.attempt[METRICS_QUERY_TYPE_A].retry_scheduled == 1 && metrics.attempt[METRICS_QUERY_TYPE_A].attempt_abandoned_shutdown == 0,
		"zero-interest SENDING, QUEUED, or RETRY_WAIT cleanup contaminated attempt metrics");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < 4; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_metrics(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 330 };
	struct timespec invalid_time = { .tv_sec = -1 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[3] = { 0 };
	resolver_supervisor_completion completion = { 0 };
	resolver_supervisor_metrics_snapshot metrics;
	supervisor_fake_reset();
	memset(&metrics, 0xFF, sizeof(metrics));
	CHECK(!resolver_supervisor_metrics_get(NULL, &metrics) && metrics.jobs_current == 0 && metrics.attempt[METRICS_QUERY_TYPE_A].dispatched == 0,
		"NULL supervisor metrics input was accepted or left output data behind");
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	for (size_t index = 0; index < 3; index++) {
		char name[64];
		snprintf(name, sizeof(name), "metrics-%zu.supervisor.test", index);
		entries[index] = supervisor_cache_entry_create(cache, name, ns_t_a);
	}
	CHECK(supervisor != NULL && cache != NULL && entries[0] != NULL && entries[1] != NULL && entries[2] != NULL
		&& resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.jobs_current == 0 && metrics.jobs_high_water == 0 && metrics.saturation_total == 0,
		"initial supervisor metrics state was invalid");
	CHECK(resolver_supervisor_entry_schedule(supervisor, NULL, &now) == RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT
		&& resolver_supervisor_entry_schedule(supervisor, entries[0], &invalid_time) == RESOLVER_SUPERVISOR_SCHEDULE_TIME, "schedule failure metrics inputs were not rejected");
	supervisor_calloc_failures = 1;
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_MEMORY, "schedule allocation failure was not reported");
	supervisor_entry_retain_failures = 1;
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_LIMIT, "schedule reference failure was not reported");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED, "metrics-test job could not be started and coalesced");
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_OTHER].status[RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT] == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].status[RESOLVER_SUPERVISOR_SCHEDULE_TIME] == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].status[RESOLVER_SUPERVISOR_SCHEDULE_MEMORY] == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].status[RESOLVER_SUPERVISOR_SCHEDULE_LIMIT] == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].limit_entry_reference == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].status[RESOLVER_SUPERVISOR_SCHEDULE_STARTED] == 1
		&& metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].status[RESOLVER_SUPERVISOR_SCHEDULE_COALESCED] == 1,
		"schedule status or reference-limit metrics were incorrect");
	CHECK(metrics.jobs_current == 1 && metrics.jobs_high_water == 1 && metrics.jobs_state_current[RESOLVER_SUPERVISOR_JOB_DISPATCHED] == 1
		&& metrics.jobs_priority_current[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND] == 1 && metrics.interests_current[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND] == 2
		&& metrics.attempt[METRICS_QUERY_TYPE_A].dispatched == 1 && metrics.attempt[METRICS_QUERY_TYPE_A].jobs_dispatched_current == 1
		&& metrics.dispatch_wait[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].count == 1,
		"supervisor dispatch, interest, state, or dispatch-wait metrics were incorrect");
	resolver_supervisor_job_view job_view;
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[0], &job_view) && peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "first metrics-test request was not available");
	struct timespec completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 30), "first metrics-test response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_metrics_get(supervisor, &metrics)
		&& metrics.attempt[METRICS_QUERY_TYPE_A].response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1
		&& metrics.attempt[METRICS_QUERY_TYPE_A].completion_enqueued == 1 && metrics.attempt[METRICS_QUERY_TYPE_A].jobs_complete_current == 1
		&& metrics.attempt_duration[METRICS_QUERY_TYPE_A].count == 1 && metrics.attempt_duration[METRICS_QUERY_TYPE_A].sum == UINT64_C(1000000),
		"response, completion, or attempt-duration metrics were incorrect");
	CHECK(resolver_supervisor_completion_take(supervisor, &completion) && resolver_supervisor_entry_schedule(supervisor, entries[0], &now) == RESOLVER_SUPERVISOR_SCHEDULE_FRESH,
		"first metrics-test completion could not be taken or observed as fresh");
	supervisor_completion_clear(&completion);
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[1], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, entries[1], &job_view), "second metrics-test job could not be dispatched");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "second metrics-test request was not available");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 0), "second metrics-test response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_entry_schedule(supervisor, entries[1], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE, "second metrics-test completion was not retained");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "shutdown-abandonment job could not be dispatched");
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.jobs_current == 2 && metrics.jobs_high_water == 2
		&& metrics.attempt[METRICS_QUERY_TYPE_A].jobs_complete_current == 1 && metrics.attempt[METRICS_QUERY_TYPE_A].jobs_dispatched_current == 1,
		"pre-shutdown completion and attempt gauges were incorrect");
	CHECK(resolver_supervisor_shutdown(supervisor, &now) && resolver_supervisor_metrics_get(supervisor, &metrics), "metrics-test shutdown failed");
	const resolver_supervisor_metrics_attempt *attempt = &metrics.attempt[METRICS_QUERY_TYPE_A];
	CHECK(metrics.jobs_current == 0 && attempt->dispatched == 3 && attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 2
		&& attempt->completion_enqueued == 2 && attempt->completion_taken == 1 && attempt->attempt_abandoned_shutdown == 1
		&& attempt->completion_abandoned_shutdown == 1 && attempt->jobs_dispatched_current == 0 && attempt->jobs_complete_current == 0,
		"supervisor shutdown-abandonment metrics were incorrect");
	CHECK(attempt->dispatched == attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] + attempt->attempt_abandoned_shutdown + attempt->jobs_dispatched_current
		&& attempt->completion_enqueued == attempt->completion_taken + attempt->completion_abandoned_shutdown + attempt->jobs_complete_current,
		"supervisor attempt or completion conservation did not hold");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < 3; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_orphan(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 340 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *complete_entry = NULL;
	resolver_cache_entry *success_entry = NULL;
	resolver_cache_entry *temporary_entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	complete_entry = supervisor_cache_entry_create(cache, "orphan-complete.supervisor.test", ns_t_a);
	success_entry = supervisor_cache_entry_create(cache, "orphan-success.supervisor.test", ns_t_a);
	temporary_entry = supervisor_cache_entry_create(cache, "orphan-temporary.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && complete_entry != NULL && success_entry != NULL && temporary_entry != NULL, "orphan test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, success_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "orphan-success job could not be scheduled");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, success_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
		&& job_view.background_interest_count == 1 && !job_view.orphaned, "orphan-success job did not start with one owner");
	uint64_t query_id = job_view.query_id;
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request)
		&& resolver_supervisor_entry_interactive_release(supervisor, success_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT
		&& resolver_supervisor_entry_background_release(supervisor, success_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_view(supervisor, success_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
		&& job_view.background_interest_count == 0 && job_view.interactive_interest_count == 0 && job_view.orphaned && job_view.query_id == query_id,
		"last dispatched interest did not create an in-place orphan or detect a mismatched release");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, success_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, success_entry, &job_view) && !job_view.orphaned && job_view.query_id == query_id
		&& job_view.interactive_interest_count == 1 && job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE
		&& resolver_supervisor_entry_interactive_release(supervisor, success_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_view(supervisor, success_entry, &job_view) && job_view.orphaned && job_view.query_id == query_id,
		"orphaned query was not reclaimed and released without restarting its attempt");
	struct timespec completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 30), "orphan-success response could not be sent");
	now = completed_at;
	resolver_cache_view cache_view;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_cache_entry_view(success_entry, &now, &cache_view) && cache_view.status == RESOLVER_CACHE_VIEW_FRESH_POSITIVE
		&& !resolver_supervisor_entry_view(supervisor, success_entry, &job_view) && !resolver_supervisor_completion_take(supervisor, &completion),
		"orphaned success was not cached and retired without completion delivery");
	CHECK(resolver_supervisor_entry_schedule(supervisor, temporary_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, temporary_entry, &job_view), "orphan-temporary job could not be scheduled");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request)
		&& resolver_supervisor_entry_background_release(supervisor, temporary_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK,
		"orphan-temporary job could not release its last interest");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_temporary_send(peer_fd, &request, &completed_at), "orphan-temporary response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& !resolver_supervisor_entry_view(supervisor, temporary_entry, &job_view) && !resolver_supervisor_completion_take(supervisor, &completion),
		"orphaned temporary result retried or produced a completion");
	CHECK(resolver_supervisor_entry_schedule(supervisor, temporary_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, temporary_entry, &job_view), "orphan-timeout job could not be scheduled");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request)
		&& resolver_supervisor_entry_background_release(supervisor, temporary_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK,
		"orphan-timeout job could not release its last interest");
	now = job_view.deadline;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& !resolver_supervisor_entry_view(supervisor, temporary_entry, &job_view) && !resolver_supervisor_completion_take(supervisor, &completion),
		"orphaned timeout retried or produced a completion");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, complete_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_schedule_interactive(supervisor, complete_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, complete_entry, &job_view) && job_view.interactive_interest_count == 2,
		"completion-satisfaction job did not acquire two interests");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "completion-satisfaction request was not received");
	completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 0), "completion-satisfaction response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_entry_view(supervisor, complete_entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_COMPLETE
		&& job_view.background_interest_count == 0 && job_view.interactive_interest_count == 0 && !job_view.orphaned
		&& resolver_supervisor_entry_interactive_release(supervisor, complete_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_SATISFIED
		&& resolver_supervisor_completion_take(supervisor, &completion)
		&& resolver_supervisor_entry_interactive_release(supervisor, complete_entry, &now) == RESOLVER_SUPERVISOR_RELEASE_SATISFIED,
		"COMPLETE and post-take release were not both mapped to satisfied");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics), "orphan metrics could not be read");
	const resolver_supervisor_metrics_attempt *attempt = &metrics.attempt[METRICS_QUERY_TYPE_A];
	CHECK(attempt->dispatched == 4 && attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 2
		&& attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_TEMPORARY] == 1 && attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT] == 1
		&& attempt->orphan_response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1
		&& attempt->orphan_response[RESOLVER_SUPERVISOR_DNS_OUTCOME_TEMPORARY] == 1 && attempt->retry_scheduled == 0
		&& attempt->completion_enqueued == 1 && attempt->completion_taken == 1 && metrics.orphaned_dispatched_current == 0,
		"orphan response, failure, retry, or completion metrics were incorrect");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(complete_entry);
	resolver_cache_entry_release(success_entry);
	resolver_cache_entry_release(temporary_entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_priority(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 350 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[RESOLVER_SUPERVISOR_JOB_LIMIT];
	resolver_supervisor_completion completion = { 0 };
	memset(entries, 0, sizeof(entries));
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	CHECK(supervisor != NULL && cache != NULL, "priority-test state could not be created");
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_JOB_LIMIT; index++) {
		char name[64];
		snprintf(name, sizeof(name), "priority-%zu.supervisor.test", index);
		entries[index] = supervisor_cache_entry_create(cache, name, ns_t_a);
		CHECK(entries[index] != NULL, "priority-test cache entry could not be created");
	}
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_JOB_LIMIT - RESOLVER_SUPERVISOR_INTERACTIVE_RESERVE; index++) {
		CHECK(resolver_supervisor_entry_schedule(supervisor, entries[index], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "priority-test background job could not be scheduled");
	}
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entries[2], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_QUEUED
		&& job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND && job_view.interactive_interest_count == 0,
		"background queue state was invalid");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view) && job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE
		&& job_view.interactive_interest_count == 1
		&& resolver_supervisor_entry_interactive_release(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view) && job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND
		&& job_view.interactive_interest_count == 0 && job_view.state == RESOLVER_SUPERVISOR_JOB_QUEUED, "queued priority promotion or downgrade failed");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entries[3], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, entries[3], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_QUEUED
		&& job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE && job_view.interactive_interest_count == 1,
		"new interactive job did not enter the interactive queue");
	int peer_fds[RESOLVER_SUPERVISOR_HELPER_COUNT];
	resolver_ipc_request requests[RESOLVER_SUPERVISOR_HELPER_COUNT];
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		peer_fds[helper_index] = supervisor_fake_peer(supervisor, helper_index);
		CHECK(peer_fds[helper_index] != -1 && supervisor_request_receive(peer_fds[helper_index], &requests[helper_index])
			&& strcmp(requests[helper_index].query_name, resolver_cache_entry_name(entries[helper_index])) == 0, "initial priority-test request was invalid");
	}
	struct timespec completed_at = supervisor_time_add(&now, 1, 0);
	CHECK(supervisor_response_address_send(peer_fds[0], &requests[0], &completed_at, 30), "first priority-test response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion),
		"first priority-test response was not processed");
	supervisor_completion_clear(&completion);
	resolver_ipc_request interactive_request;
	CHECK(supervisor_request_receive(peer_fds[0], &interactive_request) && strcmp(interactive_request.query_name, resolver_cache_entry_name(entries[3])) == 0,
		"new interactive job did not dispatch before queued background work");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_schedule_interactive(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view) && job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE
		&& job_view.interactive_interest_count == 2 && job_view.state == RESOLVER_SUPERVISOR_JOB_QUEUED, "queued background job was not promoted for both waiters");
	completed_at = supervisor_time_add(&now, 1, 0);
	CHECK(supervisor_response_address_send(peer_fds[1], &requests[1], &completed_at, 30), "second priority-test response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion),
		"second priority-test response was not processed");
	supervisor_completion_clear(&completion);
	resolver_ipc_request promoted_request;
	CHECK(supervisor_request_receive(peer_fds[1], &promoted_request) && strcmp(promoted_request.query_name, resolver_cache_entry_name(entries[2])) == 0
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
		&& job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE && job_view.interactive_interest_count == 2,
		"promoted background job was not dispatched first");
	uint64_t query_id = job_view.query_id;
	CHECK(resolver_supervisor_entry_interactive_release(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view)
		&& job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE && job_view.interactive_interest_count == 1 && job_view.query_id == query_id
		&& resolver_supervisor_entry_interactive_release(supervisor, entries[2], &now) == RESOLVER_SUPERVISOR_RELEASE_OK
		&& resolver_supervisor_entry_view(supervisor, entries[2], &job_view)
		&& job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND && job_view.interactive_interest_count == 0 && job_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
		&& job_view.query_id == query_id, "last-waiter release did not downgrade dispatched work without restarting it");
	completed_at = supervisor_time_add(&now, 1, 0);
	CHECK(supervisor_response_address_send(peer_fds[0], &interactive_request, &completed_at, 30), "interactive priority-test response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK
		&& resolver_supervisor_entry_view(supervisor, entries[3], &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_COMPLETE
		&& job_view.interactive_interest_count == 0 && resolver_supervisor_completion_take(supervisor, &completion),
		"completion did not release outstanding interactive interest");
	supervisor_completion_clear(&completion);
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_JOB_LIMIT; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_response_timestamps(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 750 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entries[RESOLVER_SUPERVISOR_HELPER_COUNT] = { 0 };
	resolver_supervisor_completion completion = { 0 };
	pid_t helper_pids[RESOLVER_SUPERVISOR_HELPER_COUNT];
	const uint16_t query_types[] = { ns_t_a, ns_t_aaaa };

	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	CHECK(supervisor != NULL && cache != NULL && RESOLVER_SUPERVISOR_HELPER_COUNT == 2, "response timestamp state could not be created");
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_HELPER_COUNT; index++) {
		entries[index] = supervisor_cache_entry_create(cache, "response-time.supervisor.test", query_types[index]);
		CHECK(entries[index] != NULL && resolver_supervisor_entry_schedule(supervisor, entries[index], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "response timestamp job could not be dispatched");
		resolver_supervisor_helper_view helper;
		CHECK(resolver_supervisor_helper_view_get(supervisor, index, &helper) && helper.state == RESOLVER_SUPERVISOR_HELPER_BUSY, "response timestamp helper did not dispatch");
		helper_pids[index] = helper.process_id;
		int peer_fd = supervisor_fake_peer(supervisor, index);
		resolver_ipc_request request;
		CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "response timestamp request was not received");
		if (request.query_type != query_types[index]) {
			fprintf(stderr, "response timestamp query index=%zu actual=%u expected=%u\n", index, (unsigned int)request.query_type, (unsigned int)query_types[index]);
			goto cleanup;
		}
		struct timespec completed_at = supervisor_time_add(&now, 0, 5000000 + (long)index * 10000000);
		CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, index == 0 ? 0 : 30), "response timestamp reply could not be sent");
	}
	/* Each helper completes after the caller's sample, and the second also
	 * completes after the first helper's receipt sample. */
	supervisor_clock_controlled = true;
	supervisor_clock_value = supervisor_time_add(&now, 0, 10000000);
	supervisor_clock_step = 10000000;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "response timestamp batch could not be processed");
	bool seen[RESOLVER_SUPERVISOR_HELPER_COUNT] = { false };
	for (size_t count = 0; count < RESOLVER_SUPERVISOR_HELPER_COUNT; count++) {
		CHECK(resolver_supervisor_completion_take(supervisor, &completion), "valid completion after the batch time sample was rejected");
		size_t index = completion.entry == entries[0] ? 0 : 1;
		struct timespec expected = supervisor_time_add(&now, 0, 5000000 + (long)index * 10000000);
		CHECK(completion.entry == entries[index] && !seen[index] && completion.response.completed_at.tv_sec == expected.tv_sec
			&& completion.response.completed_at.tv_nsec == expected.tv_nsec, "response timestamp was clamped or associated with the wrong job");
		CHECK(completion.publication == (index == 0 ? RESOLVER_CACHE_PUBLISH_TRANSIENT : RESOLVER_CACHE_PUBLISH_STORED), "response timestamp changed TTL publication semantics");
		seen[index] = true;
		supervisor_completion_clear(&completion);
	}
	CHECK(supervisor_clock_reads == 2 && supervisor_helper_count == RESOLVER_SUPERVISOR_HELPER_COUNT
		&& !resolver_supervisor_completion_take(supervisor, &completion), "response timestamp processing did not refresh each late result or produced extra work");
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_HELPER_COUNT; index++) {
		resolver_supervisor_helper_view helper;
		CHECK(resolver_supervisor_helper_view_get(supervisor, index, &helper) && helper.process_id == helper_pids[index] && helper.failure_count == 0,
			"valid response timestamps restarted or degraded a helper");
	}
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics) && metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] == 0
		&& metrics.attempt[METRICS_QUERY_TYPE_A].response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1
		&& metrics.attempt[METRICS_QUERY_TYPE_AAAA].response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1
		&& metrics.attempt_duration[METRICS_QUERY_TYPE_A].count == 1 && metrics.attempt_duration[METRICS_QUERY_TYPE_AAAA].count == 1,
		"valid response timestamps contaminated response, failure or duration metrics");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_HELPER_COUNT; index++) {
		resolver_cache_entry_release(entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_shutdown(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 600 };
	resolver_supervisor *supervisor = NULL;
	supervisor_test_helper *helpers[RESOLVER_SUPERVISOR_HELPER_COUNT];
	memset(helpers, 0, sizeof(helpers));
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	CHECK(supervisor != NULL, "shutdown-test supervisor could not be created");
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper_view view;
		CHECK(resolver_supervisor_helper_view_get(supervisor, helper_index, &view), "shutdown helper could not be prepared");
		helpers[helper_index] = supervisor_fake_find(view.process_id);
		CHECK(helpers[helper_index] != NULL, "shutdown fake helper was unavailable");
		char expected_process_name[SUPERVISOR_TEST_PROCESS_NAME_CAPACITY];
		snprintf(expected_process_name, sizeof(expected_process_name), "resolver-%zu", helper_index);
		CHECK(strcmp(helpers[helper_index]->process_name, expected_process_name) == 0, "resolver helper process name was incorrect");
	}
	helpers[RESOLVER_SUPERVISOR_HELPER_COUNT - 1U]->close_on_sigterm = false;
	CHECK(resolver_supervisor_shutdown(supervisor, &now), "orderly shutdown could not start");
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		CHECK(helpers[helper_index]->last_signal == SIGTERM, "orderly shutdown did not send SIGTERM");
	}
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && !resolver_supervisor_shutdown_complete(supervisor),
		"shutdown grace was not retained for the surviving helper");
	now = supervisor_time_add(&now, 1, 0);
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_shutdown_complete(supervisor)
		&& helpers[RESOLVER_SUPERVISOR_HELPER_COUNT - 1U]->last_signal == SIGKILL, "shutdown grace did not fall back to SIGKILL");
	test_result = true;

cleanup:
	resolver_supervisor_destroy(supervisor);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_timeout_and_order(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 500 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_cache_entry *future_entry = NULL;
	resolver_cache_entry *late_entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "deadline.supervisor.test", ns_t_a);
	future_entry = supervisor_cache_entry_create(cache, "future.supervisor.test", ns_t_a);
	late_entry = supervisor_cache_entry_create(cache, "late.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL && future_entry != NULL && late_entry != NULL, "deadline-test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "deadline job could not be scheduled");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entry, &job_view), "deadline job could not be inspected");
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "deadline request was not received");
	CHECK(supervisor_response_address_send(peer_fd, &request, &job_view.deadline, 10), "deadline-boundary response could not be sent");
	now = supervisor_time_add(&job_view.deadline, 1, 0);
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
		&& completion.publication == RESOLVER_CACHE_PUBLISH_STORED, "response ready with the timer was not drained first");
	supervisor_completion_clear(&completion);
	CHECK(resolver_supervisor_entry_schedule(supervisor, late_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "late job could not be scheduled");
	CHECK(resolver_supervisor_entry_view(supervisor, late_entry, &job_view), "late job could not be inspected");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "late request was not received");
	struct timespec late_completed = supervisor_time_add(&job_view.deadline, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &late_completed, 10), "late response could not be sent");
	now = late_completed;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "late response processing failed");
	resolver_supervisor_job_view retry_view;
	CHECK(resolver_supervisor_entry_view(supervisor, late_entry, &retry_view) && retry_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
		&& !resolver_supervisor_completion_take(supervisor, &completion), "late helper result was accepted");
	resolver_supervisor_helper_view helper_view;
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper_view) && helper_view.failure_count == 1 && helper_view.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT,
		"late helper was not retired as timed out");
	CHECK(resolver_supervisor_entry_schedule(supervisor, future_entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		&& resolver_supervisor_entry_view(supervisor, future_entry, &job_view), "future-timestamp job could not be dispatched");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "future-timestamp request was not received");
	struct timespec future_completed = supervisor_time_add(&job_view.dispatched_at, 5, 0);
	now = supervisor_time_add(&job_view.dispatched_at, 1, 0);
	supervisor_clock_controlled = true;
	supervisor_clock_value = now;
	CHECK(supervisor_response_address_send(peer_fd, &request, &future_completed, 10) && resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK,
		"future-timestamp response could not be processed");
	CHECK(resolver_supervisor_entry_view(supervisor, future_entry, &retry_view) && retry_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
		&& resolver_supervisor_helper_view_get(supervisor, 0, &helper_view) && helper_view.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL,
		"future helper completion timestamp was accepted");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics), "deadline metrics could not be read");
	const resolver_supervisor_metrics_attempt *attempt = &metrics.attempt[METRICS_QUERY_TYPE_A];
	CHECK(attempt->dispatched == 4 && attempt->jobs_dispatched_current == 1, "deadline dispatch metrics were incorrect");
	CHECK(attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1, "deadline response metrics were incorrect");
	CHECK(attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT] == 1 && attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] == 1
		&& attempt->retry_scheduled == 2 && metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT] == 1
		&& metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] == 1, "deadline failure or retry metrics were incorrect");
	CHECK(attempt->completion_enqueued == 1 && attempt->completion_taken == 1, "deadline completion metrics were incorrect");
	CHECK(metrics.attempt_duration[METRICS_QUERY_TYPE_A].count == 3, "deadline duration metrics were incorrect");
	CHECK(attempt->dispatched == attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] + attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT]
		+ attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] + attempt->jobs_dispatched_current,
		"deadline attempt conservation did not hold");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	resolver_cache_entry_release(future_entry);
	resolver_cache_entry_release(late_entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static uint64_t supervisor_time_difference_milliseconds(const struct timespec *later, const struct timespec *earlier) {
	time_t seconds = later->tv_sec - earlier->tv_sec;
	long nanoseconds = later->tv_nsec - earlier->tv_nsec;
	if (nanoseconds < 0) {
		seconds--;
		nanoseconds += 1000000000L;
	}
	return (uint64_t)seconds * 1000U + (uint64_t)nanoseconds / 1000000U;
}

static bool supervisor_test_protocol_and_recovery(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 700 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_cache_entry *success_entries[RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT];
	memset(success_entries, 0, sizeof(success_entries));
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "protocol.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL, "protocol-test state could not be created");
	CHECK(resolver_supervisor_entry_schedule_interactive(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "interactive protocol job could not be scheduled");
	resolver_supervisor_helper_view helper_view;
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper_view), "protocol helper could not be inspected");
	supervisor_test_helper *failed_helper = supervisor_fake_find(helper_view.process_id);
	int peer_fd = failed_helper == NULL ? -1 : failed_helper->peer_fd;
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "protocol request was not received");
	uint8_t malformed = 0;
	CHECK(supervisor_packet_send(peer_fd, &malformed, sizeof(malformed)), "malformed helper packet could not be sent");
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && failed_helper->last_signal == SIGKILL, "protocol-corrupt helper was not killed immediately");
	resolver_supervisor_job_view job_view;
	CHECK(resolver_supervisor_entry_view(supervisor, entry, &job_view) && job_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
		&& job_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE && job_view.interactive_interest_count == 1,
		"protocol-corrupt helper job did not retain interactive priority through retry wait");
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper_view) && helper_view.state == RESOLVER_SUPERVISOR_HELPER_IDLE && helper_view.failure_count == 1
		&& helper_view.last_failed_process_id == failed_helper->process_id && helper_view.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL,
		"first helper replacement was not immediate or diagnosable");
	CHECK(resolver_supervisor_entry_cancel(supervisor, entry, &now), "protocol retry could not be cancelled");
	now = helper_view.next_event_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_helper_view_get(supervisor, 0, &helper_view)
		&& helper_view.failure_count == 0, "stable helper lifetime did not reset failure state");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && close(peer_fd) == 0, "first exited helper could not be simulated");
	supervisor_fake_find(helper_view.process_id)->peer_fd = -1;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_helper_view_get(supervisor, 0, &helper_view)
		&& helper_view.state == RESOLVER_SUPERVISOR_HELPER_IDLE && helper_view.failure_count == 1, "first exited helper was not replaced immediately");
	peer_fd = supervisor_fake_peer(supervisor, 0);
	CHECK(peer_fd != -1 && close(peer_fd) == 0, "second exited helper could not be simulated");
	supervisor_fake_find(helper_view.process_id)->peer_fd = -1;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_helper_view_get(supervisor, 0, &helper_view)
		&& helper_view.state == RESOLVER_SUPERVISOR_HELPER_BACKOFF && helper_view.failure_count == 2
		&& supervisor_time_difference_milliseconds(&helper_view.next_event_at, &now) <= RESOLVER_SUPERVISOR_RESPAWN_MAX_MS, "repeated helper failure did not enter bounded backoff");
	now = helper_view.next_event_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_helper_view_get(supervisor, 0, &helper_view)
		&& helper_view.state == RESOLVER_SUPERVISOR_HELPER_IDLE && helper_view.failure_count == 2, "backed-off helper was not restarted");
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT; index++) {
		char name[64];
		snprintf(name, sizeof(name), "recovery-%zu.supervisor.test", index);
		success_entries[index] = supervisor_cache_entry_create(cache, name, ns_t_a);
		CHECK(success_entries[index] != NULL && resolver_supervisor_entry_schedule(supervisor, success_entries[index], &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED,
			"recovery success job could not be scheduled");
		CHECK(resolver_supervisor_entry_view(supervisor, success_entries[index], &job_view), "recovery success job could not be inspected");
		peer_fd = supervisor_fake_peer(supervisor, 0);
		CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request), "recovery success request was not received");
		struct timespec completed_at = supervisor_time_add(&job_view.dispatched_at, 1, 0);
		CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 10), "recovery success response could not be sent");
		now = completed_at;
		CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion),
			"recovery success response did not complete");
		supervisor_completion_clear(&completion);
	}
	CHECK(resolver_supervisor_helper_view_get(supervisor, 0, &helper_view) && helper_view.failure_count == 0 && helper_view.consecutive_successes == 0
		&& helper_view.last_failed_process_id == -1 && helper_view.last_failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE,
		"three valid responses did not reset helper failure state");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics), "protocol metrics could not be read");
	const resolver_supervisor_metrics_attempt *attempt = &metrics.attempt[METRICS_QUERY_TYPE_A];
	CHECK(attempt->dispatched == RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT + 1U
		&& attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] == 1 && attempt->failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN] == 0
		&& attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT && attempt->retry_scheduled == 1
		&& metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT] == 2 && metrics.helper.failure[RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL] == 1
		&& metrics.helper.recovery[RESOLVER_SUPERVISOR_HELPER_RECOVERY_SUCCESS_STREAK] == 1
		&& metrics.helper.recovery[RESOLVER_SUPERVISOR_HELPER_RECOVERY_STABLE_UPTIME] == 1,
		"protocol attempt failure or retry metrics were incorrect");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	for (size_t index = 0; index < RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT; index++) {
		resolver_cache_entry_release(success_entries[index]);
	}
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

static bool supervisor_test_retry(void) {
	bool test_result = false;
	sigset_t signal_mask;
	sigemptyset(&signal_mask);
	struct timespec now = { .tv_sec = 400 };
	resolver_supervisor *supervisor = NULL;
	resolver_cache *cache = NULL;
	resolver_cache_entry *entry = NULL;
	resolver_supervisor_completion completion = { 0 };
	supervisor_fake_reset();
	supervisor = resolver_supervisor_create(&signal_mask, &now);
	cache = resolver_cache_create(NULL);
	entry = supervisor_cache_entry_create(cache, "retry.supervisor.test", ns_t_a);
	CHECK(supervisor != NULL && cache != NULL && entry != NULL, "retry-test state could not be created");
	CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_STARTED, "retry job could not be scheduled");
	uint64_t previous_query_id = 0;
	resolver_supervisor_job_view dispatched_view;
	for (uint64_t retry_count = 1; retry_count <= 7; retry_count++) {
		CHECK(resolver_supervisor_entry_view(supervisor, entry, &dispatched_view) && dispatched_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
			&& dispatched_view.query_id != previous_query_id, "retry attempt was not dispatched with a new query ID");
		previous_query_id = dispatched_view.query_id;
		int peer_fd = supervisor_fake_peer(supervisor, 0);
		resolver_ipc_request request;
		CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request) && request.query_id == dispatched_view.query_id, "retry request was not received");
		struct timespec completed_at = supervisor_time_add(&dispatched_view.dispatched_at, 1, 0);
		CHECK(supervisor_response_temporary_send(peer_fd, &request, &completed_at), "temporary response could not be sent");
		now = completed_at;
		CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "temporary response could not be processed");
		resolver_supervisor_job_view retry_view;
		CHECK(resolver_supervisor_entry_view(supervisor, entry, &retry_view) && retry_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT && retry_view.retry_count == retry_count
			&& retry_view.query_id == 0 && !resolver_supervisor_completion_take(supervisor, &completion), "temporary result did not enter retry wait");
		CHECK(supervisor_time_difference_milliseconds(&retry_view.retry_at, &now) == supervisor_retry_delay_expected(resolver_cache_entry_id(entry), retry_count),
			"query retry jitter was not deterministic");
		if (retry_count == 1) {
			struct timespec retry_at = retry_view.retry_at;
			CHECK(resolver_supervisor_entry_schedule(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
				&& resolver_supervisor_entry_schedule_interactive(supervisor, entry, &now) == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED
				&& resolver_supervisor_entry_view(supervisor, entry, &retry_view) && retry_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
				&& retry_view.priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE && retry_view.interactive_interest_count == 1
				&& retry_view.retry_at.tv_sec == retry_at.tv_sec && retry_view.retry_at.tv_nsec == retry_at.tv_nsec,
				"retry-wait promotion bypassed backoff or failed to retain interest");
			CHECK(resolver_supervisor_entry_interactive_release(supervisor, entry, &now) == RESOLVER_SUPERVISOR_RELEASE_OK
				&& resolver_supervisor_entry_view(supervisor, entry, &retry_view)
				&& retry_view.state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT && retry_view.priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND
				&& retry_view.interactive_interest_count == 0 && retry_view.retry_at.tv_sec == retry_at.tv_sec && retry_view.retry_at.tv_nsec == retry_at.tv_nsec,
				"retry-wait interest release did not downgrade without changing backoff");
		}
		now = retry_view.retry_at;
		CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK, "retry deadline could not be processed");
	}
	CHECK(resolver_supervisor_entry_view(supervisor, entry, &dispatched_view) && dispatched_view.state == RESOLVER_SUPERVISOR_JOB_DISPATCHED
		&& dispatched_view.query_id != previous_query_id, "post-backoff attempt was not dispatched");
	int peer_fd = supervisor_fake_peer(supervisor, 0);
	resolver_ipc_request request;
	CHECK(peer_fd != -1 && supervisor_request_receive(peer_fd, &request) && request.query_id == dispatched_view.query_id, "post-backoff request was not received");
	struct timespec completed_at = supervisor_time_add(&dispatched_view.dispatched_at, 1, 0);
	CHECK(supervisor_response_address_send(peer_fd, &request, &completed_at, 10), "retry success response could not be sent");
	now = completed_at;
	CHECK(resolver_supervisor_events_process(supervisor, &now) == RESOLVER_SUPERVISOR_EVENT_OK && resolver_supervisor_completion_take(supervisor, &completion)
		&& completion.publication == RESOLVER_CACHE_PUBLISH_STORED, "retried response did not complete");
	resolver_supervisor_metrics_snapshot metrics;
	CHECK(resolver_supervisor_metrics_get(supervisor, &metrics), "retry metrics could not be read");
	const resolver_supervisor_metrics_attempt *attempt = &metrics.attempt[METRICS_QUERY_TYPE_A];
	CHECK(attempt->dispatched == 8 && attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_TEMPORARY] == 7
		&& attempt->response[RESOLVER_SUPERVISOR_DNS_OUTCOME_OK] == 1 && attempt->retry_scheduled == 7
		&& attempt->completion_enqueued == 1 && attempt->completion_taken == 1 && metrics.attempt_duration[METRICS_QUERY_TYPE_A].count == 8
		&& metrics.attempt_duration[METRICS_QUERY_TYPE_A].sum == UINT64_C(8000000)
		&& metrics.dispatch_wait[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].count == 8
		&& metrics.dispatch_wait[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][METRICS_QUERY_TYPE_A].sum == 0,
		"retry response, attempt, completion, or dispatch-wait metrics were incorrect");
	test_result = true;

cleanup:
	supervisor_completion_clear(&completion);
	resolver_supervisor_destroy(supervisor);
	resolver_cache_entry_release(entry);
	resolver_cache_destroy(cache);
	supervisor_fake_reset();
	return test_result;
}

/* section: functions (exported) */
bool __real_cache_pool_reserve(resolver_cache *cache, uint32_t *slots, size_t count);
void *__real_calloc(size_t count, size_t size);
int __real_clock_gettime(clockid_t clock, struct timespec *value);
int __real_epoll_ctl(int epoll_fd, int operation, int fd, struct epoll_event *event);
int __real_kill(pid_t process_id, int signal_number);
bool __real_resolver_cache_entry_retain(resolver_cache_entry *entry);
int __real_resolver_helper_process_start(const sigset_t *signal_mask, const char *process_name, pid_t *process_id, int *socket_fd);
ssize_t __real_send(int socket_fd, const void *buffer, size_t length, int flags);
int __real_timerfd_settime(int fd, int flags, const struct itimerspec *new_value, struct itimerspec *old_value);
pid_t __real_waitpid(pid_t process_id, int *status, int options);

bool __wrap_cache_pool_reserve(resolver_cache *cache, uint32_t *slots, size_t count) {
	if (supervisor_cache_fail) {
		supervisor_cache_fail = false;
		return false;
	}
	return __real_cache_pool_reserve(cache, slots, count);
}

void *__wrap_calloc(size_t count, size_t size) {
	if (supervisor_calloc_skip > 0) {
		supervisor_calloc_skip--;
	} else if (supervisor_calloc_failures > 0) {
		supervisor_calloc_failures--;
		errno = ENOMEM;
		return NULL;
	}
	return __real_calloc(count, size);
}

int __wrap_clock_gettime(clockid_t clock, struct timespec *value) {
	if (clock != CLOCK_MONOTONIC || !supervisor_clock_controlled) {
		return __real_clock_gettime(clock, value);
	}
	supervisor_clock_reads++;
	if (supervisor_clock_failures > 0) {
		supervisor_clock_failures--;
		errno = EIO;
		return -1;
	}
	*value = supervisor_clock_value;
	if (supervisor_clock_step != 0) {
		supervisor_clock_value = supervisor_time_add(&supervisor_clock_value, 0, supervisor_clock_step);
	}
	return 0;
}

dns_address_lookup_status __wrap_dns_address_lookup(const char *query_name, sa_family_t family, dns_address_result *result) {
	if (query_name == NULL || result == NULL || (family != AF_INET && family != AF_INET6)) {
		return DNS_ADDRESS_LOOKUP_BAD_ARGUMENT;
	}
	memset(result, 0, sizeof(*result));
	result->addresses = calloc(1, sizeof(*result->addresses));
	if (result->addresses == NULL) {
		return DNS_ADDRESS_LOOKUP_MEMORY;
	}
	result->address_count = 1;
	result->addresses[0].address.family = family;
	result->addresses[0].effective_ttl = 30;
	result->addresses[0].record_ttl = 30;
	if (family == AF_INET) {
		result->addresses[0].address.addr.v4 = htonl(UINT32_C(0xC0000201));
	} else {
		result->addresses[0].address.addr.v6[15] = 1;
	}
	snprintf(result->canonical_name, sizeof(result->canonical_name), "%s", query_name);
	snprintf(result->question_name, sizeof(result->question_name), "%s", query_name);
	return DNS_ADDRESS_LOOKUP_OK;
}

int __wrap_epoll_ctl(int epoll_fd, int operation, int fd, struct epoll_event *event) {
	if (operation == EPOLL_CTL_MOD && supervisor_epoll_failures > 0) {
		supervisor_epoll_failures--;
		errno = EIO;
		return -1;
	}
	return __real_epoll_ctl(epoll_fd, operation, fd, event);
}

int __wrap_kill(pid_t process_id, int signal_number) {
	supervisor_test_helper *helper = supervisor_fake_find(process_id);
	if (helper == NULL) {
		return __real_kill(process_id, signal_number);
	}
	helper->last_signal = signal_number;
	if ((signal_number == SIGTERM && helper->close_on_sigterm) || signal_number == SIGINT || signal_number == SIGKILL) {
		if (helper->peer_fd != -1) {
			close(helper->peer_fd);
			helper->peer_fd = -1;
		}
		helper->active = false;
	}
	return 0;
}

bool __wrap_resolver_cache_entry_retain(resolver_cache_entry *entry) {
	if (supervisor_entry_retain_failures > 0) {
		supervisor_entry_retain_failures--;
		return false;
	}
	return __real_resolver_cache_entry_retain(entry);
}

int __wrap_resolver_helper_process_start(const sigset_t *signal_mask, const char *process_name, pid_t *process_id, int *socket_fd) {
	if (supervisor_use_real_helper) {
		return __real_resolver_helper_process_start(signal_mask, process_name, process_id, socket_fd);
	}
	if (supervisor_start_failures > 0) {
		supervisor_start_failures--;
		errno = EAGAIN;
		return -1;
	}
	if (signal_mask == NULL || process_name == NULL || process_name[0] == '\0' || process_id == NULL || socket_fd == NULL || supervisor_helper_count >= SUPERVISOR_TEST_HELPER_LIMIT) {
		errno = EINVAL;
		return -1;
	}
	int sockets[2];
	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, sockets) == -1) {
		return -1;
	}
	supervisor_test_helper *helper = &supervisor_helpers[supervisor_helper_count];
	helper->active = true;
	helper->close_on_sigterm = true;
	helper->last_signal = 0;
	helper->peer_fd = sockets[1];
	helper->process_id = (pid_t)(SUPERVISOR_TEST_PROCESS_BASE + (int)supervisor_helper_count);
	helper->supervisor_fd = sockets[0];
	snprintf(helper->process_name, sizeof(helper->process_name), "%s", process_name);
	supervisor_helper_count++;
	*process_id = helper->process_id;
	*socket_fd = sockets[0];
	return 0;
}

ssize_t __wrap_send(int socket_fd, const void *buffer, size_t length, int flags) {
	if (supervisor_send_blocked) {
		for (size_t index = 0; index < supervisor_helper_count; index++) {
			if (supervisor_helpers[index].supervisor_fd == socket_fd) {
				errno = EAGAIN;
				return -1;
			}
		}
	}
	return __real_send(socket_fd, buffer, length, flags);
}

int __wrap_timerfd_settime(int fd, int flags, const struct itimerspec *new_value, struct itimerspec *old_value) {
	if (supervisor_timer_failures > 0) {
		supervisor_timer_failures--;
		errno = EIO;
		return -1;
	}
	return __real_timerfd_settime(fd, flags, new_value, old_value);
}

pid_t __wrap_waitpid(pid_t process_id, int *status, int options) {
	(void)options;
	if (status != NULL) {
		*status = 0;
	}
	supervisor_test_helper *helper = supervisor_fake_find(process_id);
	if (helper == NULL) {
		return __real_waitpid(process_id, status, options);
	}
	helper->wait_count++;
	return process_id;
}

/* section: functions (entry point) */
int main(int argc, char **argv) {
	int test_result = EXIT_FAILURE;
	if (argc > 1) {
		CHECK(argc == 2, "unknown supervisor test selection");
		if (strcmp(argv[1], "--response-timestamps") == 0) {
			CHECK(supervisor_test_response_timestamps(), "supervisor response timestamp regression failed");
		} else {
			CHECK(strcmp(argv[1], "--shutdown-release") == 0, "unknown supervisor test selection");
			CHECK(supervisor_test_shutdown_release(), "supervisor shutdown-release regression failed");
		}
		test_result = EXIT_SUCCESS;
		goto cleanup;
	}
	CHECK(supervisor_test_arguments(), "supervisor argument tests failed");
	CHECK(supervisor_test_attempt_failures(), "supervisor attempt-failure tests failed");
	CHECK(supervisor_test_capacity(), "supervisor capacity tests failed");
	CHECK(supervisor_test_cancel(), "supervisor cancellation tests failed");
	CHECK(supervisor_test_child_dispose(), "supervisor child-disposal tests failed");
	CHECK(supervisor_test_completion(), "supervisor completion tests failed");
	CHECK(supervisor_test_helper_observation(), "supervisor helper-observation tests failed");
	CHECK(supervisor_test_interest_release(), "supervisor interest-release tests failed");
	CHECK(supervisor_test_metrics(), "supervisor metrics tests failed");
	CHECK(supervisor_test_orphan(), "supervisor orphan tests failed");
	CHECK(supervisor_test_priority(), "supervisor priority tests failed");
	CHECK(supervisor_test_protocol_and_recovery(), "supervisor protocol and recovery tests failed");
	CHECK(supervisor_test_real_process(), "supervisor real-process tests failed");
	CHECK(supervisor_test_refresh(), "supervisor refresh tests failed");
	CHECK(supervisor_test_refresh_backoff(), "supervisor refresh backoff tests failed");
	CHECK(supervisor_test_refresh_budget(), "refresh budget tests failed");
	CHECK(supervisor_test_refresh_complete(), "refresh pending completion tests failed");
	CHECK(supervisor_test_refresh_supplement(), "refresh supplemental tests failed");
	CHECK(supervisor_test_refresh_window(), "refresh window tests failed");
	CHECK(supervisor_test_release_io(), "supervisor release-IO tests failed");
	CHECK(supervisor_test_response_clock(), "supervisor response-clock failure tests failed");
	CHECK(supervisor_test_response_timestamps(), "supervisor response timestamp tests failed");
	CHECK(supervisor_test_retry(), "supervisor retry tests failed");
	CHECK(supervisor_test_shutdown(), "supervisor shutdown tests failed");
	CHECK(supervisor_test_shutdown_release(), "supervisor shutdown-release tests failed");
	CHECK(supervisor_test_timeout_and_order(), "supervisor deadline tests failed");
	test_result = EXIT_SUCCESS;

cleanup:
	supervisor_fake_reset();
	return test_result;
}
