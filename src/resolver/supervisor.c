/*
 * resolver/supervisor.c: Listener-owned resolver helper supervision
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <errno.h>
#include <limits.h>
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
#include "../metrics.h"
#include "../timeutil.h"
#include "cache.h"
#include "helper.h"
#include "ipc.h"
#include "ipc_assembly.h"

/* section: headers (self) */
#include "supervisor.h"

/* section: defines */
/* event source tags */
#define RESOLVER_SUPERVISOR_EVENT_TIMER	0U

/* hash */
#define RESOLVER_SUPERVISOR_FNV_OFFSET	UINT64_C(14695981039346656037)
#define RESOLVER_SUPERVISOR_FNV_PRIME	UINT64_C(1099511628211)
#define RESOLVER_SUPERVISOR_JITTER_QUERY_DOMAIN	UINT8_C(0x51)
#define RESOLVER_SUPERVISOR_JITTER_RESPAWN_DOMAIN	UINT8_C(0x52)

/* interest accounting; override only in focused tests that exercise the overflow boundary */
#ifndef RESOLVER_SUPERVISOR_INTEREST_COUNT_LIMIT
#define RESOLVER_SUPERVISOR_INTEREST_COUNT_LIMIT	SIZE_MAX
#endif

/* observation correlation; override only in focused tests that exercise identifier exhaustion */
#ifndef RESOLVER_SUPERVISOR_OBSERVATION_CYCLE_ID_LIMIT
#define RESOLVER_SUPERVISOR_OBSERVATION_CYCLE_ID_LIMIT	UINT64_MAX
#endif

/* packet */
#define RESOLVER_SUPERVISOR_RECEIVE_BYTE_CAPACITY	(RESOLVER_IPC_PACKET_BYTE_LIMIT + 1U)

/* process names */
#define RESOLVER_SUPERVISOR_PROCESS_NAME_CAPACITY	16U

/* section: types */
typedef enum {
	RESOLVER_SUPERVISOR_ASSIGN_OK,
	RESOLVER_SUPERVISOR_ASSIGN_RETRY,
	RESOLVER_SUPERVISOR_ASSIGN_LIMIT,
	RESOLVER_SUPERVISOR_ASSIGN_TIME,
	RESOLVER_SUPERVISOR_ASSIGN_IO
} resolver_supervisor_assign_status;
typedef struct resolver_supervisor_job resolver_supervisor_job;
typedef struct {
	size_t consecutive_successes;
	uint64_t cycle_id;
	struct timespec degraded_at;
	uint64_t failure_count;
	int fd;
	resolver_supervisor_job *job;
	pid_t last_failed_process_id;
	resolver_supervisor_helper_failure last_failure;
	uint64_t next_cycle_id;
	struct timespec next_event_at;
	pid_t process_id;
	uint8_t request_packet[RESOLVER_IPC_PACKET_BYTE_LIMIT];
	size_t request_size;
	resolver_supervisor_helper_state state;
} resolver_supervisor_helper;
struct resolver_supervisor_job {
	size_t background_interest_count;
#ifdef RESOLVER_SUPERVISOR_TEST_API
	bool cancelled;
#endif
	resolver_supervisor_job *completion_next;
	resolver_supervisor_job *completion_previous;
	struct timespec deadline;
	struct timespec dispatched_at;
	struct timespec dispatch_wait_at;
	resolver_cache_entry *entry;
	resolver_supervisor_job *hash_next;
	size_t interactive_interest_count;
	size_t refresh_interest_count;
	bool refresh_only;
	bool orphaned;
	resolver_ipc_assembly *assembly;
	resolver_supervisor_priority priority;
	resolver_supervisor_job *queue_next;
	resolver_supervisor_job *queue_previous;
	uint64_t query_id;
	resolver_cache_publish_status publication;
	resolver_ipc_assembly_result response;
	struct timespec retry_at;
	uint64_t retry_count;
	size_t slot_index;
	resolver_supervisor_job_state state;
};
typedef struct {
	resolver_supervisor_job *head;
	size_t count;
	resolver_supervisor_job *tail;
} resolver_supervisor_job_queue;
typedef struct {
	resolver_supervisor_metrics_attempt attempt[METRICS_RESOLVER_QUERY_TYPE_COUNT];
	metrics_histogram attempt_duration[METRICS_RESOLVER_QUERY_TYPE_COUNT];
	metrics_histogram dispatch_wait[RESOLVER_SUPERVISOR_PRIORITY_COUNT][METRICS_RESOLVER_QUERY_TYPE_COUNT];
	resolver_supervisor_metrics_helper helper;
	uint64_t jobs_high_water;
	uint64_t queue_high_water[RESOLVER_SUPERVISOR_PRIORITY_COUNT];
	resolver_supervisor_metrics_schedule schedule[RESOLVER_SUPERVISOR_PRIORITY_COUNT][METRICS_QUERY_TYPE_COUNT];
	uint64_t saturation_total;
} resolver_supervisor_metrics_state;
struct resolver_supervisor {
	bool (*allow_spawn)(void *);
	void *spawn_data;
	bool spawn_denied;
	resolver_ipc_assembly_budget *assembly_budget;
	resolver_supervisor_job_queue background_queue;
	resolver_supervisor_job **buckets;
	resolver_supervisor_job *completion_head;
	resolver_supervisor_job *completion_tail;
	int epoll_fd;
	resolver_supervisor_helper *helpers;
	sigset_t helper_signal_mask;
	resolver_supervisor_job_queue interactive_queue;
	size_t job_count;
	struct timespec last_now;
	resolver_supervisor_metrics_state metrics;
	uint64_t next_query_id;
	size_t observation_count;
	size_t observation_head;
	resolver_supervisor_observation observations[RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY];
	void *refresh_context;
	resolver_supervisor_refresh_observer refresh_observer;
	bool shutting_down;
	bool shutdown_prepared;
	int timer_fd;
};
typedef enum {
	RESOLVER_SUPERVISOR_SEND_OK,
	RESOLVER_SUPERVISOR_SEND_IO,
	RESOLVER_SUPERVISOR_SEND_TIME
} resolver_supervisor_send_status;

/* section: functions (local) */
static bool resolver_supervisor_completion_empty(const resolver_supervisor_completion *completion) {
	return completion != NULL && completion->entry == NULL && completion->publication == 0 && completion->response.budget == NULL && completion->response.completed_at.tv_sec == 0
		&& completion->response.completed_at.tv_nsec == 0 && completion->response.dynamic_bytes == 0 && completion->response.query_id == 0 && completion->response.query_type == 0
		&& completion->response.status == 0 && !completion->refresh_only;
}

static uint64_t resolver_supervisor_delay_query_base(uint64_t retry_count) {
	if (retry_count == 0) {
		return 0;
	}
	uint64_t delay = RESOLVER_SUPERVISOR_QUERY_RETRY_INITIAL_MS;
	for (uint64_t index = 1; index < retry_count && delay < RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS; index++) {
		if (delay > RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS / 2U) {
			delay = RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS;
			break;
		}
		delay *= 2U;
	}
	return delay < RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS ? delay : RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS;
}

static uint64_t resolver_supervisor_delay_respawn_base(uint64_t failure_count) {
	if (failure_count <= 1) {
		return 0;
	}
	uint64_t delay = RESOLVER_SUPERVISOR_RESPAWN_INITIAL_MS;
	for (uint64_t index = 2; index < failure_count && delay < RESOLVER_SUPERVISOR_RESPAWN_MAX_MS; index++) {
		if (delay > RESOLVER_SUPERVISOR_RESPAWN_MAX_MS / 2U) {
			delay = RESOLVER_SUPERVISOR_RESPAWN_MAX_MS;
			break;
		}
		delay *= 2U;
	}
	return delay < RESOLVER_SUPERVISOR_RESPAWN_MAX_MS ? delay : RESOLVER_SUPERVISOR_RESPAWN_MAX_MS;
}

static uint64_t resolver_supervisor_hash_byte(uint64_t hash, uint8_t value) {
	return (hash ^ value) * RESOLVER_SUPERVISOR_FNV_PRIME;
}

static uint64_t resolver_supervisor_hash_u64(uint64_t hash, uint64_t value) {
	for (unsigned int shift = 56; ; shift -= 8) {
		hash = resolver_supervisor_hash_byte(hash, (uint8_t)(value >> shift));
		if (shift == 0) {
			return hash;
		}
	}
}

static uint64_t resolver_supervisor_delay_jitter(uint64_t base_milliseconds, uint64_t maximum_milliseconds, uint8_t domain, uint64_t identity, uint64_t attempt) {
	uint64_t hash = resolver_supervisor_hash_byte(RESOLVER_SUPERVISOR_FNV_OFFSET, domain);
	hash = resolver_supervisor_hash_u64(hash, identity);
	hash = resolver_supervisor_hash_u64(hash, attempt);
	int percentage = (int)(hash % (uint64_t)(RESOLVER_SUPERVISOR_JITTER_PERCENT * 2 + 1)) - RESOLVER_SUPERVISOR_JITTER_PERCENT;
	uint64_t factor = (uint64_t)(100 + percentage);
	uint64_t delay = factor == 0 ? 0 : (base_milliseconds > UINT64_MAX / factor ? UINT64_MAX : base_milliseconds * factor / 100U);
	return delay < maximum_milliseconds ? delay : maximum_milliseconds;
}

static int resolver_supervisor_helper_events_update(resolver_supervisor *supervisor, size_t helper_index) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	if (helper->fd == -1) {
		return 0;
	}
	struct epoll_event event;
	memset(&event, 0, sizeof(event));
	event.events = EPOLLIN | EPOLLRDHUP;
	if (helper->state == RESOLVER_SUPERVISOR_HELPER_SENDING) {
		event.events |= EPOLLOUT;
	}
	event.data.u32 = (uint32_t)(helper_index + 1U);
	return epoll_ctl(supervisor->epoll_fd, EPOLL_CTL_MOD, helper->fd, &event);
}

static bool resolver_supervisor_helper_receive_zero_is_end(int socket_fd) {
	uint8_t marker;
	ssize_t received;
	do {
		received = recv(socket_fd, &marker, sizeof(marker), MSG_DONTWAIT | MSG_PEEK);
	} while (received == -1 && errno == EINTR);
	return received == 0;
}

static size_t resolver_supervisor_job_bucket(const resolver_cache_entry *entry) {
	return (size_t)(resolver_cache_entry_id(entry) % (uint64_t)RESOLVER_SUPERVISOR_JOB_LIMIT);
}

static void resolver_supervisor_job_completion_remove(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	if (job->completion_previous == NULL) {
		supervisor->completion_head = job->completion_next;
	} else {
		job->completion_previous->completion_next = job->completion_next;
	}
	if (job->completion_next == NULL) {
		supervisor->completion_tail = job->completion_previous;
	} else {
		job->completion_next->completion_previous = job->completion_previous;
	}
	job->completion_next = NULL;
	job->completion_previous = NULL;
}

static resolver_supervisor_job *resolver_supervisor_job_find(const resolver_supervisor *supervisor, const resolver_cache_entry *entry) {
	if (supervisor == NULL || entry == NULL) {
		return NULL;
	}
	for (resolver_supervisor_job *job = supervisor->buckets[resolver_supervisor_job_bucket(entry)]; job != NULL; job = job->hash_next) {
		if (job->entry == entry) {
			return job;
		}
	}
	return NULL;
}

static void resolver_supervisor_job_hash_remove(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	size_t bucket = resolver_supervisor_job_bucket(job->entry);
	resolver_supervisor_job **cursor = &supervisor->buckets[bucket];
	while (*cursor != NULL && *cursor != job) {
		cursor = &(*cursor)->hash_next;
	}
	if (*cursor == job) {
		*cursor = job->hash_next;
	}
	job->hash_next = NULL;
}

static resolver_supervisor_job *resolver_supervisor_job_queue_first(const resolver_supervisor *supervisor) {
	return supervisor->interactive_queue.head == NULL ? supervisor->background_queue.head : supervisor->interactive_queue.head;
}

static resolver_supervisor_job_queue *resolver_supervisor_job_queue_select(resolver_supervisor *supervisor, resolver_supervisor_priority priority) {
	return priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE ? &supervisor->interactive_queue : &supervisor->background_queue;
}

static void resolver_supervisor_job_queue_append(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	resolver_supervisor_job_queue *queue = resolver_supervisor_job_queue_select(supervisor, job->priority);
	job->queue_previous = queue->tail;
	if (queue->tail == NULL) {
		queue->head = job;
	} else {
		queue->tail->queue_next = job;
	}
	queue->tail = job;
	queue->count++;
	metrics_high_water_update(&supervisor->metrics.queue_high_water[job->priority], queue->count);
	job->state = RESOLVER_SUPERVISOR_JOB_QUEUED;
}

static void resolver_supervisor_job_queue_prepend(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	resolver_supervisor_job_queue *queue = resolver_supervisor_job_queue_select(supervisor, job->priority);
	job->queue_next = queue->head;
	if (queue->head == NULL) {
		queue->tail = job;
	} else {
		queue->head->queue_previous = job;
	}
	queue->head = job;
	queue->count++;
	metrics_high_water_update(&supervisor->metrics.queue_high_water[job->priority], queue->count);
	job->state = RESOLVER_SUPERVISOR_JOB_QUEUED;
}

static void resolver_supervisor_job_queue_remove(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	resolver_supervisor_job_queue *queue = resolver_supervisor_job_queue_select(supervisor, job->priority);
	if (job->queue_previous == NULL) {
		queue->head = job->queue_next;
	} else {
		job->queue_previous->queue_next = job->queue_next;
	}
	if (job->queue_next == NULL) {
		queue->tail = job->queue_previous;
	} else {
		job->queue_next->queue_previous = job->queue_previous;
	}
	job->queue_next = NULL;
	job->queue_previous = NULL;
	if (queue->count > 0) {
		queue->count--;
	}
}

static void resolver_supervisor_job_free(resolver_supervisor_job *job) {
	resolver_ipc_assembly_destroy(job->assembly);
	resolver_ipc_assembly_result_destroy(&job->response);
	free(job);
}

static void resolver_supervisor_job_destroy(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	if (job == NULL) {
		return;
	}
	if (job->state == RESOLVER_SUPERVISOR_JOB_QUEUED) {
		resolver_supervisor_job_queue_remove(supervisor, job);
	} else if (job->state == RESOLVER_SUPERVISOR_JOB_COMPLETE) {
		resolver_supervisor_job_completion_remove(supervisor, job);
	}
	resolver_supervisor_job_hash_remove(supervisor, job);
	resolver_cache_entry_release(job->entry);
	if (supervisor->job_count > 0) {
		supervisor->job_count--;
	}
	resolver_supervisor_job_free(job);
}

static size_t *resolver_supervisor_job_interest(resolver_supervisor_job *job, resolver_supervisor_priority priority, bool refresh) {
	if (refresh) {
		return &job->refresh_interest_count;
	}
	return priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE ? &job->interactive_interest_count : &job->background_interest_count;
}

static void resolver_supervisor_job_priority_downgrade(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	if (job->priority != RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE || job->interactive_interest_count != 0) {
		return;
	}
	bool queued = job->state == RESOLVER_SUPERVISOR_JOB_QUEUED;
	if (queued) {
		resolver_supervisor_job_queue_remove(supervisor, job);
	}
	job->priority = RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND;
	if (queued) {
		resolver_supervisor_job_queue_append(supervisor, job);
	}
}

static void resolver_supervisor_job_priority_promote(resolver_supervisor *supervisor, resolver_supervisor_job *job) {
	if (job->priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE) {
		return;
	}
	bool queued = job->state == RESOLVER_SUPERVISOR_JOB_QUEUED;
	if (queued) {
		resolver_supervisor_job_queue_remove(supervisor, job);
	}
	job->priority = RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE;
	if (queued) {
		resolver_supervisor_job_queue_append(supervisor, job);
	}
}

static bool resolver_supervisor_job_pure_refresh(const resolver_supervisor_job *job) {
	return job->refresh_interest_count != 0 && job->background_interest_count == 0 && job->interactive_interest_count == 0;
}

static void resolver_supervisor_job_refresh_notify(resolver_supervisor *supervisor, const resolver_supervisor_job *job, resolver_supervisor_refresh_event event) {
	if (supervisor->refresh_observer != NULL && !supervisor->shutdown_prepared && !supervisor->shutting_down) {
		supervisor->refresh_observer(supervisor->refresh_context, job->entry, event, &supervisor->last_now);
	}
}

static void resolver_supervisor_job_refresh_result(resolver_supervisor *supervisor, const resolver_supervisor_job *job, resolver_cache_publish_status publication) {
	if (publication == RESOLVER_CACHE_PUBLISH_STORED) {
		resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_STORED);
	} else if (publication == RESOLVER_CACHE_PUBLISH_TRANSIENT) {
		resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT);
	} else {
		resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_FAILED);
	}
}

static bool resolver_supervisor_job_result_retryable(resolver_ipc_lookup_status status) {
	return status == RESOLVER_IPC_LOOKUP_TEMPORARY_ERROR;
}

static bool resolver_supervisor_job_timestamp_valid(const resolver_supervisor_job *job, const struct timespec *completed_at, const struct timespec *now) {
	return timeutil_valid(completed_at) && timeutil_compare(completed_at, &job->dispatched_at) >= 0 && timeutil_compare(completed_at, &job->deadline) <= 0 && timeutil_compare(completed_at, now) <= 0;
}

static resolver_supervisor_metrics_attempt *resolver_supervisor_metrics_attempt_select(resolver_supervisor *supervisor, const resolver_supervisor_job *job) {
	uint16_t query_type = resolver_cache_entry_query_type(job->entry);
	if (query_type == ns_t_a) {
		return &supervisor->metrics.attempt[METRICS_QUERY_TYPE_A];
	}
	if (query_type == ns_t_aaaa) {
		return &supervisor->metrics.attempt[METRICS_QUERY_TYPE_AAAA];
	}
	if (query_type == ns_t_srv) {
		return &supervisor->metrics.attempt[METRICS_QUERY_TYPE_SRV];
	}
	return NULL;
}

static resolver_supervisor_dns_outcome resolver_supervisor_metrics_dns_outcome(resolver_ipc_lookup_status status) {
	switch (status) {
		case RESOLVER_IPC_LOOKUP_OK:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_OK;
		case RESOLVER_IPC_LOOKUP_BAD_ARGUMENT:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_BAD_ARGUMENT;
		case RESOLVER_IPC_LOOKUP_LIMIT:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_LIMIT;
		case RESOLVER_IPC_LOOKUP_MALFORMED:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_MALFORMED;
		case RESOLVER_IPC_LOOKUP_MEMORY:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_MEMORY;
		case RESOLVER_IPC_LOOKUP_NODATA:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_NODATA;
		case RESOLVER_IPC_LOOKUP_NOT_FOUND:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_NOT_FOUND;
		case RESOLVER_IPC_LOOKUP_PERMANENT_ERROR:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_PERMANENT;
		case RESOLVER_IPC_LOOKUP_TEMPORARY_ERROR:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_TEMPORARY;
		case RESOLVER_IPC_LOOKUP_TRUNCATED:
			return RESOLVER_SUPERVISOR_DNS_OUTCOME_TRUNCATED;
	}
	return RESOLVER_SUPERVISOR_DNS_OUTCOME_BAD_ARGUMENT;
}

static void resolver_supervisor_metrics_gauge_add(uint64_t *gauge, size_t amount) {
	uint64_t value = (uint64_t)amount;
	*gauge = UINT64_MAX - *gauge < value ? UINT64_MAX : *gauge + value;
}

static void resolver_supervisor_metrics_increment(resolver_supervisor *supervisor, uint64_t *counter) {
	(void)metrics_counter_add(counter, 1, &supervisor->metrics.saturation_total);
}

static void resolver_supervisor_job_complete(resolver_supervisor *supervisor, resolver_supervisor_job *job, resolver_cache_publish_status publication, resolver_ipc_assembly_result *response) {
	resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
	if (metrics != NULL) {
		resolver_supervisor_metrics_increment(supervisor, &metrics->completion_enqueued);
	}
	job->refresh_only = resolver_supervisor_job_pure_refresh(job);
	resolver_supervisor_job_refresh_result(supervisor, job, publication);
	job->refresh_interest_count = 0;
	job->background_interest_count = 0;
	job->interactive_interest_count = 0;
	job->publication = publication;
	job->response = *response;
	memset(response, 0, sizeof(*response));
	job->state = RESOLVER_SUPERVISOR_JOB_COMPLETE;
	job->completion_previous = supervisor->completion_tail;
	if (supervisor->completion_tail == NULL) {
		supervisor->completion_head = job;
	} else {
		supervisor->completion_tail->completion_next = job;
	}
	supervisor->completion_tail = job;
}

static void resolver_supervisor_job_retry(resolver_supervisor *supervisor, resolver_supervisor_job *job, const struct timespec *now) {
#ifdef RESOLVER_SUPERVISOR_TEST_API
	if (job->cancelled || job->orphaned) {
#else
	if (job->orphaned) {
#endif
		resolver_supervisor_job_destroy(supervisor, job);
		return;
	}
	if (resolver_supervisor_job_pure_refresh(job)) {
		resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_FAILED);
		resolver_supervisor_job_destroy(supervisor, job);
		return;
	}
	if (job->retry_count < UINT64_MAX) {
		job->retry_count++;
	}
	uint64_t base_delay = resolver_supervisor_delay_query_base(job->retry_count);
	uint64_t delay = resolver_supervisor_delay_jitter(base_delay, RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS, RESOLVER_SUPERVISOR_JITTER_QUERY_DOMAIN, resolver_cache_entry_id(job->entry), job->retry_count);
	if (!timeutil_add_milliseconds(now, delay, &job->retry_at)) {
		resolver_ipc_assembly_result response = {
			.query_type = resolver_cache_entry_query_type(job->entry),
			.status = RESOLVER_IPC_LOOKUP_PERMANENT_ERROR
		};
		resolver_supervisor_job_complete(supervisor, job, RESOLVER_CACHE_PUBLISH_TIME, &response);
		return;
	}
	job->state = RESOLVER_SUPERVISOR_JOB_RETRY_WAIT;
	resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
	if (metrics != NULL) {
		resolver_supervisor_metrics_increment(supervisor, &metrics->retry_scheduled);
	}
}

static void resolver_supervisor_jobs_destroy_all(resolver_supervisor *supervisor) {
	if (supervisor->buckets == NULL) {
		return;
	}
	for (size_t bucket = 0; bucket < RESOLVER_SUPERVISOR_JOB_LIMIT; bucket++) {
		while (supervisor->buckets[bucket] != NULL) {
			resolver_supervisor_job *job = supervisor->buckets[bucket];
			resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
			if (supervisor->shutting_down && metrics != NULL) {
				if (job->state == RESOLVER_SUPERVISOR_JOB_COMPLETE) {
					resolver_supervisor_metrics_increment(supervisor, &metrics->completion_abandoned_shutdown);
				} else if (job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
#ifdef RESOLVER_SUPERVISOR_TEST_API
					if (!job->cancelled) {
						resolver_supervisor_metrics_increment(supervisor, &metrics->attempt_abandoned_shutdown);
					}
#else
					resolver_supervisor_metrics_increment(supervisor, &metrics->attempt_abandoned_shutdown);
#endif
				}
			}
			if (job->state == RESOLVER_SUPERVISOR_JOB_SENDING || job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
				job->query_id = 0;
				resolver_ipc_assembly_destroy(job->assembly);
				job->assembly = NULL;
				if (job->slot_index < RESOLVER_SUPERVISOR_HELPER_COUNT && supervisor->helpers[job->slot_index].job == job) {
					supervisor->helpers[job->slot_index].job = NULL;
					supervisor->helpers[job->slot_index].request_size = 0;
				}
			}
			resolver_supervisor_job_destroy(supervisor, job);
		}
	}
}

static void resolver_supervisor_jobs_dispose_in_child(resolver_supervisor *supervisor) {
	if (supervisor->buckets == NULL) {
		return;
	}
	/* Queues and helpers borrow these jobs. Only follow the owning links, without consulting job->entry. */
	for (size_t bucket = 0; bucket < RESOLVER_SUPERVISOR_JOB_LIMIT; bucket++) {
		resolver_supervisor_job *job = supervisor->buckets[bucket];
		while (job != NULL) {
			resolver_supervisor_job *next = job->hash_next;
			resolver_supervisor_job_free(job);
			job = next;
		}
	}
}

static metrics_query_type resolver_supervisor_metrics_query_type(const resolver_cache_entry *entry) {
	if (entry != NULL) {
		uint16_t query_type = resolver_cache_entry_query_type(entry);
		if (query_type == ns_t_a) {
			return METRICS_QUERY_TYPE_A;
		}
		if (query_type == ns_t_aaaa) {
			return METRICS_QUERY_TYPE_AAAA;
		}
		if (query_type == ns_t_srv) {
			return METRICS_QUERY_TYPE_SRV;
		}
	}
	return METRICS_QUERY_TYPE_OTHER;
}

static void resolver_supervisor_metrics_attempt_failure_record(resolver_supervisor *supervisor, const resolver_supervisor_job *job, resolver_supervisor_helper_failure failure, const struct timespec *now) {
	resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
	if (metrics == NULL || failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE || failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN || failure >= RESOLVER_SUPERVISOR_HELPER_FAILURE_COUNT) {
		return;
	}
	resolver_supervisor_metrics_increment(supervisor, &metrics->failure[failure]);
	metrics_query_type query = resolver_supervisor_metrics_query_type(job->entry);
	(void)metrics_duration_histogram_observe(&supervisor->metrics.attempt_duration[query], &job->dispatched_at, now, &supervisor->metrics.saturation_total);
}

static void resolver_supervisor_metrics_dispatch_record(resolver_supervisor *supervisor, const resolver_supervisor_job *job, const struct timespec *now) {
	resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
	if (metrics == NULL || job->priority >= RESOLVER_SUPERVISOR_PRIORITY_COUNT) {
		return;
	}
	resolver_supervisor_metrics_increment(supervisor, &metrics->dispatched);
	metrics_query_type query = resolver_supervisor_metrics_query_type(job->entry);
	(void)metrics_duration_histogram_observe(&supervisor->metrics.dispatch_wait[job->priority][query], &job->dispatch_wait_at, now, &supervisor->metrics.saturation_total);
}

static resolver_supervisor_send_status resolver_supervisor_helper_request_send(resolver_supervisor *supervisor, size_t helper_index, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	resolver_supervisor_job *job = helper->job;
	struct timespec deadline;
	if (!timeutil_add_seconds(now, RESOLVER_SUPERVISOR_QUERY_TIMEOUT_SEC, &deadline)) {
		return RESOLVER_SUPERVISOR_SEND_TIME;
	}
	while (true) {
		ssize_t sent = send(helper->fd, helper->request_packet, helper->request_size, MSG_NOSIGNAL);
		if (sent == (ssize_t)helper->request_size) {
			job->state = RESOLVER_SUPERVISOR_JOB_DISPATCHED;
			job->dispatched_at = *now;
			job->deadline = deadline;
			resolver_supervisor_metrics_dispatch_record(supervisor, job, now);
			if (resolver_supervisor_job_pure_refresh(job)) {
				resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_DISPATCHED);
			}
			helper->request_size = 0;
			helper->state = RESOLVER_SUPERVISOR_HELPER_BUSY;
			return resolver_supervisor_helper_events_update(supervisor, helper_index) == 0 ? RESOLVER_SUPERVISOR_SEND_OK : RESOLVER_SUPERVISOR_SEND_IO;
		}
		if (sent >= 0) {
			errno = EIO;
			return RESOLVER_SUPERVISOR_SEND_IO;
		}
		if (errno == EINTR) {
			continue;
		}
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			job->state = RESOLVER_SUPERVISOR_JOB_SENDING;
			helper->state = RESOLVER_SUPERVISOR_HELPER_SENDING;
			return resolver_supervisor_helper_events_update(supervisor, helper_index) == 0 ? RESOLVER_SUPERVISOR_SEND_OK : RESOLVER_SUPERVISOR_SEND_IO;
		}
		return RESOLVER_SUPERVISOR_SEND_IO;
	}
}

static void resolver_supervisor_metrics_response_record(resolver_supervisor *supervisor, const resolver_supervisor_job *job, const resolver_ipc_assembly_result *response) {
	resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
	if (metrics == NULL) {
		return;
	}
	resolver_supervisor_dns_outcome outcome = resolver_supervisor_metrics_dns_outcome(response->status);
	resolver_supervisor_metrics_increment(supervisor, &metrics->response[outcome]);
	if (job->orphaned) {
		resolver_supervisor_metrics_increment(supervisor, &metrics->orphan_response[outcome]);
	}
	metrics_query_type query = resolver_supervisor_metrics_query_type(job->entry);
	(void)metrics_duration_histogram_observe(&supervisor->metrics.attempt_duration[query], &job->dispatched_at, &response->completed_at, &supervisor->metrics.saturation_total);
}

static void resolver_supervisor_metrics_schedule_record(resolver_supervisor *supervisor, const resolver_cache_entry *entry, resolver_supervisor_priority priority, resolver_supervisor_schedule_status status) {
	if (supervisor == NULL || priority >= RESOLVER_SUPERVISOR_PRIORITY_COUNT || status >= RESOLVER_SUPERVISOR_SCHEDULE_STATUS_COUNT) {
		return;
	}
	metrics_query_type query = resolver_supervisor_metrics_query_type(entry);
	resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.schedule[priority][query].status[status]);
}

static void resolver_supervisor_observation_drop(resolver_supervisor *supervisor) {
	resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.helper.observation_dropped);
}

static void resolver_supervisor_observation_push(resolver_supervisor *supervisor, const resolver_supervisor_observation *observation) {
	if (supervisor->observation_count == RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY) {
		supervisor->observation_head = (supervisor->observation_head + 1U) % RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY;
		supervisor->observation_count--;
		resolver_supervisor_observation_drop(supervisor);
	}
	size_t index = (supervisor->observation_head + supervisor->observation_count) % RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY;
	supervisor->observations[index] = *observation;
	supervisor->observation_count++;
}

static void resolver_supervisor_helper_recover(resolver_supervisor *supervisor, size_t helper_index, resolver_supervisor_helper_recovery recovery, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	if (helper->failure_count == 0) {
		return;
	}
	if (recovery < RESOLVER_SUPERVISOR_HELPER_RECOVERY_COUNT) {
		resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.helper.recovery[recovery]);
	}
	if (helper->cycle_id == 0) {
		resolver_supervisor_observation_drop(supervisor);
	} else {
		resolver_supervisor_observation observation = {
			.data.recovered = {
				.cycle_id = helper->cycle_id,
				.degraded_at = helper->degraded_at,
				.failure_count = helper->failure_count,
				.last_failure = helper->last_failure,
				.observed_at = *now,
				.process_id = helper->process_id,
				.recovery = recovery,
				.slot = helper_index
			},
			.type = RESOLVER_SUPERVISOR_OBSERVATION_RECOVERED
		};
		resolver_supervisor_observation_push(supervisor, &observation);
	}
	helper->consecutive_successes = 0;
	helper->cycle_id = 0;
	memset(&helper->degraded_at, 0, sizeof(helper->degraded_at));
	helper->failure_count = 0;
	helper->last_failed_process_id = -1;
	helper->last_failure = RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE;
	memset(&helper->next_event_at, 0, sizeof(helper->next_event_at));
}

static void resolver_supervisor_helper_respawn_schedule(resolver_supervisor *supervisor, size_t helper_index, resolver_supervisor_helper_failure failure, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	helper->consecutive_successes = 0;
	if (supervisor->shutting_down) {
		helper->state = RESOLVER_SUPERVISOR_HELPER_STOPPED;
		memset(&helper->next_event_at, 0, sizeof(helper->next_event_at));
		return;
	}
	if (helper->failure_count == 0) {
		helper->degraded_at = *now;
		if (helper->next_cycle_id != 0) {
			helper->cycle_id = helper->next_cycle_id;
			helper->next_cycle_id = helper->next_cycle_id == RESOLVER_SUPERVISOR_OBSERVATION_CYCLE_ID_LIMIT ? 0 : helper->next_cycle_id + 1U;
		}
	}
	if (helper->failure_count < UINT64_MAX) {
		helper->failure_count++;
	}
	helper->last_failure = failure;
	if (failure > RESOLVER_SUPERVISOR_HELPER_FAILURE_NONE && failure < RESOLVER_SUPERVISOR_HELPER_FAILURE_COUNT) {
		resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.helper.failure[failure]);
	}
	helper->state = RESOLVER_SUPERVISOR_HELPER_BACKOFF;
	uint64_t base_delay = resolver_supervisor_delay_respawn_base(helper->failure_count);
	uint64_t delay = base_delay == 0 ? 0 : resolver_supervisor_delay_jitter(base_delay, RESOLVER_SUPERVISOR_RESPAWN_MAX_MS, RESOLVER_SUPERVISOR_JITTER_RESPAWN_DOMAIN, helper_index, helper->failure_count);
	if (!timeutil_add_milliseconds(now, delay, &helper->next_event_at)) {
		helper->next_event_at = *now;
	}
	if (helper->cycle_id == 0) {
		resolver_supervisor_observation_drop(supervisor);
	} else {
		resolver_supervisor_observation observation = {
			.data.degraded = {
				.backoff_milliseconds = delay,
				.cycle_id = helper->cycle_id,
				.failure = failure,
				.failure_count = helper->failure_count,
				.observed_at = *now,
				.process_id = helper->last_failed_process_id > 0 ? helper->last_failed_process_id : 0,
				.slot = helper_index
			},
			.type = RESOLVER_SUPERVISOR_OBSERVATION_DEGRADED
		};
		resolver_supervisor_observation_push(supervisor, &observation);
	}
}

static void resolver_supervisor_helper_success(resolver_supervisor *supervisor, size_t helper_index, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	/* Success counting matters only while this slot retains recovery state from an earlier failure. */
	if (helper->failure_count == 0) {
		return;
	}
	helper->consecutive_successes++;
	if (helper->consecutive_successes >= RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT) {
		resolver_supervisor_helper_recover(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_RECOVERY_SUCCESS_STREAK, now);
	}
}

static void resolver_supervisor_process_reap(pid_t process_id) {
	if (process_id <= 0) {
		return;
	}
	while (waitpid(process_id, NULL, 0) == -1 && errno == EINTR) {
	}
}

static void resolver_supervisor_process_terminate(pid_t process_id, int signal_number) {
	if (process_id <= 0 || signal_number == 0) {
		return;
	}
	if (kill(process_id, signal_number) == -1 && errno != ESRCH) {
		return;
	}
	if (signal_number == SIGKILL) {
		resolver_supervisor_process_reap(process_id);
	}
}

static bool resolver_supervisor_helper_spawn_or_backoff(resolver_supervisor *supervisor, size_t helper_index, const struct timespec *now) {
	/* Normal start errors enter backoff. Only a guard refusal stops the supervisor. */
	if (supervisor->spawn_denied || (supervisor->allow_spawn != NULL && !supervisor->allow_spawn(supervisor->spawn_data))) {
		supervisor->spawn_denied = true;
		errno = ECANCELED;
		return false;
	}
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.helper.spawn_attempt);
	char process_name[RESOLVER_SUPERVISOR_PROCESS_NAME_CAPACITY];
	snprintf(process_name, sizeof(process_name), "resolver-%zu", helper_index);
	pid_t process_id;
	int socket_fd;
	if (resolver_helper_process_start(&supervisor->helper_signal_mask, process_name, &process_id, &socket_fd) == -1) {
		helper->last_failed_process_id = -1;
		resolver_supervisor_helper_respawn_schedule(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN, now);
		return true;
	}
	struct epoll_event event;
	memset(&event, 0, sizeof(event));
	event.events = EPOLLIN | EPOLLRDHUP;
	event.data.u32 = (uint32_t)(helper_index + 1U);
	if (epoll_ctl(supervisor->epoll_fd, EPOLL_CTL_ADD, socket_fd, &event) == -1) {
		helper->last_failed_process_id = process_id;
		close(socket_fd);
		resolver_supervisor_process_terminate(process_id, SIGKILL);
		resolver_supervisor_helper_respawn_schedule(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_SPAWN, now);
		return true;
	}
	helper->fd = socket_fd;
	helper->next_event_at = *now;
	if (helper->failure_count > 0 && !timeutil_add_seconds(now, RESOLVER_SUPERVISOR_RESPAWN_RESET_STABLE_SEC, &helper->next_event_at)) {
		helper->next_event_at = *now;
	}
	helper->process_id = process_id;
	helper->state = RESOLVER_SUPERVISOR_HELPER_IDLE;
	resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.helper.spawn_success);
	return true;
}

static void resolver_supervisor_process_reap_or_kill(pid_t process_id) {
	if (process_id <= 0) {
		return;
	}
	pid_t result;
	do {
		result = waitpid(process_id, NULL, WNOHANG);
	} while (result == -1 && errno == EINTR);
	if (result == 0) {
		resolver_supervisor_process_terminate(process_id, SIGKILL);
	}
}

static void resolver_supervisor_helper_process_close(resolver_supervisor *supervisor, resolver_supervisor_helper *helper, int signal_number) {
	pid_t process_id = helper->process_id;
	if (helper->fd != -1) {
		epoll_ctl(supervisor->epoll_fd, EPOLL_CTL_DEL, helper->fd, NULL);
		close(helper->fd);
		helper->fd = -1;
	}
	helper->process_id = -1;
	if (signal_number == 0) {
		resolver_supervisor_process_reap_or_kill(process_id);
	} else {
		resolver_supervisor_process_terminate(process_id, signal_number);
	}
}

static void resolver_supervisor_helper_fail(resolver_supervisor *supervisor, size_t helper_index, resolver_supervisor_helper_failure failure, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	helper->last_failed_process_id = helper->process_id;
	resolver_supervisor_job *job = helper->job;
	if (job != NULL) {
		bool dispatched = job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED;
		job->query_id = 0;
		resolver_ipc_assembly_destroy(job->assembly);
		job->assembly = NULL;
		helper->job = NULL;
		helper->request_size = 0;
		if (dispatched) {
			resolver_supervisor_metrics_attempt_failure_record(supervisor, job, failure, now);
			resolver_supervisor_job_retry(supervisor, job, now);
#ifdef RESOLVER_SUPERVISOR_TEST_API
		} else if (job->cancelled) {
			resolver_supervisor_job_destroy(supervisor, job);
#endif
		} else if (resolver_supervisor_job_pure_refresh(job)) {
			resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_DEFERRED);
			resolver_supervisor_job_destroy(supervisor, job);
		} else {
			resolver_supervisor_job_queue_prepend(supervisor, job);
		}
	}
	resolver_supervisor_helper_process_close(supervisor, helper, failure == RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT ? 0 : SIGKILL);
	resolver_supervisor_helper_respawn_schedule(supervisor, helper_index, failure, now);
}

static void resolver_supervisor_helper_stop(resolver_supervisor *supervisor, resolver_supervisor_helper *helper, bool force) {
	resolver_supervisor_helper_process_close(supervisor, helper, force ? SIGKILL : 0);
	helper->state = RESOLVER_SUPERVISOR_HELPER_STOPPED;
	memset(&helper->next_event_at, 0, sizeof(helper->next_event_at));
}

static bool resolver_supervisor_query_id_allocate(resolver_supervisor *supervisor, uint64_t *result) {
	if (supervisor->next_query_id == 0 || result == NULL) {
		return false;
	}
	*result = supervisor->next_query_id++;
	return true;
}

static resolver_supervisor_assign_status resolver_supervisor_helper_job_assign(resolver_supervisor *supervisor, size_t helper_index, resolver_supervisor_job *job, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	uint64_t query_id;
	if (!timeutil_add_seconds(now, RESOLVER_SUPERVISOR_QUERY_TIMEOUT_SEC, &job->deadline)) {
		return RESOLVER_SUPERVISOR_ASSIGN_TIME;
	}
	if (!resolver_supervisor_query_id_allocate(supervisor, &query_id)) {
		return RESOLVER_SUPERVISOR_ASSIGN_LIMIT;
	}
	resolver_ipc_assembly *assembly;
	resolver_ipc_assembly_status assembly_status = resolver_ipc_assembly_create(supervisor->assembly_budget, resolver_cache_entry_name(job->entry), ns_c_in,
		resolver_cache_entry_query_type(job->entry), query_id, &assembly);
	if (assembly_status != RESOLVER_IPC_ASSEMBLY_OK) {
		return RESOLVER_SUPERVISOR_ASSIGN_RETRY;
	}
	resolver_ipc_request request = {
		.query_class = ns_c_in,
		.query_id = query_id,
		.query_type = resolver_cache_entry_query_type(job->entry)
	};
	snprintf(request.query_name, sizeof(request.query_name), "%s", resolver_cache_entry_name(job->entry));
	if (resolver_ipc_request_encode(&request, helper->request_packet, sizeof(helper->request_packet), &helper->request_size) != RESOLVER_IPC_CODEC_OK) {
		resolver_ipc_assembly_destroy(assembly);
		return RESOLVER_SUPERVISOR_ASSIGN_LIMIT;
	}
	job->assembly = assembly;
	job->query_id = query_id;
	job->slot_index = helper_index;
	helper->job = job;
	resolver_supervisor_send_status status = resolver_supervisor_helper_request_send(supervisor, helper_index, now);
	if (status == RESOLVER_SUPERVISOR_SEND_TIME) {
		job->query_id = 0;
		resolver_ipc_assembly_destroy(job->assembly);
		job->assembly = NULL;
		helper->job = NULL;
		helper->request_size = 0;
		helper->state = RESOLVER_SUPERVISOR_HELPER_IDLE;
		resolver_supervisor_helper_events_update(supervisor, helper_index);
		return RESOLVER_SUPERVISOR_ASSIGN_TIME;
	}
	return status == RESOLVER_SUPERVISOR_SEND_OK ? RESOLVER_SUPERVISOR_ASSIGN_OK : RESOLVER_SUPERVISOR_ASSIGN_IO;
}

static void resolver_supervisor_dispatch(resolver_supervisor *supervisor, const struct timespec *now) {
	if (supervisor->shutting_down || supervisor->shutdown_prepared) {
		return;
	}
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT && resolver_supervisor_job_queue_first(supervisor) != NULL; helper_index++) {
		resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
		if (helper->state != RESOLVER_SUPERVISOR_HELPER_IDLE) {
			continue;
		}
		while (helper->state == RESOLVER_SUPERVISOR_HELPER_IDLE && resolver_supervisor_job_queue_first(supervisor) != NULL) {
			resolver_supervisor_job *job = resolver_supervisor_job_queue_first(supervisor);
			resolver_supervisor_job_queue_remove(supervisor, job);
			/* Assignment may fail and destroy a refresh job before its first send. */
			job->state = RESOLVER_SUPERVISOR_JOB_SENDING;
			resolver_supervisor_assign_status status = resolver_supervisor_helper_job_assign(supervisor, helper_index, job, now);
			if (status == RESOLVER_SUPERVISOR_ASSIGN_OK) {
				break;
			}
			if (status == RESOLVER_SUPERVISOR_ASSIGN_RETRY) {
				if (resolver_supervisor_job_pure_refresh(job)) {
					resolver_supervisor_job_refresh_notify(supervisor, job, RESOLVER_SUPERVISOR_REFRESH_PRESSURE);
					resolver_supervisor_job_destroy(supervisor, job);
				} else {
					resolver_supervisor_job_retry(supervisor, job, now);
				}
				continue;
			}
			if (status == RESOLVER_SUPERVISOR_ASSIGN_LIMIT) {
				resolver_ipc_assembly_result response = {
					.query_type = resolver_cache_entry_query_type(job->entry),
					.status = RESOLVER_IPC_LOOKUP_LIMIT
				};
				resolver_supervisor_job_complete(supervisor, job, RESOLVER_CACHE_PUBLISH_LIMIT, &response);
				continue;
			}
			if (status == RESOLVER_SUPERVISOR_ASSIGN_TIME) {
				resolver_ipc_assembly_result response = {
					.query_type = resolver_cache_entry_query_type(job->entry),
					.status = RESOLVER_IPC_LOOKUP_PERMANENT_ERROR
				};
				resolver_supervisor_job_complete(supervisor, job, RESOLVER_CACHE_PUBLISH_TIME, &response);
				continue;
			}
			resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_IO, now);
		}
	}
}

static void resolver_supervisor_resources_destroy(resolver_supervisor *supervisor, bool terminate_processes) {
	if (supervisor == NULL) {
		return;
	}
	if (terminate_processes) {
		resolver_supervisor_jobs_destroy_all(supervisor);
	} else {
		resolver_supervisor_jobs_dispose_in_child(supervisor);
	}
	if (supervisor->helpers != NULL) {
		for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
			if (terminate_processes) {
				resolver_supervisor_helper_process_close(supervisor, &supervisor->helpers[helper_index], SIGKILL);
			} else if (supervisor->helpers[helper_index].fd != -1) {
				close(supervisor->helpers[helper_index].fd);
			}
		}
	}
	if (supervisor->timer_fd != -1) {
		close(supervisor->timer_fd);
	}
	if (supervisor->epoll_fd != -1) {
		close(supervisor->epoll_fd);
	}
	resolver_ipc_assembly_budget_destroy(supervisor->assembly_budget);
	free(supervisor->buckets);
	free(supervisor->helpers);
	free(supervisor);
}

static resolver_cache_publish_status resolver_supervisor_result_publish(resolver_supervisor_job *job, resolver_ipc_assembly_result *response) {
	if (response->query_type == ns_t_srv) {
		dns_srv_lookup_status lookup_status;
		if (!resolver_ipc_lookup_status_to_srv(response->status, &lookup_status)) {
			return RESOLVER_CACHE_PUBLISH_INVALID;
		}
		return resolver_cache_entry_publish_srv(job->entry, lookup_status, &response->completed_at, &response->payload.srv);
	}
	dns_address_lookup_status lookup_status;
	if (!resolver_ipc_lookup_status_to_address(response->status, &lookup_status)) {
		return RESOLVER_CACHE_PUBLISH_INVALID;
	}
	return resolver_cache_entry_publish_address(job->entry, lookup_status, &response->completed_at, &response->payload.address);
}

static resolver_supervisor_event_status resolver_supervisor_helper_result_finish(resolver_supervisor *supervisor, size_t helper_index, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	resolver_supervisor_job *job = helper->job;
	resolver_ipc_assembly_result response = { 0 };
	if (job == NULL || !resolver_ipc_assembly_result_take(job->assembly, &response)) {
		resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL, now);
		return RESOLVER_SUPERVISOR_EVENT_OK;
	}
	job->query_id = 0;
	resolver_ipc_assembly_destroy(job->assembly);
	job->assembly = NULL;
	struct timespec received_at;
	const struct timespec *timestamp_now = now;
	/* A helper may finish after the event batch's clock sample. Keep the
	 * caller's scheduling time, but validate that result against receipt time. */
	if (timeutil_valid(&response.completed_at) && timeutil_compare(&response.completed_at, now) > 0 && timeutil_compare(&response.completed_at, &job->deadline) <= 0) {
		if (clock_gettime(CLOCK_MONOTONIC, &received_at) == -1 || !timeutil_valid(&received_at) || timeutil_compare(&received_at, now) < 0) {
			resolver_ipc_assembly_result_destroy(&response);
			return RESOLVER_SUPERVISOR_EVENT_TIME;
		}
		timestamp_now = &received_at;
	}
	if (!resolver_supervisor_job_timestamp_valid(job, &response.completed_at, timestamp_now)) {
		bool timed_out = timeutil_valid(&response.completed_at) && timeutil_compare(&response.completed_at, &job->deadline) > 0;
		resolver_ipc_assembly_result_destroy(&response);
		resolver_supervisor_helper_fail(supervisor, helper_index, timed_out ? RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT : RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL, now);
		return RESOLVER_SUPERVISOR_EVENT_OK;
	}
	helper->job = NULL;
	helper->state = RESOLVER_SUPERVISOR_HELPER_IDLE;
	resolver_supervisor_helper_success(supervisor, helper_index, now);
#ifdef RESOLVER_SUPERVISOR_TEST_API
	if (job->cancelled) {
		/* Explicit cancellation wins when a test-only cancel races with zero-interest orphaning. */
		resolver_ipc_assembly_result_destroy(&response);
		resolver_supervisor_job_destroy(supervisor, job);
		return RESOLVER_SUPERVISOR_EVENT_OK;
	}
#endif
	resolver_supervisor_metrics_response_record(supervisor, job, &response);
	if (resolver_supervisor_job_result_retryable(response.status)) {
		resolver_ipc_assembly_result_destroy(&response);
		resolver_supervisor_job_retry(supervisor, job, now);
		return RESOLVER_SUPERVISOR_EVENT_OK;
	}
	resolver_cache_publish_status publication = RESOLVER_CACHE_PUBLISH_INVALID;
	if (response.status == RESOLVER_IPC_LOOKUP_OK || response.status == RESOLVER_IPC_LOOKUP_NODATA || response.status == RESOLVER_IPC_LOOKUP_NOT_FOUND) {
		publication = resolver_supervisor_result_publish(job, &response);
	}
	if (job->orphaned) {
		if (publication == RESOLVER_CACHE_PUBLISH_STORED || publication == RESOLVER_CACHE_PUBLISH_TRANSIENT) {
			resolver_supervisor_job_refresh_result(supervisor, job, publication);
		}
		resolver_ipc_assembly_result_destroy(&response);
		resolver_supervisor_job_destroy(supervisor, job);
		return RESOLVER_SUPERVISOR_EVENT_OK;
	}
	resolver_supervisor_job_complete(supervisor, job, publication, &response);
	return RESOLVER_SUPERVISOR_EVENT_OK;
}

static resolver_supervisor_event_status resolver_supervisor_helper_drain(resolver_supervisor *supervisor, size_t helper_index, const struct timespec *now) {
	resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	while (helper->fd != -1) {
		uint8_t packet[RESOLVER_SUPERVISOR_RECEIVE_BYTE_CAPACITY];
		ssize_t received = recv(helper->fd, packet, sizeof(packet), MSG_DONTWAIT);
		if (received > 0) {
			if (helper->state == RESOLVER_SUPERVISOR_HELPER_SHUTTING_DOWN) {
				continue;
			}
			if ((uintmax_t)received > RESOLVER_IPC_PACKET_BYTE_LIMIT || helper->state != RESOLVER_SUPERVISOR_HELPER_BUSY || helper->job == NULL) {
				resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL, now);
				return RESOLVER_SUPERVISOR_EVENT_OK;
			}
			resolver_ipc_assembly_status status = resolver_ipc_assembly_packet_consume(helper->job->assembly, packet, (size_t)received);
			if (status == RESOLVER_IPC_ASSEMBLY_COMPLETE) {
				resolver_supervisor_event_status finish_status = resolver_supervisor_helper_result_finish(supervisor, helper_index, now);
				if (finish_status != RESOLVER_SUPERVISOR_EVENT_OK) {
					return finish_status;
				}
			} else if (status != RESOLVER_IPC_ASSEMBLY_OK) {
				resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL, now);
				return RESOLVER_SUPERVISOR_EVENT_OK;
			}
			continue;
		}
		if (received == 0) {
			if (helper->state == RESOLVER_SUPERVISOR_HELPER_SHUTTING_DOWN && resolver_supervisor_helper_receive_zero_is_end(helper->fd)) {
				resolver_supervisor_helper_stop(supervisor, helper, false);
				return RESOLVER_SUPERVISOR_EVENT_OK;
			}
			resolver_supervisor_helper_failure failure = resolver_supervisor_helper_receive_zero_is_end(helper->fd) ? RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT
				: RESOLVER_SUPERVISOR_HELPER_FAILURE_PROTOCOL;
			resolver_supervisor_helper_fail(supervisor, helper_index, failure, now);
			return RESOLVER_SUPERVISOR_EVENT_OK;
		}
		if (errno == EINTR) {
			continue;
		}
		if (errno == EAGAIN || errno == EWOULDBLOCK) {
			return RESOLVER_SUPERVISOR_EVENT_OK;
		}
		resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_IO, now);
		return RESOLVER_SUPERVISOR_EVENT_OK;
	}
	return RESOLVER_SUPERVISOR_EVENT_OK;
}

static bool resolver_supervisor_time_update(resolver_supervisor *supervisor, const struct timespec *now) {
	if (supervisor == NULL || !timeutil_valid(now) || timeutil_compare(now, &supervisor->last_now) < 0) {
		return false;
	}
	supervisor->last_now = *now;
	return true;
}

static void resolver_supervisor_timer_candidate(struct timespec *target, bool *available, const struct timespec *candidate) {
	if (!timeutil_valid(candidate)) {
		return;
	}
	if (!*available || timeutil_compare(candidate, target) < 0) {
		*target = *candidate;
		*available = true;
	}
}

static int resolver_supervisor_timer_drain(int timer_fd) {
	while (true) {
		uint64_t expirations;
		ssize_t bytes = read(timer_fd, &expirations, sizeof(expirations));
		if (bytes == (ssize_t)sizeof(expirations)) {
			continue;
		}
		if (bytes == -1 && errno == EINTR) {
			continue;
		}
		if (bytes == -1 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
			return 0;
		}
		errno = EIO;
		return -1;
	}
}

static int resolver_supervisor_timer_rearm(resolver_supervisor *supervisor) {
	bool available = false;
	struct timespec target = { 0 };
	for (size_t bucket = 0; bucket < RESOLVER_SUPERVISOR_JOB_LIMIT; bucket++) {
		for (resolver_supervisor_job *job = supervisor->buckets[bucket]; job != NULL; job = job->hash_next) {
			if (job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
				resolver_supervisor_timer_candidate(&target, &available, &job->deadline);
			} else if (job->state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT) {
				resolver_supervisor_timer_candidate(&target, &available, &job->retry_at);
			}
		}
	}
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
		if (helper->state == RESOLVER_SUPERVISOR_HELPER_BACKOFF || helper->state == RESOLVER_SUPERVISOR_HELPER_SHUTTING_DOWN || (helper->failure_count > 0
			&& (helper->state == RESOLVER_SUPERVISOR_HELPER_IDLE || helper->state == RESOLVER_SUPERVISOR_HELPER_SENDING || helper->state == RESOLVER_SUPERVISOR_HELPER_BUSY))) {
			resolver_supervisor_timer_candidate(&target, &available, &helper->next_event_at);
		}
	}
	struct itimerspec timer;
	memset(&timer, 0, sizeof(timer));
	if (available) {
		timer.it_value = target;
		if (timer.it_value.tv_sec == 0 && timer.it_value.tv_nsec == 0) {
			timer.it_value.tv_nsec = 1;
		}
	}
	return timerfd_settime(supervisor->timer_fd, TFD_TIMER_ABSTIME, &timer, NULL);
}

static resolver_supervisor_release_status resolver_supervisor_entry_release(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now,
	resolver_supervisor_priority priority, bool refresh) {
	if (supervisor == NULL || entry == NULL || now == NULL || supervisor->shutting_down || (priority != RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND && priority != RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE)) {
		return RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
	}
	if (!resolver_supervisor_time_update(supervisor, now)) {
		return RESOLVER_SUPERVISOR_RELEASE_TIME;
	}
	resolver_supervisor_job *job = resolver_supervisor_job_find(supervisor, entry);
	if (job == NULL || job->state == RESOLVER_SUPERVISOR_JOB_COMPLETE) {
		return RESOLVER_SUPERVISOR_RELEASE_SATISFIED;
	}
	size_t *interest_count = resolver_supervisor_job_interest(job, priority, refresh);
	if (*interest_count == 0) {
		return RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
	}
	if (job->state != RESOLVER_SUPERVISOR_JOB_QUEUED && job->state != RESOLVER_SUPERVISOR_JOB_RETRY_WAIT
		&& job->state != RESOLVER_SUPERVISOR_JOB_SENDING && job->state != RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
		return RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
	}
	resolver_supervisor_helper *sending_helper = NULL;
	if (job->state == RESOLVER_SUPERVISOR_JOB_SENDING) {
		if (job->slot_index >= RESOLVER_SUPERVISOR_HELPER_COUNT || supervisor->helpers[job->slot_index].job != job) {
			return RESOLVER_SUPERVISOR_RELEASE_BAD_ARGUMENT;
		}
		sending_helper = &supervisor->helpers[job->slot_index];
	}
	(*interest_count)--;
	bool events_updated = true;
	if (job->background_interest_count == 0 && job->interactive_interest_count == 0) {
		if (job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
			job->orphaned = job->refresh_interest_count == 0;
			resolver_supervisor_job_priority_downgrade(supervisor, job);
		} else {
			if (job->refresh_interest_count != 0) {
				resolver_supervisor_refresh_event event = job->state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT ? RESOLVER_SUPERVISOR_REFRESH_FAILED : RESOLVER_SUPERVISOR_REFRESH_DEFERRED;
				resolver_supervisor_job_refresh_notify(supervisor, job, event);
			}
			if (sending_helper != NULL) {
				sending_helper->job = NULL;
				sending_helper->request_size = 0;
				sending_helper->state = RESOLVER_SUPERVISOR_HELPER_IDLE;
				events_updated = resolver_supervisor_helper_events_update(supervisor, job->slot_index) == 0;
				job->query_id = 0;
			}
			resolver_supervisor_job_destroy(supervisor, job);
		}
	} else {
		resolver_supervisor_job_priority_downgrade(supervisor, job);
	}
	resolver_supervisor_dispatch(supervisor, now);
	bool timer_updated = resolver_supervisor_timer_rearm(supervisor) == 0;
	return events_updated && timer_updated ? RESOLVER_SUPERVISOR_RELEASE_OK : RESOLVER_SUPERVISOR_RELEASE_IO;
}

static resolver_supervisor_schedule_status resolver_supervisor_entry_schedule_priority(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now,
	resolver_supervisor_priority priority, bool refresh) {
	if (supervisor == NULL || entry == NULL || now == NULL || supervisor->shutting_down || supervisor->shutdown_prepared
		|| (priority != RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND && priority != RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE)) {
		return RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT;
	}
	if (!resolver_supervisor_time_update(supervisor, now)) {
		return RESOLVER_SUPERVISOR_SCHEDULE_TIME;
	}
	resolver_cache_view cache_view;
	if (!resolver_cache_entry_view(entry, now, &cache_view)) {
		return RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT;
	}
	if (cache_view.status != RESOLVER_CACHE_VIEW_EMPTY) {
		return RESOLVER_SUPERVISOR_SCHEDULE_FRESH;
	}
	resolver_supervisor_job *existing = resolver_supervisor_job_find(supervisor, entry);
	if (existing != NULL) {
		if (existing->state == RESOLVER_SUPERVISOR_JOB_COMPLETE) {
			return RESOLVER_SUPERVISOR_SCHEDULE_COMPLETE;
		}
		size_t *interest_count = resolver_supervisor_job_interest(existing, priority, refresh);
		if (refresh && *interest_count != 0) {
			return RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT;
		}
		if (*interest_count >= RESOLVER_SUPERVISOR_INTEREST_COUNT_LIMIT) {
			resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.schedule[priority][resolver_supervisor_metrics_query_type(entry)].limit_interest_count);
			return RESOLVER_SUPERVISOR_SCHEDULE_LIMIT;
		}
		(*interest_count)++;
#ifdef RESOLVER_SUPERVISOR_TEST_API
		existing->cancelled = false;
#endif
		existing->orphaned = false;
		if (priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE) {
			if (existing->refresh_interest_count != 0) {
				resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.schedule[priority][resolver_supervisor_metrics_query_type(entry)].refresh_joined);
			}
			resolver_supervisor_job_priority_promote(supervisor, existing);
		}
		return RESOLVER_SUPERVISOR_SCHEDULE_COALESCED;
	}
	size_t admission_limit = priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE ? (size_t)RESOLVER_SUPERVISOR_JOB_LIMIT
		: (size_t)(RESOLVER_SUPERVISOR_JOB_LIMIT - RESOLVER_SUPERVISOR_INTERACTIVE_RESERVE);
	if (supervisor->job_count >= admission_limit) {
		resolver_supervisor_metrics_schedule *metrics = &supervisor->metrics.schedule[priority][resolver_supervisor_metrics_query_type(entry)];
		if (priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND) {
			resolver_supervisor_metrics_increment(supervisor, &metrics->limit_background_admission);
		} else {
			resolver_supervisor_metrics_increment(supervisor, &metrics->limit_total_admission);
		}
		return RESOLVER_SUPERVISOR_SCHEDULE_LIMIT;
	}
	resolver_supervisor_job *job = calloc(1, sizeof(*job));
	if (job == NULL) {
		return RESOLVER_SUPERVISOR_SCHEDULE_MEMORY;
	}
	if (!resolver_cache_entry_retain(entry)) {
		resolver_supervisor_metrics_increment(supervisor, &supervisor->metrics.schedule[priority][resolver_supervisor_metrics_query_type(entry)].limit_entry_reference);
		free(job);
		return RESOLVER_SUPERVISOR_SCHEDULE_LIMIT;
	}
	job->entry = entry;
	job->background_interest_count = !refresh && priority == RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND ? 1U : 0U;
	job->refresh_interest_count = refresh ? 1U : 0U;
	job->interactive_interest_count = priority == RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE ? 1U : 0U;
	job->priority = priority;
	job->dispatch_wait_at = *now;
	job->slot_index = SIZE_MAX;
	size_t bucket = resolver_supervisor_job_bucket(entry);
	job->hash_next = supervisor->buckets[bucket];
	supervisor->buckets[bucket] = job;
	supervisor->job_count++;
	metrics_high_water_update(&supervisor->metrics.jobs_high_water, supervisor->job_count);
	resolver_supervisor_job_queue_append(supervisor, job);
	resolver_supervisor_dispatch(supervisor, now);
	if (resolver_supervisor_timer_rearm(supervisor) == -1) {
		return RESOLVER_SUPERVISOR_SCHEDULE_IO;
	}
	return RESOLVER_SUPERVISOR_SCHEDULE_STARTED;
}

static bool resolver_supervisor_timers_process_helpers(resolver_supervisor *supervisor, const struct timespec *now) {
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
		if (helper->state == RESOLVER_SUPERVISOR_HELPER_BUSY && helper->job != NULL && timeutil_compare(now, &helper->job->deadline) >= 0) {
			resolver_supervisor_helper_drain(supervisor, helper_index, now);
			if (helper->state == RESOLVER_SUPERVISOR_HELPER_BUSY && helper->job != NULL) {
				resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_TIMEOUT, now);
			}
		}
		helper = &supervisor->helpers[helper_index];
		if (helper->failure_count > 0 && (helper->state == RESOLVER_SUPERVISOR_HELPER_IDLE || helper->state == RESOLVER_SUPERVISOR_HELPER_SENDING
			|| helper->state == RESOLVER_SUPERVISOR_HELPER_BUSY) && timeutil_compare(now, &helper->next_event_at) >= 0) {
			resolver_supervisor_helper_recover(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_RECOVERY_STABLE_UPTIME, now);
		}
		helper = &supervisor->helpers[helper_index];
		if (helper->state == RESOLVER_SUPERVISOR_HELPER_BACKOFF && timeutil_compare(now, &helper->next_event_at) >= 0) {
			if (!resolver_supervisor_helper_spawn_or_backoff(supervisor, helper_index, now)) {
				return false;
			}
		} else if (helper->state == RESOLVER_SUPERVISOR_HELPER_SHUTTING_DOWN && timeutil_compare(now, &helper->next_event_at) >= 0) {
			resolver_supervisor_helper_stop(supervisor, helper, true);
		}
	}
	return true;
}

static void resolver_supervisor_timers_process_jobs(resolver_supervisor *supervisor, const struct timespec *now) {
	for (size_t bucket = 0; bucket < RESOLVER_SUPERVISOR_JOB_LIMIT; bucket++) {
		resolver_supervisor_job *job = supervisor->buckets[bucket];
		while (job != NULL) {
			resolver_supervisor_job *next = job->hash_next;
			if (job->state == RESOLVER_SUPERVISOR_JOB_RETRY_WAIT && timeutil_compare(now, &job->retry_at) >= 0) {
				job->dispatch_wait_at = *now;
				resolver_supervisor_job_queue_append(supervisor, job);
			}
			job = next;
		}
	}
}

/* section: functions (exported) */
void resolver_supervisor_completion_destroy(resolver_supervisor_completion *completion) {
	if (completion == NULL) {
		return;
	}
	resolver_cache_entry_release(completion->entry);
	resolver_ipc_assembly_result_destroy(&completion->response);
	memset(completion, 0, sizeof(*completion));
}

bool resolver_supervisor_completion_take(resolver_supervisor *supervisor, resolver_supervisor_completion *completion) {
	if (supervisor == NULL || !resolver_supervisor_completion_empty(completion) || supervisor->completion_head == NULL) {
		return false;
	}
	resolver_supervisor_job *job = supervisor->completion_head;
	resolver_supervisor_metrics_attempt *metrics = resolver_supervisor_metrics_attempt_select(supervisor, job);
	if (metrics != NULL) {
		resolver_supervisor_metrics_increment(supervisor, &metrics->completion_taken);
	}
	resolver_supervisor_job_completion_remove(supervisor, job);
	resolver_supervisor_job_hash_remove(supervisor, job);
	completion->refresh_only = job->refresh_only;
	completion->entry = job->entry;
	completion->publication = job->publication;
	completion->response = job->response;
	job->entry = NULL;
	memset(&job->response, 0, sizeof(job->response));
	if (supervisor->job_count > 0) {
		supervisor->job_count--;
	}
	free(job);
	return true;
}

resolver_supervisor *resolver_supervisor_create(const sigset_t *helper_signal_mask, const struct timespec *now) {
	return resolver_supervisor_create_guarded(helper_signal_mask, now, NULL, NULL);
}

resolver_supervisor *resolver_supervisor_create_guarded(const sigset_t *helper_signal_mask, const struct timespec *now, bool (*allow_spawn)(void *), void *spawn_data) {
	if (helper_signal_mask == NULL || !timeutil_valid(now) || RESOLVER_SUPERVISOR_HELPER_COUNT == 0 || RESOLVER_SUPERVISOR_JOB_LIMIT == 0
		|| RESOLVER_SUPERVISOR_INTERACTIVE_RESERVE > RESOLVER_SUPERVISOR_JOB_LIMIT || RESOLVER_SUPERVISOR_INTEREST_COUNT_LIMIT == 0
		|| RESOLVER_SUPERVISOR_HELPER_COUNT > INT_MAX - 1 || RESOLVER_SUPERVISOR_JITTER_PERCENT > 100 || RESOLVER_SUPERVISOR_QUERY_RETRY_INITIAL_MS == 0
		|| RESOLVER_SUPERVISOR_QUERY_RETRY_MAX_MS < RESOLVER_SUPERVISOR_QUERY_RETRY_INITIAL_MS || RESOLVER_SUPERVISOR_QUERY_TIMEOUT_SEC == 0
		|| RESOLVER_SUPERVISOR_RESPAWN_INITIAL_MS == 0 || RESOLVER_SUPERVISOR_RESPAWN_MAX_MS < RESOLVER_SUPERVISOR_RESPAWN_INITIAL_MS
		|| RESOLVER_SUPERVISOR_OBSERVATION_CYCLE_ID_LIMIT == 0 || RESOLVER_SUPERVISOR_RESPAWN_RESET_STABLE_SEC == 0
		|| RESOLVER_SUPERVISOR_RESPAWN_RESET_SUCCESS_COUNT == 0 || RESOLVER_SUPERVISOR_SHUTDOWN_GRACE_MS == 0) {
		errno = EINVAL;
		return NULL;
	}
	resolver_supervisor *supervisor = calloc(1, sizeof(*supervisor));
	if (supervisor == NULL) {
		return NULL;
	}
	supervisor->epoll_fd = -1;
	supervisor->timer_fd = -1;
	supervisor->next_query_id = 1;
	supervisor->last_now = *now;
	supervisor->helper_signal_mask = *helper_signal_mask;
	supervisor->allow_spawn = allow_spawn;
	supervisor->spawn_data = spawn_data;
	if ((size_t)RESOLVER_SUPERVISOR_JOB_LIMIT > SIZE_MAX / sizeof(*supervisor->buckets) || (size_t)RESOLVER_SUPERVISOR_HELPER_COUNT > SIZE_MAX / sizeof(*supervisor->helpers)) {
		errno = EOVERFLOW;
		goto fail;
	}
	supervisor->assembly_budget = resolver_ipc_assembly_budget_create();
	supervisor->buckets = calloc(RESOLVER_SUPERVISOR_JOB_LIMIT, sizeof(*supervisor->buckets));
	supervisor->helpers = calloc(RESOLVER_SUPERVISOR_HELPER_COUNT, sizeof(*supervisor->helpers));
	supervisor->epoll_fd = epoll_create1(EPOLL_CLOEXEC);
	supervisor->timer_fd = timerfd_create(CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
	if (supervisor->helpers != NULL) {
		for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
			supervisor->helpers[helper_index].fd = -1;
			supervisor->helpers[helper_index].last_failed_process_id = -1;
			supervisor->helpers[helper_index].next_cycle_id = 1;
			supervisor->helpers[helper_index].process_id = -1;
			supervisor->helpers[helper_index].state = RESOLVER_SUPERVISOR_HELPER_STOPPED;
		}
	}
	if (supervisor->assembly_budget == NULL || supervisor->buckets == NULL || supervisor->helpers == NULL || supervisor->epoll_fd == -1 || supervisor->timer_fd == -1) {
		goto fail;
	}
	struct epoll_event event;
	memset(&event, 0, sizeof(event));
	event.events = EPOLLIN;
	event.data.u32 = RESOLVER_SUPERVISOR_EVENT_TIMER;
	if (epoll_ctl(supervisor->epoll_fd, EPOLL_CTL_ADD, supervisor->timer_fd, &event) == -1) {
		goto fail;
	}
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		if (!resolver_supervisor_helper_spawn_or_backoff(supervisor, helper_index, now)) {
			goto fail;
		}
	}
	if (resolver_supervisor_timer_rearm(supervisor) == -1) {
		goto fail;
	}
	return supervisor;
fail: {
	int saved_errno = errno;
	resolver_supervisor_destroy(supervisor);
	errno = saved_errno;
	return NULL;
}
}

void resolver_supervisor_destroy(resolver_supervisor *supervisor) {
	resolver_supervisor_resources_destroy(supervisor, true);
}

void resolver_supervisor_dispose_in_child(resolver_supervisor *supervisor) {
	resolver_supervisor_resources_destroy(supervisor, false);
}

resolver_supervisor_release_status resolver_supervisor_entry_background_release(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	return resolver_supervisor_entry_release(supervisor, entry, now, RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND, false);
}

#ifdef RESOLVER_SUPERVISOR_TEST_API
bool resolver_supervisor_entry_cancel(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	if (!resolver_supervisor_time_update(supervisor, now)) {
		return false;
	}
	bool events_updated = true;
	resolver_supervisor_job *job = resolver_supervisor_job_find(supervisor, entry);
	if (job == NULL) {
		return false;
	}
	if (job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
		job->cancelled = true;
		return true;
	}
	if (job->state == RESOLVER_SUPERVISOR_JOB_SENDING && job->slot_index < RESOLVER_SUPERVISOR_HELPER_COUNT) {
		resolver_supervisor_helper *helper = &supervisor->helpers[job->slot_index];
		if (helper->job == job) {
			helper->job = NULL;
			helper->request_size = 0;
			helper->state = RESOLVER_SUPERVISOR_HELPER_IDLE;
			events_updated = resolver_supervisor_helper_events_update(supervisor, job->slot_index) == 0;
		}
		job->query_id = 0;
	}
	resolver_supervisor_job_destroy(supervisor, job);
	resolver_supervisor_dispatch(supervisor, now);
	return events_updated && resolver_supervisor_timer_rearm(supervisor) == 0;
}
#endif

resolver_supervisor_release_status resolver_supervisor_entry_interactive_release(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	return resolver_supervisor_entry_release(supervisor, entry, now, RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE, false);
}

resolver_supervisor_release_status resolver_supervisor_entry_refresh_release(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	return resolver_supervisor_entry_release(supervisor, entry, now, RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND, true);
}

resolver_supervisor_schedule_status resolver_supervisor_entry_schedule(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	resolver_supervisor_schedule_status status = resolver_supervisor_entry_schedule_priority(supervisor, entry, now, RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND, false);
	resolver_supervisor_metrics_schedule_record(supervisor, entry, RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND, status);
	return status;
}

resolver_supervisor_schedule_status resolver_supervisor_entry_schedule_interactive(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now) {
	resolver_supervisor_schedule_status status = resolver_supervisor_entry_schedule_priority(supervisor, entry, now, RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE, false);
	resolver_supervisor_metrics_schedule_record(supervisor, entry, RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE, status);
	return status;
}

bool resolver_supervisor_entry_schedule_refresh(resolver_supervisor *supervisor, resolver_cache_entry *entry, const struct timespec *now, bool allow_start, resolver_supervisor_schedule_status *status) {
	if (status == NULL) {
		return false;
	}
	*status = RESOLVER_SUPERVISOR_SCHEDULE_BAD_ARGUMENT;
	if (supervisor == NULL || entry == NULL || !timeutil_valid(now) || supervisor->shutdown_prepared || supervisor->shutting_down || supervisor->refresh_observer == NULL) {
		return true;
	}
	if (resolver_supervisor_job_find(supervisor, entry) == NULL) {
		if (!allow_start || resolver_supervisor_job_queue_first(supervisor) != NULL) {
			return false;
		}
		size_t idle = 0;
		for (size_t i = 0; i < RESOLVER_SUPERVISOR_HELPER_COUNT; i++) {
			const resolver_supervisor_helper *helper = &supervisor->helpers[i];
			if (helper->job != NULL && resolver_supervisor_job_pure_refresh(helper->job)) {
				return false;
			}
			idle += helper->state == RESOLVER_SUPERVISOR_HELPER_IDLE;
		}
		if (idle < 2) {
			return false;
		}
	}
	*status = resolver_supervisor_entry_schedule_priority(supervisor, entry, now, RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND, true);
	resolver_supervisor_metrics_schedule_record(supervisor, entry, RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND, *status);
	resolver_supervisor_metrics_schedule *metrics = &supervisor->metrics.schedule[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND][resolver_supervisor_metrics_query_type(entry)];
	if (*status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED) {
		resolver_supervisor_metrics_increment(supervisor, &metrics->refresh_started);
	} else if (*status == RESOLVER_SUPERVISOR_SCHEDULE_COALESCED) {
		resolver_supervisor_metrics_increment(supervisor, &metrics->refresh_coalesced);
	}
	return true;
}

#ifdef RESOLVER_SUPERVISOR_TEST_API
bool resolver_supervisor_entry_view(const resolver_supervisor *supervisor, const resolver_cache_entry *entry, resolver_supervisor_job_view *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	resolver_supervisor_job *job = resolver_supervisor_job_find(supervisor, entry);
	if (job == NULL || result == NULL) {
		return false;
	}
	result->background_interest_count = job->background_interest_count;
	result->deadline = job->deadline;
	result->dispatched_at = job->dispatched_at;
	result->interactive_interest_count = job->interactive_interest_count;
	result->refresh_interest_count = job->refresh_interest_count;
	result->orphaned = job->orphaned;
	result->priority = job->priority;
	result->query_id = job->query_id;
	result->retry_at = job->retry_at;
	result->retry_count = job->retry_count;
	result->state = job->state;
	return true;
}
#endif

int resolver_supervisor_event_fd(const resolver_supervisor *supervisor) {
	return supervisor == NULL ? -1 : supervisor->epoll_fd;
}

resolver_supervisor_event_status resolver_supervisor_events_process(resolver_supervisor *supervisor, const struct timespec *now) {
	if (supervisor == NULL || now == NULL || (supervisor->shutdown_prepared && !supervisor->shutting_down)) {
		return RESOLVER_SUPERVISOR_EVENT_BAD_ARGUMENT;
	}
	if (!resolver_supervisor_time_update(supervisor, now)) {
		return RESOLVER_SUPERVISOR_EVENT_TIME;
	}
	struct epoll_event events[RESOLVER_SUPERVISOR_HELPER_COUNT + 1U];
	int event_count;
	do {
		event_count = epoll_wait(supervisor->epoll_fd, events, (int)(RESOLVER_SUPERVISOR_HELPER_COUNT + 1U), 0);
	} while (event_count == -1 && errno == EINTR);
	if (event_count == -1) {
		return RESOLVER_SUPERVISOR_EVENT_IO;
	}
	uint32_t helper_events[RESOLVER_SUPERVISOR_HELPER_COUNT];
	memset(helper_events, 0, sizeof(helper_events));
	bool timer_ready = false;
	for (int event_index = 0; event_index < event_count; event_index++) {
		uint32_t tag = events[event_index].data.u32;
		if (tag == RESOLVER_SUPERVISOR_EVENT_TIMER) {
			timer_ready = true;
		} else if (tag <= RESOLVER_SUPERVISOR_HELPER_COUNT) {
			helper_events[tag - 1U] |= events[event_index].events;
		} else {
			return RESOLVER_SUPERVISOR_EVENT_IO;
		}
	}
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
		if ((helper_events[helper_index] & EPOLLOUT) && helper->state == RESOLVER_SUPERVISOR_HELPER_SENDING) {
			resolver_supervisor_send_status send_status = resolver_supervisor_helper_request_send(supervisor, helper_index, now);
			if (send_status == RESOLVER_SUPERVISOR_SEND_TIME) {
				resolver_supervisor_job *job = helper->job;
				job->query_id = 0;
				resolver_ipc_assembly_destroy(job->assembly);
				job->assembly = NULL;
				helper->job = NULL;
				helper->request_size = 0;
				helper->state = RESOLVER_SUPERVISOR_HELPER_IDLE;
				resolver_supervisor_helper_events_update(supervisor, helper_index);
				resolver_ipc_assembly_result response = {
					.query_type = resolver_cache_entry_query_type(job->entry),
					.status = RESOLVER_IPC_LOOKUP_PERMANENT_ERROR
				};
				resolver_supervisor_job_complete(supervisor, job, RESOLVER_CACHE_PUBLISH_TIME, &response);
			} else if (send_status == RESOLVER_SUPERVISOR_SEND_IO) {
				resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_IO, now);
			}
		}
		if ((helper_events[helper_index] & EPOLLIN) && helper->fd != -1) {
			resolver_supervisor_event_status status = resolver_supervisor_helper_drain(supervisor, helper_index, now);
			if (status != RESOLVER_SUPERVISOR_EVENT_OK) {
				return status;
			}
		}
		if ((helper_events[helper_index] & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) && supervisor->helpers[helper_index].fd != -1) {
			resolver_supervisor_event_status status = resolver_supervisor_helper_drain(supervisor, helper_index, now);
			if (status != RESOLVER_SUPERVISOR_EVENT_OK) {
				return status;
			}
			if (supervisor->helpers[helper_index].fd != -1) {
				if (supervisor->helpers[helper_index].state == RESOLVER_SUPERVISOR_HELPER_SHUTTING_DOWN) {
					resolver_supervisor_helper_stop(supervisor, &supervisor->helpers[helper_index], false);
				} else {
					resolver_supervisor_helper_fail(supervisor, helper_index, RESOLVER_SUPERVISOR_HELPER_FAILURE_EXIT, now);
				}
			}
		}
	}
	if (timer_ready && resolver_supervisor_timer_drain(supervisor->timer_fd) == -1) {
		return RESOLVER_SUPERVISOR_EVENT_IO;
	}
	if (!resolver_supervisor_timers_process_helpers(supervisor, now)) {
		return RESOLVER_SUPERVISOR_EVENT_IO;
	}
	resolver_supervisor_timers_process_jobs(supervisor, now);
	resolver_supervisor_dispatch(supervisor, now);
	return resolver_supervisor_timer_rearm(supervisor) == -1 ? RESOLVER_SUPERVISOR_EVENT_IO : RESOLVER_SUPERVISOR_EVENT_OK;
}

#ifdef RESOLVER_SUPERVISOR_TEST_API
size_t resolver_supervisor_helper_count(const resolver_supervisor *supervisor) {
	return supervisor == NULL ? 0 : RESOLVER_SUPERVISOR_HELPER_COUNT;
}

bool resolver_supervisor_helper_view_get(const resolver_supervisor *supervisor, size_t helper_index, resolver_supervisor_helper_view *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (supervisor == NULL || helper_index >= RESOLVER_SUPERVISOR_HELPER_COUNT || result == NULL) {
		return false;
	}
	const resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
	result->consecutive_successes = helper->consecutive_successes;
	result->failure_count = helper->failure_count;
	result->fd = helper->fd;
	result->last_failed_process_id = helper->last_failed_process_id;
	result->last_failure = helper->last_failure;
	result->next_event_at = helper->next_event_at;
	result->process_id = helper->process_id;
	result->state = helper->state;
	return true;
}

size_t resolver_supervisor_job_count(const resolver_supervisor *supervisor) {
	return supervisor == NULL ? 0 : supervisor->job_count;
}
#endif

bool resolver_supervisor_metrics_assembly_get(const resolver_supervisor *supervisor, resolver_ipc_assembly_metrics_snapshot *result) {
	return supervisor != NULL && result != NULL && resolver_ipc_assembly_metrics_get(supervisor->assembly_budget, result);
}

bool resolver_supervisor_metrics_get(const resolver_supervisor *supervisor, resolver_supervisor_metrics_snapshot *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (supervisor == NULL || result == NULL) {
		return false;
	}
	memcpy(result->attempt, supervisor->metrics.attempt, sizeof(result->attempt));
	result->helper = supervisor->metrics.helper;
	result->jobs_current = supervisor->job_count;
	result->jobs_high_water = supervisor->metrics.jobs_high_water;
	result->queue_current[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND] = supervisor->background_queue.count;
	result->queue_current[RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE] = supervisor->interactive_queue.count;
	memcpy(result->queue_high_water, supervisor->metrics.queue_high_water, sizeof(result->queue_high_water));
	memcpy(result->schedule, supervisor->metrics.schedule, sizeof(result->schedule));
	result->saturation_total = supervisor->metrics.saturation_total;
	for (size_t priority = 0; priority < RESOLVER_SUPERVISOR_PRIORITY_COUNT; priority++) {
		for (size_t query = 0; query < METRICS_RESOLVER_QUERY_TYPE_COUNT; query++) {
			metrics_duration_histogram_get(&supervisor->metrics.dispatch_wait[priority][query], &result->dispatch_wait[priority][query]);
		}
	}
	for (size_t query = 0; query < METRICS_RESOLVER_QUERY_TYPE_COUNT; query++) {
		metrics_duration_histogram_get(&supervisor->metrics.attempt_duration[query], &result->attempt_duration[query]);
	}
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper_state state = supervisor->helpers[helper_index].state;
		if (state < RESOLVER_SUPERVISOR_HELPER_STATE_COUNT) {
			result->helper.state_current[state]++;
		}
	}
	for (size_t bucket = 0; bucket < RESOLVER_SUPERVISOR_JOB_LIMIT; bucket++) {
		for (const resolver_supervisor_job *job = supervisor->buckets[bucket]; job != NULL; job = job->hash_next) {
			if (job->priority < RESOLVER_SUPERVISOR_PRIORITY_COUNT) {
				result->jobs_priority_current[job->priority]++;
			}
			if (job->state < RESOLVER_SUPERVISOR_JOB_STATE_COUNT) {
				result->jobs_state_current[job->state]++;
			}
			resolver_supervisor_metrics_gauge_add(&result->interests_refresh_current, job->refresh_interest_count);
			resolver_supervisor_metrics_gauge_add(&result->interests_current[RESOLVER_SUPERVISOR_PRIORITY_BACKGROUND], job->background_interest_count);
			resolver_supervisor_metrics_gauge_add(&result->interests_current[RESOLVER_SUPERVISOR_PRIORITY_INTERACTIVE], job->interactive_interest_count);
			metrics_query_type query = resolver_supervisor_metrics_query_type(job->entry);
			if (query >= METRICS_RESOLVER_QUERY_TYPE_COUNT) {
				continue;
			}
			if (job->state == RESOLVER_SUPERVISOR_JOB_DISPATCHED) {
				result->attempt[query].jobs_dispatched_current++;
				if (job->orphaned) {
					result->orphaned_dispatched_current++;
				}
			} else if (job->state == RESOLVER_SUPERVISOR_JOB_COMPLETE) {
				result->attempt[query].jobs_complete_current++;
			}
		}
	}
	return true;
}

uint64_t resolver_supervisor_observation_dropped(const resolver_supervisor *supervisor) {
	return supervisor == NULL ? 0 : supervisor->metrics.helper.observation_dropped;
}

bool resolver_supervisor_observation_take(resolver_supervisor *supervisor, resolver_supervisor_observation *result) {
	if (result != NULL) {
		memset(result, 0, sizeof(*result));
	}
	if (supervisor == NULL || result == NULL || supervisor->observation_count == 0) {
		return false;
	}
	*result = supervisor->observations[supervisor->observation_head];
	memset(&supervisor->observations[supervisor->observation_head], 0, sizeof(supervisor->observations[supervisor->observation_head]));
	supervisor->observation_head = (supervisor->observation_head + 1U) % RESOLVER_SUPERVISOR_OBSERVATION_CAPACITY;
	supervisor->observation_count--;
	return true;
}

void resolver_supervisor_refresh_observe(resolver_supervisor *supervisor, resolver_supervisor_refresh_observer observer, void *context) {
	if (supervisor != NULL) {
		supervisor->refresh_observer = observer;
		supervisor->refresh_context = context;
	}
}

bool resolver_supervisor_shutdown(resolver_supervisor *supervisor, const struct timespec *now) {
	if (!resolver_supervisor_time_update(supervisor, now)) {
		return false;
	}
	if (supervisor->shutting_down) {
		return true;
	}
	supervisor->shutting_down = true;
	resolver_supervisor_jobs_destroy_all(supervisor);
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		resolver_supervisor_helper *helper = &supervisor->helpers[helper_index];
		if (helper->fd == -1 || helper->process_id <= 0) {
			helper->state = RESOLVER_SUPERVISOR_HELPER_STOPPED;
			continue;
		}
		resolver_supervisor_process_terminate(helper->process_id, SIGTERM);
		helper->state = RESOLVER_SUPERVISOR_HELPER_SHUTTING_DOWN;
		if (!timeutil_add_milliseconds(now, RESOLVER_SUPERVISOR_SHUTDOWN_GRACE_MS, &helper->next_event_at)) {
			helper->next_event_at = *now;
		}
	}
	return resolver_supervisor_timer_rearm(supervisor) == 0;
}

bool resolver_supervisor_shutdown_complete(const resolver_supervisor *supervisor) {
	if (supervisor == NULL || !supervisor->shutting_down) {
		return false;
	}
	for (size_t helper_index = 0; helper_index < RESOLVER_SUPERVISOR_HELPER_COUNT; helper_index++) {
		if (supervisor->helpers[helper_index].state != RESOLVER_SUPERVISOR_HELPER_STOPPED) {
			return false;
		}
	}
	return true;
}

void resolver_supervisor_shutdown_prepare(resolver_supervisor *supervisor) {
	if (supervisor != NULL) {
		supervisor->shutdown_prepared = true;
	}
}
