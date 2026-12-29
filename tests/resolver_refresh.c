/*
 * resolver_refresh.c: Deterministic DNS refresh admission, fairness and deadline tests
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/nameser.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* section: headers (project) */
#include "resolver/refresh.h"
#include "timeutil.h"

/* section: defines */
#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "failed at line %d: %s\n", __LINE__, #condition); return false; } } while (0)

/* section: types */
/* Control the supervisor boundary without changing the real scheduler, cache, clock arithmetic or metrics. */
struct resolver_supervisor {
	resolver_cache *cache;
	resolver_refresh *state;
	struct timespec now;
	struct timespec deadline;
	resolver_cache_entry *busy;
	resolver_cache_entry *first;
	size_t calls;
	size_t released;
	resolver_supervisor_schedule_status status;
	bool blocked;
	bool delayed;
	bool pressure;
};

/* section: functions (local) */
static resolver_cache_entry *address(resolver_supervisor *fixture, unsigned index) {
	char name[64];
	snprintf(name, sizeof(name), "key%u.refresh.test", index / 2);
	resolver_cache_entry *entry;
	return resolver_cache_entry_acquire(fixture->cache, name, index % 2 == 0 ? ns_t_a : ns_t_aaaa, &entry) == RESOLVER_CACHE_ACQUIRE_OK ? entry : NULL;
}

static void finish(resolver_supervisor *fixture) {
	resolver_refresh_observe(fixture->state, fixture->busy, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	fixture->busy = NULL;
}

static bool gauges(resolver_supervisor *fixture, uint64_t pending, uint64_t backoff, uint64_t transient) {
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(metrics.pending_current == pending && metrics.backoff_current == backoff && metrics.transient_current == transient);
	CHECK(pending + backoff + transient + (fixture->busy != NULL) <= metrics.entries_current);
	return true;
}

static resolver_cache_entry *owner(resolver_supervisor *fixture, unsigned index, uint32_t ttl) {
	dns_srv_result result = { .record_count = 1 };
	snprintf(result.question_name, sizeof(result.question_name), "_minecraft._tcp.owner%u.refresh.test", index);
	snprintf(result.canonical_name, sizeof(result.canonical_name), "%s", result.question_name);
	resolver_cache_entry *entry;
	if (resolver_cache_entry_acquire(fixture->cache, result.question_name, ns_t_srv, &entry) != RESOLVER_CACHE_ACQUIRE_OK) {
		return NULL;
	}
	result.records = calloc(1, sizeof(*result.records));
	if (result.records == NULL) {
		return NULL;
	}
	*result.records = (dns_srv_record){ .target = "key0.refresh.test", .port = 25565, .record_ttl = ttl, .effective_ttl = ttl };
	resolver_cache_publish_status status = resolver_cache_entry_publish_srv(entry, DNS_SRV_LOOKUP_OK, &fixture->now, &result);
	dns_srv_result_destroy(&result);
	return status == RESOLVER_CACHE_PUBLISH_STORED ? entry : NULL;
}

static bool process(resolver_supervisor *fixture, time_t independent) {
	fixture->calls = 0;
	fixture->first = NULL;
	fixture->deadline = (struct timespec){ .tv_sec = independent };
	return resolver_refresh_process(fixture->state, fixture, &fixture->now, &fixture->deadline);
}

static bool send_one(resolver_supervisor *fixture, resolver_cache_entry *expected) {
	CHECK(process(fixture, 0) && fixture->calls == 1 && fixture->busy == expected);
	finish(fixture);
	return true;
}

static bool test_capacity(resolver_supervisor *fixture) {
	resolver_cache_entry *entries[RESOLVER_CACHE_ENTRY_LIMIT];
	resolver_cache_entry *srv = owner(fixture, 0, 300);
	CHECK(srv && resolver_refresh_require(fixture->state, srv, &fixture->now));
	/* Fill all slots, then move keys across the shared boundary in both directions. */
	size_t count = RESOLVER_CACHE_ENTRY_LIMIT - 1;
	for (size_t i = 0; i < count; i++) {
		entries[i] = address(fixture, i);
		CHECK(entries[i] && resolver_refresh_require(fixture->state, entries[i], &fixture->now));
	}
	size_t tail = count - 3;
	CHECK(resolver_refresh_supplement(fixture->state, srv, entries[0], entries[1], &fixture->now));
	CHECK(resolver_refresh_supplement(fixture->state, srv, entries[tail], entries[tail + 1], &fixture->now));
	resolver_refresh_preserve(fixture->state, srv, entries[tail]);
	resolver_refresh_preserve(fixture->state, srv, entries[tail + 1]);
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(metrics.entries_current == RESOLVER_CACHE_ENTRY_LIMIT && metrics.pending_current == count);
	for (size_t i = 0; i < 8; i++) {
		CHECK(send_one(fixture, entries[i % 4 == 3 ? tail + i / 4 : i - i / 4]));
	}
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(!metrics.entries_current && !metrics.pending_current && metrics.completed_total == 8);
	return true;
}

static bool test_cleanup(resolver_supervisor *fixture) {
	resolver_cache_entry *a = address(fixture, 0), *aaaa = address(fixture, 1);
	CHECK(a && aaaa);
	/* The first 64 inspected owners expire between turns. A restart must discard them and keep the older live reservation. */
	for (unsigned i = 0; i < 65; i++) {
		resolver_cache_entry *srv = owner(fixture, i, i == 0 ? 300 : 1);
		CHECK(srv && resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now));
	}
	CHECK(process(fixture, 500) && !fixture->calls && fixture->deadline.tv_sec == 100);
	fixture->now.tv_sec++;
	CHECK(process(fixture, 500) && !fixture->calls && fixture->deadline.tv_sec == 100);
	CHECK(send_one(fixture, a) && fixture->deadline.tv_sec == 100);
	/* The AAAA scan also yielded. Publication, a new registration and reload must not leave dangling links. */
	resolver_cache_entry *extra = owner(fixture, 70, 2);
	CHECK(extra && resolver_refresh_supplement(fixture->state, extra, a, aaaa, &fixture->now));
	resolver_refresh_preserve(fixture->state, extra, aaaa);
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	fixture->blocked = true;
	CHECK(process(fixture, 105) && !fixture->calls && fixture->deadline.tv_sec == 105);
	fixture->now.tv_sec += 2;
	fixture->blocked = false;
	CHECK(process(fixture, 105) && !fixture->calls && fixture->deadline.tv_sec == 105);
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(!metrics.entries_current && !metrics.pending_current);
	return true;
}

static bool test_coalescing(resolver_supervisor *fixture) {
	resolver_cache_entry *entries[20];
	resolver_cache_entry *srv = owner(fixture, 0, 300);
	CHECK(srv);
	for (size_t i = 0; i < 20; i++) {
		entries[i] = address(fixture, i);
		CHECK(entries[i] && resolver_refresh_require(fixture->state, entries[i], &fixture->now));
	}
	CHECK(resolver_refresh_supplement(fixture->state, srv, entries[18], entries[19], &fixture->now));
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_COALESCED;
	CHECK(process(fixture, 500) && fixture->calls == 16 && fixture->first == entries[0] && fixture->deadline.tv_sec == 100);
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED;
	/* Joining 16 outstanding jobs charges neither the streak nor the burst. */
	CHECK(send_one(fixture, entries[16]));
	CHECK(send_one(fixture, entries[17]));
	CHECK(send_one(fixture, entries[18]));
	CHECK(send_one(fixture, entries[19]));
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now) && fixture->released == 16);
	return true;
}

static bool test_delayed(resolver_supervisor *fixture) {
	resolver_cache_entry *entries[10];
	resolver_cache_entry *srv = owner(fixture, 0, 300);
	CHECK(srv);
	for (size_t i = 0; i < 10; i++) {
		entries[i] = address(fixture, i);
		CHECK(entries[i] && resolver_refresh_require(fixture->state, entries[i], &fixture->now));
	}
	CHECK(send_one(fixture, entries[0]) && send_one(fixture, entries[1]));
	fixture->delayed = true;
	CHECK(process(fixture, 0) && fixture->busy == entries[2] && !fixture->deadline.tv_sec);
	/* A reservation joining an unsent renewal must not change the class charged on its eventual write. */
	CHECK(resolver_refresh_supplement(fixture->state, srv, entries[2], entries[3], &fixture->now));
	resolver_refresh_observe(fixture->state, fixture->busy, RESOLVER_SUPERVISOR_REFRESH_DISPATCHED, &fixture->now);
	finish(fixture);
	CHECK(process(fixture, 0) && fixture->busy == entries[3]);
	/* A client may promote this pending send and withdraw again before the write. */
	resolver_refresh_observe(fixture->state, fixture->busy, RESOLVER_SUPERVISOR_REFRESH_DEFERRED, &fixture->now);
	fixture->busy = NULL;
	fixture->delayed = false;
	CHECK(send_one(fixture, entries[3]));
	for (size_t i = 4; i < 8; i++) {
		CHECK(send_one(fixture, entries[i]));
	}
	CHECK(process(fixture, 0) && !fixture->calls && fixture->deadline.tv_sec == 100 && fixture->deadline.tv_nsec == 250000000);
	fixture->now = fixture->deadline;
	CHECK(send_one(fixture, entries[8]));
	return true;
}

static bool test_expiry(resolver_supervisor *fixture) {
	/* Discarding 32 stale reservations must leave all 16 scheduling calls available. */
	for (unsigned i = 0; i < 16; i++) {
		resolver_cache_entry *srv = owner(fixture, i, 1);
		resolver_cache_entry *a = address(fixture, 2 * i), *aaaa = address(fixture, 2 * i + 1);
		CHECK(srv && a && aaaa && resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now));
	}
	resolver_cache_entry *first = NULL;
	for (unsigned i = 16; i < 25; i++) {
		resolver_cache_entry *srv = owner(fixture, i, 300);
		resolver_cache_entry *a = address(fixture, 2 * i), *aaaa = address(fixture, 2 * i + 1);
		CHECK(srv && a && aaaa && resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now));
		if (i == 16) {
			first = a;
		}
	}
	fixture->now.tv_sec++;
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_COALESCED;
	CHECK(process(fixture, 500) && fixture->calls == 16 && fixture->first == first && fixture->deadline.tv_sec == 100);
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(metrics.entries_current == 18 && metrics.pending_current == 2);
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now) && fixture->released == 16);
	return true;
}

static bool test_mixed(resolver_supervisor *fixture) {
	resolver_cache_entry *short_lived = owner(fixture, 0, 1), *long_lived = owner(fixture, 1, 300);
	resolver_cache_entry *entries[8];
	CHECK(short_lived && long_lived);
	for (unsigned i = 0; i < 8; i++) {
		entries[i] = address(fixture, i);
		CHECK(entries[i] && resolver_refresh_require(fixture->state, entries[i], &fixture->now));
	}
	CHECK(resolver_refresh_supplement(fixture->state, short_lived, entries[0], entries[1], &fixture->now));
	CHECK(resolver_refresh_supplement(fixture->state, long_lived, entries[6], entries[7], &fixture->now));
	for (unsigned i = 2; i < 5; i++) {
		CHECK(send_one(fixture, entries[i]));
	}
	/* During contention the expired pair returns to the periodic heap with its original due time and entry ID ordering. */
	fixture->now.tv_sec++;
	CHECK(send_one(fixture, entries[6]));
	CHECK(send_one(fixture, entries[0]) && send_one(fixture, entries[1]) && send_one(fixture, entries[5]));
	CHECK(send_one(fixture, entries[7]));
	return true;
}

static bool test_pressure(resolver_supervisor *fixture) {
	resolver_cache_entry *entries[12];
	resolver_cache_entry *srv = owner(fixture, 0, 300);
	CHECK(srv);
	for (size_t i = 0; i < 12; i++) {
		entries[i] = address(fixture, i);
		CHECK(entries[i] && resolver_refresh_require(fixture->state, entries[i], &fixture->now));
	}
	CHECK(resolver_refresh_supplement(fixture->state, srv, entries[10], entries[11], &fixture->now));
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_LIMIT;
	CHECK(process(fixture, 500) && fixture->first == entries[0] && fixture->calls == 1 && fixture->deadline.tv_sec == 101);
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_MEMORY;
	CHECK(process(fixture, 500) && fixture->first == entries[1] && fixture->calls == 1 && fixture->deadline.tv_sec == 101);
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED;
	CHECK(send_one(fixture, entries[2]) && send_one(fixture, entries[3]));
	/* Assignment pressure invokes the observer synchronously, but no atomic send takes place. */
	fixture->pressure = true;
	CHECK(process(fixture, 500) && fixture->first == entries[4] && fixture->calls == 2 && fixture->busy == entries[5]);
	finish(fixture);
	CHECK(send_one(fixture, entries[10]));
	CHECK(resolver_refresh_supplement(fixture->state, srv, entries[0], entries[1], &fixture->now));
	CHECK(send_one(fixture, entries[6]) && send_one(fixture, entries[7]) && send_one(fixture, entries[8]));
	CHECK(send_one(fixture, entries[11]));
	CHECK(process(fixture, 0) && !fixture->calls && fixture->deadline.tv_sec == 100 && fixture->deadline.tv_nsec == 250000000);
	return true;
}

static bool test_resume(resolver_supervisor *fixture) {
	resolver_cache_entry *a = address(fixture, 0), *aaaa = address(fixture, 1);
	CHECK(a && aaaa);
	for (unsigned i = 0; i < 65; i++) {
		resolver_cache_entry *srv = owner(fixture, i, 300);
		CHECK(srv && resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now));
	}
	/* Resume the still-valid prefix even if another owner joins before the next turn. Restarting from the head would spin forever. */
	CHECK(process(fixture, 500) && !fixture->calls && fixture->deadline.tv_sec == 100);
	resolver_cache_entry *extra = owner(fixture, 65, 300);
	CHECK(extra && resolver_refresh_supplement(fixture->state, extra, a, aaaa, &fixture->now));
	CHECK(send_one(fixture, a) && fixture->deadline.tv_sec == 100);
	CHECK(send_one(fixture, aaaa));
	CHECK(process(fixture, 500) && !fixture->calls && fixture->deadline.tv_sec == 500);
	return true;
}

static bool test_saturation(resolver_supervisor *fixture) {
	for (unsigned i = 0; i < 8; i++) {
		resolver_cache_entry *entry = address(fixture, i);
		CHECK(entry && resolver_refresh_require(fixture->state, entry, &fixture->now) && send_one(fixture, entry));
	}
	resolver_cache_entry *srv = owner(fixture, 0, 300);
	resolver_cache_entry *a = address(fixture, 8), *aaaa = address(fixture, 9);
	CHECK(srv && a && aaaa && resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now));
	resolver_cache_entry *periodic[3];
	for (unsigned i = 0; i < 3; i++) {
		periodic[i] = address(fixture, i + 10);
		CHECK(periodic[i] && resolver_refresh_require(fixture->state, periodic[i], &fixture->now));
	}
	/* A lone class can fill the burst. After saturation the next send is supplemental even across an empty heap. */
	CHECK(process(fixture, 200) && !fixture->calls && fixture->deadline.tv_sec == 100 && fixture->deadline.tv_nsec == 250000000);
	for (size_t i = 0; i < 5; i++) {
		fixture->now = fixture->deadline;
		CHECK(send_one(fixture, i == 0 ? a : i == 4 ? aaaa : periodic[i - 1]));
	}
	CHECK(fixture->now.tv_sec == 101 && fixture->now.tv_nsec == 250000000);
	return true;
}

static bool test_transient_burst(resolver_supervisor *fixture) {
	resolver_cache_entry *entry = address(fixture, 0);
	CHECK(entry && resolver_refresh_require(fixture->state, entry, &fixture->now));
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now) && send_one(fixture, entry));
	CHECK(process(fixture, 0) && !fixture->calls);
	struct timespec first = fixture->deadline;
	for (long i = 1; i <= 5; i++) {
		fixture->now.tv_nsec = i * 100000000L;
		resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	}
	fixture->now = (struct timespec){ .tv_sec = 104, .tv_nsec = 500000000 };
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	CHECK(process(fixture, 0) && !fixture->calls && fixture->deadline.tv_sec == 109 && fixture->deadline.tv_nsec == 500000000);
	/* At the original boundary a client can supply the next observation before the guard expires. */
	fixture->now = first;
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	uint64_t elapsed;
	CHECK(process(fixture, 0) && !fixture->calls && timeutil_elapsed_ns(&first, &fixture->deadline, &elapsed));
	CHECK(elapsed >= UINT64_C(24000000000) && elapsed <= UINT64_C(36000000000));
	struct timespec second = fixture->deadline;
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_FAILED, &fixture->now);
	CHECK(process(fixture, 0) && !timeutil_compare(&second, &fixture->deadline));
	CHECK(resolver_refresh_require(fixture->state, entry, &fixture->now) && resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	CHECK(process(fixture, 0) && !timeutil_compare(&second, &fixture->deadline));
	/* A stored negative clears both histories, even when the lookup came from a client. */
	dns_address_result result = {
		.question_name = "key0.refresh.test", .canonical_name = "key0.refresh.test",
		.negative = { .valid = true, .owner = "refresh.test", .minimum = 10, .record_ttl = 20, .effective_ttl = 10 }
	};
	CHECK(resolver_cache_entry_publish_address(entry, DNS_ADDRESS_LOOKUP_NODATA, &fixture->now, &result) == RESOLVER_CACHE_PUBLISH_STORED);
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_STORED, &fixture->now);
	CHECK(!resolver_refresh_unavailable(fixture->state, entry, &fixture->now));
	CHECK(process(fixture, 0) && fixture->deadline.tv_sec == first.tv_sec + 10 && fixture->deadline.tv_nsec == first.tv_nsec);
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(metrics.completed_total == 1 && !metrics.failed_total && gauges(fixture, 0, 0, 0));
	return true;
}

static bool test_transient_demand(resolver_supervisor *fixture) {
	resolver_cache_entry *srv = owner(fixture, 0, 300);
	resolver_cache_entry *a = address(fixture, 0), *aaaa = address(fixture, 1);
	CHECK(srv && a && aaaa && resolver_refresh_require(fixture->state, a, &fixture->now) && resolver_refresh_require(fixture->state, aaaa, &fixture->now));
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	for (unsigned i = 0; i < 2; i++) {
		resolver_refresh_observe(fixture->state, a, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
		resolver_refresh_observe(fixture->state, aaaa, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
		fixture->now.tv_sec += 6;
	}
	/* Both guards have expired. Neither stage-two key may take a backup reservation. */
	CHECK(resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now));
	for (unsigned i = 1; i <= 4; i++) {
		resolver_cache_entry *v4 = address(fixture, 2 * i), *v6 = address(fixture, 2 * i + 1);
		CHECK(v4 && v6 && resolver_refresh_supplement(fixture->state, srv, v4, v6, &fixture->now));
	}
	resolver_refresh_metrics metrics;
	resolver_refresh_metrics_get(fixture->state, &fixture->now, &metrics);
	CHECK(metrics.entries_current == 10 && gauges(fixture, 8, 0, 2));
	/* Drop periodic demand while a recent client observation still protects A. */
	resolver_refresh_observe(fixture->state, a, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	resolver_refresh_preserve(fixture->state, srv, a);
	resolver_refresh_preserve(fixture->state, srv, aaaa);
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	CHECK(process(fixture, 0) && !fixture->calls && !fixture->deadline.tv_sec);
	CHECK(resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now) && send_one(fixture, aaaa));
	CHECK(gauges(fixture, 0, 0, 0));
	fixture->now.tv_sec += 5;
	CHECK(process(fixture, 0) && !fixture->calls && !fixture->deadline.tv_sec);
	CHECK(resolver_refresh_supplement(fixture->state, srv, a, aaaa, &fixture->now) && send_one(fixture, a));
	CHECK(resolver_refresh_require(fixture->state, a, &fixture->now) && resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	CHECK(process(fixture, 0) && !fixture->calls && fixture->deadline.tv_sec == fixture->now.tv_sec + 5);
	return true;
}

static bool test_transient_gauges(resolver_supervisor *fixture) {
	resolver_cache_entry *entry = address(fixture, 0);
	CHECK(entry && resolver_refresh_require(fixture->state, entry, &fixture->now));
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	/* Pick a stage-one jitter of 104%, then renew only the guard at 4.5 seconds. */
	fixture->now.tv_nsec = 29;
	CHECK(send_one(fixture, entry) && gauges(fixture, 0, 0, 1));
	CHECK(process(fixture, 0) && fixture->deadline.tv_sec == 105 && fixture->deadline.tv_nsec == 200000029);
	struct timespec first = fixture->deadline;
	CHECK(timeutil_add_milliseconds(&fixture->now, 4500, &fixture->now));
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	fixture->now = first;
	CHECK(gauges(fixture, 0, 0, 1));
	fixture->now = (struct timespec){ .tv_sec = 109, .tv_nsec = 500000028 };
	CHECK(gauges(fixture, 0, 0, 1));
	fixture->now.tv_nsec++;
	CHECK(gauges(fixture, 1, 0, 0));
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_LIMIT;
	CHECK(process(fixture, 0) && fixture->calls == 1 && gauges(fixture, 0, 0, 0));
	fixture->now.tv_sec++;
	fixture->status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED;
	CHECK(process(fixture, 0) && fixture->busy == entry && gauges(fixture, 0, 0, 0));
	finish(fixture);
	/* First the stage-two deadline dominates, then failure pushes past it. */
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_FAILED, &fixture->now);
	CHECK(gauges(fixture, 0, 0, 1) && process(fixture, 0) && fixture->deadline.tv_sec >= 134);
	fixture->now = fixture->deadline;
	fixture->now.tv_sec--;
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_FAILED, &fixture->now);
	CHECK(gauges(fixture, 0, 1, 0));
	return true;
}

static bool test_transient_stages(resolver_supervisor *fixture) {
	static const uint32_t bounds[][2] = {
		{ 5, 6 }, { 24, 36 }, { 240, 360 }, { 1440, 2160 }, { 5760, 8640 }, { 17280, 21600 }, { 17280, 21600 }
	};
	bool seen[sizeof(bounds) / sizeof(bounds[0])][2] = { 0 };
	resolver_cache_entry *entry = NULL;
	/* Consecutive entry IDs cover the 41 jitter percentages. Late observations must advance only one stage. */
	for (unsigned i = 0; i < 41; i++) {
		entry = address(fixture, i);
		CHECK(entry && resolver_refresh_require(fixture->state, entry, &fixture->now) && resolver_refresh_commit(fixture->state, fixture, &fixture->now));
		for (size_t j = 0; j < sizeof(bounds) / sizeof(bounds[0]); j++) {
			resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
			uint64_t elapsed;
			CHECK(process(fixture, 0) && !fixture->calls && timeutil_elapsed_ns(&fixture->now, &fixture->deadline, &elapsed));
			CHECK(elapsed >= bounds[j][0] * UINT64_C(1000000000) && elapsed <= bounds[j][1] * UINT64_C(1000000000));
			for (size_t k = 0; k < 2; k++) {
				seen[j][k] |= elapsed == bounds[j][k] * UINT64_C(1000000000);
			}
			fixture->now.tv_sec += 21601;
		}
	}
	for (size_t j = 0; j < sizeof(bounds) / sizeof(bounds[0]); j++) {
		CHECK(seen[j][0] && seen[j][1]);
	}
	fixture->now.tv_sec = (time_t)(UINTMAX_MAX / 2) - 10;
	if (fixture->now.tv_sec > 0) {
		resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
		CHECK(!process(fixture, 0) && errno == EOVERFLOW);
	}
	return true;
}

static bool test_transient_tie(resolver_supervisor *fixture) {
	resolver_cache_entry *entry = address(fixture, 0);
	CHECK(entry && resolver_refresh_require(fixture->state, entry, &fixture->now));
	CHECK(resolver_refresh_commit(fixture->state, fixture, &fixture->now));
	/* Both delays are clamped to five seconds. A failure wins equality. */
	fixture->now.tv_nsec = 16;
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_TRANSIENT, &fixture->now);
	resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_FAILED, &fixture->now);
	CHECK(process(fixture, 0) && fixture->deadline.tv_sec == 105 && fixture->deadline.tv_nsec == 16 && gauges(fixture, 0, 1, 0));
	fixture->now = fixture->deadline;
	CHECK(gauges(fixture, 1, 0, 0));
	return true;
}

static bool test_wave(resolver_supervisor *fixture) {
	resolver_cache_entry *entries[8192];
	for (unsigned i = 0; i < 8192; i++) {
		entries[i] = address(fixture, i);
		CHECK(entries[i] && resolver_refresh_require(fixture->state, entries[i], &fixture->now));
	}
	for (size_t i = 0; i < 8192; i++) {
		if (i >= 8) {
			uint64_t delay;
			CHECK(timeutil_elapsed_ns(&fixture->now, &fixture->deadline, &delay) && delay == 250000000);
			fixture->now = fixture->deadline;
		}
		CHECK(send_one(fixture, entries[i]));
	}
	CHECK(fixture->now.tv_sec == 2146 && !fixture->now.tv_nsec);
	return true;
}

/* section: functions (exported) */
resolver_supervisor_release_status resolver_supervisor_entry_refresh_release(resolver_supervisor *fixture, resolver_cache_entry *entry, const struct timespec *now) {
	(void)entry;
	(void)now;
	fixture->released++;
	return RESOLVER_SUPERVISOR_RELEASE_OK;
}

bool resolver_supervisor_entry_schedule_refresh(resolver_supervisor *fixture, resolver_cache_entry *entry, const struct timespec *now, bool allow_start, resolver_supervisor_schedule_status *status) {
	if (fixture->blocked || fixture->busy != NULL || (!allow_start && fixture->status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED)) {
		return false;
	}
	if (fixture->calls++ == 0) {
		fixture->first = entry;
	}
	*status = fixture->status;
	if (fixture->pressure) {
		fixture->pressure = false;
		resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_PRESSURE, now);
	} else if (*status == RESOLVER_SUPERVISOR_SCHEDULE_STARTED) {
		fixture->busy = entry;
		if (!fixture->delayed) {
			resolver_refresh_observe(fixture->state, entry, RESOLVER_SUPERVISOR_REFRESH_DISPATCHED, now);
		}
	}
	return true;
}

/* section: functions (entry point) */
int main(void) {
	bool (*checks[])(resolver_supervisor *) = {
		test_capacity, test_cleanup, test_coalescing, test_delayed, test_expiry, test_mixed, test_pressure, test_resume, test_saturation,
		test_transient_burst, test_transient_demand, test_transient_gauges, test_transient_stages, test_transient_tie, test_wave
	};
	for (size_t i = 0; i < sizeof(checks) / sizeof(checks[0]); i++) {
		resolver_supervisor fixture = {
			.cache = resolver_cache_create(NULL),
			.state = resolver_refresh_create(),
			.now = { .tv_sec = 100 },
			.status = RESOLVER_SUPERVISOR_SCHEDULE_STARTED
		};
		bool passed = fixture.cache != NULL && fixture.state != NULL && checks[i](&fixture);
		resolver_refresh_destroy(fixture.state);
		resolver_cache_destroy(fixture.cache);
		if (!passed) {
			return 1;
		}
	}
	return 0;
}
