/*
 * connection_setup_short.c: Tests for listener-owned short connection setup plans
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <arpa/inet.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* section: headers (project) */
#include "connection/setup_short.h"
#include "handshake_origin_fixtures.h"
#include "protocol/handshake.h"
#include "protocol/handshake_legacy.h"

/* section: defines */
#define CHECK(condition, message) \
	do { \
		if (!(condition)) { \
			fprintf(stderr, "%s\n", message); \
			return false; \
		} \
	} while (0)

/* section: functions (local) */
static net_addrbundle connection_setup_short_test_client(void) {
	net_addrbundle result;
	memset(&result, 0, sizeof(result));
	result.family = AF_INET;
	result.port = 40000;
	snprintf((char *)&result.address, sizeof(result.address), "%s", "198.51.100.10");
	return result;
}

static size_t connection_setup_short_test_legacy_packet(uint8_t *destination, const char *address, uint8_t version) {
	p_motd_legacy packet;
	packet.address = (void *)address;
	packet.port = 25565;
	packet.version = version;
	return packet_write_legacy_motd(destination, packet);
}

static size_t connection_setup_short_test_modern_packet(uint8_t *destination, size_t destination_size, intent_t intent, varint_t version) {
	p_handshake packet;
	memset(&packet, 0, sizeof(packet));
	packet.address = (void *)"status.example";
	packet.nextstate = intent;
	packet.port = 25565;
	packet.version = version;
	packet.username = (void *)"player";
	return packet_write(destination, destination_size, packet);
}

static connection_setup_snapshot connection_setup_short_test_snapshot(connection_setup_route_status route_status, bool rewrite, bool pheader) {
	connection_setup_snapshot result;
	memset(&result, 0, sizeof(result));
	result.endpoint.address = net_addr_parse("192.0.2.20");
	snprintf(result.endpoint.configured_address, sizeof(result.endpoint.configured_address), "%s", "configured.example");
	result.endpoint.destination_index = 3;
	result.endpoint.generation_identity = 42;
	result.endpoint.inbound_proxy.family = AF_INET;
	result.endpoint.inbound_proxy.srcaddr = net_addr_parse("198.51.100.10");
	result.endpoint.inbound_proxy.dstaddr = net_addr_parse("192.0.2.1");
	result.endpoint.inbound_proxy.srcport = 40000;
	result.endpoint.inbound_proxy.dstport = 25565;
	result.endpoint.port = 25570;
	result.endpoint.pheader_version = pheader ? PROXY_PREFIX_V1 : PROXY_PREFIX_OTHER;
	result.endpoint.rewrite = rewrite;
	snprintf(result.endpoint.target_name, sizeof(result.endpoint.target_name), "%s", "backend.example");
	snprintf(result.endpoint.vhost, sizeof(result.endpoint.vhost), "%s", "status.example");
	snprintf(result.icon_b64, sizeof(result.icon_b64), "%s", "ICON");
	snprintf(result.log_filename, sizeof(result.log_filename), "%s", "/tmp/mcrelay.log");
	result.log_level = 3;
	result.route_status = route_status;
	return result;
}

static bool connection_setup_short_test_arguments(void) {
	uint8_t initial[] = { 0xFE };
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, false, false);
	net_addrbundle client = connection_setup_short_test_client();
	connection_setup_short_plan plan;
	CHECK(connection_setup_short_prepare(NULL, &snapshot, client, initial, sizeof(initial)) == CONNECTION_SETUP_SHORT_ABORT, "NULL plan accepted");
	CHECK(connection_setup_short_prepare(&plan, NULL, client, initial, sizeof(initial)) == CONNECTION_SETUP_SHORT_ABORT, "NULL snapshot accepted");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, NULL, 0) == CONNECTION_SETUP_SHORT_ABORT, "empty packet accepted");
	snapshot.endpoint.address.err = NET_EARGADDR;
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, sizeof(initial)) == CONNECTION_SETUP_SHORT_RESPOND, "legacy local response required route validation");
	connection_setup_short_destroy(&plan);
	uint8_t modern[BUFSIZ];
	size_t modern_size = connection_setup_short_test_modern_packet(modern, sizeof(modern), CLIENT_INTENT_STATUS, 764);
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, modern, modern_size) == CONNECTION_SETUP_SHORT_ABORT, "invalid ready endpoint accepted");
	connection_setup_log_access(NULL, MKSYS_LEVEL_WARNING, &client, "status: abort_short");
	snapshot.proxy.origin = (connection_proxy_origin)(CONNECTION_PROXY_UNKNOWN + 1);
	CHECK(!connection_setup_snapshot_valid(&snapshot), "invalid PROXY origin accepted");
	connection_setup_log_access(&snapshot, MKSYS_LEVEL_WARNING, &client, "status: abort_short");
	return true;
}

static bool connection_setup_short_test_classification(void) {
	static const uint8_t original[] = { 0x01 };
	static const uint8_t legacy_l1[] = { 0x02, 0x00, 0x00, 0x01 };
	static const uint8_t legacy_l2[] = { 0x02, 0x00, 0x03, 'a', ';', ':' };
	static const uint8_t legacy_l3[] = { 0x02, 0x1F, 0x00, 0x00 };
	static const uint8_t legacy_l4[] = { 0x02, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
	static const uint8_t legacy_m1[] = { 0xFE };
	static const uint8_t legacy_m2[] = { 0xFE, 0x01 };
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, false, false);
	net_addrbundle client = connection_setup_short_test_client();
	connection_setup_short_plan plan;
	uint8_t modern[BUFSIZ];
	size_t modern_size;

	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, original, sizeof(original)) == CONNECTION_SETUP_SHORT_ABORT, "ORIGPRO accepted as short");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, legacy_l1, sizeof(legacy_l1)) == CONNECTION_SETUP_SHORT_ABORT, "LEGACYL1 accepted as short");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, legacy_l2, sizeof(legacy_l2)) == CONNECTION_SETUP_SHORT_ABORT, "LEGACYL2 accepted as short");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, legacy_l3, sizeof(legacy_l3)) == CONNECTION_SETUP_SHORT_ABORT, "LEGACYL3 accepted as short");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, legacy_l4, sizeof(legacy_l4)) == CONNECTION_SETUP_SHORT_ABORT, "LEGACYL4 accepted as short");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, legacy_m1, sizeof(legacy_m1)) == CONNECTION_SETUP_SHORT_RESPOND, "LEGACYM1 was not answered locally");
	connection_setup_short_destroy(&plan);
	CHECK(plan.request == NULL && plan.response == NULL, "destroy did not clear LEGACYM1 plan");
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, legacy_m2, sizeof(legacy_m2)) == CONNECTION_SETUP_SHORT_RESPOND, "LEGACYM2 was not answered locally");
	connection_setup_short_destroy(&plan);
	modern_size = connection_setup_short_test_modern_packet(modern, sizeof(modern), CLIENT_INTENT_LOGIN, 764);
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, modern, modern_size) == CONNECTION_SETUP_SHORT_ABORT, "modern LOGIN accepted as short");
	modern_size = connection_setup_short_test_modern_packet(modern, sizeof(modern), CLIENT_INTENT_TRANSFER, 764);
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, modern, modern_size) == CONNECTION_SETUP_SHORT_ABORT, "modern TRANSFER accepted as short");
	modern_size = connection_setup_short_test_modern_packet(modern, sizeof(modern), CLIENT_INTENT_STATUS, 0);
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, modern, modern_size) == CONNECTION_SETUP_SHORT_RESPOND, "modern1 STATUS was not answered locally");
	connection_setup_short_destroy(&plan);
	return true;
}

static bool connection_setup_short_test_deferred(void) {
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, true, true);
	struct test_backup {
		route_endpoint_target target;
		char name[sizeof("winner.invalid")];
	} backup = {
		.target = { .name_offset = offsetof(struct test_backup, name), .port = 26888, .candidates = ROUTE_ENDPOINT_CANDIDATES_IPV6_ONLY },
		.name = "winner.invalid"
	};
	backup.target.dial.count = 1;
	backup.target.dial.items[0] = net_addr_parse("2001:db8::1");
	snapshot.endpoint.srv_failover = true;
	snapshot.endpoint.backup_count = 1;
	snapshot.endpoint.backups = &backup.target;
	connection_observation observation = { .result = { .attempted_targets = 2, .count = 5, .winner_target = 1 }, .dial_ms = 42 };
	char fields[CONNECTION_SETUP_DESTINATION_FIELDS_SIZE];
	connection_setup_destination_fields(&snapshot.endpoint, &observation, fields);
	CHECK(strcmp(fields, ", dst: winner.invalid, dst_port: 26888, dst_ip: 2001:db8::1, dst_family: ipv6, dst_candidates: ipv6_only, attempts: 5, connect_ms: 42, srv_targets: 2") == 0,
		"backup log used the wrong target");
	for (unsigned int legacy = 0; legacy < 2; legacy++) {
		uint8_t initial[BUFSIZ];
		size_t size = legacy ? connection_setup_short_test_legacy_packet(initial, "status.example", 74)
			: connection_setup_short_test_modern_packet(initial, sizeof(initial), CLIENT_INTENT_STATUS, 764);
		initial[size++] = 0xAB;
		initial[size++] = 0xCD;
		connection_setup_short_plan plan;
		CHECK(connection_setup_short_prepare(&plan, &snapshot, connection_setup_short_test_client(), initial, size) == CONNECTION_SETUP_SHORT_CONNECT, "deferred setup failed");
		CHECK(plan.request_size == plan.pheader_size + size && !memcmp(plan.request + plan.pheader_size, initial, size), "request rewritten before dialing");
		memset(initial, 0, size);
		CHECK(connection_setup_short_finalize(&plan, &observation), "winner rewrite failed");
		CHECK(plan.pheader_size && !memcmp(plan.request, plan.pheader, plan.pheader_size), "lost PROXY header");
		CHECK(!memcmp(plan.request + plan.request_size - 2, "\xAB\xCD", 2), "lost initial tail");
		uint8_t *payload = plan.request + plan.pheader_size;
		size_t packet_size;
		CHECK(protocol_packet_length(payload, plan.request_size - plan.pheader_size, &packet_size) == PROTOCOL_PACKET_COMPLETE, "invalid rewritten STATUS");
		if (legacy) {
			p_motd_legacy packet = packet_read_legacy_motd(payload, packet_size);
			CHECK(packet.address && strcmp(packet.address, backup.name) == 0 && packet.port == backup.target.port, "legacy winner mismatch");
			packet_destroy_legacy_motd(packet);
		} else {
			p_handshake packet = packet_read(payload, payload + packet_size);
			CHECK(packet.address && strcmp(packet.address, backup.name) == 0 && packet.port == backup.target.port, "modern winner mismatch");
			packet_destroy(packet);
		}
		connection_setup_short_destroy(&plan);
	}
	observation.winner = SIZE_MAX;
	observation.result.winner_target = UINT8_MAX;
	connection_setup_destination_fields(&snapshot.endpoint, &observation, fields);
	CHECK(strstr(fields, "dst: backend.example, dst_port: 25570, dst_ip: 192.0.2.20, dst_family: ipv4") && strstr(fields, "srv_targets: 2"), "failed dial lost initial destination");
	return true;
}

static bool connection_setup_short_test_destination_fields(void) {
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, false, false);
	char fields[CONNECTION_SETUP_DESTINATION_FIELDS_SIZE];
	connection_setup_destination_fields(&snapshot.endpoint, NULL, fields);
	CHECK(strcmp(fields, ", dst: backend.example, dst_port: 25570, dst_ip: 192.0.2.20, dst_family: ipv4, dst_candidates: unknown") == 0, "SRV destination fields are incorrect");
	snapshot.endpoint.address = net_addr_parse("2001:db8::20");
	snapshot.endpoint.candidates = ROUTE_ENDPOINT_CANDIDATES_DUAL;
	connection_setup_destination_fields(&snapshot.endpoint, NULL, fields);
	CHECK(strcmp(fields, ", dst: backend.example, dst_port: 25570, dst_ip: 2001:db8::20, dst_family: ipv6, dst_candidates: dual") == 0, "IPv6 destination fields are incorrect");
	snapshot.endpoint.candidates = ROUTE_ENDPOINT_CANDIDATES_IPV6_ONLY;
	snapshot.endpoint.target_name[0] = '\0';
	snprintf(snapshot.endpoint.configured_address, sizeof(snapshot.endpoint.configured_address), "%s", "2001:0db8::20");
	connection_setup_destination_fields(&snapshot.endpoint, NULL, fields);
	CHECK(strcmp(fields, ", dst: 2001:0db8::20, dst_port: 25570, dst_family: ipv6, dst_candidates: ipv6_only") == 0, "numeric destination IP was duplicated");
	snapshot.endpoint.address = (net_addr){ 0 };
	snapshot.endpoint.port = 0;
	connection_setup_destination_fields(&snapshot.endpoint, NULL, fields);
	CHECK(strcmp(fields, ", dst: 2001:0db8::20") == 0, "unresolved destination included a dial address or port");
	snapshot.endpoint.configured_address[0] = '\0';
	connection_setup_destination_fields(&snapshot.endpoint, NULL, fields);
	CHECK(fields[0] == '\0', "unknown destination left an empty field in the log");
	memset(snapshot.endpoint.target_name, 'a', sizeof(snapshot.endpoint.target_name) - 1);
	snapshot.endpoint.port = 65535;
	snapshot.endpoint.dial.count = 4;
	snapshot.endpoint.dial.items[0] = net_addr_parse("192.0.2.1");
	snapshot.endpoint.dial.items[3] = net_addr_parse("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff");
	snapshot.endpoint.candidates = ROUTE_ENDPOINT_CANDIDATES_DUAL;
	connection_observation observation = { .result.count = 4, .winner = 3, .dial_ms = 5000 };
	connection_setup_destination_fields(&snapshot.endpoint, &observation, fields);
	CHECK(strstr(fields, ", dst_port: 65535, dst_ip: 2001:db8:ffff:ffff:ffff:ffff:ffff:ffff, dst_family: ipv6, dst_candidates: dual, attempts: 4, connect_ms: 5000"), "winner fields truncated");
	snapshot.endpoint.srv_failover = true;
	observation.result.count = observation.result.attempted_targets = 128;
	observation.dial_ms = UINT64_MAX;
	connection_setup_destination_fields(&snapshot.endpoint, &observation, fields);
	CHECK(strstr(fields, "attempts: 128, connect_ms: 18446744073709551615, srv_targets: 128"), "maximum SRV fields truncated");
	snapshot.endpoint.srv_failover = false;
	observation.result.count = 4;
	observation.dial_ms = 5000;
	observation.winner = 0;
	connection_setup_destination_fields(&snapshot.endpoint, &observation, fields);
	CHECK(strstr(fields, "dst_ip: 192.0.2.1, dst_family: ipv4, dst_candidates: dual, attempts: 4, connect_ms: 5000"), "failure must use the first address and family");
	return true;
}

static bool connection_setup_short_test_icon_bounds(void) {
	uint8_t initial[BUFSIZ];
	uint8_t expected[BUFSIZ];
	size_t initial_size = connection_setup_short_test_modern_packet(initial, sizeof(initial), CLIENT_INTENT_STATUS, 764);
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_UNAVAILABLE, false, false);
	net_addrbundle client = connection_setup_short_test_client();
	connection_setup_short_plan plan;
	/* A maximum-length icon still encodes into the BUFSIZ response buffer. */
	memset(snapshot.icon_b64, 'A', sizeof(snapshot.icon_b64) - 1U);
	snapshot.icon_b64[sizeof(snapshot.icon_b64) - 1U] = '\0';
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, initial_size) == CONNECTION_SETUP_SHORT_RESPOND, "maximum icon did not respond");
	size_t expected_size = make_motd(expected, sizeof(expected), "[Proxy] Server Temporarily Unavailable.", 764, snapshot.icon_b64);
	CHECK(expected_size > CONF_ICON_B64MAX && plan.response_size == expected_size && memcmp(plan.response, expected, expected_size) == 0, "maximum icon response mismatch");
	connection_setup_short_destroy(&plan);
	/* An icon without terminator is rejected by the snapshot validation. */
	memset(snapshot.icon_b64, 'A', sizeof(snapshot.icon_b64));
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, initial_size) == CONNECTION_SETUP_SHORT_ABORT, "unterminated icon accepted");
	connection_setup_short_destroy(&plan);
	return true;
}

static bool connection_setup_short_test_legacy_connect(void) {
	uint8_t initial[BUFSIZ];
	size_t initial_size = connection_setup_short_test_legacy_packet(initial, "status.example", 74);
	size_t initial_packet_size = initial_size;
	initial[initial_size++] = 0x01;
	initial[initial_size++] = 0x02;
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, true, true);
	net_addrbundle client = connection_setup_short_test_client();
	connection_setup_short_plan plan;
	size_t request_packet_size;
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, initial_size) == CONNECTION_SETUP_SHORT_CONNECT, "LEGACYM3 did not produce CONNECT");
	CHECK(plan.request != NULL && plan.request_size > plan.pheader_size && plan.response != NULL && plan.response_size > 0, "LEGACYM3 plan buffers missing");
	CHECK(plan.pheader_size > 0 && memcmp(plan.request, "PROXY TCP4 ", 11) == 0, "LEGACYM3 PROXY header missing");
	CHECK(protocol_packet_length(plan.request + plan.pheader_size, plan.request_size - plan.pheader_size, &request_packet_size) == PROTOCOL_PACKET_COMPLETE
		&& request_packet_size < plan.request_size - plan.pheader_size && memcmp(plan.request + plan.pheader_size + request_packet_size, initial + initial_packet_size, 2) == 0,
		"LEGACYM3 trailing bytes changed");
	p_motd_legacy request = packet_read_legacy_motd(plan.request + plan.pheader_size, request_packet_size);
	CHECK(request.address != NULL && strcmp(request.address, "backend.example") == 0 && request.port == 25570, "LEGACYM3 request was not rewritten");
	packet_destroy_legacy_motd(request);
	snprintf(snapshot.endpoint.target_name, sizeof(snapshot.endpoint.target_name), "%s", "changed.example");
	CHECK(strcmp(plan.snapshot.endpoint.target_name, "backend.example") == 0, "LEGACYM3 plan retained snapshot pointer");
	connection_setup_short_destroy(&plan);
	return true;
}

static bool connection_setup_short_test_modern_connect(void) {
	static const struct {
		const uint8_t *bytes;
		size_t length;
	} address_extras[] = {
		{ (const uint8_t *)"\0FORGE", sizeof("\0FORGE") - 1U },
		{ (const uint8_t *)"?key=value", sizeof("?key=value") - 1U },
		{ (const uint8_t *)"?key=value\0FORGE", sizeof("?key=value\0FORGE") - 1U },
		{ (const uint8_t *)"\0FORGE?key=value", sizeof("\0FORGE?key=value") - 1U }
	};
	for (size_t index = 0; index < sizeof(address_extras) / sizeof(address_extras[0]); index++) {
		uint8_t initial[BUFSIZ];
		p_handshake source = { 0 };
		source.address = (void *)"status.example";
		source.address_extra = (void *)address_extras[index].bytes;
		source.address_extra_length = address_extras[index].length;
		source.nextstate = CLIENT_INTENT_STATUS;
		source.port = 25565;
		source.version = 764;
		size_t initial_size = packet_write(initial, sizeof(initial), source);
		connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, true, false);
		net_addrbundle client = connection_setup_short_test_client();
		connection_setup_short_plan plan;
		size_t initial_packet_size;
		size_t request_packet_size;
		CHECK(initial_size > 0 && protocol_packet_length(initial, initial_size, &initial_packet_size) == PROTOCOL_PACKET_COMPLETE && initial_packet_size < initial_size,
			"modern STATUS fixture did not contain trailing request bytes");
		CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, initial_size) == CONNECTION_SETUP_SHORT_CONNECT, "modern STATUS did not produce CONNECT");
		CHECK(plan.request != NULL && plan.request_size > 0 && plan.response != NULL && plan.response_size > 0, "modern STATUS plan buffers missing");
		CHECK(protocol_packet_length(plan.request, plan.request_size, &request_packet_size) == PROTOCOL_PACKET_COMPLETE && request_packet_size < plan.request_size,
			"modern STATUS trailing request bytes were lost");
		CHECK(memcmp(plan.request + request_packet_size, initial + initial_packet_size, initial_size - initial_packet_size) == 0, "modern STATUS trailing request bytes changed");
		p_handshake request = packet_read(plan.request, plan.request + request_packet_size);
		CHECK(request.address != NULL && strcmp(request.address, "backend.example") == 0 && request.port == 25570 && request.nextstate == CLIENT_INTENT_STATUS
			&& request.address_extra_length == address_extras[index].length && request.address_extra != NULL
			&& memcmp(request.address_extra, address_extras[index].bytes, address_extras[index].length) == 0,
			"modern STATUS request was not rewritten");
		packet_destroy(request);
		connection_setup_short_destroy(&plan);
	}
	return true;
}

static bool connection_setup_short_test_modern_origin(void) {
	static const uint8_t ping[] = { 9, 1, 0, 1, 2, 3, 4, 5, 6, 7 };
	for (size_t index = 0; index < sizeof(handshake_origin_fixtures) / sizeof(handshake_origin_fixtures[0]); index++) {
		const handshake_origin_fixture *fixture = &handshake_origin_fixtures[index];
		for (unsigned int rewrite = 0; rewrite <= 1; rewrite++) {
			uint8_t initial[BUFSIZ];
			p_handshake source = { 0 };
			source.address = (void *)"status.example";
			source.address_extra = (void *)fixture->input;
			source.address_extra_length = fixture->input_size;
			source.nextstate = CLIENT_INTENT_STATUS;
			source.port = 25565;
			source.version = 764;
			size_t initial_size = packet_write(initial, sizeof(initial), source);
			CHECK(initial_size > 0 && initial_size <= sizeof(initial) - sizeof(ping), "origin fixture did not encode");
			memcpy(initial + initial_size, ping, sizeof(ping));
			initial_size += sizeof(ping);
			connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_READY, rewrite != 0, false);
			connection_setup_short_plan plan;
			size_t initial_packet_size, request_packet_size;
			CHECK(protocol_packet_length(initial, initial_size, &initial_packet_size) == PROTOCOL_PACKET_COMPLETE, "origin fixture framing is invalid");
			CHECK(connection_setup_short_prepare(&plan, &snapshot, connection_setup_short_test_client(), initial, initial_size) == CONNECTION_SETUP_SHORT_CONNECT,
				"origin STATUS did not produce CONNECT");
			CHECK(protocol_packet_length(plan.request, plan.request_size, &request_packet_size) == PROTOCOL_PACKET_COMPLETE
				&& plan.request_size - request_packet_size == initial_size - initial_packet_size
				&& memcmp(plan.request + request_packet_size, initial + initial_packet_size, initial_size - initial_packet_size) == 0,
				"origin filtering changed trailing STATUS/ping frames");
			p_handshake request = packet_read(plan.request, plan.request + request_packet_size);
			const char *expected = rewrite ? fixture->output : fixture->input;
			size_t expected_size = rewrite ? fixture->output_size : fixture->input_size;
			bool valid = request.address != NULL && strcmp(request.address, rewrite ? "backend.example" : "status.example") == 0
				&& request.port == (rewrite ? 25570 : 25565) && request.nextstate == CLIENT_INTENT_STATUS && request.address_extra_length == expected_size
				&& (expected_size == 0 || (request.address_extra != NULL && memcmp(request.address_extra, expected, expected_size) == 0))
				&& (rewrite || (plan.request_size == initial_size && memcmp(plan.request, initial, initial_size) == 0));
			packet_destroy(request);
			connection_setup_short_destroy(&plan);
			if (!valid) {
				fprintf(stderr, "STATUS origin fixture %zu failed with rewrite %u\n", index, rewrite);
				return false;
			}
		}
	}
	return true;
}

static bool connection_setup_short_test_responses(void) {
	uint8_t initial[BUFSIZ];
	uint8_t expected[BUFSIZ];
	size_t initial_size = connection_setup_short_test_legacy_packet(initial, "status.example", 74);
	connection_setup_snapshot snapshot = connection_setup_short_test_snapshot(CONNECTION_SETUP_ROUTE_UNAVAILABLE, false, false);
	net_addrbundle client = connection_setup_short_test_client();
	connection_setup_short_plan plan;
	size_t expected_size = make_motd_legacy(expected, sizeof(expected), "[Proxy] Server Temporarily Unavailable.", PVER_LEGACYM3, 74);
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, initial_size) == CONNECTION_SETUP_SHORT_RESPOND, "legacy unavailable route did not respond");
	CHECK(plan.request == NULL && plan.response_size == expected_size && memcmp(plan.response, expected, expected_size) == 0, "legacy unavailable response mismatch");
	connection_setup_short_destroy(&plan);
	initial_size = connection_setup_short_test_modern_packet(initial, sizeof(initial), CLIENT_INTENT_STATUS, 764);
	expected_size = make_motd(expected, sizeof(expected), "[Proxy] Server Temporarily Unavailable.", 764, snapshot.icon_b64);
	CHECK(connection_setup_short_prepare(&plan, &snapshot, client, initial, initial_size) == CONNECTION_SETUP_SHORT_RESPOND, "modern unavailable route did not respond");
	CHECK(plan.request == NULL && plan.response_size == expected_size && memcmp(plan.response, expected, expected_size) == 0, "modern unavailable response mismatch");
	connection_setup_short_destroy(&plan);
	return true;
}

/* section: functions (entry point) */
int main(void) {
	if (!connection_setup_short_test_arguments() || !connection_setup_short_test_classification() || !connection_setup_short_test_destination_fields() || !connection_setup_short_test_icon_bounds()
		|| !connection_setup_short_test_legacy_connect() || !connection_setup_short_test_modern_connect() || !connection_setup_short_test_modern_origin()
		|| !connection_setup_short_test_deferred() || !connection_setup_short_test_responses()) {
		return 1;
	}
	return 0;
}
