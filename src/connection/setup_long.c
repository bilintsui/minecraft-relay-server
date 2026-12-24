/*
 * connection/setup_long.c: Worker-owned long connection setup
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

/* section: headers (project) */
#include "../define/global.h"
#include "../log.h"
#include "../network.h"
#include "../protocol/common.h"
#include "../protocol/handshake.h"
#include "../protocol/handshake_legacy.h"
#include "../protocol/proxy.h"
#include "../timeutil.h"
#include "dial.h"

/* section: headers (self) */
#include "setup_long.h"

/* section: defines */
#define CONNECTION_SETUP_LONG_REWRITE_BUFFER_SIZE	(BUFSIZ + ROUTE_ENDPOINT_TEXT_SIZE + 32U)

#ifndef CONNECTION_SETUP_LONG_CONNECT_TIMEOUT_SEC
#define CONNECTION_SETUP_LONG_CONNECT_TIMEOUT_SEC	5
#endif

#if CONNECTION_SETUP_LONG_CONNECT_TIMEOUT_SEC < 1 || CONNECTION_SETUP_LONG_CONNECT_TIMEOUT_SEC > INT_MAX
#error "The long-worker connect timeout must be between 1 and INT_MAX seconds."
#endif

/* section: types */
typedef struct {
	const char *address;
	in_port_t port;
	bool rewrite;
	bool valid;
} connection_setup_long_proxy;

/* section: functions (local) */
static net_error connection_setup_long_connect_outbound(int socket_in, int *socket_out, const connection_setup_snapshot *snapshot, connection_observation *observation,
	connection_setup_long_proxy *proxyinfo) {
	if (socket_out == NULL) {
		return NET_EARGADDR;
	}
	*socket_out = -1;
	if (snapshot == NULL || snapshot->route_status != CONNECTION_SETUP_ROUTE_READY) {
		return NET_ENORECORD;
	}
	const net_addr *address = &snapshot->endpoint.address;
	if (!connection_setup_address_valid(address) || snapshot->endpoint.port == 0) {
		return NET_ENORECORD;
	}
	connection_dial dial;
	if (!connection_dial_init(&dial, &snapshot->endpoint, observation, CONNECTION_SETUP_LONG_CONNECT_TIMEOUT_SEC)) {
		return NET_ECONNECT;
	}
	connection_dial_status status = connection_dial_step(&dial, 0);
	while (status == CONNECTION_DIAL_WAIT) {
		struct pollfd fds[ROUTE_CANDIDATE_LIMIT + 1];
		/* Monitor resets and full hangups only. A client may still expect a reply after SHUT_WR. */
		fds[ROUTE_CANDIDATE_LIMIT] = (struct pollfd){ .fd = socket_in };
		for (size_t i = 0; i < ROUTE_CANDIDATE_LIMIT; i++) {
			fds[i] = (struct pollfd){ .fd = dial.sockets[i], .events = POLLOUT };
		}
		struct timespec now;
		if (clock_gettime(CLOCK_MONOTONIC, &now) == -1) {
			connection_dial_cancel(&dial, CONNECTION_CONNECT_ERROR);
			return NET_ECONNECT;
		}
		uint64_t ns;
		uint64_t ms = timeutil_elapsed_ns(&now, &dial.next, &ns) ? (ns + 999999U) / 1000000U : 0;
		/* A failed attempt may leave only the next start timer to wait for. */
		if (poll(fds, ROUTE_CANDIDATE_LIMIT + 1, ms > INT_MAX ? INT_MAX : (int)ms) == -1) {
			if (errno == EINTR) {
				continue;
			}
			connection_dial_cancel(&dial, CONNECTION_CONNECT_ERROR);
			return NET_ECONNECT;
		}
		if (fds[ROUTE_CANDIDATE_LIMIT].revents) {
			connection_dial_cancel(&dial, CONNECTION_CONNECT_CANCELLED);
			observation->result.client_cancelled = 1;
			return NET_ECONNECT;
		}
		unsigned int ready = 0;
		for (size_t i = 0; i < ROUTE_CANDIDATE_LIMIT; i++) {
			if (fds[i].revents) {
				ready |= 1U << i;
			}
		}
		status = connection_dial_step(&dial, ready);
	}
	const route_endpoint_target *backup = connection_setup_winning_backup(&snapshot->endpoint, observation);
	if (backup != NULL) {
		proxyinfo->address = route_endpoint_target_name(&snapshot->endpoint, backup);
		proxyinfo->port = backup->port;
	}
	*socket_out = dial.winner;
	return status == CONNECTION_DIAL_CONNECTED ? NET_OK : NET_ECONNECT;
}

static connection_setup_long_proxy connection_setup_long_proxyinfo_prepare(const connection_setup_snapshot *snapshot) {
	connection_setup_long_proxy proxyinfo;
	memset(&proxyinfo, 0, sizeof(proxyinfo));
	if (snapshot == NULL || snapshot->route_status == CONNECTION_SETUP_ROUTE_BYPASS || snapshot->route_status == CONNECTION_SETUP_ROUTE_NO_ROUTE) {
		return proxyinfo;
	}
	if (memchr(snapshot->endpoint.configured_address, '\0', sizeof(snapshot->endpoint.configured_address)) == NULL
		|| memchr(snapshot->endpoint.target_name, '\0', sizeof(snapshot->endpoint.target_name)) == NULL) {
		return proxyinfo;
	}
	proxyinfo.address = connection_setup_destination(&snapshot->endpoint);
	proxyinfo.port = snapshot->endpoint.port;
	proxyinfo.rewrite = snapshot->endpoint.rewrite;
	proxyinfo.valid = proxyinfo.address != NULL;
	return proxyinfo;
}

static bool connection_setup_long_seed_append(uint8_t *seed, size_t *seed_size, const void *data, size_t data_size) {
	if (seed_size == NULL || *seed_size > CONNECTION_SETUP_LONG_PENDING_MAX || data_size > CONNECTION_SETUP_LONG_PENDING_MAX - *seed_size || (data_size > 0 && (seed == NULL || data == NULL))) {
		return false;
	}
	if (data_size > 0) {
		memcpy(seed + *seed_size, data, data_size);
		*seed_size += data_size;
	}
	return true;
}

static bool connection_setup_long_seed_proxy_header(uint8_t *seed, size_t *seed_size, const connection_setup_snapshot *snapshot) {
	char pheader[PROTOPROXY_PACKETMAXLEN + 1U];
	memset(pheader, 0, sizeof(pheader));
	size_t pheader_size = protocol_proxy_write(pheader, snapshot->endpoint.inbound_proxy, snapshot->endpoint.pheader_version);
	if (pheader_size == 0 || pheader_size > PROTOPROXY_PACKETMAXLEN) {
		return false;
	}
	return connection_setup_long_seed_append(seed, seed_size, pheader, pheader_size);
}

static bool connection_setup_long_seed_tail(uint8_t *seed, size_t *seed_size, const uint8_t *inbound, size_t inbound_size) {
	size_t initial_size;
	if (protocol_packet_length(inbound, inbound_size, &initial_size) != PROTOCOL_PACKET_COMPLETE || initial_size > inbound_size) {
		return false;
	}
	return connection_setup_long_seed_append(seed, seed_size, inbound + initial_size, inbound_size - initial_size);
}

static bool connection_setup_long_send_client(int socket_fd, const void *data, size_t size) {
	if (socket_fd < 0 || (data == NULL && size > 0)) {
		return false;
	}
	const uint8_t *bytes = data;
	size_t sent = 0;
	while (sent < size) {
		ssize_t write_size = send(socket_fd, bytes + sent, size - sent, MSG_NOSIGNAL);
		if (write_size > 0) {
			sent += (size_t)write_size;
			continue;
		}
		if (write_size == -1 && errno == EINTR) {
			continue;
		}
		return false;
	}
	return true;
}

static connection_setup_long_status connection_setup_long_handle_legacy_login(int socket_in, int *socket_out, const connection_setup_long_request *request,
	const uint8_t *inbound, size_t inbound_size, uint8_t *seed, size_t *seed_size, connection_observation *observation) {
	const connection_setup_snapshot *snapshot = request->snapshot;
	uint8_t rewrited[BUFSIZ];
	size_t packlen_rewrited = 0;
	memset(rewrited, 0, sizeof(rewrited));
	protocol_version login_version = protocol_identify(inbound, inbound_size, NULL);
	if (login_version == PVER_LEGACYL1) {
		connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
			"type: game, %sstatus: reject_gamerelay_oldclient",
			request->log_fields
		);
		packlen_rewrited = make_kickreason_legacy(rewrited, sizeof(rewrited), "Proxy: Unsupported client, use 12w04a or later!");
		connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
		close(socket_in);
		return CONNECTION_SETUP_LONG_REJECTED;
	}
	if (login_version == PVER_LEGACYL3) {
		connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
			"type: game, %sstatus: reject_gamerelay_12w17a",
			request->log_fields
		);
		packlen_rewrited = make_kickreason_legacy(rewrited, sizeof(rewrited), "Proxy: Unsupported client, use 12w18a or later!");
		connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
		close(socket_in);
		return CONNECTION_SETUP_LONG_REJECTED;
	}
	if (login_version != PVER_LEGACYL2 && login_version != PVER_LEGACYL4) {
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	p_login_legacy inbound_info = packet_read_legacy_login(inbound, inbound_size, login_version);
	connection_setup_long_proxy proxyinfo = connection_setup_long_proxyinfo_prepare(snapshot);
	if (!proxyinfo.valid) {
		connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
			"type: game, vhost: %s, %sstatus: reject_vhostinvalid, username: %s",
			inbound_info.address, request->log_fields, inbound_info.username
		);
		packlen_rewrited = make_kickreason_legacy(rewrited, sizeof(rewrited), "Proxy: Please use a legit name to connect!");
		connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
		close(socket_in);
		return CONNECTION_SETUP_LONG_REJECTED;
	}
	net_error connect_status = connection_setup_long_connect_outbound(socket_in, socket_out, snapshot, observation, &proxyinfo);
	if (observation->result.client_cancelled) {
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	char destination[CONNECTION_SETUP_DESTINATION_FIELDS_SIZE];
	connection_setup_destination_fields(&snapshot->endpoint, observation, destination);
	mksys_level outmsg_level = connect_status == NET_OK ? MKSYS_LEVEL_INFORMATION : MKSYS_LEVEL_WARNING;
	if (connect_status == NET_OK) {
		connection_setup_log_access(snapshot, outmsg_level, request->source,
			"type: game, vhost: %s%s, %sstatus: accept, username: %s",
			inbound_info.address, destination, request->log_fields, inbound_info.username
		);
		bool seed_done = snapshot->endpoint.pheader_version == PROXY_PREFIX_OTHER || connection_setup_long_seed_proxy_header(seed, seed_size, snapshot);
		if (seed_done && proxyinfo.rewrite) {
			int rewrite_size = snprintf(inbound_info.address, sizeof(inbound_info.address), "%s", proxyinfo.address);
			if (rewrite_size < 0 || (size_t)rewrite_size >= sizeof(inbound_info.address)) {
				seed_done = false;
			} else {
				inbound_info.port = proxyinfo.port;
				packlen_rewrited = packet_write_legacy_login(inbound_info, rewrited);
				seed_done = packlen_rewrited > 0 && connection_setup_long_seed_append(seed, seed_size, rewrited, packlen_rewrited)
					&& connection_setup_long_seed_tail(seed, seed_size, inbound, inbound_size);
			}
		} else if (seed_done) {
			seed_done = connection_setup_long_seed_append(seed, seed_size, inbound, inbound_size);
		}
		if (!seed_done) {
			connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
				"type: game, vhost: %s%s, %sstatus: reject_seedoverflow, username: %s",
				inbound_info.address, destination, request->log_fields, inbound_info.username
			);
			close(*socket_out);
			*socket_out = -1;
			close(socket_in);
			return CONNECTION_SETUP_LONG_REJECTED;
		}
		return CONNECTION_SETUP_LONG_GAME;
	}
	if (connect_status == NET_ENORECORD) {
		connection_setup_log_access(snapshot, outmsg_level, request->source,
			"type: game, vhost: %s%s, %sstatus: reject_dstnoresolve, username: %s",
			inbound_info.address, destination, request->log_fields, inbound_info.username
		);
		packlen_rewrited = make_kickreason_legacy(rewrited, sizeof(rewrited), "Proxy(Internal): Temporarily failed to resolve the address for the target server, please try again later.");
	} else {
		connection_setup_log_access(snapshot, outmsg_level, request->source,
			"type: game, vhost: %s%s, %sstatus: reject_dstnoconnect, username: %s",
			inbound_info.address, destination, request->log_fields, inbound_info.username
		);
		packlen_rewrited = make_kickreason_legacy(rewrited, sizeof(rewrited), "Proxy(Internal): Failed to connect to the target server, please try again later.");
	}
	connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
	close(socket_in);
	return CONNECTION_SETUP_LONG_REJECTED;
}

static connection_setup_long_status connection_setup_long_handle_modern_handshake(int socket_in, int *socket_out, const connection_setup_long_request *request,
	const uint8_t *inbound, size_t inbound_size, uint8_t *seed, size_t *seed_size, connection_observation *observation) {
	const connection_setup_snapshot *snapshot = request->snapshot;
	uint8_t rewrited[CONNECTION_SETUP_LONG_REWRITE_BUFFER_SIZE];
	size_t packlen_rewrited = 0;
	memset(rewrited, 0, sizeof(rewrited));
	p_handshake inbound_info = packet_read((void *)inbound, (void *)(inbound + inbound_size));
	if (inbound_info.address == NULL) {
		packet_destroy(inbound_info);
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	if ((inbound_info.nextstate != CLIENT_INTENT_LOGIN && inbound_info.nextstate != CLIENT_INTENT_TRANSFER) || inbound_info.username == NULL) {
		packet_destroy(inbound_info);
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	bool transfer = inbound_info.nextstate == CLIENT_INTENT_TRANSFER;
	const char *typestr = transfer ? "transfer" : "game";
	connection_setup_long_proxy proxyinfo = connection_setup_long_proxyinfo_prepare(snapshot);
	if (!proxyinfo.valid) {
		connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
			"type: %s, vhost: %s, %sstatus: reject_vhostinvalid, username: %s",
			typestr, (const char *)inbound_info.address, request->log_fields, (const char *)inbound_info.username
		);
		packlen_rewrited = make_kickreason(rewrited, sizeof(rewrited), "Proxy: Please use a legit name to connect!");
		connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
		packet_destroy(inbound_info);
		close(socket_in);
		return CONNECTION_SETUP_LONG_REJECTED;
	}
	net_error connect_status = connection_setup_long_connect_outbound(socket_in, socket_out, snapshot, observation, &proxyinfo);
	if (observation->result.client_cancelled) {
		packet_destroy(inbound_info);
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	char destination[CONNECTION_SETUP_DESTINATION_FIELDS_SIZE];
	connection_setup_destination_fields(&snapshot->endpoint, observation, destination);
	mksys_level outmsg_level = connect_status == NET_OK ? MKSYS_LEVEL_INFORMATION : MKSYS_LEVEL_WARNING;
	if (connect_status == NET_OK) {
		connection_setup_log_access(snapshot, outmsg_level, request->source,
			"type: %s, vhost: %s%s, %sstatus: accept, username: %s",
			typestr, (const char *)inbound_info.address, destination, request->log_fields, (const char *)inbound_info.username
		);
		bool seed_done = snapshot->endpoint.pheader_version == PROXY_PREFIX_OTHER || connection_setup_long_seed_proxy_header(seed, seed_size, snapshot);
		bool rewrite_failed = false;
		if (seed_done && proxyinfo.rewrite) {
			void *inbound_addr_new = realloc(inbound_info.address, strlen(proxyinfo.address) + 1U);
			if (inbound_addr_new == NULL) {
				seed_done = false;
				rewrite_failed = true;
			} else {
				inbound_info.address = inbound_addr_new;
				strcpy(inbound_info.address, proxyinfo.address);
				inbound_info.port = proxyinfo.port;
				packet_remove_origin(&inbound_info);
				packlen_rewrited = packet_write(rewrited, sizeof(rewrited), inbound_info);
				if (packlen_rewrited == 0) {
					seed_done = false;
					rewrite_failed = true;
				} else {
					seed_done = connection_setup_long_seed_append(seed, seed_size, rewrited, packlen_rewrited);
				}
			}
		} else if (seed_done) {
			seed_done = connection_setup_long_seed_append(seed, seed_size, inbound, inbound_size);
		}
		if (!seed_done) {
			if (rewrite_failed) {
				connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
					"type: %s%s, %sstatus: reject_rewritefailed, username: %s",
					typestr, destination, request->log_fields, (const char *)inbound_info.username
				);
			} else {
				connection_setup_log_access(snapshot, MKSYS_LEVEL_WARNING, request->source,
					"type: %s, vhost: %s%s, %sstatus: reject_seedoverflow, username: %s",
					typestr, (const char *)inbound_info.address, destination, request->log_fields, (const char *)inbound_info.username
				);
			}
			close(*socket_out);
			*socket_out = -1;
			close(socket_in);
			packet_destroy(inbound_info);
			return CONNECTION_SETUP_LONG_REJECTED;
		}
		packet_destroy(inbound_info);
		return transfer ? CONNECTION_SETUP_LONG_TRANSFER : CONNECTION_SETUP_LONG_GAME;
	}
	if (connect_status == NET_ENORECORD) {
		connection_setup_log_access(snapshot, outmsg_level, request->source,
			"type: %s, vhost: %s%s, %sstatus: reject_dstnoresolve, username: %s",
			typestr, (const char *)inbound_info.address, destination, request->log_fields, (const char *)inbound_info.username
		);
		packlen_rewrited = make_kickreason(rewrited, sizeof(rewrited), "Proxy(Internal): Temporarily failed to resolve the address for the target server, please try again later.");
	} else {
		connection_setup_log_access(snapshot, outmsg_level, request->source,
			"type: %s, vhost: %s%s, %sstatus: reject_dstnoconnect, username: %s",
			typestr, (const char *)inbound_info.address, destination, request->log_fields, (const char *)inbound_info.username
		);
		packlen_rewrited = make_kickreason(rewrited, sizeof(rewrited), "Proxy(Internal): Failed to connect to the target server, please try again later.");
	}
	connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
	close(socket_in);
	packet_destroy(inbound_info);
	return CONNECTION_SETUP_LONG_REJECTED;
}

static connection_setup_long_status connection_setup_long_reject_modern1(int socket_in, const connection_setup_long_request *request) {
	uint8_t rewrited[BUFSIZ];
	size_t packlen_rewrited = 0;
	memset(rewrited, 0, sizeof(rewrited));
	connection_setup_log_access(request->snapshot, MKSYS_LEVEL_WARNING, request->source, "type: game, %sstatus: reject_gamerelay_13w41*", request->log_fields);
	packlen_rewrited = make_kickreason(rewrited, sizeof(rewrited), "Proxy: Unsupported client, use 13w42a or later!");
	connection_setup_long_send_client(socket_in, rewrited, packlen_rewrited);
	close(socket_in);
	return CONNECTION_SETUP_LONG_REJECTED;
}

static bool connection_setup_long_set_nonblocking(int socket_fd) {
	int flags = fcntl(socket_fd, F_GETFL);
	if (flags == -1) {
		return false;
	}
	return fcntl(socket_fd, F_SETFL, flags | O_NONBLOCK) != -1;
}

static connection_setup_long_status connection_setup_long_prepared_run(int socket_in, int *socket_out, const connection_setup_long_request *request,
	const uint8_t *inbound, size_t inbound_size, uint8_t *seed, size_t *seed_size, connection_observation *observation) {
	if (socket_out == NULL || seed == NULL || seed_size == NULL || inbound == NULL || inbound_size == 0 || inbound_size > BUFSIZ) {
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	*socket_out = -1;
	*seed_size = 0;
	if (!connection_setup_long_set_nonblocking(socket_in)) {
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	intent_t intent;
	protocol_version protocol = protocol_identify(inbound, inbound_size, &intent);
	if (protocol == PVER_UNIDENT) {
		connection_setup_log_access(request->snapshot, MKSYS_LEVEL_WARNING, request->source, "%sstatus: reject_unidentproto", request->log_fields);
		close(socket_in);
		return CONNECTION_SETUP_LONG_REJECTED;
	}
	switch (protocol) {
		case PVER_LEGACYL1:
		case PVER_LEGACYL2:
		case PVER_LEGACYL3:
		case PVER_LEGACYL4:
			return connection_setup_long_handle_legacy_login(socket_in, socket_out, request, inbound, inbound_size, seed, seed_size, observation);
		case PVER_MODERN1:
			/* The 13w41a handshake frames its port as a varint, so it is identified and rejected without ever being parsed. */
			if (intent == CLIENT_INTENT_LOGIN || intent == CLIENT_INTENT_TRANSFER) {
				return connection_setup_long_reject_modern1(socket_in, request);
			}
			break;
		case PVER_MODERN2:
			if (intent == CLIENT_INTENT_LOGIN || intent == CLIENT_INTENT_TRANSFER) {
				return connection_setup_long_handle_modern_handshake(socket_in, socket_out, request, inbound, inbound_size, seed, seed_size, observation);
			}
			break;
		default:
			break;
	}
	close(socket_in);
	return CONNECTION_SETUP_LONG_ABORTED;
}

/* section: functions (exported) */
connection_setup_long_status connection_setup_long_prepared(int socket_in, int *socket_out, const connection_setup_long_request *request,
	const uint8_t *inbound, size_t inbound_size, uint8_t *seed, size_t *seed_size, connection_observation *observation) {
	if (socket_out != NULL) {
		*socket_out = -1;
	}
	if (seed_size != NULL) {
		*seed_size = 0;
	}
	if (request == NULL || !connection_setup_snapshot_valid(request->snapshot) || seed == NULL || seed_size == NULL || observation == NULL) {
		close(socket_in);
		return CONNECTION_SETUP_LONG_ABORTED;
	}
	return connection_setup_long_prepared_run(socket_in, socket_out, request, inbound, inbound_size, seed, seed_size, observation);
}
