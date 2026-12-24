/*
 * connection/setup.h: Header file of connection/setup.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_CONNECTION_SETUP_H_INCLUDED_

#define _MRS_CONNECTION_SETUP_H_INCLUDED_

/* section: headers (library) */
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: headers (project) */
#include "../config.h"
#include "../log.h"
#include "../network.h"
#include "../route/endpoint.h"
#include "observation.h"

/* section: defines */
#define CONNECTION_SETUP_DESTINATION_FIELDS_SIZE	(ROUTE_ENDPOINT_TEXT_SIZE + INET6_ADDRSTRLEN + 160U)

/* logging macro */
#define CONNECTION_SETUP_LOG(snapshot, lvl, ...)	MKSYS_LOG((snapshot)->log_filename, (snapshot)->log_level, lvl, __VA_ARGS__)

/* section: types */
typedef enum {
	CONNECTION_PROXY_DIRECT,
	CONNECTION_PROXY_TRUSTED,
	CONNECTION_PROXY_UNTRUSTED_ACCEPT,
	CONNECTION_PROXY_UNTRUSTED_IGNORE,
	CONNECTION_PROXY_UNKNOWN
} connection_proxy_origin;
typedef struct {
	connection_proxy_origin origin;
	net_addrp peer;
	sa_family_t peer_family;
	in_port_t peer_port;
} connection_proxy_provenance;
typedef enum {
	CONNECTION_SETUP_ROUTE_BYPASS,
	CONNECTION_SETUP_ROUTE_READY,
	CONNECTION_SETUP_ROUTE_NO_ROUTE,
	CONNECTION_SETUP_ROUTE_UNAVAILABLE
} connection_setup_route_status;
typedef struct {
	/* The connection owns the optional immutable backups. No route, generation or DNS references survive handoff. */
	route_endpoint_snapshot endpoint;
	char icon_b64[CONF_ICON_B64MAX + 1U];
	char log_filename[PATH_MAX];
	uint8_t log_level;
	connection_proxy_provenance proxy;
	connection_setup_route_status route_status;
} connection_setup_snapshot;
typedef enum {
	CONNECTION_SETUP_OK,
	CONNECTION_SETUP_EABORT,
	CONNECTION_SETUP_ENOVHOST,
	CONNECTION_SETUP_ENORECORD,
	CONNECTION_SETUP_EOLDCLIENT
} connection_setup_status;

/* section: functions (exported) */
bool connection_setup_address_valid(const net_addr *address);
bool connection_setup_bundle_valid(const net_addrbundle *address);
const char *connection_setup_destination(const route_endpoint_snapshot *endpoint);
/* Includes the leading field separator when a destination is available. */
void connection_setup_destination_fields(const route_endpoint_snapshot *endpoint, const connection_observation *observation, char fields[CONNECTION_SETUP_DESTINATION_FIELDS_SIZE]);
void connection_setup_log_access(const connection_setup_snapshot *snapshot, mksys_level level, const net_addrbundle *source, const char *format, ...) __attribute__((format(printf, 4, 5)));
void connection_setup_log_record(const char *filename, uint8_t maxlevel, mksys_level level, const connection_proxy_provenance *proxy, const net_addrbundle *source, const char *details);
void connection_setup_log_record_at(const char *filename, uint8_t maxlevel, mksys_level level, const connection_proxy_provenance *proxy, const net_addrbundle *source,
	time_t at, const char *details);
bool connection_setup_snapshot_valid(const connection_setup_snapshot *snapshot);
const route_endpoint_target *connection_setup_winning_backup(const route_endpoint_snapshot *endpoint, const connection_observation *observation);

#endif
