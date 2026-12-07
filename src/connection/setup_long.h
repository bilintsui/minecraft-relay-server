/*
 * connection/setup_long.h: Header file of connection/setup_long.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_CONNECTION_SETUP_LONG_H_INCLUDED_

#define _MRS_CONNECTION_SETUP_LONG_H_INCLUDED_

/* section: headers (library) */
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* section: headers (project) */
#include "../network.h"
#include "../protocol/proxy.h"
#include "../route/endpoint.h"
#include "observation.h"
#include "setup.h"

/* section: defines */
/* The seed carries the optional PROXY header and the complete initial request toward the upstream server. */
#define CONNECTION_SETUP_LONG_PENDING_MAX	(PROTOPROXY_PACKETMAXLEN + BUFSIZ + ROUTE_ENDPOINT_TEXT_SIZE + 32U)

#if CONNECTION_SETUP_LONG_PENDING_MAX > NET_RELAY_BUFFER_BYTES
#error "The long-worker seed must fit in the relay buffer."
#endif

/* section: types */
typedef struct {
	const connection_setup_snapshot *snapshot;
	const net_addrbundle *source;
	const char *log_fields;
} connection_setup_long_request;
typedef enum {
	CONNECTION_SETUP_LONG_ABORTED,
	CONNECTION_SETUP_LONG_REJECTED,
	CONNECTION_SETUP_LONG_GAME,
	CONNECTION_SETUP_LONG_TRANSFER
} connection_setup_long_status;

/* section: functions (exported) */
/* For GAME or TRANSFER the caller owns both sockets. For ABORTED or REJECTED this function closes them. */
connection_setup_long_status connection_setup_long_prepared(int socket_in, int *socket_out, const connection_setup_long_request *request,
	const uint8_t *inbound, size_t inbound_size, uint8_t *seed, size_t *seed_size, connection_observation *observation);

#endif
