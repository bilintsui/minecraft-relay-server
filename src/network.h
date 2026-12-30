/*
 * network.h: Header file of network.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_NETWORK_H_INCLUDED_

#define _MRS_NETWORK_H_INCLUDED_

/* section: headers (library) */
#include <limits.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>

/* section: defines */
#ifndef NET_RELAY_BUFFER_BYTES
#define NET_RELAY_BUFFER_BYTES	16384U
#endif
#ifndef NET_RELAY_IDLE_TIMEOUT_SEC
#define NET_RELAY_IDLE_TIMEOUT_SEC	300
#endif

#if NET_RELAY_BUFFER_BYTES < 1
#error "The relay buffer size must be positive."
#endif
#if NET_RELAY_IDLE_TIMEOUT_SEC < 1 || NET_RELAY_IDLE_TIMEOUT_SEC > INT_MAX
#error "The relay idle timeout must be between 1 and INT_MAX seconds."
#endif

/* section: types */
typedef enum {
	NET_OK,
	NET_EARGFAMILY,
	NET_EMALLOC,
	NET_ENORECORD,
	NET_EARGACTION,
	NET_EARGADDR,
	NET_ESOCKET,
	NET_EREUSEADDR,
	NET_EBIND,
	NET_ELISTEN,
	NET_ECONNECT
} net_error;
typedef struct {
	sa_family_t family;
	net_error err;
	union {
		uint32_t v4;
		uint8_t v6[16];
	} addr;
} net_addr;
typedef struct {
	char text[INET6_ADDRSTRLEN];
} net_addrp;
typedef struct {
	sa_family_t family;
	net_addrp address;
	in_port_t port;
} net_addrbundle;
typedef enum {
	NET_CONNECT_OK,
	NET_CONNECT_PENDING,
	NET_CONNECT_FAILURE,
	NET_CONNECT_BAD_ARGUMENT,
	NET_CONNECT_INTERNAL
} net_connect_status;
typedef struct {
	uint64_t to_client;
	uint64_t to_upstream;
} net_relay_bytes;
typedef enum {
	NET_RELAY_OP_NONE,
	NET_RELAY_OP_VALIDATE,
	NET_RELAY_OP_CLOCK_GETTIME,
	NET_RELAY_OP_FCNTL,
	NET_RELAY_OP_POLL,
	NET_RELAY_OP_POLL_EVENT,
	NET_RELAY_OP_RECV,
	NET_RELAY_OP_SEND,
	NET_RELAY_OP_SHUTDOWN,
	NET_RELAY_OP_COUNT
} net_relay_operation;
typedef enum {
	NET_RELAY_SIDE_NONE,
	NET_RELAY_SIDE_CLIENT,
	NET_RELAY_SIDE_UPSTREAM,
	NET_RELAY_SIDE_COUNT
} net_relay_side;
typedef struct {
	size_t pending_bytes;
	int number;
	uint8_t operation;
	uint8_t side;
	uint8_t read_eof;
} net_relay_error;
typedef enum {
	NET_RELAY_CLOSED,
	NET_RELAY_ERROR,
	NET_RELAY_IDLE
} net_relay_status;
typedef enum {
	NETSOCK_BIND,
	NETSOCK_CONN
} net_socket_action;

/* section: functions (exported) */
bool net_addr_from_socket(const struct sockaddr_storage *source, net_addr *address, in_port_t *port);
bool net_addr_is_v4mapped(const net_addr *address);
net_addr net_addr_parse(const char *address);
bool net_addr_unmap(net_addr *address);
net_connect_status net_connect_nonblocking(const net_addr *address, in_port_t port, int *socket_fd);
net_connect_status net_connect_nonblocking_complete(int socket_fd);
const char *net_family_name(sa_family_t family);
net_addrp net_ntop(sa_family_t family, const void *src);
/* Takes ownership of both sockets. On NET_RELAY_ERROR, preserves errno and fills the optional error details.
 * A non-NULL on_seed_sent runs once after a nonempty seed has been written to the upstream socket. */
net_relay_status net_relay(int socket_in, int socket_out, const void *pending_out, size_t pending_size, void (*on_seed_sent)(void), net_relay_bytes *bytes, net_relay_error *error);
void net_relay_bytes_add(uint64_t *total, size_t sent);
int net_socket(net_socket_action action, sa_family_t family, const void *address, in_port_t port, bool reuseaddr);

#endif
