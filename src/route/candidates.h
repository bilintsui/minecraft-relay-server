/*
 * route/candidates.h: Bounded endpoint addresses for one host and port
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_CANDIDATES_H_INCLUDED_

#define _MRS_ROUTE_CANDIDATES_H_INCLUDED_

/* section: headers (library) */
#include <stddef.h>

/* section: headers (project) */
#include "../network.h"

/* section: defines */
#define ROUTE_CANDIDATE_LIMIT	4U

/* section: types */
typedef struct {
	net_addr items[ROUTE_CANDIDATE_LIMIT];
	size_t count;
} route_candidates;

/* section: functions (exported) */
void route_candidates_add(route_candidates *list, const net_addr *address);
void route_candidates_interleave(route_candidates *result, const route_candidates *first, const route_candidates *second);

#endif
