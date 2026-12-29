/*
 * route/layout.h: Checked offsets into a single prepared route allocation
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_ROUTE_LAYOUT_H_INCLUDED_

#define _MRS_ROUTE_LAYOUT_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* section: functions (exported) */
static inline bool route_layout_append(size_t *length, size_t count, size_t width, size_t alignment, size_t *offset) {
	if (alignment == 0 || width == 0) {
		return false;
	}
	size_t remainder = *length % alignment;
	size_t padding = remainder == 0 ? 0 : alignment - remainder;
	if (padding > SIZE_MAX - *length || count > (SIZE_MAX - *length - padding) / width) {
		return false;
	}
	if (offset != NULL) {
		*offset = *length + padding;
	}
	*length += padding + count * width;
	return true;
}

#endif
