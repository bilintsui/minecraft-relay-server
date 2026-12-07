/*
 * log.h: Header file of log.c
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

#ifndef _MRS_LOG_H_INCLUDED_

#define _MRS_LOG_H_INCLUDED_

/* section: headers (library) */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

/* section: defines */
/* Formatted access and diagnostic text, including its terminating NUL. */
#define LOG_MESSAGE_SIZE	8192U

/* log file alias */
#define MKSYS_NOLOGFILE	""

/* prefixed logging */
#define MKSYS_PREFIX_ON	false
#define MKSYS_PREFIX_OFF	true

/* common logging shortcut */
#define MKSYS_LOG(logfile, maxlevel, lvl, ...)	mksysmsg(MKSYS_PREFIX_ON, logfile, maxlevel, lvl, MKSYS_LINE_END, __VA_ARGS__)

/* section: types */
typedef struct {
	size_t end;
	bool console_failed;
} log_batch_row;

/* Both calls require a non-NULL batch. Set filename and rows to non-NULL pointers, provide row_limit entries in rows, and zero the remaining members before the first call. */
typedef struct {
	const char *filename;
	log_batch_row *rows;
	size_t row_limit;
	size_t count;
	char *data;
	size_t length;
	size_t capacity;
} log_batch;

/* Ordered by verbosity; keep the configured levels in this order. */
typedef enum {
	MKSYS_LEVEL_CRITICAL,
	MKSYS_LEVEL_WARNING,
	MKSYS_LEVEL_INFORMATION,
	MKSYS_LEVEL_ALL
} mksys_level;
typedef enum {
	MKSYS_LINE_END,
	MKSYS_PARAGRAPH_END
} mksys_line_end;

/* section: functions (exported) */
/* Append the buffered rows, release the byte buffer, and return the number of rows with a sink error. */
size_t log_batch_finish(log_batch *batch);
/* message must be non-NULL even when length is zero, and must contain at least length readable bytes. */
int log_batch_info(log_batch *batch, const char *message, size_t length);
/* Copy and follow the configured pathname. Only initial startup creates it. NULL releases the descriptor and selects per-entry worker opens. */
int log_file_follow(const char *filename);
int log_file_validate(const char *filename);
/* Make writes to inherited daemon stderr pipes and sockets best-effort and nonblocking. */
void log_stderr_prepare(void);
/* Every logged message is escaped through escape_default, so the output contains only visible ASCII characters; the line end is appended by the logger, not by the format string. */
int mksysmsg(bool noprefix, const char *logfile, uint8_t maxlevel, mksys_level msglevel, mksys_line_end line_end, const char *format, ...);
/* Append a prefixed record using the supplied event time, or the current time when at is -1. */
int mksysmsg_at(const char *logfile, uint8_t maxlevel, mksys_level msglevel, time_t at, const char *format, ...) __attribute__((format(printf, 5, 6)));

#endif
