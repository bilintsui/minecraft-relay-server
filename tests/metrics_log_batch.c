/*
 * metrics_log_batch.c: File append boundaries and delivery accounting for listener snapshots
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

/* section: headers (project) */
#include "listener/metrics.h"
#include "log.h"

/* section: defines */
#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "line %d: %s\n", __LINE__, #condition); exit(EXIT_FAILURE); } } while (0)

/* section: global variables */
static size_t append_calls;
static int complete_rows = -1;
static bool fail_allocation;
static bool interrupt_first;
static size_t partial_bytes;
static int rotate_done = -1;
static int rotate_start = -1;
static const struct timespec sample_time = { .tv_sec = 123 };

/* section: functions (local) */
static void check_file(const char *path, const char *sequence, unsigned int ordinary, unsigned int expected_rows) {
	FILE *file = fopen(path, "r");
	CHECK(file != NULL);
	char line[LISTENER_METRICS_LINE_SIZE + 64];
	unsigned int rows = 0;
	unsigned int access = 0;
	while (fgets(line, sizeof(line), file) != NULL) {
		CHECK(strchr(line, '\n') != NULL);
		if (strstr(line, " [INFO] ordinary writer\n") != NULL) {
			CHECK(rows == 0);
			access++;
		} else {
			CHECK(strstr(line, sequence) != NULL);
			rows++;
		}
	}
	CHECK(!ferror(file) && fclose(file) == 0 && rows == expected_rows && access == ordinary);
}

static void message_length_test(const char *path) {
	static const size_t lengths[] = { 1023, 1024, 2048 };
	log_batch_row rows[3];
	log_batch batch = { .filename = path, .rows = rows, .row_limit = sizeof(rows) / sizeof(rows[0]) };
	char message[2049];
	memset(message, 1, sizeof(message));
	CHECK(truncate(path, 0) == 0);
	CHECK(log_batch_info(&batch, message, sizeof(message)) == 1 && batch.count == 0);
	for (size_t i = 0; i < batch.row_limit; i++) {
		CHECK(log_batch_info(&batch, message, lengths[i]) == 0);
	}
	append_calls = 0;
	CHECK(log_batch_finish(&batch) == 0 && append_calls == 1);
	FILE *file = fopen(path, "r");
	CHECK(file != NULL);
	char line[2048 * 4 + 64];
	for (size_t i = 0; i < batch.row_limit; i++) {
		CHECK(fgets(line, sizeof(line), file) != NULL);
		const char *prefix = "] [INFO] ";
		const char *body = strstr(line, prefix);
		CHECK(body != NULL);
		body += strlen(prefix);
		CHECK(strlen(body) == lengths[i] * 4 + 1 && body[lengths[i] * 4] == '\n');
		for (size_t j = 0; j < lengths[i]; j++) {
			CHECK(memcmp(body + 4 * j, "\\x01", 4) == 0);
		}
	}
	CHECK(fgetc(file) == EOF && !ferror(file) && fclose(file) == 0);
}

static void output(listener_metrics_runtime *runtime, const char *path) {
	listener_metrics_aggregate_snapshot snapshot = { 0 };
	errno = ERANGE;
	listener_metrics_output(runtime, LISTENER_METRICS_OUTPUT_PERIODIC, &snapshot, path, MKSYS_LEVEL_INFORMATION, &sample_time);
	CHECK(errno == ERANGE);
}

static void rotation_test(const char *path, const char *archive) {
	listener_metrics_runtime runtime;
	CHECK(listener_metrics_runtime_init(&runtime, getpid(), &sample_time));
	CHECK(log_file_validate(path) == 0);
	log_file_follow(path);
	CHECK(MKSYS_LOG(path, MKSYS_LEVEL_ALL, MKSYS_LEVEL_INFORMATION, "ordinary writer") == 0);
	int start[2], done[2];
	CHECK(pipe(start) == 0 && pipe(done) == 0);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		close(start[1]);
		close(done[0]);
		log_file_follow(NULL);
		char token;
		CHECK(read(start[0], &token, 1) == 1);
		CHECK(MKSYS_LOG(path, MKSYS_LEVEL_ALL, MKSYS_LEVEL_INFORMATION, "ordinary writer") == 0);
		CHECK(rename(path, archive) == 0);
		int replacement = open(path, O_CREAT | O_EXCL | O_WRONLY, 0600);
		CHECK(replacement >= 0 && close(replacement) == 0);
		CHECK(write(done[1], "x", 1) == 1);
		_exit(0);
	}
	close(start[0]);
	close(done[1]);
	rotate_start = start[1];
	rotate_done = done[0];
	append_calls = 0;
	output(&runtime, path);
	close(start[1]);
	close(done[0]);
	int status;
	CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
	CHECK(rotate_start == -1 && append_calls == 1 && runtime.logger_errors == 0);
	check_file(archive, " [INFO] metrics schema=1 seq=1 ", 2, LISTENER_METRICS_LINE_COUNT);
	check_file(path, "", 0, 0);
	output(&runtime, path);
	CHECK(append_calls == 2 && runtime.logger_errors == 0);
	check_file(path, " [INFO] metrics schema=1 seq=2 ", 0, LISTENER_METRICS_LINE_COUNT);
	log_file_follow(NULL);
}

static void short_write_test(const char *path, int rows, size_t fragment, bool bad_console) {
	int original = dup(STDOUT_FILENO);
	CHECK(original != -1);
	if (bad_console) {
		int full = open("/dev/full", O_WRONLY);
		CHECK(full >= 0 && dup2(full, STDOUT_FILENO) >= 0 && close(full) == 0);
	}
	int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
	CHECK(fd >= 0 && close(fd) == 0);
	listener_metrics_runtime runtime;
	CHECK(listener_metrics_runtime_init(&runtime, getpid(), &sample_time));
	complete_rows = rows;
	partial_bytes = fragment;
	append_calls = 0;
	output(&runtime, path);
	CHECK(dup2(original, STDOUT_FILENO) >= 0 && close(original) == 0);
	clearerr(stdout);
	unsigned int expected = bad_console ? LISTENER_METRICS_LINE_COUNT : LISTENER_METRICS_LINE_COUNT - (unsigned int)rows;
	CHECK(runtime.logger_errors == expected && runtime.format_drops == 0 && append_calls == 1);
	FILE *file = fopen(path, "r");
	CHECK(file != NULL);
	size_t tail = 0;
	int lines = 0, byte;
	while ((byte = fgetc(file)) != EOF) {
		if (byte == '\n') {
			lines++;
			tail = 0;
		} else {
			tail++;
		}
	}
	CHECK(lines == rows && tail == fragment && !ferror(file));
	off_t offset = ftello(file);
	complete_rows = -1;
	output(&runtime, path);
	CHECK(append_calls == 2 && runtime.logger_errors == expected && fseeko(file, offset, SEEK_SET) == 0);
	char meta[LISTENER_METRICS_LINE_SIZE];
	char errors[64];
	snprintf(errors, sizeof(errors), " logger_errors=%u format_drops=0\n", expected);
	CHECK(fgets(meta, sizeof(meta), file) && strstr(meta, "seq=2 family=meta ") && strstr(meta, errors));
	CHECK(fclose(file) == 0);
}

/* section: functions (exported) */
void *__real_realloc(void *buffer, size_t size);
ssize_t __real_write(int fd, const void *data, size_t size);

void *__wrap_realloc(void *buffer, size_t size) {
	if (fail_allocation) {
		fail_allocation = false;
		errno = ENOMEM;
		return NULL;
	}
	return __real_realloc(buffer, size);
}

ssize_t __wrap_write(int fd, const void *data, size_t size) {
	append_calls++;
	if (interrupt_first) {
		interrupt_first = false;
		errno = EINTR;
		return -1;
	}
	if (rotate_start != -1) {
		char token;
		CHECK(__real_write(rotate_start, "x", 1) == 1 && read(rotate_done, &token, 1) == 1);
		rotate_start = -1;
	}
	if (complete_rows >= 0) {
		const char *bytes = data;
		size_t offset = 0;
		for (int row = 0; row < complete_rows; row++) {
			const char *lf = memchr(bytes + offset, '\n', size - offset);
			CHECK(lf != NULL);
			offset = (size_t)(lf - bytes) + 1;
		}
		CHECK(partial_bytes <= size - offset);
		size = offset + partial_bytes;
		if (size == 0) {
			errno = ENOSPC;
			return -1;
		}
	}
	return __real_write(fd, data, size);
}

/* section: functions (entry point) */
int main(void) {
	char directory[] = "/tmp/mcrelay-metrics-batch-XXXXXX";
	CHECK(mkdtemp(directory) != NULL);
	char path[128], archive[128];
	snprintf(path, sizeof(path), "%s/access.log", directory);
	snprintf(archive, sizeof(archive), "%s/old.log", directory);
	CHECK(setvbuf(stdout, NULL, _IONBF, 0) == 0);
	rotation_test(path, archive);
	message_length_test(path);
	short_write_test(path, 0, 0, false);
	short_write_test(path, 2, 0, false);
	short_write_test(path, 2, 7, false);
	short_write_test(path, 2, 7, true);
	CHECK(truncate(path, 0) == 0);
	listener_metrics_runtime runtime;
	CHECK(listener_metrics_runtime_init(&runtime, getpid(), &sample_time));
	fail_allocation = true;
	interrupt_first = true;
	append_calls = 0;
	output(&runtime, path);
	CHECK(!fail_allocation && !interrupt_first && append_calls == 2 && runtime.logger_errors == 1 && runtime.format_drops == 0);
	check_file(path, " [INFO] metrics schema=1 seq=1 ", 0, LISTENER_METRICS_LINE_COUNT - 1);
	CHECK(unlink(path) == 0 && unlink(archive) == 0 && rmdir(directory) == 0);
	return EXIT_SUCCESS;
}
