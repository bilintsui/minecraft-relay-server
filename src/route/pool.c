/*
 * route/pool.c: Stable slots for dynamic objects in one route generation
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2027 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stdint.h>
#include <string.h>

/* section: headers (self) */
#include "pool.h"

/* section: defines */
#define POOL_MEDIUM_BYTES (16U * 1024U)
#define POOL_LARGE_BYTES (64U * 1024U)

/* section: functions (local) */
static void pool_attach(route_pool_block **head, route_pool_block *block) {
	block->previous = NULL;
	block->next = *head;
	if (*head != NULL) {
		(*head)->previous = block;
	}
	*head = block;
}

static void pool_detach(route_pool_block **head, route_pool_block *block) {
	if (block->previous == NULL) {
		*head = block->next;
	} else {
		block->previous->next = block->next;
	}
	if (block->next != NULL) {
		block->next->previous = block->previous;
	}
}

static bool pool_grow(route_pool *pool) {
	size_t page = pool->storage->page_size;
	size_t bytes = pool->last_size == 0 ? page : (pool->last_size < POOL_MEDIUM_BYTES ? POOL_MEDIUM_BYTES : POOL_LARGE_BYTES);
	if (page == 0 || pool->offset < sizeof(route_pool_block) || pool->stride < sizeof(route_pool_link) || pool->link_offset > pool->stride - sizeof(route_pool_link)) {
		return false;
	}
	size_t padding = (page - bytes % page) % page;
	if (padding > SIZE_MAX - bytes) {
		return false;
	}
	bytes += padding;
	if (bytes < pool->offset || bytes - pool->offset < pool->stride) {
		return false;
	}
	void *base = NULL;
	if (route_storage_allocate(pool->storage, pool->kind, bytes, &base) != ROUTE_STORAGE_OK) {
		return false;
	}
	route_pool_block *block = base;
	block->capacity = (bytes - pool->offset) / pool->stride;
	pool->last_size = bytes;
	pool_attach(&pool->available, block);
	return true;
}

static route_pool_link *pool_link(const route_pool *pool, void *slot) {
	return (route_pool_link *)((unsigned char *)slot + pool->link_offset);
}

static void pool_list_destroy(route_pool_block *block, route_storage_kind kind) {
	while (block != NULL) {
		route_pool_block *next = block->next;
		route_storage_release(&block->mapping, kind);
		block = next;
	}
}

/* section: functions (exported) */
void *route_pool_allocate(route_pool *pool) {
	/* Even a spare slot cannot be used after a failed exclusion and rollback. */
	if (!route_storage_fork_allowed(pool->storage)) {
		errno = pool->storage->diagnostics.advice_errno;
		return NULL;
	}
	if (pool->available == NULL && !pool_grow(pool)) {
		return NULL;
	}
	route_pool_block *block = pool->available;
	void *slot = block->returned;
	if (slot != NULL) {
		block->returned = pool_link(pool, slot)->next;
		memset(slot, 0, pool->stride);
	} else {
		slot = (unsigned char *)block + pool->offset + block->initialized++ * pool->stride;
	}
	pool_link(pool, slot)->block = block;
	if (++block->live == block->capacity) {
		pool_detach(&pool->available, block);
		pool_attach(&pool->full, block);
	}
	return slot;
}

void route_pool_destroy(route_pool *pool) {
	pool_list_destroy(pool->available, pool->kind);
	pool_list_destroy(pool->full, pool->kind);
	pool->available = NULL;
	pool->full = NULL;
	pool->last_size = 0;
}

void route_pool_release(route_pool *pool, void *object) {
	route_pool_link *link = pool_link(pool, object);
	route_pool_block *block = link->block;
	if (block->live == block->capacity) {
		pool_detach(&pool->full, block);
		pool_attach(&pool->available, block);
	}
	link->next = block->returned;
	block->returned = object;
	if (--block->live == 0) {
		pool_detach(&pool->available, block);
		if (!route_storage_try_release(&block->mapping, pool->kind)) {
			pool_attach(&pool->available, block);
		} else if (pool->available == NULL && pool->full == NULL) {
			pool->last_size = 0;
		}
	}
}
