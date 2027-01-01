/*
 * route/activity.c: Stable listener-owned route activity slots on fork-excluded pages
 *
 * SPDX-License-Identifier: GPL-3.0-only
 * Copyright (C) 2020-2026 Bilin Tsui
 */

/* section: headers (library) */
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <unistd.h>

/* section: headers (self) */
#include "activity.h"

/* section: types */
typedef struct route_activity_slot {
	route_activity value;
	union {
		route_activity_page *page;
		struct route_activity_slot *next;
	} link;
} route_activity_slot;
/* The pool and slot are recovered from their initial members. The compiler aligns the flexible array for time64 as well. */
typedef struct {
	char prefix;
	route_activity_slot slot;
} route_activity_alignment;
struct route_activity_page {
	route_storage_mapping mapping;
	route_activity_page *previous;
	route_activity_page *next;
	route_activity_slot *free;
	size_t allocated;
	size_t used;
	route_activity_slot slots[];
};
typedef char route_activity_layout_check[offsetof(route_activity_pool, storage) == 0 && offsetof(route_activity_slot, value) == 0
	&& offsetof(route_activity_page, slots) % offsetof(route_activity_alignment, slot) == 0 && sizeof(route_activity_slot) % offsetof(route_activity_alignment, slot) == 0 ? 1 : -1];

/* section: functions (local) */
static void activity_page_add(route_activity_pool *pool, route_activity_page *page) {
	page->previous = NULL;
	page->next = pool->available;
	if (page->next != NULL) {
		page->next->previous = page;
	}
	pool->available = page;
}

static void activity_page_remove(route_activity_pool *pool, route_activity_page *page) {
	if (page->previous == NULL) {
		pool->available = page->next;
	} else {
		page->previous->next = page->next;
	}
	if (page->next != NULL) {
		page->next->previous = page->previous;
	}
}

static void activity_page_release(route_activity_pool *pool, route_activity_page *page) {
	activity_page_remove(pool, page);
	if (!route_storage_try_release(&page->mapping, ROUTE_STORAGE_ACTIVITY)) {
		activity_page_add(pool, page);
	}
}

/* section: functions (exported) */
route_storage_status route_activity_allocate(route_activity_pool *pool, route_activity **result) {
	if (pool == NULL || pool->capacity == 0 || result == NULL || *result != NULL) {
		errno = EINVAL;
		return ROUTE_STORAGE_MEMORY;
	}
	if (!route_storage_fork_allowed(&pool->storage)) {
		errno = pool->storage.diagnostics.advice_errno;
		return ROUTE_STORAGE_FATAL;
	}
	route_activity_page *page = pool->available;
	if (page == NULL) {
		void *base = NULL;
		route_storage_status status = route_storage_allocate(&pool->storage, ROUTE_STORAGE_ACTIVITY, pool->storage.page_size, &base);
		if (status != ROUTE_STORAGE_OK) {
			return status;
		}
		page = base;
		activity_page_add(pool, page);
	}
	route_activity_slot *slot = page->free;
	if (slot == NULL) {
		slot = &page->slots[page->allocated++];
	} else {
		page->free = slot->link.next;
	}
	if (++page->used == pool->capacity) {
		activity_page_remove(pool, page);
	}
	slot->link.page = page;
	slot->value = (route_activity){ .tables = 1 };
	*result = &slot->value;
	return ROUTE_STORAGE_OK;
}

size_t route_activity_page_capacity(size_t page_size) {
	size_t header = offsetof(route_activity_page, slots);
	return page_size > header ? (page_size - header) / sizeof(route_activity_slot) : 0;
}

void route_activity_pool_destroy(route_activity_pool *pool) {
	/* Normally only empty pages with a previous munmap failure remain. Never unmap a live slot. */
	route_activity_page *page = pool->available;
	while (page != NULL) {
		route_activity_page *next = page->next;
		if (page->used == 0) {
			activity_page_release(pool, page);
		}
		page = next;
	}
	route_storage_destroy(&pool->storage);
}

bool route_activity_pool_init(route_activity_pool *pool) {
	long page_size = sysconf(_SC_PAGESIZE);
	if (pool == NULL || page_size <= 0 || (uintmax_t)page_size > SIZE_MAX || route_activity_page_capacity((size_t)page_size) == 0) {
		errno = EINVAL;
		return false;
	}
	*pool = (route_activity_pool){ .storage.page_size = (size_t)page_size, .capacity = route_activity_page_capacity((size_t)page_size) };
	return true;
}

void route_activity_release(route_activity *activity) {
	if (activity == NULL || activity->tables != 0 || activity->workers != 0) {
		return;
	}
	route_activity_slot *slot = (route_activity_slot *)activity;
	route_activity_page *page = slot->link.page;
	route_activity_pool *pool = (route_activity_pool *)page->mapping.owner;
	if (page->used == pool->capacity) {
		activity_page_add(pool, page);
	}
	slot->link.next = page->free;
	page->free = slot;
	if (--page->used == 0) {
		activity_page_release(pool, page);
	}
}
