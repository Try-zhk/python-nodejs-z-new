#ifdef ARENA_TEST

#include "secure_arena.h"

#include <stddef.h>
#include <stdlib.h>

typedef struct test_page {
	void *base;
	size_t total;
	struct test_page *next;
} test_page;

static test_page *g_test_pages;

void *arena_test_alloc(void *opaque, size_t size)
{
	(void)opaque;
	return secure_arena_alloc(size);
}

void arena_test_free(void *opaque, void *ptr)
{
	(void)opaque;
	if (ptr == NULL)
		return;

	void *base = NULL;
	size_t total = secure_arena_wipe(ptr, &base);
	if (base == NULL || total == 0)
		return;

	test_page *page = malloc(sizeof(*page));
	if (page == NULL)
		return;
	page->base = base;
	page->total = total;
	page->next = g_test_pages;
	g_test_pages = page;
}

void arena_test_foreach(void (*fn)(const void *, size_t, void *), void *arg)
{
	for (test_page *p = g_test_pages; p != NULL; p = p->next)
		fn(p->base, p->total, arg);
}

#endif
