#define _GNU_SOURCE

#include "secure_arena.h"

#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef MLOCK_ONFAULT
#define MLOCK_ONFAULT 0x01
#endif

#ifndef MADV_WIPEONFORK
#define MADV_WIPEONFORK 18
#endif

#if defined(ARENA_NO_WIPE) && !defined(ARENA_TEST)
#error "ARENA_NO_WIPE is a test-only build flag"
#endif

#define ARENA_ALIGN 16

typedef struct {
	size_t size;
} arena_header;

typedef char arena_header_size_check[
	sizeof(arena_header) <= ARENA_ALIGN ? 1 : -1];

static size_t g_live;
static size_t g_peak;
static size_t g_locked;
static size_t g_mlock_fail;
static size_t g_dontdump_fail;
static size_t g_wipeonfork_fail;
static int g_initialized;

static void raise_memlock_limit(void)
{
	struct rlimit rl;
	if (getrlimit(RLIMIT_MEMLOCK, &rl) != 0)
		return;
	if (rl.rlim_cur >= rl.rlim_max)
		return;
	rl.rlim_cur = rl.rlim_max;
	(void)setrlimit(RLIMIT_MEMLOCK, &rl);
}

static int lock_region(void *addr, size_t len)
{
	if (mlock(addr, len) == 0) {
		g_locked += len;
		return 0;
	}
#ifdef SYS_mlock2
	if (syscall(SYS_mlock2, addr, len, MLOCK_ONFAULT) == 0)
		return 0;
#endif
	g_mlock_fail++;
	return -1;
}

static void protect_region(void *addr, size_t len)
{
	if (madvise(addr, len, MADV_DONTDUMP) != 0)
		g_dontdump_fail++;
	if (madvise(addr, len, MADV_WIPEONFORK) != 0)
		g_wipeonfork_fail++;
}

void secure_arena_init(void)
{
	if (g_initialized)
		return;
	g_initialized = 1;
	raise_memlock_limit();
}

void *secure_arena_alloc(size_t size)
{
	if (size > SIZE_MAX - ARENA_ALIGN)
		return NULL;
	size_t total = ARENA_ALIGN + size;
	void *base = mmap(NULL, total, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (base == MAP_FAILED)
		return NULL;
	((arena_header *)base)->size = size;
	(void)lock_region(base, total);
	protect_region(base, total);
	g_live += size;
	if (g_live > g_peak)
		g_peak = g_live;
	return (char *)base + ARENA_ALIGN;
}

size_t secure_arena_wipe(void *ptr, void **base_out)
{
	if (ptr == NULL)
		return 0;
	void *base = (char *)ptr - ARENA_ALIGN;
	size_t size = ((arena_header *)base)->size;
	size_t total = ARENA_ALIGN + size;
	if (base_out != NULL)
		*base_out = base;
#ifndef ARENA_NO_WIPE
	explicit_bzero(base, total);
#endif
	(void)munlock(base, total);
	g_live -= size;
	return total;
}

void secure_arena_free(void *ptr)
{
	void *base = NULL;
	size_t total = secure_arena_wipe(ptr, &base);
	if (total == 0)
		return;
	(void)munmap(base, total);
}

size_t secure_arena_peak(void)
{
	return g_peak;
}

size_t secure_arena_live(void)
{
	return g_live;
}

size_t secure_arena_mlock_fail(void)
{
	return g_mlock_fail;
}

size_t secure_arena_wipeonfork_fail(void)
{
	return g_wipeonfork_fail;
}

void secure_arena_vmlck_check(void)
{
	FILE *f = fopen("/proc/self/status", "r");
	if (f == NULL)
		return;
	char line[256];
	unsigned long kb = 0;
	while (fgets(line, sizeof(line), f) != NULL) {
		if (sscanf(line, "VmLck: %lu kB", &kb) == 1)
			break;
	}
	fclose(f);
	if (g_mlock_fail != 0)
		fprintf(stderr,
			"loader: warning: mlock/mlock2 failed for %zu arena page(s)\n",
			g_mlock_fail);
	if (kb * 1024UL < (unsigned long)g_locked)
		fprintf(stderr,
			"loader: warning: VmLck=%lu kB, expected at least %zu bytes\n",
			kb, g_locked);
	if (g_dontdump_fail != 0)
		fprintf(stderr,
			"loader: warning: MADV_DONTDUMP failed for %zu arena page(s)\n",
			g_dontdump_fail);
	if (g_wipeonfork_fail != 0)
		fprintf(stderr,
			"loader: warning: MADV_WIPEONFORK failed for %zu arena page(s)\n",
			g_wipeonfork_fail);
}
