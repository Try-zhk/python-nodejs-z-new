#ifndef SECURE_ARENA_H
#define SECURE_ARENA_H

#include <stddef.h>

void secure_arena_init(void);
void *secure_arena_alloc(size_t size);
size_t secure_arena_wipe(void *ptr, void **base_out);
void secure_arena_free(void *ptr);
size_t secure_arena_peak(void);
size_t secure_arena_live(void);
size_t secure_arena_mlock_fail(void);
size_t secure_arena_wipeonfork_fail(void);
void secure_arena_vmlck_check(void);

#endif
