#define _GNU_SOURCE
#define ZSTD_STATIC_LINKING_ONLY

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <zstd.h>

#include "secure_arena.h"

#define HASH_SKIP 0

typedef struct {
	const unsigned char *plain;
	size_t plain_len;
	uint32_t *table;
	size_t slots;
	size_t pages;
	size_t bytes;
	size_t nonzero;
	size_t matches;
} scan_state;

static unsigned char *read_file(const char *path, size_t *len)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		perror(path);
		return NULL;
	}
	off_t end = lseek(fd, 0, SEEK_END);
	if (end < 0 || lseek(fd, 0, SEEK_SET) < 0) {
		perror("lseek");
		close(fd);
		return NULL;
	}
	*len = (size_t)end;
	unsigned char *buf = malloc(*len);
	if (buf == NULL) {
		close(fd);
		return NULL;
	}
	size_t off = 0;
	while (off < *len) {
		ssize_t n = read(fd, buf + off, *len - off);
		if (n <= 0) {
			perror("read");
			free(buf);
			close(fd);
			return NULL;
		}
		off += (size_t)n;
	}
	close(fd);
	return buf;
}

static int zero16(const unsigned char *p)
{
	uint64_t a, b;
	memcpy(&a, p, sizeof(a));
	memcpy(&b, p + sizeof(a), sizeof(b));
	return a == 0 && b == 0;
}

static uint64_t hash16(const unsigned char *p)
{
	uint64_t h = 1469598103934665603ULL;
	for (size_t i = 0; i < 16; i++) {
		h ^= p[i];
		h *= 1099511628211ULL;
	}
	return h;
}

static void build_table(scan_state *s)
{
	s->slots = 1;
	while (s->slots < s->plain_len)
		s->slots <<= 1;
	s->table = calloc(s->slots, sizeof(*s->table));
	if (s->table == NULL) {
		fprintf(stderr, "calloc table failed\n");
		exit(1);
	}
	size_t windows = s->plain_len >= 16 ? s->plain_len - 15 : 0;
	for (size_t i = 0; i < windows; i++) {
		const unsigned char *p = s->plain + i;
		if (zero16(p))
			continue;
		size_t idx = (size_t)hash16(p) & (s->slots - 1);
		while (s->table[idx] != 0) {
			uint32_t prev = s->table[idx] - 1;
			if (memcmp(s->plain + prev, p, 16) == 0)
				break;
			idx = (idx + 1) & (s->slots - 1);
		}
		if (s->table[idx] == 0)
			s->table[idx] = (uint32_t)(i + 1);
	}
}

static void scan_page(const void *base, size_t total, void *arg)
{
	scan_state *s = arg;
	const unsigned char *p = base;
	s->pages++;
	s->bytes += total;
	for (size_t i = 0; i < total; i++) {
		if (p[i] != 0)
			s->nonzero++;
	}
	if (total < 16)
		return;
	for (size_t i = 0; i + 16 <= total; i++) {
		const unsigned char *q = p + i;
		if (zero16(q))
			continue;
		size_t idx = (size_t)hash16(q) & (s->slots - 1);
		while (s->table[idx] != 0) {
			uint32_t prev = s->table[idx] - 1;
			if (memcmp(s->plain + prev, q, 16) == 0) {
				s->matches++;
				if (s->matches <= 16) {
					fprintf(stderr,
						"plaintext match in arena page=%p off=%zu plain_off=%u\n",
						base, i, prev);
				}
				break;
			}
			idx = (idx + 1) & (s->slots - 1);
		}
	}
}

void *arena_test_alloc(void *opaque, size_t size);
void arena_test_free(void *opaque, void *ptr);
void arena_test_foreach(void (*fn)(const void *, size_t, void *), void *arg);

static int stream_once(const unsigned char *src, size_t src_len,
		       size_t expected, ZSTD_customMem cm)
{
	ZSTD_inBuffer in = {src, src_len, 0};
	unsigned char out[64 * 1024];
	size_t total = 0;
	ZSTD_DStream *ds = ZSTD_createDStream_advanced(cm);
	if (ds == NULL)
		return -1;
	size_t rc = ZSTD_DCtx_setParameter(ds, ZSTD_d_windowLogMax, 21);
	if (ZSTD_isError(rc)) {
		fprintf(stderr, "set windowLogMax: %s\n", ZSTD_getErrorName(rc));
		ZSTD_freeDStream(ds);
		return -1;
	}
	rc = ZSTD_initDStream(ds);
	if (ZSTD_isError(rc)) {
		fprintf(stderr, "init: %s\n", ZSTD_getErrorName(rc));
		ZSTD_freeDStream(ds);
		return -1;
	}
	while (in.pos < in.size) {
		ZSTD_outBuffer output = {out, sizeof(out), 0};
		rc = ZSTD_decompressStream(ds, &output, &in);
		if (ZSTD_isError(rc)) {
			fprintf(stderr, "decompress: %s\n", ZSTD_getErrorName(rc));
			ZSTD_freeDStream(ds);
			return -1;
		}
		total += output.pos;
		if (rc == 0)
			break;
	}
	ZSTD_freeDStream(ds);
	if (in.pos != in.size || total != expected) {
		fprintf(stderr, "bad stream input=%zu/%zu output=%zu/%zu\n",
			in.pos, in.size, total, expected);
		return -1;
	}
	return 0;
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s payload.zst plaintext\n", argv[0]);
		return 2;
	}
	size_t payload_len = 0;
	size_t plain_len = 0;
	unsigned char *payload = read_file(argv[1], &payload_len);
	unsigned char *plain = read_file(argv[2], &plain_len);
	if (payload == NULL || plain == NULL)
		return 1;

	secure_arena_init();
	ZSTD_customMem cm = {arena_test_alloc, arena_test_free, NULL};
	if (stream_once(payload, payload_len, plain_len, cm) != 0)
		return 1;

	scan_state state = {plain, plain_len, NULL, 0, 0, 0, 0, 0};
	build_table(&state);
	arena_test_foreach(scan_page, &state);

	printf("arena_pages=%zu arena_bytes=%zu arena_nonzero=%zu "
	       "plaintext_windows=%zu matches=%zu\n",
	       state.pages, state.bytes, state.nonzero,
	       plain_len >= 16 ? plain_len - 15 : 0, state.matches);
	if (state.nonzero != 0 || state.matches != 0) {
		fprintf(stderr, "FAIL: arena still contains plaintext bytes\n");
		return 1;
	}
	printf("OK: no plaintext 16-byte substring found in arena\n");
	free(state.table);
	free(payload);
	free(plain);
	return 0;
}
