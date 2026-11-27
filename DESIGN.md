# Loader design bounds

The shipped `librt-*.so` is a C ABI shim. It carries the core inside a payload
container, materialises the core in memory, and `dlopen()`s it from a sealed
memfd. The core is never stored as an ELF anywhere on disk and never appears as
a readable string inside the shim.

## Compile-time policy locks

| Item | Value | Where |
|---|---:|---|
| Compression window | `--long=21` (2 MiB) | `pack.sh` |
| Decompression window limit | `ZSTD_D_WINDOW_LOG_MAX=21` | `tools/loader.c` |
| Outer layer | AES-256-GCM (mbedtls, streaming, full-tag verify) | `tools/gcm3.c`, `tools/loader.c` |
| Middle layer | ChaCha20-Poly1305 (RFC 8439) | `tools/rtc.c` |
| Inner layer | ChaCha20 stream whitening | `tools/rtc.c` |
| Key length | 32 bytes per layer, 3 keys per build | `tools/pack3.py` |
| Nonce / tag | 12 / 16 bytes, per-build random | `tools/pack3.py` |
| Segment count | 4, shuffled, junk tails, no magic and no length on disk | `tools/pack3.py` |
| Memfd seals | `WRITE\|SHRINK\|GROW\|SEAL` | `tools/loader.c` |

`ZSTD_D_WINDOW_LOG_MAX` is part of the payload contract: a payload compressed
with a larger window is rejected with `ZSTD_frameParameter_windowTooLarge`. The
number is duplicated only at the two policy points above.

Nothing in the container is stable between builds. The master key, salt,
nonces, segment boundaries, segment order, junk tails and both mask tables are
generated per build by `pack.sh`, and every parameter the loader needs is
compiled in as masked bytes (see `tools/pack3.py`, `payload_material.h`).

## Plaintext residence bounds

| Phase | Bound | Notes |
|---|---|---|
| Decoded payload buffer | one arena allocation, size of the packed blob | `secure_arena_alloc`, `mlock` best effort |
| Working set | packed blob + inner buffer (freed before `dlopen`) | Both wiped before release |
| Key | one locked page | Assembled from masked shards, wiped after key derivation |
| Stream buffers | 2 × 64 KiB | zstd in/out, from the secure arena |
| Decrypted core | sealed memfd | Written by the loader, sealed before `dlopen()`, not mapped by the loader |

The decode pipeline is a flattened state machine, so "where is the plaintext" is
not a straight line in the disassembly: the outer plaintext buffer is allocated
only in the state that consumes it and is wiped in the same state.

## Environment checks

`tools/guard.c` runs before anything is decrypted. It is deliberately
conservative:

* debugger/instrumentation evidence vetoes the run: `TracerPid` set,
  `PTRACE_TRACEME` refused, a known instrumentation module in
  `/proc/self/maps`, `LD_PRELOAD`/`LD_AUDIT`/`LD_DEBUG` set, or an injection
  marker in `/proc/self/environ`;
* virtualisation alone does **not** veto the run. The production hosts are VPS
  guests themselves, so a hypervisor flag or a small cgroup is recorded in the
  flags word (`rt_flags()`) and nothing else happens. A veto on those signals
  would take real deployments down;
* when the gate does not pass, the loader stays dormant: it returns a generic
  "unavailable" error and never creates a memfd, so an observer sees a shared
  object that refuses to initialise on that host.

After the core has read its configuration, sensitive environment values are
zeroed in the environ block itself (loader side) and the same is done by the
core (`stealth_linux.go`), so `/proc/<pid>/environ`, a core dump or a support
bundle no longer carries tokens.

## Security properties and limits

- Secure arena mappings use `mlock` (falling back to `mlock2(MLOCK_ONFAULT)`),
  `MADV_DONTDUMP`, and `MADV_WIPEONFORK`.
- `RLIMIT_CORE=0` and `PR_SET_DUMPABLE=0` are process-wide best effort; root,
  `CAP_SYS_PTRACE`, kernel dumps, swap, hibernation and hypervisor snapshots are
  outside this boundary.
- The per-build keys remain extractable from the loader: these measures raise the
  cost of runtime recovery and of offline pattern matching, they are not a
  cryptographic secret store.
- `dlopen` requires the full core to be resident in the memfd. An observer with
  root on the host can read it; the goal is that nothing on disk, in the
  process table or in the environment says what this process is.
- Seals are a memfd-only guarantee; the fallback path (when `memfd_create()` is
  unavailable) writes to `/dev/shm` or `/tmp` and unlinks immediately.
