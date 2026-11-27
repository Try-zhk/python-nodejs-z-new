#!/usr/bin/env bash
#
# Local checks that need no network and no Go toolchain:
#
#   tools/check.sh            # vectors, generator drift, pack + verify round trip
#
# CI runs the same things plus the real arm64/x86_64 builds and the selftest.
set -euo pipefail

cd "$(dirname "$0")/.."

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "== python crypto mirror"
python3 tools/rtcrypto.py --selftest

echo "== gate logic"
cc -O2 -Wall -Wextra -std=c99 -Itools -o "$TMP/guard_logic_test" \
	tools/guard_logic_test.c tools/guard_logic.c
"$TMP/guard_logic_test"

echo "== C primitives"
cc -O2 -Wall -Wextra -std=c99 -Itools -o "$TMP/rtc_selftest" \
	tools/rtc_selftest.c tools/rtc.c
"$TMP/rtc_selftest"

echo "== string table is reproducible"
python3 tools/gen_guard_strings.py > "$TMP/guard_strings.h"
diff -u tools/guard_strings.h "$TMP/guard_strings.h"

echo "== AES-GCM helper"
cc -O2 -Wall -Wextra -Itools -Ithird_party/mbedtls/include \
	-Ithird_party/mbedtls/library -o "$TMP/gcm3" tools/gcm3.c \
	third_party/mbedtls/library/aes.c third_party/mbedtls/library/aesni.c \
	third_party/mbedtls/library/gcm.c third_party/mbedtls/library/constant_time.c \
	third_party/mbedtls/library/platform_util.c third_party/mbedtls/library/block_cipher.c \
	-maes -mpclmul -msse2 2>/dev/null || \
	cc -O2 -Wall -Wextra -Itools -Ithird_party/mbedtls/include \
		-Ithird_party/mbedtls/library -o "$TMP/gcm3" tools/gcm3.c \
		third_party/mbedtls/library/aes.c third_party/mbedtls/library/gcm.c \
		third_party/mbedtls/library/constant_time.c \
		third_party/mbedtls/library/platform_util.c \
		third_party/mbedtls/library/block_cipher.c

echo "== pack + independent decode"
head -c 240000 /dev/urandom > "$TMP/core.bin"
ZARG=(--no-compress)
if command -v zstd >/dev/null 2>&1; then
	ZARG=(--zstd "$(command -v zstd)")
fi
python3 tools/pack3.py --core "$TMP/core.bin" --outdir "$TMP/payload" \
	--gcm3 "$TMP/gcm3" "${ZARG[@]}"
python3 tools/verify_pack.py --dir "$TMP/payload" --core "$TMP/core.bin" \
	--gcm3 "$TMP/gcm3" "${ZARG[@]}"

echo "== launchers carry no markers"
python3 tools/audit.py app.py index.js

echo "OK: all local checks passed"
