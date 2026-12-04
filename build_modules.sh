#!/usr/bin/env bash
#
# build_modules.sh -- build the three-module layout.
#
#   ./build_modules.sh            # x86 host
#   ARCH=arm ./build_modules.sh   # aarch64 (needs the cross toolchain)
#
# Produces, in build/modules-<arch>/:
#
#   librt-core-<arch>.so   the sing-box engine (from ./build.sh)
#   librt-tun-<arch>.so    embedded cloudflared client (tunnelwrap/)
#   librt-stl-<arch>.so    environment scrub + hardening (stealthwrap/)
#
# then packs all three into the single launcher-facing librt-<arch>.so that the
# Python and Node launchers load. Each module keeps its own key material; see
# tools/pack_modules.py.
#
set -euo pipefail

cd "$(dirname "$0")"

ARCH="${ARCH:-$(uname -m)}"
case "$ARCH" in
x86_64 | amd64) ARCH=x86 ;;
aarch64 | arm64) ARCH=arm ;;
esac

WORK="${WORK:-build/modules-${ARCH}}"
OUT="${OUT:-librt-${ARCH}.so}"
GARBLE="${GARBLE:-1}"
SKIP_CORE="${SKIP_CORE:-0}"

MOD_CFLAGS="-O2 -fPIC -shared -s -trimpath"
MOD_CFLAGS="$MOD_CFLAGS -fvisibility=hidden -Wl,-z,relro,-z,now,-z,noexecstack"

for tool in cc python3 go; do
	command -v "$tool" >/dev/null 2>&1 || {
		echo "FATAL: $tool not found" >&2
		exit 1
	}
done

ZSTD_BIN="${ZSTD_BIN:-$(command -v zstd || true)}"
[ -n "$ZSTD_BIN" ] || {
	echo "FATAL: zstd not found (apt-get install -y zstd)" >&2
	exit 1
}

mkdir -p "$WORK"

# Every module includes tools/rt_abi.h. The build copies it next to each module
# so the module trees stay self-contained and can be compiled on their own.
cp tools/rt_abi.h "$WORK/rt_abi.h"

# ---------------------------------------------------------------------------
# mbedtls + the gcm3 helper (shared by the pack step and the verification)
# ---------------------------------------------------------------------------
echo "== mbedtls (AES-GCM only)"
MB_CFLAGS="-O2 -Ithird_party/mbedtls/include -Ithird_party/mbedtls/library"
bash tools/build_mbedtls.sh "$WORK/libmbedtls-lrt.a"

echo "== gcm3"
# shellcheck disable=SC2086
cc $MB_CFLAGS -o "$WORK/gcm3" tools/gcm3.c "$WORK/libmbedtls-lrt.a"

# ---------------------------------------------------------------------------
# module 0: core
# ---------------------------------------------------------------------------
CORE="./librt-core-${ARCH}.so"
if [ "$SKIP_CORE" = "1" ] && [ -f "$CORE" ]; then
	echo "== core (reusing $CORE)"
else
	echo "== core (build.sh)"
	OUT="librt-core-${ARCH}.so" GARBLE="$GARBLE" ./build.sh
fi
[ -f "$CORE" ] || {
	echo "FATAL: core build did not produce $CORE" >&2
	exit 1
}
cp "$CORE" "$WORK/librt-core-${ARCH}.so"

# ---------------------------------------------------------------------------
# module 1: tunnel
# ---------------------------------------------------------------------------
echo "== tunnel (tunnelwrap -> librt-tun-${ARCH}.so)"
(
	cd tunnelwrap
	# tunnelwrap owns its go.mod with pinned cloudflared replaces; building it
	# from its own directory is what keeps those pins in force.
	CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -buildvcs=false \
		-ldflags="-s -w -buildid=" \
		-o "../$WORK/librt-tun-${ARCH}.so" .
)
[ -f "$WORK/librt-tun-${ARCH}.so" ] || {
	echo "FATAL: tunnel module build failed" >&2
	exit 1
}

# ---------------------------------------------------------------------------
# module 2: stealth
# ---------------------------------------------------------------------------
echo "== stealth (stealthwrap -> librt-stl-${ARCH}.so)"
(
	cd stealthwrap
	CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -buildvcs=false \
		-ldflags="-s -w -buildid=" \
		-o "../$WORK/librt-stl-${ARCH}.so" .
)
[ -f "$WORK/librt-stl-${ARCH}.so" ] || {
	echo "FATAL: stealth module build failed" >&2
	exit 1
}

# ---------------------------------------------------------------------------
# ABI gate: every module must export exactly what rt_abi.h declares
# ---------------------------------------------------------------------------
echo "== ABI check"
check_syms() {
	local lib="$1"
	shift
	for sym in "$@"; do
		if ! nm -D --defined-only "$lib" 2>/dev/null | grep -qw "$sym"; then
			echo "FATAL: $sym missing from $(basename "$lib")" >&2
			exit 1
		fi
	done
	echo "  $(basename "$lib"): $* OK"
}
check_syms "$WORK/librt-core-${ARCH}.so" service_start service_stop service_diag
check_syms "$WORK/librt-tun-${ARCH}.so" rt_tun_probe rt_tun_start rt_tun_stop rt_tun_host
check_syms "$WORK/librt-stl-${ARCH}.so" rt_stl_probe rt_stl_boot rt_stl_get rt_stl_scrub

# ---------------------------------------------------------------------------
# pack: three independent envelopes
# ---------------------------------------------------------------------------
echo "== pack modules"
python3 tools/pack_modules.py \
	--core "$WORK/librt-core-${ARCH}.so" \
	--tunnel "$WORK/librt-tun-${ARCH}.so" \
	--stealth "$WORK/librt-stl-${ARCH}.so" \
	--outdir "$WORK/payload" \
	--gcm3 "$WORK/gcm3" \
	--zstd "$ZSTD_BIN"

echo "== verify (independent decode of every module)"
python3 tools/verify_modules.py \
	--dir "$WORK/payload" \
	--core "$WORK/librt-core-${ARCH}.so" \
	--tunnel "$WORK/librt-tun-${ARCH}.so" \
	--stealth "$WORK/librt-stl-${ARCH}.so" \
	--gcm3 "$WORK/gcm3" \
	--zstd "$ZSTD_BIN"

# ---------------------------------------------------------------------------
# link the multi-module loader
# ---------------------------------------------------------------------------
echo "== module objects"
(
	cd "$WORK/payload"
	for k in 0 1 2; do
		ld -r -b binary -o "$WORK/m$k.o" "m$k.bin"
	done
)

echo "== link loader_multi"
cc -O2 -fPIC -shared -s \
	-fvisibility=hidden \
	-fno-asynchronous-unwind-tables -fno-unwind-tables \
	-fstack-protector-strong -D_FORTIFY_SOURCE=2 \
	-DLOADER_MODULE_COUNT=3 \
	-I"$WORK/payload" \
	-Itools \
	-Ithird_party/mbedtls/include \
	-Ithird_party/mbedtls/library \
	-Wl,-z,relro,-z,now,-z,noexecstack \
	-Wl,--exclude-libs,ALL \
	-Wl,--build-id=none \
	-Wl,-soname,libjpeg-turbo.so.8 \
	-Wl,--version-script=tools/exports.map \
	-o "$OUT" \
	tools/loader_multi.c tools/secure_arena.c \
	"$WORK/m0.o" "$WORK/m1.o" "$WORK/m2.o" \
	"$WORK/libmbedtls-lrt.a" \
	-Wl,-Bstatic -lzstd -Wl,-Bdynamic -ldl -pthread

echo "== postprocess + audit"
python3 tools/postprocess.py "$OUT" --require-tools

# The reserved words are build secrets; the verifier has already consumed them.
rm -f "$WORK/payload/meta.json"

echo
echo "multi-module build OK"
echo "  core    $(stat -c%s "$WORK/librt-core-${ARCH}.so") bytes"
echo "  tunnel  $(stat -c%s "$WORK/librt-tun-${ARCH}.so") bytes"
echo "  stealth $(stat -c%s "$WORK/librt-stl-${ARCH}.so") bytes"
echo "  loader  $(stat -c%s "$OUT") bytes  ($OUT)"
