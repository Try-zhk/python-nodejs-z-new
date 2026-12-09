#!/usr/bin/env bash
#
# Build the runtime library with the hardening pipeline applied.
#
#   ./build.sh                        # -> librt-core-x86.so (or arm, by host arch)
#   OUT=librt-core-arm.so ./build.sh
#   GARBLE=0 ./build.sh               # plain build, no obfuscation
#
# Run pack.sh after this to produce the small final librt-*.so loader.
#
# Pipeline:
#   1. garble build  - obfuscates package paths and identifiers, which is what
#                      removes the bulk of the vendor strings and the module
#                      list from the binary.
#   2. tools/scrub.py - zeroes the .go.buildinfo section (so `go version -m`
#                       prints nothing) and rewrites the last vendor markers.
#   3. verification  - asserts the markers are gone and the C ABI still works.
#
# `with_acme` is intentionally absent: this runtime only ever writes self-signed
# certificates, and the ACME provider registry is empty, so the tag would pull
# in certmagic/libdns for nothing.
#
set -euo pipefail

cd "$(dirname "$0")"

# 兼容性下限。
#
# GOAMD64 管的是 Go 编译器生成的代码；C 侧的指令要靠 CGO_CFLAGS 单独约束。
# 两个都要设：x_cgo_sigaction 里的 memset 会被 gcc 向量化成 vpxor，那是编译期
# 就焊进产物的 AVX 指令，Go 那一侧的任何开关都管不到它。加载时 Go 运行时第一件
# 事就是装信号处理器，第一条 vpxor 就 SIGILL，隧道代码一行都跑不到。
#
# -march=x86-64 把目标降到基线（SSE2），-mno-avx/-mno-avx2 显式排除向量路径。
# -maes 保留：AES-NI 是 2008 年后的 CPU 都有的特性，QUIC 握手依赖它。
export GOAMD64="${GOAMD64:-v1}"
export GOARM64="${GOARM64:-v8.0}"
# 只在 x86 上设 CGO_CFLAGS：aarch64 的 gcc 不认识 -maes / -mno-avx，
# 直接报 unrecognized command-line option。
if [ "$(go env GOARCH)" = "amd64" ]; then
	export CGO_CFLAGS="${CGO_CFLAGS:--O2 -march=x86-64 -maes -mno-avx -mno-avx2}"
fi

TAGS="${TAGS:-with_quic with_utls}"
ARCH="$(go env GOARCH)"
case "$ARCH" in
amd64) ARCH=x86 ;;
arm64) ARCH=arm ;;
esac
OUT="${OUT:-librt-core-${ARCH}.so}"
GARBLE="${GARBLE:-1}"
GARBLE_LITERALS="${GARBLE_LITERALS:-0}"
SEED="${SEED:-}"
LDFLAGS="${LDFLAGS:--s -w -buildid=}"
# Only rt0/rt1/rt2 stay global in the core: a recovered payload should
# carry no _cgoexp_* wrappers and no service_* names in .dynsym.
# cgo runs the external linker from a temp dir, so the script path has to be
# absolute or ld cannot find it.
EXPORT_MAP="${EXPORT_MAP:-$PWD/tools/core_exports.map}"
LDFLAGS="$LDFLAGS -extldflags=-Wl,--version-script=$EXPORT_MAP"

# with_reality_server was merged into with_utls in sing-box 1.14; keeping it
# makes the build fail on purpose.
case " $TAGS " in
*" with_reality_server "*)
	echo "FATAL: with_reality_server is a removed tag (merged into with_utls)." >&2
	exit 1
	;;
esac

mkdir -p "$(dirname "$OUT")"

DEFAULTS_FILE="build_defaults_generated.go"
trap 'rm -f "$DEFAULTS_FILE"' EXIT
if [ -n "${BUILD_DEFAULTS_B64:-}" ]; then
	python3 - "$BUILD_DEFAULTS_B64" >"$DEFAULTS_FILE" <<'PY'
import base64
import json
import sys

try:
    raw = base64.b64decode(sys.argv[1], validate=True)
    values = json.loads(raw.decode("utf-8"))
except Exception as exc:
    raise SystemExit("FATAL: invalid BUILD_DEFAULTS_B64: %s" % exc)
if not isinstance(values, dict):
    raise SystemExit("FATAL: BUILD_DEFAULTS_B64 must encode a JSON object")
for key, value in values.items():
    if not isinstance(key, str) or not isinstance(value, str):
        raise SystemExit("FATAL: BUILD_DEFAULTS_B64 keys and values must be strings")
print("package main")
print()
print("func init() {")
print("\tloadBuildDefaults(%s)" % json.dumps(sys.argv[1]))
print("}")
PY
else
	printf 'package main\n\nfunc init() {}\n' >"$DEFAULTS_FILE"
fi

build_plain() {
	echo "building (plain) with tags: $TAGS"
	CGO_ENABLED=1 go build -buildmode=c-shared -trimpath -buildvcs=false \
		-tags "$TAGS" -ldflags="$LDFLAGS" -o "$OUT" .
}

build_garbled() {
	local garble_bin
	garble_bin="$(command -v garble || true)"
	if [ -z "$garble_bin" ]; then
		echo "FATAL: garble not found. Install with:" >&2
		echo "       go install mvdan.cc/garble@v0.18.0" >&2
		echo "       (it needs Go >= 1.27; set GARBLE=0 to skip obfuscation)" >&2
		exit 1
	fi

	local seed_args=()
	if [ -n "$SEED" ]; then
		seed_args=(-seed="$SEED")
	else
		seed_args=(-seed=random)
	fi

	local obf_args=(-tiny)
	if [ "$GARBLE_LITERALS" = "1" ]; then
		obf_args+=(-literals)
	fi

	echo "building (garble) with tags: $TAGS"
	CGO_ENABLED=1 garble "${obf_args[@]}" "${seed_args[@]}" build -buildmode=c-shared -trimpath -buildvcs=false \
		-tags "$TAGS" -ldflags="$LDFLAGS" -o "$OUT" .
}

if [ "$GARBLE" = "1" ]; then
	build_garbled
else
	build_plain
fi

# Post-processing: drop the dependency list and the residual vendor markers.
python3 tools/scrub.py "$OUT"

# `.go.buildinfo` must be gone, otherwise `go version -m` prints the whole
# module graph again.
if go version -m "$OUT" 2>/dev/null | grep -q 'github.com/sagernet'; then
	echo "FATAL: buildinfo still leaks the module list in $OUT" >&2
	exit 1
fi

# The C ABI is what the launchers bind to; make sure obfuscation kept it.
for sym in rt0 rt1 rt2 rt3; do
	if ! nm -D --defined-only "$OUT" 2>/dev/null | grep -qw "$sym"; then
		echo "FATAL: $sym missing from $OUT (obfuscation broke the C ABI)" >&2
		exit 1
	fi
done
if nm -D --defined-only "$OUT" 2>/dev/null | grep -qw service_start; then
	echo "FATAL: old service_* ABI still exported from $OUT" >&2
	exit 1
fi

# cgo writes the C header next to the working directory; it is a build
# artifact, not something the launchers need.
rm -f .h

echo "OK: $OUT ($(du -h "$OUT" | cut -f1))"