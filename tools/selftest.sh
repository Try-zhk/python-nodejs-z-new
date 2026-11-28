#!/usr/bin/env bash
#
# Offline selftest: loads the built library through ctypes and exercises the
# start / subscription / stop paths with a stub tunnel client. No network is
# required and no real client is downloaded.
#
#   SO=/path/to/librt-x86.so PORT=18099 ./tools/selftest.sh
#
set -euo pipefail

cd "$(dirname "$0")/.."

SO="${SO:-$(pwd)/librt-x86.so}"
PORT="${PORT:-18099}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

cc -O2 -Wall -Wextra -o "$TMP/stub_client" tools/stub_client.c

# A build made with enable_argo=false has DISABLE_ARGO baked into the payload,
# so the runtime can never start a tunnel: the tunnel phases are skipped and the
# no-tunnel property is asserted instead.
ARGO_ENABLED="${ARGO_ENABLED:-true}"

# The environment is exported by the shell, not only by Python: the Go runtime
# of a c-shared library is initialised at dlopen and is most reliable when the
# values were already present when the interpreter started.
if [ "$ARGO_ENABLED" = "false" ]; then
	echo "selftest: no-tunnel build, tunnel phases skipped"
	APP_BASE_DIR="$TMP/disabled" \
		SERVER_PORT="$((PORT + 1))" \
		DISABLE_ARGO="true" \
		SERVER_IP="203.0.113.10" \
		CFIP="203.0.113.10" \
		SUB_PATH="selftest" \
		SUB_FILE="0" \
		AS_TAG="example.com-US" \
		HY2_OBFS="false" \
		TG_NOTIFY="0" \
		python3 tools/selftest.py \
			--lib "$SO" \
			--port "$((PORT + 1))" \
			--work "$TMP/disabled" \
			--disable-argo

	# The whole point of a no-tunnel build: the Cloudflare client is never
	# fetched and never materialised on disk.
	if [ -e "$TMP/disabled/.c9" ]; then
		echo "FAIL: no-tunnel build materialised the tunnel client (.c9)" >&2
		exit 1
	fi
	echo "OK: no-tunnel build did not touch the tunnel client"
	echo "OK: all selftest paths passed"
	exit 0
fi

echo "selftest: quick tunnel via stub client"
APP_BASE_DIR="$TMP/quick" \
	SERVER_PORT="$PORT" \
	TUNNEL_BIN="$TMP/stub_client" \
	SERVER_IP="203.0.113.10" \
	CFIP="203.0.113.10" \
	SUB_PATH="selftest" \
	SUB_FILE_TTL="3" \
	AS_TAG="example.com-US" \
	HY2_OBFS="false" \
	TG_NOTIFY="0" \
	python3 tools/selftest.py \
		--lib "$SO" \
		--port "$PORT" \
		--work "$TMP/quick" \
		--stub "$TMP/stub_client"

echo "selftest: tunnel disabled"
APP_BASE_DIR="$TMP/disabled" \
	SERVER_PORT="$((PORT + 1))" \
	DISABLE_ARGO="true" \
	SERVER_IP="203.0.113.10" \
	CFIP="203.0.113.10" \
	SUB_PATH="selftest" \
	SUB_FILE="0" \
	AS_TAG="example.com-US" \
	HY2_OBFS="false" \
	TG_NOTIFY="0" \
	python3 tools/selftest.py \
		--lib "$SO" \
		--port "$((PORT + 1))" \
		--work "$TMP/disabled" \
		--disable-argo

echo "selftest: fixed tunnel token reaches the client"
APP_BASE_DIR="$TMP/fixed" \
	SERVER_PORT="$((PORT + 2))" \
	ARGO_AUTH="tok-SELFTEST-123" \
	ARGO_DOMAIN="selftest-fixed.example.com" \
	TUNNEL_BIN="$TMP/stub_client" \
	STUB_DUMP="$TMP/stub-fixed.txt" \
	TG_NOTIFY="0" \
	HY2_OBFS="false" \
	python3 tools/tunnel_env_test.py \
		--lib "$SO" \
		--dump "$TMP/stub-fixed.txt" \
		--expect-token "tok-SELFTEST-123"

BAD="$TMP/tampered.so"
SEG="${WORK:-build/pack-x86}/payload/s2.bin"
if [ ! -f "$SEG" ]; then
	echo "selftest: skip tamper test (segment $SEG not found)"
else
	echo "selftest: tampered payload must fail identically every time"
	python3 - "$SO" "$SEG" "$BAD" <<'PY'
import sys

so, seg, bad = sys.argv[1:4]
data = bytearray(open(so, "rb").read())
needle = open(seg, "rb").read()[:32]
idx = data.find(needle)
if idx < 0:
    raise SystemExit("segment bytes not present in %s" % so)
off = idx + 5
data[off] ^= 0xFF
open(bad, "wb").write(bytes(data))
print("tampered at 0x%x" % off)
PY
	first_rc=""
	for i in 1 2 3 4 5; do
		set +e
		python3 tools/failure_test.py --lib "$BAD" \
			> "$TMP/fail-$i.log" 2>&1
		rc=$?
		set -e
		if [ -z "$first_rc" ]; then
			first_rc="$rc"
			cp "$TMP/fail-1.log" "$TMP/fail-first.log"
		fi
		if [ "$rc" != "$first_rc" ]; then
			echo "FAIL: bad-payload exit code changed on run $i" >&2
			exit 1
		fi
		if ! cmp -s "$TMP/fail-first.log" "$TMP/fail-$i.log"; then
			echo "FAIL: bad-payload log changed on run $i" >&2
			exit 1
		fi
	done
	if [ "$first_rc" -eq 0 ]; then
		echo "FAIL: tampered payload unexpectedly succeeded" >&2
		exit 1
	fi
	# A tampered container must stay quiet: rt_boot reports success and the
	# loader answers the port with the static decoy instead of an error string.
	if ! grep -Eq '^error=<missing>$' "$TMP/fail-first.log"; then
		echo "FAIL: tampered payload produced a visible error" >&2
		cat "$TMP/fail-first.log" >&2
		exit 1
	fi
	echo "OK: tampered payload answered silently 5 times"
fi

echo "OK: all selftest paths passed"

