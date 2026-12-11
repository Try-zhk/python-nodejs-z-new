"""Dump the WOFF2 the Go code generates, so fontTools can judge it.

手动运行，不进 CI。

Builds the font through the same Go package the server uses (via `go run`), then
writes it to a file. tools/check_woff2.py parses that file with fontTools.

Run: python3 tools/dump_woff2.py build/woff2.bin
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "build", "woff2.bin")

prog = r'''
package main

import (
	"os"
)

func main() {
	if err := os.WriteFile(os.Args[1], fontSubset(), 0o644); err != nil {
		os.Exit(1)
	}
}
'''

# A tiny program cannot call into the package (package main is not importable),
# so the font is produced by a test that writes it out instead.
test = r'''
package main

import (
	"os"
	"testing"
)

func TestDumpWoff2(t *testing.T) {
	path := os.Getenv("WOFF2_OUT")
	if path == "" {
		t.Skip("WOFF2_OUT not set")
	}
	if err := os.WriteFile(path, fontSubset(), 0o644); err != nil {
		t.Fatal(err)
	}
}
'''

dump_test = os.path.join(ROOT, "zz_dump_woff2_test.go")
with open(dump_test, "w", encoding="utf-8") as fh:
    fh.write(test)

os.makedirs(os.path.dirname(OUT), exist_ok=True)
env = dict(os.environ)
env["WOFF2_OUT"] = OUT
env["CGO_ENABLED"] = "1"
try:
    r = subprocess.run(
        ["go", "test", "-tags", "with_quic with_utls", "-count=1",
         "-run", "TestDumpWoff2", "."],
        cwd=ROOT, env=env, capture_output=True, text=True)
    print(r.stdout.strip())
    if r.returncode != 0:
        print(r.stderr.strip())
        sys.exit(r.returncode)
finally:
    os.remove(dump_test)

print("wrote", OUT, os.path.getsize(OUT), "bytes")
