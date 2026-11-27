#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a legacy-core branch: the original core, new container and disguise.

Run from the repo root after `git switch -c legacy-core`.
"""

import io
import os
import shutil
import subprocess
import sys

REPO = os.getcwd()
ORIG = os.path.abspath(os.path.join(REPO, "..", "..", "..", "orig",
                                    "Python-Nodejs_Z-6mb-main"))

if not os.path.isdir(ORIG):
    sys.exit("original tree not found at %s" % ORIG)

# 1) original core + its tests
for name in ("core.go", "core_test.go"):
    shutil.copyfile(os.path.join(ORIG, name), os.path.join(REPO, name))
    print("copied", name)

# 2) the stealth hooks belong to the hardened core
for name in ("stealth_linux.go", "stealth_other.go", "stealth_test.go"):
    p = os.path.join(REPO, name)
    if os.path.exists(p):
        os.remove(p)
        print("removed", name)

# 3) the loader resolves the original ABI names again
p = os.path.join(REPO, "tools", "gen_guard_strings.py")
with io.open(p, "r", encoding="utf-8", newline="") as f:
    s = f.read()
s = s.replace('("GS_ABI_START", "rt0")', '("GS_ABI_START", "service_start")')
s = s.replace('("GS_ABI_STOP", "rt1")', '("GS_ABI_STOP", "service_stop")')
s = s.replace('("GS_ABI_DIAG", "rt2")', '("GS_ABI_DIAG", "service_diag")')
with io.open(p, "w", encoding="utf-8", newline="\n") as f:
    f.write(s)
out = subprocess.run([sys.executable, p], capture_output=True, check=True).stdout
with open(os.path.join(REPO, "tools", "guard_strings.h"), "wb") as f:
    f.write(out.replace(b"\r\n", b"\n"))
print("guard_strings.h regenerated for the original ABI")

# 4) build.sh checks the original ABI
p = os.path.join(REPO, "build.sh")
with io.open(p, "r", encoding="utf-8", newline="") as f:
    s = f.read()
s = s.replace("for sym in rt0 rt1 rt2; do", "for sym in service_start service_stop service_diag; do")
s = s.replace('if nm -D --defined-only "$OUT" 2>/dev/null | grep -qw service_start; then\n'
              '\techo "FATAL: old service_* ABI still exported from $OUT" >&2\n'
              '\texit 1\n'
              'fi\n', "")
with io.open(p, "w", encoding="utf-8", newline="\n") as f:
    f.write(s)
print("build.sh checks service_* again")

# 5) this branch builds on push
p = os.path.join(REPO, ".github", "workflows", "main.yml")
with io.open(p, "r", encoding="utf-8", newline="") as f:
    s = f.read()
if "legacy-core" not in s:
    s = s.replace("    branches: [main, master]",
                  "    branches: [main, master, legacy-core]")
    with io.open(p, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
print("workflow builds the branch")

print("legacy-core tree ready")
