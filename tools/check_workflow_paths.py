"""Which workflow does a change trigger?

GitHub evaluates `paths` server-side, so a mistake there is invisible until the
wrong workflow runs -- or, worse, until nothing runs and a stale artifact is
shipped. This replays both workflows' filters against a list of paths and
reports the matrix.

The matching rules are GitHub's: a pattern with no slash matches the basename at
any depth, `**` spans directories, and for a path list the last matching pattern
wins -- which is what makes the `!` exclusions work.

Run: python3 tools/check_workflow_paths.py
"""
import fnmatch
import os
import re
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORKFLOWS = os.path.join(ROOT, ".github", "workflows")


def compile_pattern(pattern):
    """Translate a GitHub path pattern into a regex."""
    negated = pattern.startswith("!")
    if negated:
        pattern = pattern[1:]

    # `**.go` in this repository means "any .go file at any depth", and a
    # pattern without a slash matches the basename wherever it lives.
    if "/" not in pattern:
        body = r"(?:^|.*/)" + fnmatch.translate(pattern)
    else:
        body = fnmatch.translate(pattern)
        # fnmatch already turns ** into .*, which is close enough for these
        # patterns; the only difference is that ** should also match nothing.
        body = body.replace("[^/]*", ".*")

    return negated, re.compile(body)


def matches(patterns, path):
    """True when path is selected, applying GitHub's last-match-wins rule."""
    result = None
    for raw in patterns:
        negated, rx = compile_pattern(raw)
        if rx.match(path):
            result = not negated
    return bool(result)


def load_paths(name):
    with open(os.path.join(WORKFLOWS, name), encoding="utf-8") as fh:
        doc = yaml.safe_load(fh)
    # PyYAML turns the bare key `on` into True.
    triggers = doc.get("on", doc.get(True))
    push = triggers.get("push") or {}
    return push.get("paths") or []


CASES = [
    # path, expected workflows (subset of {'main.yml', 'launcher.yml'})
    ("core.go", {"main.yml"}),
    ("retire.go", {"main.yml"}),
    ("go.mod", {"main.yml"}),
    ("tunnelwrap/main.go", {"main.yml"}),
    ("third_party/mbedtls/x.c", {"main.yml"}),
    ("pack.sh", {"main.yml"}),
    ("build.sh", {"main.yml"}),
    (".github/workflows/main.yml", {"main.yml"}),

    # Compiled into the packed module: must rebuild.
    ("tools/loader.c", {"main.yml"}),
    ("tools/guard.c", {"main.yml"}),
    ("tools/guard.h", {"main.yml"}),
    ("tools/seal_module.py", {"main.yml"}),
    ("tools/gen_guard_strings.py", {"main.yml"}),
    ("tools/publish_pack.py", {"main.yml"}),

    # Check scripts: no build.
    ("tools/check_launcher_key.py", {"launcher.yml"}),
    ("tools/check_disk_names.py", {"launcher.yml"}),
    ("tools/check_key_fetch.py", {"launcher.yml"}),
    ("tools/check_tunnel_default.py", {"launcher.yml"}),
    ("tools/check_node_stdio.js", {"launcher.yml"}),
    ("tools/check_workflow_paths.py", {"launcher.yml"}),
    ("tools/check_memfd.py", {"main.yml"}),
    ("tools/audit_disguise.py", {"main.yml"}),
    ("tools/e2e_http.py", {"main.yml"}),

    # The files a deployment uploads: no build.
    ("launcher/app.py", {"launcher.yml"}),
    ("launcher/index.js", {"launcher.yml"}),
    ("launcher/requirements.txt", {"launcher.yml"}),

    # Documentation: no workflow at all.
    ("DEPLOY.md", set()),
    ("README.md", set()),
]


def main():
    main_paths = load_paths("main.yml")
    launcher_paths = load_paths("launcher.yml")

    fails = []
    for path, want in CASES:
        got = set()
        if matches(main_paths, path):
            got.add("main.yml")
        if matches(launcher_paths, path):
            got.add("launcher.yml")

        ok = got == want
        mark = "PASS" if ok else "FAIL"
        detail = "" if ok else "  got %s, want %s" % (
            sorted(got) or "nothing", sorted(want) or "nothing")
        print("%s  %-40s %-20s%s" % (
            mark, path, ",".join(sorted(got)) or "-", detail))
        if not ok:
            fails.append(path)

    print("\n%d case(s) failed" % len(fails))
    return 0 if not fails else 1


sys.exit(main())
