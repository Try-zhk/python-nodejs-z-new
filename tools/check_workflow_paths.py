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
    # 路径, 应该触发的 workflow（{'main.yml', 'launcher.yml'} 的子集）
    ("core.go", {"main.yml"}),
    ("retire.go", {"main.yml"}),
    ("go.mod", {"main.yml"}),
    ("tunnelwrap/main.go", {"main.yml"}),
    ("third_party/mbedtls/x.c", {"main.yml"}),
    ("pack.sh", {"main.yml"}),
    ("build.sh", {"main.yml"}),
    (".github/workflows/main.yml", {"main.yml"}),

    # 编进产物里：必须重新构建。
    ("tools/loader.c", {"main.yml"}),
    ("tools/guard.c", {"main.yml"}),
    ("tools/guard.h", {"main.yml"}),
    ("tools/seal_module.py", {"main.yml"}),
    ("tools/gen_guard_strings.py", {"main.yml"}),
    ("tools/publish_pack.py", {"main.yml"}),

    # 要加载 cache-*.bin 才能跑的检查：main.yml 重新包含进来。
    ("tools/audit_disguise.py", {"main.yml"}),
    ("tools/audit_egress.py", {"main.yml"}),
    ("tools/e2e_http.py", {"main.yml"}),
    ("tools/check_assets.py", {"main.yml"}),
    ("tools/check_disk_secrets.py", {"main.yml"}),
    ("tools/check_memfd.py", {"main.yml"}),
    ("tools/check_no_false_positive.py", {"main.yml"}),
    ("tools/check_recovery.py", {"main.yml"}),
    ("tools/check_supervisor.py", {"main.yml"}),
    ("tools/check_tls_not_rate_limited.py", {"main.yml"}),
    ("tools/check_woff2.py", {"main.yml"}),

    # 只碰启动器的检查：launcher.yml，不构建。
    ("tools/check_launcher_key.py", {"launcher.yml"}),
    ("tools/check_disk_names.py", {"launcher.yml"}),
    ("tools/check_key_fetch.py", {"launcher.yml"}),
    ("tools/check_tunnel_default.py", {"launcher.yml"}),
    ("tools/check_node_stdio.js", {"launcher.yml"}),
    ("tools/check_tunnel_node.js", {"launcher.yml"}),
    ("tools/check_workflow_paths.py", {"launcher.yml"}),
    ("tools/check_comments_zh.py", {"launcher.yml"}),
    # 新写的检查脚本默认不构建——main.yml 的通配排除会接住它。
    ("tools/check_something_new.py", {"launcher.yml"}),

    # 调试工具：哪个都不跑。
    ("tools/dump_woff2.py", set()),

    # 部署要上传的文件：不构建。
    ("launcher/app.py", {"launcher.yml"}),
    ("launcher/index.js", {"launcher.yml"}),
    ("launcher/requirements.txt", {"launcher.yml"}),

    # 文档：哪个都不跑。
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
