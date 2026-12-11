"""Structural checks for the Go sources, since no Go toolchain is available.

手动运行，不进 CI。

Not a compiler: it balances brackets outside strings/comments, and checks that
every identifier the new code references is defined somewhere in the package.
"""
import os
import re
import sys

ROOT = sys.argv[1]
GO_FILES = [f for f in os.listdir(ROOT) if f.endswith(".go")]


def strip(src):
    out = []
    i, n, line = 0, len(src), 1
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            out.append(c)
            i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "/":
            while i < n and src[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and src[i + 1] == "*":
            i += 2
            while i + 1 < n and not (src[i] == "*" and src[i + 1] == "/"):
                if src[i] == "\n":
                    line += 1
                    out.append("\n")
                i += 1
            i += 2
            continue
        if c == '"':
            i += 1
            while i < n and src[i] != '"':
                if src[i] == "\\":
                    i += 1
                if i < n and src[i] == "\n":
                    line += 1
                i += 1
            i += 1
            out.append('""')
            continue
        if c == "`":
            i += 1
            while i < n and src[i] != "`":
                if src[i] == "\n":
                    line += 1
                i += 1
            i += 1
            out.append("``")
            continue
        if c == "'":
            i += 1
            while i < n and src[i] != "'":
                if src[i] == "\\":
                    i += 1
                i += 1
            i += 1
            out.append("''")
            continue
        out.append(c)
        i += 1
    return "".join(out), line


def balance(name, src):
    clean, _ = strip(src)
    stack, line, errs = [], 1, []
    pairs = {"(": ")", "[": "]", "{": "}"}
    for c in clean:
        if c == "\n":
            line += 1
        elif c in pairs:
            stack.append((c, line))
        elif c in pairs.values():
            if not stack:
                errs.append("line %d: stray %s" % (line, c))
            else:
                o, ol = stack.pop()
                if pairs[o] != c:
                    errs.append("line %d: %s closes %s from line %d" % (line, c, o, ol))
    for o, ol in stack:
        errs.append("line %d: unclosed %s" % (ol, o))
    return errs


def defined_symbols():
    names = set()
    for f in GO_FILES:
        src = open(os.path.join(ROOT, f), encoding="utf-8").read()
        for m in re.finditer(r"^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)", src, re.M):
            names.add(m.group(1))
        for m in re.finditer(r"^(?:var|const)\s+([A-Za-z_]\w*)", src, re.M):
            names.add(m.group(1))
        for m in re.finditer(r"^\t([A-Za-z_]\w*)\s+=", src, re.M):
            names.add(m.group(1))
        for m in re.finditer(r"^\t([A-Za-z_]\w*)\s+[A-Za-z_*\[\]]", src, re.M):
            names.add(m.group(1))
        for m in re.finditer(r"^type\s+([A-Za-z_]\w*)", src, re.M):
            names.add(m.group(1))
    return names


def main():
    ok = True
    for f in GO_FILES:
        src = open(os.path.join(ROOT, f), encoding="utf-8").read()
        errs = balance(f, src)
        print("%-22s %s" % (f, "OK" if not errs else errs[:4]))
        ok = ok and not errs

    want = [
        "redirectIndex", "staticAsset", "faviconICO", "appleTouchIcon",
        "fontSubset", "buildTouchIcon", "buildWoff2Subset", "faviconModTime",
        "assetCSS", "assetMarkSVG", "putU16", "putU32", "putBase128",
        "paddedLen", "buildCmap4", "buildName", "sq",
    ]
    have = defined_symbols()
    missing = [w for w in want if w not in have]
    print("\nnew symbols: %s" % ("all defined" if not missing else missing))
    return 0 if ok and not missing else 1


sys.exit(main())
