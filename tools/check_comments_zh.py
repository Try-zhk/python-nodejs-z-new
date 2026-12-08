"""Find comment lines that are still in English.

The launchers were written with English comments and a Chinese-speaking operator
reads them. This lists every comment or docstring line that has words but no CJK
characters, so what is left can be translated rather than guessed at.

Run: python3 tools/check_comments_zh.py
"""
import io
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Lines that are code, not prose. A trailing comment is checked separately.
SKIP = re.compile(r'^\s*(#!|# -\*-)')
CJK = re.compile(r'[\u4e00-\u9fff]')
WORD = re.compile(r'[A-Za-z]{3,}')


def has_cjk(text):
    return bool(CJK.search(text))


def scan_python(path):
    out = []
    in_doc = False
    quote = ''
    for n, line in enumerate(io.open(path, encoding='utf-8'), 1):
        stripped = line.strip()
        if SKIP.match(line):
            continue
        # Docstrings: """ or ''' blocks.
        if in_doc:
            if quote in stripped:
                in_doc = False
                continue
            if WORD.search(stripped) and not has_cjk(stripped):
                out.append((n, stripped))
            continue
        m = re.search(r'("""|\'\'\')', stripped)
        if m:
            rest = stripped[m.end():]
            if m.group(1) in rest:
                if WORD.search(rest) and not has_cjk(rest):
                    out.append((n, stripped))
                continue
            in_doc = True
            quote = m.group(1)
            if WORD.search(rest) and not has_cjk(rest):
                out.append((n, stripped))
            continue
        if stripped.startswith('#'):
            body = stripped.lstrip('#').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
    return out


def scan_js(path):
    out = []
    in_block = False
    for n, line in enumerate(io.open(path, encoding='utf-8'), 1):
        stripped = line.strip()
        if in_block:
            if '*/' in stripped:
                in_block = False
                continue
            body = stripped.lstrip('*').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
            continue
        if stripped.startswith('/*'):
            if '*/' in stripped[2:]:
                body = stripped[2:stripped.index('*/')]
                if WORD.search(body) and not has_cjk(body):
                    out.append((n, stripped))
                continue
            in_block = True
            body = stripped[2:].strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
            continue
        if stripped.startswith('//'):
            body = stripped.lstrip('/').strip()
            if WORD.search(body) and not has_cjk(body):
                out.append((n, stripped))
    return out


def main():
    total = 0
    for name, fn in (('launcher/app.py', scan_python), ('launcher/index.js', scan_js)):
        path = os.path.join(ROOT, name)
        found = fn(path)
        total += len(found)
        print('%s: %d English comment line(s)' % (name, len(found)))
        for n, line in found:
            print('  %4d  %s' % (n, line[:96]))
    print('\n%d total' % total)
    return 0 if total == 0 else 1


sys.exit(main())
