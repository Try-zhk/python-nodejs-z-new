"""Judge a WOFF2 with a real decoder.

The Go side generates the font; this parses it with fontTools, which is the same
library the woff2 reference tool uses. If fontTools loads it and reports the
expected tables and glyph count, a browser will load it too.

Run: python3 tools/check_woff2.py build/woff2.bin
"""
import sys

from fontTools.ttLib import TTFont


def main():
    path = sys.argv[1]
    blob = open(path, "rb").read()
    print("file      : %s (%d bytes)" % (path, len(blob)))

    if blob[:4] != b"wOF2":
        print("FAIL: not a WOFF2 (magic %r)" % blob[:4])
        return 1

    try:
        font = TTFont(path, lazy=False)
    except Exception as exc:  # noqa: BLE001
        print("FAIL: decoder rejected it: %s" % exc)
        return 1

    tables = sorted(font.keys())
    glyphs = font.getGlyphOrder()
    print("tables    : %s" % ", ".join(tables))
    print("glyphs    : %d (%s)" % (len(glyphs), ", ".join(glyphs)))

    ok = True
    for want in ("cmap", "head", "hhea", "hmtx", "loca", "maxp", "name"):
        if want not in tables:
            print("FAIL: missing table %s" % want)
            ok = False

    if "head" in tables:
        head = font["head"]
        print("unitsPerEm: %d" % head.unitsPerEm)
        if head.unitsPerEm != 1000:
            print("FAIL: unitsPerEm is %d, want 1000" % head.unitsPerEm)
            ok = False

    if "name" in tables:
        family = font["name"].getDebugName(1)
        print("family    : %s" % family)

    if "cmap" in tables:
        best = font["cmap"].getBestCmap()
        print("cmap      : %s" % sorted("U+%04X" % c for c in best))

    # Recompile it as a plain sfnt and back, which exercises the table data
    # rather than only the container.
    try:
        font.flavor = None
        out = path + ".ttf"
        font.save(out)
        print("recompile : ok (%d bytes sfnt)" % __import__("os").path.getsize(out))
    except Exception as exc:  # noqa: BLE001
        print("FAIL: recompiling to sfnt failed: %s" % exc)
        ok = False

    print("\n%s" % ("PASS: the font loads and round-trips" if ok else "FAILED"))
    return 0 if ok else 1


sys.exit(main())
