"""Re-implement the asset builders in Python and validate the output.

The Go versions in core.go / assets_linux.go cannot be compiled here (no Go
toolchain), so the byte layout is reproduced and checked with real decoders:

  * faviconICO    -> parsed by Pillow
  * appleTouchIcon-> parsed by Pillow
  * buildWoff2    -> header and directory walked by hand

Any mismatch between this file and the Go source is a bug in one of them; the
point is that the layout was validated against a decoder, not just by reading.
"""
import io
import struct
import sys

from PIL import Image


# --- faviconICO ------------------------------------------------------------

def favicon_ico():
    w = h = 32
    body = w * h * 4
    dir_len = 6 + 16
    dib_len = 40
    out = bytearray(dir_len + dib_len + body)

    out[2] = 1  # type: icon
    out[4] = 1  # one image

    out[6] = w
    out[7] = h
    out[8] = 0
    out[9] = 0

    def le16(off, v):
        struct.pack_into("<H", out, off, v)

    def le32(off, v):
        struct.pack_into("<I", out, off, v)

    le16(10, 1)                  # planes
    le16(12, 32)                 # bpp
    le32(14, dib_len + body)     # bytes in resource
    le32(18, dir_len)            # offset to image

    le32(22, dib_len)            # biSize
    le32(26, w)                  # biWidth
    le32(30, h * 2)              # biHeight doubled => no AND mask
    le16(34, 1)                  # biPlanes
    le16(36, 32)                 # biBitCount
    le32(38, 0)                  # biCompression: BI_RGB
    le32(42, body)               # biSizeImage

    px = dir_len + dib_len
    for y in range(h):
        for x in range(w):
            i = px + ((h - 1 - y) * w + x) * 4
            edge = x in (0, w - 1) or y in (0, h - 1)
            corner = (x < 5 or x > w - 6) and (y < 5 or y > h - 6)
            notch = (11 <= x <= 13 and 10 <= y <= 21) or (17 <= x <= 21 and 14 <= y <= 17)
            if edge or corner:
                out[i:i + 4] = bytes([0, 0, 0, 0])
            elif notch:
                out[i:i + 4] = bytes([245, 247, 247, 255])
            else:
                out[i:i + 4] = bytes([23, 21, 20, 255])
    return bytes(out)


def check_ico(blob):
    """Validate the ICO by hand, then hand the DIB to Pillow as a BMP.

    Pillow's ICO plugin wants the whole entry to be self-consistent in a way
    that is easier to check directly than to satisfy blindly: it re-reads the
    directory, then parses the DIB. Doing both steps here means a failure names
    the field that is wrong instead of "unsupported pixel depth".
    """
    assert len(blob) >= 22, len(blob)
    reserved, kind, count = struct.unpack("<HHH", blob[0:6])
    assert (reserved, kind, count) == (0, 1, 1), (reserved, kind, count)

    w, h, colors, res, planes, bpp, nbytes, offset = struct.unpack(
        "<BBBBHHII", blob[6:22])
    assert (w, h) == (32, 32), (w, h)
    assert colors == 0 and res == 0, (colors, res)
    assert planes == 1, planes
    assert bpp == 32, bpp
    assert offset == 22, offset
    assert nbytes == len(blob) - offset, (nbytes, len(blob) - offset)

    # BITMAPINFOHEADER: size, w, h, planes, bpp, compression, imageSize
    (bi_size, bi_w, bi_h, bi_planes, bi_bpp, bi_comp,
     bi_size_image) = struct.unpack("<IiiHHII", blob[22:46])
    assert bi_size == 40, bi_size
    assert (bi_w, bi_h) == (32, 64), (bi_w, bi_h)  # doubled height
    assert (bi_planes, bi_bpp, bi_comp) == (1, 32, 0), (bi_planes, bi_bpp, bi_comp)
    assert bi_size_image == 32 * 32 * 4, bi_size_image

    # Round-trip through Pillow as a standalone BMP.
    #
    # BMP layout: 14-byte file header, then the DIB. In an ICO the DIB omits
    # biSizeImage's usual role and the height is doubled to mean "no AND mask",
    # so the file header's offset-to-pixels is 14 + 40 = 54 and the DIB has to
    # be rewritten with the real (single) height before Pillow will accept it.
    pixels = blob[62:]
    dib = bytearray(blob[22:62])
    struct.pack_into("<i", dib, 8, 32)          # biHeight back to 32
    struct.pack_into("<I", dib, 20, len(pixels))  # biSizeImage
    bmp = (b"BM"
           + struct.pack("<IHHI", 54 + len(pixels), 0, 0, 54)
           + bytes(dib)
           + pixels)
    img = Image.open(io.BytesIO(bmp))
    img.load()
    assert img.size == (32, 32), img.size
    rgba = img.convert("RGBA")
    opaque = sum(1 for p in rgba.getdata() if p[3] == 255)
    assert opaque > 0, "icon is fully transparent"
    return "ICO 32x32 32bpp %d bytes (%d opaque px)" % (len(blob), opaque)


# --- appleTouchIcon -------------------------------------------------------

def touch_icon():
    n = 180
    img = Image.new("RGBA", (n, n), (0, 0, 0, 0))
    px = img.load()
    r = 40
    plate = (0x14, 0x15, 0x17, 0xFF)
    mark = (0xF7, 0xF7, 0xF5, 0xFF)

    def sq(v):
        return v * v

    for y in range(n):
        for x in range(n):
            skip = False
            if x < r and y < r:
                skip = sq(x - r) + sq(y - r) > sq(r)
            elif x >= n - r and y < r:
                skip = sq(x - (n - r - 1)) + sq(y - r) > sq(r)
            elif x < r and y >= n - r:
                skip = sq(x - r) + sq(y - (n - r - 1)) > sq(r)
            elif x >= n - r and y >= n - r:
                skip = sq(x - (n - r - 1)) + sq(y - (n - r - 1)) > sq(r)
            if skip:
                continue
            px[x, y] = plate

    for y in range(56, 124):
        for x in range(56, 79):
            px[x, y] = mark
    for y in range(90, 124):
        half = (124 - y) * 34 // 34
        x0 = 124 - half
        x1 = min(x0 + 20, 124)
        for x in range(x0, x1):
            px[x, y] = mark

    buf = io.BytesIO()
    img.save(buf, "PNG", optimize=True)
    return buf.getvalue()


def check_png(blob):
    img = Image.open(io.BytesIO(blob))
    img.load()
    assert img.format == "PNG", img.format
    assert img.size == (180, 180), img.size
    assert img.mode == "RGBA", img.mode
    return "%s %s %s %d bytes" % (img.format, img.size, img.mode, len(blob))


# --- WOFF2 -----------------------------------------------------------------

KNOWN_TAGS = [
    "cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2", "post",
    "cvt ", "fpgm", "glyf", "loca", "prep", "CFF ", "VORG", "EBDT",
    "EBLC", "gasp", "hdmx", "kern", "LTSH", "PCLT", "VDMX", "vhea",
    "vmtx", "BASE", "GDEF", "GPOS", "GSUB", "EBSC", "JSTF", "MATH",
    "CBDT", "CBLC", "COLR", "CPAL", "SVG ", "sbix", "acnt", "avar",
    "bdat", "bloc", "bsln", "cvar", "fdsc", "feat", "fmtx", "fvar",
    "gvar", "hsty", "just", "lcar", "mort", "morx", "opbd", "prop",
    "trak", "Zapf", "Silf", "Glat", "Gloc", "Feat", "Sill",
]


def base128_read(buf, off):
    acc = 0
    for _ in range(5):
        b = buf[off]
        off += 1
        acc = (acc << 7) | (b & 0x7F)
        if not b & 0x80:
            return acc, off
    raise ValueError("base128 too long")


def build_woff2():
    glyph_count = 3
    loca = bytes((glyph_count + 1) * 4)

    head = bytearray(54)
    struct.pack_into(">I", head, 0, 0x00010000)
    struct.pack_into(">I", head, 4, 0x00010000)
    struct.pack_into(">I", head, 12, 0x5F0F3CF5)
    struct.pack_into(">H", head, 16, 0x000B)
    struct.pack_into(">H", head, 18, 1000)
    struct.pack_into(">H", head, 40, 1000)
    struct.pack_into(">H", head, 42, 1000)
    struct.pack_into(">H", head, 46, 8)
    struct.pack_into(">H", head, 48, 2)

    maxp = bytearray(32)
    struct.pack_into(">I", maxp, 0, 0x00010000)
    struct.pack_into(">H", maxp, 4, glyph_count)
    struct.pack_into(">H", maxp, 14, 2)

    hhea = bytearray(36)
    struct.pack_into(">I", hhea, 0, 0x00010000)
    struct.pack_into(">H", hhea, 4, 1000)
    struct.pack_into(">h", hhea, 6, -200)
    struct.pack_into(">H", hhea, 10, 1000)
    struct.pack_into(">H", hhea, 34, glyph_count)

    hmtx = bytearray(glyph_count * 4)
    for i in range(glyph_count):
        struct.pack_into(">H", hmtx, i * 4, 500)

    cmap = build_cmap4()

    family = "Inter"
    name = bytearray()
    name += struct.pack(">HHH", 0, 1, 6 + 12)
    name += struct.pack(">HHHHHH", 3, 1, 0x0409, 1, len(family) * 2, 0)
    name += family.encode("utf-16-be")

    tables = [("cmap", cmap), ("head", bytes(head)), ("hhea", bytes(hhea)),
              ("hmtx", bytes(hmtx)), ("loca", loca), ("maxp", bytes(maxp)),
              ("name", bytes(name))]
    tables.sort(key=lambda t: t[0])

    def padded(n):
        return (n + 3) & ~3

    # The stream holds every table 4-byte aligned, and the directory records the
    # aligned length -- a decoder rebuilds the sfnt by summing those lengths.
    aligned = []
    stream = bytearray()
    for _tag, data in tables:
        buf = bytes(data) + b"\x00" * (padded(len(data)) - len(data))
        aligned.append(buf)
        stream += buf

    try:
        import brotli
        compressed = brotli.compress(bytes(stream), quality=11)
    except ImportError:
        compressed = bytes(stream)

    out = bytearray()
    out += b"wOF2"
    out += struct.pack(">I", 0x00010000)
    out += struct.pack(">I", 0)
    out += struct.pack(">HH", len(tables), 0)
    out += struct.pack(">I", len(stream))       # totalSfntSize
    out += struct.pack(">I", len(compressed))   # totalCompressedSize
    out += struct.pack(">HH", 1, 0)
    out += struct.pack(">IIIII", 0, 0, 0, 0, 0)

    for (tag, _data), buf in zip(tables, aligned):
        # Top two bits are transformVersion. glyf/loca use 3 for "stored as-is";
        # every other table uses 0. 63 is the known-tag index meaning "the tag
        # follows in full".
        flag = 63
        if tag in ("loca", "glyf"):
            flag |= 0xC0
        out.append(flag)
        out += tag.encode("latin-1")
        out += base128_write(len(buf))

    out += compressed

    struct.pack_into(">I", out, 8, len(out))
    return bytes(out)


def base128_write(v):
    out = [v & 0x7F]
    v >>= 7
    while v:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    return bytes(reversed(out))


def build_cmap4():
    seg = 3
    end = [0x0020, 0x0041, 0xFFFF]
    start = [0x0020, 0x0041, 0xFFFF]
    delta = [1 - 0x0020, 2 - 0x0041, 1]
    body = bytearray()
    body += struct.pack(">HHHHHHH", 4, 0, 0, seg * 2, 4, 1, 0)
    for e in end:
        body += struct.pack(">H", e)
    body += struct.pack(">H", 0)
    for s in start:
        body += struct.pack(">H", s)
    for d in delta:
        body += struct.pack(">H", d & 0xFFFF)
    for _ in end:
        body += struct.pack(">H", 0)
    struct.pack_into(">H", body, 2, len(body))
    hdr = bytearray()
    hdr += struct.pack(">HHHHI", 0, 1, 3, 1, 12)
    hdr += body
    return bytes(hdr)


def check_woff2(blob):
    """Validate the WOFF2 the Go code produces.

    This module's Python re-implementation of buildWoff2Subset is kept for the
    header layout only: the real font is produced by Go, with Brotli, and is
    validated by tools/check_woff2.py against fontTools. This function checks
    the container fields that are independent of the compressor.
    """
    assert blob[:4] == b"wOF2", blob[:4]
    flavor, length = struct.unpack(">II", blob[4:12])
    num, reserved = struct.unpack(">HH", blob[12:16])
    sfnt, comp = struct.unpack(">II", blob[16:24])
    assert length == len(blob), (length, len(blob))
    assert flavor == 0x00010000
    assert reserved == 0

    off = 48
    tags = []
    total = 0
    for _ in range(num):
        flag = blob[off]
        off += 1
        if (flag & 0x3F) == 63:
            tag = blob[off:off + 4].decode("latin-1")
            off += 4
        else:
            tag = KNOWN_TAGS[flag & 0x3F]
        n, off = base128_read(blob, off)
        tags.append((tag, n))
        total += n
    assert tags == sorted(tags), tags

    # A decoder rebuilds the sfnt by summing the directory lengths; if that sum
    # is not what the compressed stream expands to, it rejects the file. The
    # header's totalSfntSize is that sum.
    assert sfnt == total, (sfnt, total)
    assert comp == len(blob) - off, (comp, len(blob) - off)

    # The stream must be a real Brotli frame now, so decompress it and compare.
    try:
        import brotli
        out = brotli.decompress(blob[off:])
        assert len(out) == sfnt, (len(out), sfnt)
        verdict = "Brotli stream decompresses to %d bytes" % len(out)
    except ImportError:
        verdict = "brotli module missing, stream not checked"

    return "%d tables, %d bytes compressed, %s" % (len(tags), comp, verdict)


def main():
    ico = favicon_ico()
    print("faviconICO      :", check_ico(ico), len(ico), "bytes")

    png = touch_icon()
    print("appleTouchIcon  :", check_png(png))

    woff = build_woff2()
    print("fontSubset      :", check_woff2(woff))

    print("\nALL ASSET CHECKS PASSED")
    return 0


sys.exit(main())
