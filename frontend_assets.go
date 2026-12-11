package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"sort"

	"github.com/andybalholm/brotli"
)

// ---------------------------------------------------------------------------
// Binary frontend assets
//
// Everything here is generated once, in memory, from the standard library.
// Nothing is embedded as a blob: a 180x180 PNG checked into the source tree is
// 4 KB of bytes that `strings` can see, and the same picture drawn from code
// costs a few hundred bytes of constants and no evidence at all.
// ---------------------------------------------------------------------------

// buildTouchIcon renders the 180x180 apple-touch-icon.
//
// Same mark as the favicon, scaled: a rounded dark plate with the notch. The
// plate is opaque because iOS composites the icon on a home screen and an
// alpha channel there is what a "generated" icon looks like.
func buildTouchIcon() []byte {
	const n = 180
	img := image.NewRGBA(image.Rect(0, 0, n, n))

	plate := color.RGBA{0x14, 0x15, 0x17, 0xFF}
	mark := color.RGBA{0xF7, 0xF7, 0xF5, 0xFF}

	// Rounded-rectangle coverage with a 40 px radius, sampled per pixel. The
	// corner test is a circle test against the four centres; no anti-aliasing,
	// which is what a downscaled 1-bit asset also looks like.
	const r = 40
	for y := 0; y < n; y++ {
		for x := 0; x < n; x++ {
			cx, cy := x, y
			switch {
			case cx < r && cy < r:
				if sq(cx-r)+sq(cy-r) > sq(r) {
					continue
				}
			case cx >= n-r && cy < r:
				if sq(cx-(n-r-1))+sq(cy-r) > sq(r) {
					continue
				}
			case cx < r && cy >= n-r:
				if sq(cx-r)+sq(cy-(n-r-1)) > sq(r) {
					continue
				}
			case cx >= n-r && cy >= n-r:
				if sq(cx-(n-r-1))+sq(cy-(n-r-1)) > sq(r) {
					continue
				}
			}
			img.Set(x, y, plate)
		}
	}

	// The mark: a stem and a chevron, drawn as two filled rectangles plus a
	// triangle, scaled from the 32 px source by 5.625 and rounded.
	stemX0, stemX1 := 56, 79
	stemY0, stemY1 := 56, 124
	for y := stemY0; y < stemY1; y++ {
		for x := stemX0; x < stemX1; x++ {
			img.Set(x, y, mark)
		}
	}
	// Chevron: from (90,90) to (124,90) sloping down to (107,124).
	for y := 90; y < 124; y++ {
		half := (124 - y) * 34 / 34
		x0 := 124 - half
		x1 := x0 + 20
		if x1 > 124 {
			x1 = 124
		}
		for x := x0; x < x1; x++ {
			img.Set(x, y, mark)
		}
	}

	var buf bytes.Buffer
	enc := png.Encoder{CompressionLevel: png.BestCompression}
	if err := enc.Encode(&buf, img); err != nil {
		return nil
	}
	return buf.Bytes()
}

func sq(v int) int { return v * v }

// ---------------------------------------------------------------------------
// WOFF2 subset
// ---------------------------------------------------------------------------
//
// A WOFF2 is a header, a table directory, and ONE Brotli-compressed stream that
// holds every table back to back. The spec requires the stream to be Brotli and
// the directory to be sorted by tag; glyf/loca may be stored untransformed
// (transformVersion 3) when a subsetter does not want to run the glyph
// transform.
//
// The font built here is a real TrueType with three glyphs -- .notdef, space
// and "A" -- empty outlines and the seven tables a decoder needs to accept it:
// cmap, head, hhea, hmtx, loca, maxp, name. Its purpose is to be an asset a
// browser loads without complaint, so that /assets/fonts/... does not answer
// with the 404 page and does not fail in the console.
//
// Brotli comes from github.com/andybalholm/brotli, which sing-box already pulls
// in transitively; the dependency is not new to the module graph, only promoted
// to a direct one. Quality 11 matches what fonttools/woff2 emits.
//
// Everything below is written from constants; nothing is embedded as a blob.
func buildWoff2Subset() []byte {
	// --- a minimal TrueType: .notdef, space, and the notch glyph ---------
	//
	// A font with no contours per glyph is still a valid font; the point of
	// this asset is to exist and parse, not to shape text.
	glyphCount := 3
	loca := make([]byte, (glyphCount+1)*4)
	for i := range loca {
		loca[i] = 0
	}

	head := make([]byte, 54)
	binary.BigEndian.PutUint32(head[0:], 0x00010000)  // version
	binary.BigEndian.PutUint32(head[4:], 0x00010000)  // fontRevision
	binary.BigEndian.PutUint32(head[8:], 0)           // checkSumAdjustment
	binary.BigEndian.PutUint32(head[12:], 0x5F0F3CF5) // magicNumber
	binary.BigEndian.PutUint16(head[16:], 0x000B)     // flags
	binary.BigEndian.PutUint16(head[18:], 1000)       // unitsPerEm
	// created / modified are seconds since 1904-01-01. Zero reads as "1970-ish"
	// to a decoder and produces a warning; a fixed plausible date does not.
	const epoch1904 = 2082844800                                // unix seconds between 1904-01-01 and 1970-01-01
	binary.BigEndian.PutUint64(head[20:], epoch1904+1764547200) // 2025-12-01
	binary.BigEndian.PutUint64(head[28:], epoch1904+1764547200)
	binary.BigEndian.PutUint16(head[36:], 0)    // xMin
	binary.BigEndian.PutUint16(head[38:], 0)    // yMin
	binary.BigEndian.PutUint16(head[40:], 1000) // xMax
	binary.BigEndian.PutUint16(head[42:], 1000) // yMax
	binary.BigEndian.PutUint16(head[44:], 0)    // macStyle
	binary.BigEndian.PutUint16(head[46:], 8)    // lowestRecPPEM
	binary.BigEndian.PutUint16(head[48:], 2)    // fontDirectionHint
	binary.BigEndian.PutUint16(head[50:], 0)    // indexToLocFormat
	binary.BigEndian.PutUint16(head[52:], 0)    // glyphDataFormat

	maxp := make([]byte, 32)
	binary.BigEndian.PutUint32(maxp[0:], 0x00010000)
	binary.BigEndian.PutUint16(maxp[4:], uint16(glyphCount))
	binary.BigEndian.PutUint16(maxp[6:], 0) // maxPoints
	binary.BigEndian.PutUint16(maxp[8:], 0) // maxContours
	binary.BigEndian.PutUint16(maxp[10:], 0)
	binary.BigEndian.PutUint16(maxp[12:], 0)
	binary.BigEndian.PutUint16(maxp[14:], 2)
	binary.BigEndian.PutUint16(maxp[16:], 0)

	// hhea + hmtx: three advance widths of 500 units.
	hhea := make([]byte, 36)
	binary.BigEndian.PutUint32(hhea[0:], 0x00010000)
	binary.BigEndian.PutUint16(hhea[4:], 1000)                // ascender
	binary.BigEndian.PutUint16(hhea[6:], 0xFFFF-199)          // descender: -200
	binary.BigEndian.PutUint16(hhea[8:], 0)                   // lineGap
	binary.BigEndian.PutUint16(hhea[10:], 1000)               // advanceWidthMax
	binary.BigEndian.PutUint16(hhea[34:], uint16(glyphCount)) // numberOfHMetrics

	hmtx := make([]byte, glyphCount*4)
	for i := 0; i < glyphCount; i++ {
		binary.BigEndian.PutUint16(hmtx[i*4:], 500) // advance
		binary.BigEndian.PutUint16(hmtx[i*4+2:], 0) // lsb
	}

	// cmap format 4 mapping U+0020 and U+0041 onto glyphs 1 and 2.
	cmap := buildCmap4(glyphCount)

	// name: one family record, Windows platform, en-US.
	name := buildName()

	tables := []struct {
		tag  string
		data []byte
	}{
		{"cmap", cmap},
		{"head", head},
		{"hhea", hhea},
		{"hmtx", hmtx},
		{"loca", loca},
		{"maxp", maxp},
		{"name", name},
	}
	// The directory must be sorted by tag; the slices above already are, and
	// this keeps that true if a table is ever added out of order.
	sort.Slice(tables, func(i, j int) bool { return tables[i].tag < tables[j].tag })

	// Concatenate every table, then compress the whole run with Brotli.
	//
	// WOFF2 requires exactly this: one Brotli stream holding all table data
	// back to back, in directory order, each table at its TRUE length. There
	// is no padding in the stream: the decoder sums the directory's
	// origLengths and requires the decompressed stream to be exactly that
	// long. The 4-byte alignment SFNT tables need lives in the font the
	// decoder rebuilds, not in this stream -- an earlier version padded
	// each table to a multiple of 4 here (head 54 -> 56 in the stream) and
	// recorded the padded length in totalSfntSize, which fontTools 4.46
	// rejects outright ("unexpected size for decompressed font data:
	// expected 230, found 232"). totalSfntSize is the sum of the true
	// lengths, 230, and the stream is exactly 230 bytes.
	var raw bytes.Buffer
	for _, t := range tables {
		raw.Write(t.data)
	}
	compressed, err := brotliEncode(raw.Bytes())
	if err != nil {
		// No font is better than a corrupt one: a non-Brotli stream
		// labelled WOFF2 is rejected by every decoder, and the CSS lists
		// local() first, so the page does not depend on this asset.
		return nil
	}

	var out bytes.Buffer
	out.WriteString("wOF2")
	putU32(&out, 0x00010000)              // flavor: TrueType
	putU32(&out, 0)                       // length, patched below
	putU16(&out, uint16(len(tables)))     // numTables
	putU16(&out, 0)                       // reserved
	putU32(&out, uint32(raw.Len()))       // totalSfntSize: the uncompressed stream
	putU32(&out, uint32(len(compressed))) // totalCompressedSize
	putU16(&out, 1)                       // majorVersion
	putU16(&out, 0)                       // minorVersion
	putU32(&out, 0)                       // metaOffset
	putU32(&out, 0)                       // metaLength
	putU32(&out, 0)                       // metaOrigLength
	putU32(&out, 0)                       // privOffset
	putU32(&out, 0)                       // privLength

	// Table directory: flags(1) tag(4 if flag 63) origLength(varint).
	//
	// The top two bits of flags are the transformVersion, and its meaning is
	// per-tag: for every table except glyf/loca, 0 means "stored as-is"; for
	// glyf and loca, 3 means "stored as-is" and 0 means "run the glyph
	// transform". loca here is stored as-is, so it needs 0xC0, and a decoder
	// rejects the whole file otherwise ("the transformLength of the 'loca'
	// table must be 0").
	for _, t := range tables {
		flag := byte(63) // known-tag index 63: the tag follows in full
		if t.tag == "loca" || t.tag == "glyf" {
			flag |= 0xC0
		}
		out.WriteByte(flag)
		out.WriteString(t.tag)
		// origLength is the table's true length, and the true lengths sum
		// to totalSfntSize: the stream carries no padding, so the decoder
		// takes exactly this many bytes per table.
		putBase128(&out, uint32(len(t.data)))
	}

	out.Write(compressed)

	blob := out.Bytes()
	binary.BigEndian.PutUint32(blob[8:], uint32(len(blob)))
	return blob
}

// brotliEncode compresses b with the quality a subsetting tool uses.
//
// Quality 11 is what fonttools/woff2 uses for a shipped font; the input here is
// a few hundred bytes, so the difference from a lower quality is invisible in
// both size and time, and matching the reference tool keeps the output looking
// like every other WOFF2 on the web.
//
// A failure returns an error, not the raw input: the spec requires the stream
// to be Brotli, so the uncompressed bytes are not valid input at all, and a
// caller that served them as a font would ship a file every decoder rejects.
// Unreachable in practice (bytes.Buffer writes do not fail), but the contract
// has to say so.
func brotliEncode(b []byte) ([]byte, error) {
	var buf bytes.Buffer
	w := brotli.NewWriterOptions(&buf, brotli.WriterOptions{Quality: 11})
	if _, err := w.Write(b); err != nil {
		_ = w.Close()
		return nil, err
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func putU16(b *bytes.Buffer, v uint16) {
	var t [2]byte
	binary.BigEndian.PutUint16(t[:], v)
	b.Write(t[:])
}

func putU32(b *bytes.Buffer, v uint32) {
	var t [4]byte
	binary.BigEndian.PutUint32(t[:], v)
	b.Write(t[:])
}

// putBase128 writes the WOFF2 UIntBase128 form.
func putBase128(b *bytes.Buffer, v uint32) {
	var buf [5]byte
	i := 4
	buf[4] = byte(v & 0x7F)
	for v >>= 7; v != 0; v >>= 7 {
		i--
		buf[i] = byte(v&0x7F) | 0x80
	}
	b.Write(buf[i:])
}

// buildCmap4 builds a format-4 cmap subtable covering U+0020 and U+0041.
//
// The header is written first at a fixed size so the subtable offset in the
// encoding record is a constant: version(2) numTables(2), then one record of
// platformID(2) encodingID(2) offset(4) = 12 bytes.
func buildCmap4(glyphCount int) []byte {
	_ = glyphCount
	// segments: 0x0020 -> g1, 0x0041 -> g2, 0xFFFF -> 0
	segCount := 3
	end := []uint16{0x0020, 0x0041, 0xFFFF}
	start := []uint16{0x0020, 0x0041, 0xFFFF}
	// delta is int16 in the format-4 subtable: glyph = code + delta, and a
	// negative delta is normal (0x20 maps to glyph 1, so delta is -31). The
	// conversion has to go through int16 and then be reinterpreted as uint16,
	// because a constant -31 does not fit uint16 directly.
	delta := []int16{int16(1 - 0x0020), int16(2 - 0x0041), 1}

	sub := new(bytes.Buffer)
	putU16(sub, 4)                  // format
	putU16(sub, 0)                  // length, patched below
	putU16(sub, 0)                  // language
	putU16(sub, uint16(segCount*2)) // segCountX2
	putU16(sub, 4)                  // searchRange
	putU16(sub, 1)                  // entrySelector
	putU16(sub, 0)                  // rangeShift
	for _, e := range end {
		putU16(sub, e)
	}
	putU16(sub, 0) // reservedPad
	for _, s := range start {
		putU16(sub, s)
	}
	for _, d := range delta {
		putU16(sub, uint16(d))
	}
	for range end {
		putU16(sub, 0) // idRangeOffset
	}

	body := sub.Bytes()
	binary.BigEndian.PutUint16(body[2:], uint16(len(body)))

	hdr := new(bytes.Buffer)
	putU16(hdr, 0)  // version
	putU16(hdr, 1)  // numTables
	putU16(hdr, 3)  // platformID: Windows
	putU16(hdr, 1)  // encodingID: Unicode BMP
	putU32(hdr, 12) // offset to the subtable
	hdr.Write(body)
	return hdr.Bytes()
}

// buildName builds the name table with a single family-name record.
//
// Format 0 layout: format(2) count(2) stringOffset(2), then one record of
// platformID(2) encodingID(2) languageID(2) nameID(2) length(2) offset(2),
// then the UTF-16BE string storage. stringOffset is 6 + 12 * count.
func buildName() []byte {
	family := "Inter"
	rec := new(bytes.Buffer)
	putU16(rec, 0)                     // format
	putU16(rec, 1)                     // count
	putU16(rec, 6+12)                  // stringOffset
	putU16(rec, 3)                     // platformID: Windows
	putU16(rec, 1)                     // encodingID: Unicode BMP
	putU16(rec, 0x0409)                // languageID: en-US
	putU16(rec, 1)                     // nameID: family
	putU16(rec, uint16(len(family)*2)) // length in bytes
	putU16(rec, 0)                     // offset in storage
	for _, c := range family {
		putU16(rec, uint16(c))
	}
	return rec.Bytes()
}
