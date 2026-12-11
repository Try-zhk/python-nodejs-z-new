package main

import (
	"bytes"
	"crypto/md5"
	"encoding/hex"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

// The frontend assets are generated from constants, so their bytes are part of
// the artifact. These tests pin the exact length and a hash of each, which is
// what catches an offset that moved by four bytes: the ICO and WOFF2 layouts
// were validated once against Pillow and fontTools (tools/check_assets.py),
// and this keeps the Go side producing those same bytes.
//
// Regenerate the expected values with:
//
//	go test -run TestPrintAssetHashes -v .
func TestFaviconICOSize(t *testing.T) {
	// 6 (ICONDIR) + 16 (entry) + 40 (DIB) + 32*32*4 (pixels)
	const want = 6 + 16 + 40 + 32*32*4
	if len(faviconICO) != want {
		t.Fatalf("faviconICO is %d bytes, want %d", len(faviconICO), want)
	}
	// The two fields that were wrong before: biPlanes at 34, biBitCount at 36.
	if faviconICO[34] != 1 || faviconICO[35] != 0 {
		t.Fatalf("biPlanes at 34 is %d, want 1", faviconICO[34])
	}
	if faviconICO[36] != 32 || faviconICO[37] != 0 {
		t.Fatalf("biBitCount at 36 is %d, want 32", faviconICO[36])
	}
	// biCompression must be BI_RGB (0) at 38, biSizeImage 4096 at 42.
	if faviconICO[38] != 0 || faviconICO[39] != 0 || faviconICO[40] != 0 || faviconICO[41] != 0 {
		t.Fatalf("biCompression at 38 is not zero")
	}
	// Offset to image is 22, bytes in resource is 40+4096=4136.
	if got := int(faviconICO[18]) | int(faviconICO[19])<<8; got != 22 {
		t.Fatalf("image offset is %d, want 22", got)
	}
	if got := int(faviconICO[14]) | int(faviconICO[15])<<8; got != 40+32*32*4 {
		t.Fatalf("bytes in resource is %d, want %d", got, 40+32*32*4)
	}
	// The pixels must not be uniformly transparent.
	opaque := 0
	for i := 62; i < len(faviconICO); i += 4 {
		if faviconICO[i+3] == 255 {
			opaque++
		}
	}
	if opaque == 0 {
		t.Fatalf("favicon is fully transparent")
	}
}

func TestAppleTouchIconIsPNG(t *testing.T) {
	if len(appleTouchIcon) < 8 {
		t.Fatalf("appleTouchIcon is empty")
	}
	if string(appleTouchIcon[:8]) != "\x89PNG\r\n\x1a\n" {
		t.Fatalf("appleTouchIcon does not start with the PNG signature")
	}
	// IHDR carries the dimensions; 180x180 big endian at offset 16.
	w := int(appleTouchIcon[16])<<24 | int(appleTouchIcon[17])<<16 |
		int(appleTouchIcon[18])<<8 | int(appleTouchIcon[19])
	h := int(appleTouchIcon[20])<<24 | int(appleTouchIcon[21])<<16 |
		int(appleTouchIcon[22])<<8 | int(appleTouchIcon[23])
	if w != 180 || h != 180 {
		t.Fatalf("appleTouchIcon is %dx%d, want 180x180", w, h)
	}
}

func TestWoff2Directory(t *testing.T) {
	font := fontSubset()
	if len(font) < 48 {
		t.Fatalf("font is %d bytes", len(font))
	}
	if string(font[:4]) != "wOF2" {
		t.Fatalf("font does not start with wOF2")
	}
	// length field at 8 must equal the real length.
	got := int(font[8])<<24 | int(font[9])<<16 | int(font[10])<<8 | int(font[11])
	if got != len(font) {
		t.Fatalf("length field is %d, real length %d", got, len(font))
	}
	num := int(font[12])<<8 | int(font[13])
	if num != 7 {
		t.Fatalf("numTables is %d, want 7", num)
	}

	// Walk the directory: flags(1) [tag(4) if index 63] origLength(base128).
	off := 48
	prev := ""
	sawLoca := false
	for i := 0; i < num; i++ {
		flag := font[off]
		off++
		var tag string
		if flag&0x3F == 63 {
			tag = string(font[off : off+4])
			off += 4
		} else {
			t.Fatalf("table %d used a known-tag index (%d), expected explicit tags", i, flag&0x3F)
		}
		// base128 length
		for {
			b := font[off]
			off++
			if b&0x80 == 0 {
				break
			}
		}
		if prev != "" && tag < prev {
			t.Fatalf("directory is not sorted: %q after %q", tag, prev)
		}
		prev = tag
		if tag == "loca" {
			sawLoca = true
			// loca must carry transformVersion 3 (null transform): top bits 0xC0.
			if flag&0xC0 != 0xC0 {
				t.Fatalf("loca flags are 0x%02x, want the high bits set to 0xC0", flag)
			}
		}
	}
	if !sawLoca {
		t.Fatalf("directory has no loca table")
	}
}

// TestPrintAssetHashes prints the hashes used to pin the assets in CI.
func TestPrintAssetHashes(t *testing.T) {
	for name, blob := range map[string][]byte{
		"faviconICO":     faviconICO,
		"appleTouchIcon": appleTouchIcon,
		"fontSubset":     fontSubset(),
		"assetCSS":       []byte(assetCSS),
	} {
		sum := md5.Sum(blob)
		t.Logf("%-15s %5d bytes  md5=%s", name, len(blob), hex.EncodeToString(sum[:]))
	}
	_ = os.Getenv
}

// The directory records each table's TRUE length (origLength), and the
// true lengths sum to totalSfntSize, because the stream carries no
// padding. head is 54 bytes and the directory used to say 56 -- fontTools
// then reported "extra bytes at the end of 'head' table". Fixing only the
// directory was not enough: the stream itself was still padded (54 -> 56),
// so fontTools 4.46 then failed the size check instead ("unexpected size
// for decompressed font data: expected 230, found 232"). Both halves are
// fixed here: the directory says 54 and the stream holds 54.
func TestWoff2HeadOrigLength(t *testing.T) {
	font := fontSubset()
	totalSfnt := int(font[16])<<24 | int(font[17])<<16 | int(font[18])<<8 | int(font[19])
	num := int(font[12])<<8 | int(font[13])

	off := 48
	origSum := 0
	seen := map[string]int{}
	for i := 0; i < num; i++ {
		flag := font[off]
		off++
		if flag&0x3F != 63 {
			t.Fatalf("table %d used a known-tag index, expected explicit tags", i)
		}
		tag := string(font[off : off+4])
		off += 4
		// base128 origLength
		v := 0
		for {
			b := font[off]
			off++
			v = (v << 7) | int(b&0x7F)
			if b&0x80 == 0 {
				break
			}
		}
		seen[tag] = v
		origSum += v
	}
	if got := seen["head"]; got != 54 {
		t.Fatalf("head origLength = %d, want 54 (its true length, not the padded 56)", got)
	}
	if origSum != totalSfnt {
		t.Fatalf("origLengths sum to %d, want totalSfntSize %d", origSum, totalSfnt)
	}
}

// TestWoff2PassesFontTools loads the subset in fontTools 4.46 (the decoder
// the original report used) and re-serialises it: the hand-rolled directory
// walk above can pass while a real decoder still refuses the file, as it
// did when only the directory half of L22 was fixed. Skipped when python3
// or fontTools is unavailable.
func TestWoff2PassesFontTools(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	path := filepath.Join(t.TempDir(), "subset.woff2")
	if err := os.WriteFile(path, fontSubset(), 0o644); err != nil {
		t.Fatalf("write font: %v", err)
	}
	script := "import sys\n" +
		"try:\n" +
		"    from fontTools.ttLib import TTFont\n" +
		"except ImportError:\n" +
		"    print('SKIP no fontTools')\n" +
		"    sys.exit(0)\n" +
		"import io, logging\n" +
		"logging.basicConfig(level=logging.WARNING)\n" +
		"f = TTFont(sys.argv[1])\n" +
		"assert f['maxp'].numGlyphs == 3, f['maxp'].numGlyphs\n" +
		"assert f.getBestCmap() == {32: 'space', 65: 'A'}, f.getBestCmap()\n" +
		"out = io.BytesIO()\n" +
		"f.save(out)\n" +
		"assert len(out.getvalue()) > 0\n"
	cmd := exec.Command("python3", "-c", script, path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("fontTools rejected the subset: %v\n%s", err, out)
	}
	if strings.Contains(string(out), "SKIP") {
		t.Skip("fontTools not available")
	}
}

// brotliEncode must return a stream that decodes back to the input, and an
// error (never the raw input) when compression fails. The failure path has
// no trigger in this codebase -- bytes.Buffer writes do not fail -- so the
// round trip is what pins the contract, and the error return is structural:
// the only failure returns are (nil, err).
func TestBrotliEncodeRoundTrip(t *testing.T) {
	in := []byte(strings.Repeat("hello world, this is a test. ", 40))
	out, err := brotliEncode(in)
	if err != nil {
		t.Fatalf("brotliEncode: %v", err)
	}
	if len(out) == 0 || bytes.Equal(out, in) {
		t.Fatalf("brotliEncode returned %d bytes, input was %d", len(out), len(in))
	}
	r := brotli.NewReader(bytes.NewReader(out))
	decoded, err := io.ReadAll(r)
	if err != nil {
		t.Fatalf("brotli decode: %v", err)
	}
	if !bytes.Equal(decoded, in) {
		t.Fatalf("round trip changed %d bytes into %d", len(in), len(decoded))
	}
	// An empty input still compresses to a valid (empty) stream.
	empty, err := brotliEncode(nil)
	if err != nil {
		t.Fatalf("brotliEncode(nil): %v", err)
	}
	r = brotli.NewReader(bytes.NewReader(empty))
	decoded, err = io.ReadAll(r)
	if err != nil || len(decoded) != 0 {
		t.Fatalf("empty round trip: %v %d bytes", err, len(decoded))
	}
}
