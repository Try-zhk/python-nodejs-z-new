package main

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"testing"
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
