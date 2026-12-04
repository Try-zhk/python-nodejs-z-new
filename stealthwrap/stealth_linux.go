//go:build linux

package main

import (
	"bytes"
	"os"
	"strconv"
	"strings"
)

// scrubArgv blanks every cmdline argument after argv[0] by writing into the
// mapping through /proc/self/mem. Best effort: if the open or the read is
// refused it returns quietly and only argv[0] stays visible.
//
// The C helpers (wipe_prefix, drop_core_dumps, set_comm) live in main.go's cgo
// preamble so the non-Linux build has the same symbols; this file only carries
// the Go-side /proc walking.
func scrubArgv() {
	raw, err := os.ReadFile("/proc/self/cmdline")
	if err != nil || len(raw) < 2 {
		return
	}
	parts := bytes.Split(bytes.TrimRight(raw, "\x00"), []byte{0})
	if len(parts) < 2 {
		return
	}

	start, end, ok := stackRange()
	if !ok {
		return
	}
	if end-start > 8<<20 {
		end = start + 8<<20
	}
	if end <= start {
		return
	}

	mem, err := os.OpenFile("/proc/self/mem", os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer mem.Close()

	buf := make([]byte, end-start)
	if _, err := mem.ReadAt(buf, int64(start)); err != nil {
		return
	}

	// Locate argv as one contiguous block: the parts must appear in order,
	// each followed by exactly one NUL. Anything else means the search landed
	// on an unrelated copy of the text, and writing there would corrupt the
	// process instead of hiding it.
	off := -1
	walk := -1
	for i := 0; i+len(parts[0]) <= len(buf); i++ {
		if !bytes.Equal(buf[i:i+len(parts[0])], parts[0]) {
			continue
		}
		cursor := i
		good := true
		for _, part := range parts {
			if cursor+len(part) > len(buf) || !bytes.Equal(buf[cursor:cursor+len(part)], part) {
				good = false
				break
			}
			cursor += len(part)
			if cursor >= len(buf) || buf[cursor] != 0 {
				good = false
				break
			}
			cursor++
		}
		if good {
			off = i
			walk = cursor
			break
		}
	}
	if off < 0 {
		return
	}

	// Keep argv[0] (it must stay equal to the interpreter for the picture to
	// stay coherent) and zero the rest of the block.
	first := off + len(parts[0])
	if first >= walk {
		return
	}
	zero := make([]byte, walk-first)
	_, _ = mem.WriteAt(zero, int64(start)+int64(first))
}

// stackRange returns the [start,end) of the [stack] mapping.
func stackRange() (uint64, uint64, bool) {
	maps, err := os.ReadFile("/proc/self/maps")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(maps), "\n") {
		if !strings.Contains(line, "[stack]") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		rng := strings.SplitN(fields[0], "-", 2)
		if len(rng) != 2 {
			continue
		}
		lo, err1 := strconv.ParseUint(rng[0], 16, 64)
		hi, err2 := strconv.ParseUint(rng[1], 16, 64)
		if err1 != nil || err2 != nil || hi <= lo {
			continue
		}
		return lo, hi, true
	}
	return 0, 0, false
}
