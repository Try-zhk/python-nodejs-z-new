//go:build !linux

package main

// Non-Linux builds only exist so the package still type-checks on a developer
// workstation. The shipped artifact is linux/amd64 and linux/arm64.

import (
	"os"
	"strings"
)

func stealthBoot() {}

func scrubEnv() {}

func childEnv() []string { return os.Environ() }

func setEnv(env []string, kv string) []string {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return env
	}
	key := kv[:eq]
	out := env[:0]
	for _, entry := range env {
		if strings.HasPrefix(entry, key+"=") {
			continue
		}
		out = append(out, entry)
	}
	return append(out, kv)
}
