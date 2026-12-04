//go:build !linux

package main

// The trimming below is Linux-only by nature (/proc, prctl, setrlimit). On
// other hosts the module still builds so cross-compilation and CI matrix jobs
// do not need a special case; every entry point degrades to a no-op and the
// core's probe simply finds no stealth capability.

func scrubArgv() {}
