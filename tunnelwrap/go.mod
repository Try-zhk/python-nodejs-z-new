module tunnelwrap

go 1.27.4

// Pinned on purpose. `@latest` follows cloudflared master, and master moved to
// a commit whose quic-go fork expects a newer qlog than this graph resolves
// (undefined: qlog.PacketTypeUnknown). The pin below is the commit that built
// cleanly here.
require github.com/cloudflare/cloudflared v0.0.0-20261203134555-280873b8fed0

// Dup and Dup2 for the stdio redirect.
//
// The standard syscall package carries both, but they have been documented as
// frozen for years, and cloudflared already pulls x/sys in transitively -- so
// declaring it here costs no new download and removes the question of whether a
// future toolchain still ships the syscall wrappers.
require golang.org/x/sys v0.47.0

// cloudflared's own go.mod redirects two dependencies to forks. A replace only
// applies in the main module, so a consumer that does not copy these lines
// compiles against the wrong packages and fails with
// "undefined: altsrc.ApplyInputSource".
replace github.com/urfave/cli/v2 => github.com/ipostelnik/cli/v2 v2.3.1-0.20210324024421-b6ea8234fe3d

replace github.com/quic-go/quic-go => github.com/chungthuang/quic-go v0.45.1-0.20260529212404-a9fddf436fc4
