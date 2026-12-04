module tunnelwrap

go 1.27.4

// Pinned on purpose. `@latest` follows cloudflared master, and master moved to
// a commit whose quic-go fork expects a newer qlog than this graph resolves
// (undefined: qlog.PacketTypeUnknown). The pin below is the commit that built
// cleanly here.
require github.com/cloudflare/cloudflared v0.0.0-20261203134555-280873b8fed0

// Dup/Dup2 for the stdio redirect.
//
// syscall.Dup2 does not exist on this toolchain (the module is on Go 1.27; the
// syscall package is frozen and the fd helpers were dropped from it). x/sys is
// already in the graph through cloudflared, so naming it directly costs no new
// download and makes the dependency explicit for the tidy that runs in CI.
require golang.org/x/sys v0.47.0

// cloudflared's own go.mod redirects two dependencies to forks. A replace only
// applies in the main module, so a consumer that does not copy these lines
// compiles against the wrong packages and fails with
// "undefined: altsrc.ApplyInputSource".
replace github.com/urfave/cli/v2 => github.com/ipostelnik/cli/v2 v2.3.1-0.20210324024421-b6ea8234fe3d

replace github.com/quic-go/quic-go => github.com/chungthuang/quic-go v0.45.1-0.20260529212404-a9fddf436fc4
