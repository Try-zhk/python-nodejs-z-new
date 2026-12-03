module tunnelwrap

go 1.27.4

// cloudflared's own go.mod redirects two dependencies to forks. A replace
// directive only applies in the main module, so a consumer that does not copy
// these lines compiles against the wrong packages and fails with
//
//     undefined: altsrc.ApplyInputSource
//
// Copying them here is what makes the library usable from outside its repo.
replace github.com/urfave/cli/v2 => github.com/ipostelnik/cli/v2 v2.3.1-0.20210324024421-b6ea8234fe3d

replace github.com/quic-go/quic-go => github.com/chungthuang/quic-go v0.45.1-0.20260529212404-a9fddf436fc4
