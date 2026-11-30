package version

import (
	"runtime/debug"
	"strings"
)

// Set by the linker (the release build). Defaults identify a build without
// ldflags, which Get completes from the build information.
var (
	version = "dev"
	commit  = "unknown"
)

// Info describes the running build.
type Info struct {
	Version string
	Commit  string
}

// Get returns the build information: the values the linker set (the
// release), or else what the Go toolchain recorded (item 38): the module
// version of `go install ...@v0.1.0` (shown as 0.1.0, as a release
// prints it), and the vcs.revision of `go build` in a checkout, with
// "-dirty" when vcs.modified is true.
func Get() Info {
	return resolve(version, commit, debug.ReadBuildInfo)
}

func resolve(v, c string, read func() (*debug.BuildInfo, bool)) Info {
	info := Info{Version: v, Commit: c}
	if v != "dev" {
		return info // set at link time
	}
	bi, ok := read()
	if !ok || bi == nil {
		return info
	}
	if mv := bi.Main.Version; mv != "" && mv != "(devel)" {
		info.Version = strings.TrimPrefix(mv, "v")
	}
	modified := false
	for _, s := range bi.Settings {
		switch s.Key {
		case "vcs.revision":
			info.Commit = s.Value
		case "vcs.modified":
			modified = s.Value == "true"
		}
	}
	if modified && info.Commit != "unknown" {
		info.Commit += "-dirty"
	}
	return info
}
