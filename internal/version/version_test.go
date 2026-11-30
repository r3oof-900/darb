package version

import (
	"runtime/debug"
	"testing"
)

// Item 38: without ldflags, the version comes from the build information.
func TestResolve(t *testing.T) {
	build := func(version string, settings ...debug.BuildSetting) func() (*debug.BuildInfo, bool) {
		return func() (*debug.BuildInfo, bool) {
			return &debug.BuildInfo{Main: debug.Module{Version: version}, Settings: settings}, true
		}
	}
	rev := debug.BuildSetting{Key: "vcs.revision", Value: "ee3624f368f7c0f4c6e26930a7a8d8fcf4ce8904"}
	for _, tc := range []struct {
		name          string
		v, c          string
		read          func() (*debug.BuildInfo, bool)
		version, comm string
	}{
		{"release (ldflags)", "0.1.0", "abc", build("v9.9.9"), "0.1.0", "abc"},
		{"go install @v0.1.0", "dev", "unknown", build("v0.1.0"), "0.1.0", "unknown"},
		{"go build in a checkout", "dev", "unknown", build("(devel)", rev), "dev", rev.Value},
		{"modified checkout", "dev", "unknown", build("(devel)", rev, debug.BuildSetting{Key: "vcs.modified", Value: "true"}), "dev", rev.Value + "-dirty"},
		{"no build information", "dev", "unknown", func() (*debug.BuildInfo, bool) { return nil, false }, "dev", "unknown"},
	} {
		if got := resolve(tc.v, tc.c, tc.read); got.Version != tc.version || got.Commit != tc.comm {
			t.Errorf("%s: %+v, want %s %s", tc.name, got, tc.version, tc.comm)
		}
	}
	if Get().Version == "" {
		t.Error("Get returns a version")
	}
}
