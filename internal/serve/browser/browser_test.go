package browser

import (
	"slices"
	"testing"
)

// The opener of each system, with fixed arguments: the command is only
// built here, never run (no browser starts in a test).
func TestCommand(t *testing.T) {
	const target = "/home/u/.cache/darb/darb-open-1.html"
	for _, tc := range []struct {
		goos, name string
		args       []string
	}{
		{"linux", "xdg-open", []string{target}},
		{"freebsd", "xdg-open", []string{target}},
		{"darwin", "open", []string{target}},
		{"windows", "rundll32", []string{"url.dll,FileProtocolHandler", target}},
	} {
		name, args := Command(tc.goos, target)
		if name != tc.name || !slices.Equal(args, tc.args) {
			t.Errorf("%s: %s %q, want %s %q", tc.goos, name, args, tc.name, tc.args)
		}
	}
	// A target that looks like an option or holds shell characters stays
	// one argument: there is no shell.
	for _, odd := range []string{"--help", "a; rm -rf ~", "$(id)"} {
		if _, args := Command("linux", odd); len(args) != 1 || args[0] != odd {
			t.Errorf("%q split into %q", odd, args)
		}
	}
}
