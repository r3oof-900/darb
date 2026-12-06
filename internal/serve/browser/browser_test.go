package browser

import (
	"slices"
	"testing"
)

// The opener of each system, with fixed arguments: the command is only
// built here, never run (no browser starts in a test).
func TestCommand(t *testing.T) {
	const target = "/home/u/.cache/darb/darb-open-1.html"
	env := func(root string) func(string) string {
		return func(k string) string {
			if k == "SystemRoot" {
				return root
			}
			return ""
		}
	}
	for _, tc := range []struct {
		goos, root, name string
		args             []string
	}{
		{"linux", "", "xdg-open", []string{target}},
		{"freebsd", "", "xdg-open", []string{target}},
		{"darwin", "", "open", []string{target}},
		// rundll32 by its full path, never looked up on PATH.
		{"windows", `D:\Win`, `D:\Win\System32\rundll32.exe`, []string{"url.dll,FileProtocolHandler", target}},
		{"windows", "", `C:\Windows\System32\rundll32.exe`, []string{"url.dll,FileProtocolHandler", target}},
	} {
		name, args := Command(tc.goos, target, env(tc.root))
		if name != tc.name || !slices.Equal(args, tc.args) {
			t.Errorf("%s (SystemRoot %q): %s %q, want %s %q", tc.goos, tc.root, name, args, tc.name, tc.args)
		}
	}
	// A target that looks like an option or holds shell characters stays
	// one argument: there is no shell.
	for _, odd := range []string{"--help", "a; rm -rf ~", "$(id)"} {
		if _, args := Command("linux", odd, env("")); len(args) != 1 || args[0] != odd {
			t.Errorf("%q split into %q", odd, args)
		}
	}
}
