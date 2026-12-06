// Package browser opens a file in the default browser. It is the only
// part of darb serve that starts a program: a fixed one per system, with
// fixed arguments and the path of the launch file darb wrote, never
// through a shell.
package browser

import (
	"os"
	"os/exec"
	"runtime"
)

// Command is the program and arguments that open target (a file path) in
// the default browser on goos. On Windows the program is rundll32 by its
// full path, %SystemRoot%\System32\rundll32.exe (getenv reads SystemRoot;
// C:\Windows when it is not set), not one found on PATH.
func Command(goos, target string, getenv func(string) string) (name string, args []string) {
	switch goos {
	case "darwin":
		return "open", []string{target}
	case "windows":
		root := getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		return root + `\System32\rundll32.exe`, []string{"url.dll,FileProtocolHandler", target}
	}
	return "xdg-open", []string{target}
}

// Open starts the browser on target and does not wait for it.
func Open(target string) error {
	name, args := Command(runtime.GOOS, target, os.Getenv)
	cmd := exec.Command(name, args...) //nolint:gosec,noctx // G204: a fixed program per system; the argument is a path darb wrote
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }() // reap the opener, which exits once the browser has the file
	return nil
}
