// Package browser opens a file in the default browser. It is the only
// part of darb serve that starts a program: a fixed one per system, with
// fixed arguments and the path of the launch file darb wrote, never
// through a shell.
package browser

import (
	"os/exec"
	"runtime"
)

// Command is the program and arguments that open target (a file path) in
// the default browser on goos.
func Command(goos, target string) (name string, args []string) {
	switch goos {
	case "darwin":
		return "open", []string{target}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", target}
	}
	return "xdg-open", []string{target}
}

// Open starts the browser on target and does not wait for it.
func Open(target string) error {
	name, args := Command(runtime.GOOS, target)
	cmd := exec.Command(name, args...) //nolint:gosec,noctx // G204: a fixed program per system; the argument is a path darb wrote
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }() // reap the opener, which exits once the browser has the file
	return nil
}
