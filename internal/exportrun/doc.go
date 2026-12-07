// Package exportrun holds no code: its test runs the aws.sh that
// internal/export writes, with bash, the real jq and a fake aws that
// records its calls. It is a package of its own so that internal/export
// never imports os/exec, not even in a test (docs/SERVE.md).
package exportrun
