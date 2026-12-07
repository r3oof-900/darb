// Package webrun holds no code: its test runs the page's own i18n.js
// (internal/serve/web/js) in node and checks how it writes each count in
// Arabic and English (Intl.PluralRules). It is a package of its own so
// that internal/serve never imports os/exec, not even in a test.
package webrun
