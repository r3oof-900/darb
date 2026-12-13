package app

import "path/filepath"

// namedPath returns a path named in --terraform or --plan (a plan or its
// configuration directory) as the scan reads it (#71). A relative path is
// returned as it is. An absolute path under the root is the same input as
// its path relative to the root, so the report, its digests and its
// fingerprints do not depend on how the input was named. One outside the
// root keeps its absolute path, slash-separated: a Terraform directory is
// read where it is (as one named by "../"), a plan stays confined to the
// root and is refused.
func namedPath(root, p string) string {
	full := filepath.FromSlash(p)
	if !filepath.IsAbs(full) {
		return p
	}
	full = filepath.Clean(full)
	base, err := filepath.Abs(root)
	if err != nil {
		return filepath.ToSlash(full)
	}
	if rel, ok := relUnder(base, full); ok {
		return filepath.ToSlash(rel)
	}
	// The root or the path may be named through a symbolic link (a
	// temporary directory on macOS): compare where they resolve.
	realBase, err1 := filepath.EvalSymlinks(base)
	realFull, err2 := filepath.EvalSymlinks(full)
	if err1 == nil && err2 == nil {
		if rel, ok := relUnder(realBase, realFull); ok {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(full)
}

// relUnder: full relative to base, when it is base or below it.
func relUnder(base, full string) (string, bool) {
	rel, err := filepath.Rel(base, full)
	if err != nil || (rel != "." && !filepath.IsLocal(rel)) {
		return "", false
	}
	return rel, true
}
