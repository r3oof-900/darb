package app

import "path/filepath"

// NamePaths names the input paths as the scan reads them (#71). Load calls
// it before anything reads them, and everything after Load (Remediate:
// the patch, copyInputs, the rescan) reads the same names. It sets new
// slices; it does not write into the caller's.
//
// A relative path stays as it is. An absolute path under the root becomes
// its path relative to the root, so the report, its digests, its
// fingerprints (Terraform IDs carry the path) and a remediation are those
// of the relative path. An absolute path outside the root stays absolute:
// a Terraform directory is read where it is (as one named by "../"),
// slash-separated; a plan stays confined to the root and is refused;
// --k8s and --aws-snapshot read it as given (items 6 and 46).
func (in *Inputs) NamePaths() {
	in.TerraformDirs = each(in.TerraformDirs, func(d string) string { return terraformPath(in.Root, d) })
	in.TerraformPlans = each(in.TerraformPlans, func(p PlanInput) PlanInput {
		p.Path = terraformPath(in.Root, p.Path)
		if p.ConfigDir != "" {
			p.ConfigDir = terraformPath(in.Root, p.ConfigDir)
		}
		return p
	})
	in.K8sDirs = each(in.K8sDirs, func(k K8sDir) K8sDir {
		k.Path = underRoot(in.Root, k.Path)
		return k
	})
	in.AWSSnapshots = each(in.AWSSnapshots, func(s string) string { return underRoot(in.Root, s) })
}

// each: a new slice of f of every element (nil for nil).
func each[T any](in []T, f func(T) T) []T {
	if in == nil {
		return nil
	}
	out := make([]T, len(in))
	for i, v := range in {
		out[i] = f(v)
	}
	return out
}

// terraformPath: underRoot, and an absolute path left outside the root
// slash-separated (its resources' locations are written from it).
func terraformPath(root, p string) string {
	p = underRoot(root, p)
	if full := filepath.FromSlash(p); filepath.IsAbs(full) {
		return filepath.ToSlash(filepath.Clean(full))
	}
	return p
}

// underRoot: an absolute path under the root as its slash-separated path
// relative to the root; any other path as it is.
func underRoot(root, p string) string {
	full := filepath.FromSlash(p)
	if !filepath.IsAbs(full) {
		return p
	}
	full = filepath.Clean(full)
	base, err := filepath.Abs(root)
	if err != nil {
		return p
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
	return p
}

// relUnder: full relative to base, when it is base or below it.
func relUnder(base, full string) (string, bool) {
	rel, err := filepath.Rel(base, full)
	if err != nil || (rel != "." && !filepath.IsLocal(rel)) {
		return "", false
	}
	return rel, true
}
