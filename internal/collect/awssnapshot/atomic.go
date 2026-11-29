package awssnapshot

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/r3oof-900/darb/internal/collect/awsraw"
)

// ErrExists is returned when the bundle's directory exists and is not to be
// replaced, or is to be replaced but is not a bundle.
var ErrExists = errors.New("awssnapshot: the bundle directory exists")

// Write writes snap as a bundle at dir, atomically (item 16): every file
// goes into a new sibling directory <dir>.tmp-<random>, manifest.json last,
// which is then renamed to dir. A failure, a panic or ctx ending before the
// rename removes it, so dir is a complete bundle or nothing. A process
// killed outright can leave <dir>.tmp-*, which has no manifest until the
// last file and is never at dir.
//
// dir must not exist, unless replace: then it must be a bundle (a
// manifest.json of this format), which is replaced by the new one; any
// other directory is refused.
func Write(ctx context.Context, dir string, snap *awsraw.Snapshot, replace bool) error {
	dir = filepath.Clean(dir)
	exists, err := checkTarget(dir, replace)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(filepath.Dir(dir), filepath.Base(dir)+".tmp-")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	committed := false
	defer func() {
		if !committed {
			_ = os.RemoveAll(tmp)
		}
	}()
	if err := writeBundle(tmp, snap); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("%w: %w (nothing was written)", ErrWrite, err)
	}
	if err := commit(tmp, dir, exists); err != nil {
		return err
	}
	committed = true
	return nil
}

// checkTarget reports whether dir exists, and refuses it when it may not
// be replaced.
func checkTarget(dir string, replace bool) (bool, error) {
	if _, err := os.Lstat(dir); errors.Is(err, fs.ErrNotExist) {
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("%w: %w", ErrWrite, err)
	}
	if !replace {
		return true, fmt.Errorf("%w: %s (collect-snapshot writes a new directory; --force replaces an existing bundle)", ErrExists, dir)
	}
	if !IsBundle(dir) {
		return true, fmt.Errorf("%w: %s is not a %s bundle, so --force does not replace it", ErrExists, dir, Format)
	}
	return true, nil
}

// commit moves tmp to dir. An existing bundle at dir is first moved aside
// and removed only once the new one is in place; if the move fails it is
// put back.
func commit(tmp, dir string, exists bool) error {
	if !exists {
		if err := os.Rename(tmp, dir); err != nil {
			return fmt.Errorf("%w: %w", ErrWrite, err)
		}
		return nil
	}
	old, err := os.MkdirTemp(filepath.Dir(dir), filepath.Base(dir)+".old-")
	if err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	if err := os.Remove(old); err != nil {
		return fmt.Errorf("%w: %w", ErrWrite, err)
	}
	if err := os.Rename(dir, old); err != nil {
		return fmt.Errorf("%w: moving the old bundle aside: %w", ErrWrite, err)
	}
	if err := os.Rename(tmp, dir); err != nil {
		return errors.Join(fmt.Errorf("%w: %w", ErrWrite, err), os.Rename(old, dir))
	}
	if err := os.RemoveAll(old); err != nil {
		return fmt.Errorf("%w: the new bundle is in place; the old one is left at %s: %w", ErrWrite, old, err)
	}
	return nil
}

// IsBundle reports whether dir holds a manifest.json of this format.
func IsBundle(dir string) bool {
	f, err := os.Open(filepath.Join(dir, "manifest.json")) //nolint:gosec // G304: the directory the user named.
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	var m struct {
		Format string `json:"format"`
	}
	return json.NewDecoder(f).Decode(&m) == nil && m.Format == Format
}
