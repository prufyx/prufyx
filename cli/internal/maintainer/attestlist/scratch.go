// SPDX-License-Identifier: AGPL-3.0-only

package attestlist

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
)

// copyTree copies the checkout src (without its .git directory) into the
// empty directory dst, keeping modes and symbolic links, so the copy digests
// the same as the original under the gate's tree walk. The gate's dry run
// takes a head tree as a directory; this scratch copy is the only thing the
// command ever writes, it lies under the temporary root and is removed before
// the command returns.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if rel == ".git" {
			// The gate's tree walk leaves .git out too.
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case d.IsDir():
			if err := os.Mkdir(target, 0o700); err != nil {
				return err
			}
			// The mode is set once the directory is filled: a read-only
			// directory would refuse its own files.
			return nil
		case d.Type()&fs.ModeSymlink != 0:
			link, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(link, target)
		case d.Type().IsRegular():
			raw, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			if err := os.WriteFile(target, raw, 0o600); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		default:
			return fmt.Errorf("%s is neither a file, a directory nor a link", rel)
		}
	})
}
