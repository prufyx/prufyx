// SPDX-License-Identifier: AGPL-3.0-only

package optionsrecord

import (
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/intake"
)

// Bounds of one directory of records.
const (
	maxFiles      = 4096
	maxTotalBytes = 128 << 20
)

// Set is the records of one directory.
type Set struct{ records []*Record }

// Records lists the records in the order of their paths.
func (s *Set) Records() []*Record { return slices.Clone(s.records) }

// Load reads a directory laid out as
// PROJECT/RELEASE/PROGRAM[.SUBCOMMAND].OS-ARCH.json. One entry that is not a
// record at its own path, a symlink or a path writable by group or other
// refuses the whole directory.
func Load(dir string) (*Set, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() {
		return nil, refuse("it is not a directory")
	}
	set := &Set{}
	total := 0
	options := intake.Options{Permissions: intake.RefuseWritable, Limits: intake.Limits{FileBytes: MaxRecordBytes, TotalBytes: maxTotalBytes}}
	entries := 0
	err = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return refuse("an entry cannot be read")
		}
		relative, err := filepath.Rel(dir, path)
		if err != nil {
			return refuse("an entry cannot be read")
		}
		relative = filepath.ToSlash(relative)
		if entries++; entries > 3*maxFiles {
			return refuse("more than %d entries", 3*maxFiles)
		}
		if entry.IsDir() {
			info, err := entry.Info()
			if err != nil || runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0 {
				return refuse("a folder is writable by group or other")
			}
			if relative != "." && strings.Count(relative, "/") > 1 {
				return refuse("a folder below PROJECT/RELEASE")
			}
			return nil
		}
		if !entry.Type().IsRegular() || strings.Count(relative, "/") != 2 {
			return refuse("an entry that is no PROJECT/RELEASE/FILE.json record")
		}
		if len(set.records) >= maxFiles {
			return refuse("more than %d records", maxFiles)
		}
		file, raw, err := intake.ReadFile(path, options)
		if err != nil {
			return refuse("a file cannot be read, is too large or is writable by group or other")
		}
		if total += len(raw); total > maxTotalBytes {
			return refuse("more than %d bytes of records", maxTotalBytes)
		}
		record, err := Parse(raw)
		if err != nil {
			return err
		}
		if record.Path() != relative {
			return refuse("a record does not lie at the path its content names")
		}
		record.SHA256 = file.Digest
		set.records = append(set.records, record)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return set, nil
}
