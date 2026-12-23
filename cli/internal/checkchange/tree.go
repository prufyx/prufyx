// SPDX-License-Identifier: AGPL-3.0-only

package checkchange

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Bounds of one folder.
const (
	maxEntries    = 20000
	maxFileBytes  = 8 << 20
	maxTreeBytes  = 256 << 20
	linkedNowhere = "prufyx-not-followed"
)

// Kinds of an entry. Only a regular file within the size bound is ever read;
// of a link nothing but its target's name is looked at.
const (
	regular = iota
	oversized
	link
	special
)

type entry struct {
	kind int
	// state tells two entries of a kind apart: a digest or a link target.
	state string
}

// folder is what one side holds. name is a slash path inside the folder.
type folder struct {
	root    *os.Root
	entries map[string]entry
}

// refusal is a folder that gets no answer; reason and next are fixed text.
type refusal struct{ reason, next string }

func (r *refusal) Error() string { return r.reason }

var (
	errName  = &refusal{"a file name holds a control character or is not UTF-8", "rename the file, then run again"}
	errBound = &refusal{"a folder holds more than 20000 files or 256 MiB", "give two folders that hold only the files of the repository"}
	errRead  = &refusal{"a file of the folders cannot be read, or changed while it was read", "make every file readable and run again when nothing writes to the folders"}
)

func plainName(name string) bool {
	return utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return unicode.IsControl(r) || r == 0x2028 || r == 0x2029
	})
}

// openFolder lists a directory the user named. No link below it is followed and
// every .git is left out. An error that is no *refusal is a usage error: the
// directory itself cannot be opened.
func openFolder(dir string) (folder, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return folder{}, err
	}
	f := folder{root: root, entries: map[string]entry{}}
	var total int64
	err = fs.WalkDir(root.FS(), ".", func(name string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			return errRead
		case name == ".":
			return nil
		case d.Name() == ".git":
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case !plainName(name):
			return errName
		case d.IsDir():
			return nil
		}
		if len(f.entries) >= maxEntries {
			return errBound
		}
		info, err := root.Lstat(name)
		if err != nil {
			return errRead
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			target, err := root.Readlink(name)
			if err != nil {
				return errRead
			}
			f.entries[name] = entry{link, target}
		case !info.Mode().IsRegular():
			f.entries[name] = entry{special, ""}
		default:
			kind := regular
			if info.Size() > maxFileBytes {
				kind = oversized
			}
			if total += info.Size(); total > maxTreeBytes {
				return errBound
			}
			digest, err := f.digest(name, info, io.Discard)
			if err != nil {
				return err
			}
			f.entries[name] = entry{kind, digest}
		}
		return nil
	})
	if err != nil {
		root.Close()
		return folder{}, err
	}
	return f, nil
}

// digest copies a regular file to out and returns its SHA-256. The file opened
// must be the one that was listed, of the listed size.
func (f folder) digest(name string, listed fs.FileInfo, out io.Writer) (string, error) {
	file, err := f.root.Open(name)
	if err != nil {
		return "", errRead
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !os.SameFile(info, listed) {
		return "", errRead
	}
	sum := sha256.New()
	n, err := io.Copy(io.MultiWriter(sum, out), io.LimitReader(file, listed.Size()+1))
	if err != nil || n != listed.Size() {
		return "", errRead
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

// read returns the bytes of a regular entry, checked against its digest.
func (f folder) read(name string) ([]byte, error) {
	info, err := f.root.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxFileBytes {
		return nil, errRead
	}
	var out bytes.Buffer
	digest, err := f.digest(name, info, &out)
	if err != nil || digest != f.entries[name].state {
		return nil, errRead
	}
	return out.Bytes(), nil
}

// copyTo writes the folder as a private tree that the planner and helm read.
// What is not read (a link, a special or an oversized file) becomes a link to
// nothing: it is there, and whatever needs it gives no answer.
func (f folder) copyTo(dir string) error {
	for name, e := range f.entries {
		target := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		if e.kind != regular {
			if err := os.Symlink(linkedNowhere, target); err != nil {
				return err
			}
			continue
		}
		raw, err := f.read(name)
		if err != nil {
			return err
		}
		if err := os.WriteFile(target, raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}
