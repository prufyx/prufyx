// SPDX-License-Identifier: AGPL-3.0-only

package extract

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // git object ids are SHA-1 by definition
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// FixtureReader serves pinned bytes from a directory, for tests and for
// offline fixture runs. Layout, per repository key:
//
//	<root>/<host>/<owner>/<name>/tags.json                {"v1.2.0": "<40-hex commit>", ...}
//	<root>/<host>/<owner>/<name>/commits/<commit>/...     the tree at that commit
//	<root>/<host>/<owner>/<name>/commits/<commit>.links.json  optional {"path": "target", ...}
//
// Listings carry the git object ids git itself would compute for the same
// tree (regular files as mode 100644 blobs, symbolic links from the optional
// links manifest as mode 120000 blobs, directories as trees), so
// content-addressed reuse behaves exactly as on a real mirror.
type FixtureReader struct {
	Root string
}

type linkDir struct {
	dirs  map[string]*linkDir
	links map[string]string
}

func cleanFixturePath(p string) bool {
	return p != "" && !strings.HasPrefix(p, "/") && path.Clean(p) == p && p != "." && p != ".." && !strings.HasPrefix(p, "../") && !strings.ContainsAny(p, "\x00\\")
}

func (f FixtureReader) commitLinks(repo RepoRef, commit string) (map[string]string, error) {
	p := filepath.Join(f.repoDir(repo), "commits", commit+".links.json")
	st, err := os.Lstat(p)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("fixture links %s is not a regular file", p)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var links map[string]string
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&links); err != nil {
		return nil, fmt.Errorf("fixture links: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("fixture links: trailing data")
	}
	if links == nil {
		return nil, fmt.Errorf("fixture links: expected JSON object")
	}
	for lp, target := range links {
		if !cleanFixturePath(lp) {
			return nil, fmt.Errorf("fixture links: invalid link path %q", lp)
		}
		if target == "" || strings.ContainsRune(target, 0) {
			return nil, fmt.Errorf("fixture links: invalid target for %q", lp)
		}
		for d := path.Dir(lp); d != "."; d = path.Dir(d) {
			if _, dup := links[d]; dup {
				return nil, fmt.Errorf("fixture links: %q lies under link %q", lp, d)
			}
		}
	}
	return links, nil
}

func buildLinkTree(links map[string]string) *linkDir {
	if len(links) == 0 {
		return nil
	}
	root := &linkDir{}
	for lp, target := range links {
		segs := strings.Split(lp, "/")
		cur := root
		for _, seg := range segs[:len(segs)-1] {
			if cur.dirs == nil {
				cur.dirs = map[string]*linkDir{}
			}
			next := cur.dirs[seg]
			if next == nil {
				next = &linkDir{}
				cur.dirs[seg] = next
			}
			cur = next
		}
		if cur.links == nil {
			cur.links = map[string]string{}
		}
		cur.links[segs[len(segs)-1]] = target
	}
	return root
}

func linkSubtree(root *linkDir, dir string) (sub *linkDir, isLink bool) {
	if root == nil || dir == "" {
		return root, false
	}
	cur := root
	for _, seg := range strings.Split(dir, "/") {
		if cur == nil {
			return nil, false
		}
		if _, ok := cur.links[seg]; ok {
			return nil, true
		}
		cur = cur.dirs[seg]
	}
	return cur, false
}

func (f FixtureReader) repoDir(repo RepoRef) string {
	return filepath.Join(f.Root, filepath.FromSlash(repo.Key))
}

func (f FixtureReader) commitPath(repo RepoRef, commit, p string) (string, error) {
	if !IsCommitSHA(commit) {
		return "", fmt.Errorf("commit must be a full 40-character SHA")
	}
	base := filepath.Join(f.repoDir(repo), "commits", commit)
	if st, err := os.Stat(base); err != nil || !st.IsDir() {
		return "", fmt.Errorf("commit %s is not in the fixture", commit)
	}
	if p == "" {
		return base, nil
	}
	if strings.HasPrefix(p, "/") || path.Clean(p) != p || p == ".." || strings.HasPrefix(p, "../") {
		return "", fmt.Errorf("invalid path %q", p)
	}
	return filepath.Join(base, filepath.FromSlash(p)), nil
}

// Read implements PinnedReader.
func (f FixtureReader) Read(repo RepoRef, commit, p string) ([]byte, error) {
	if p == "" {
		return nil, fmt.Errorf("invalid path")
	}
	full, err := f.commitPath(repo, commit, p)
	if err != nil {
		return nil, err
	}
	links, err := f.commitLinks(repo, commit)
	if err != nil {
		return nil, err
	}
	if _, ok := links[p]; ok {
		return nil, fmt.Errorf("%s is a symbolic link", p)
	}
	for d := path.Dir(p); d != "."; d = path.Dir(d) {
		if _, ok := links[d]; ok {
			return nil, fmt.Errorf("%s lies under symbolic link %s", p, d)
		}
	}
	st, err := os.Lstat(full)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, p)
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", p)
	}
	return os.ReadFile(full)
}

// List implements PinnedReader.
func (f FixtureReader) List(repo RepoRef, commit, dir string) ([]TreeEntry, error) {
	full, err := f.commitPath(repo, commit, dir)
	if err != nil {
		return nil, err
	}
	links, err := f.commitLinks(repo, commit)
	if err != nil {
		return nil, err
	}
	subLinks, isLink := linkSubtree(buildLinkTree(links), dir)
	if isLink {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	diskDir := full
	st, err := os.Lstat(full)
	if os.IsNotExist(err) {
		if subLinks == nil {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, dir)
		}
		diskDir = ""
	} else if err != nil {
		return nil, err
	} else if !st.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", dir)
	}
	entries, _, err := gitTree(diskDir, subLinks)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		entries[i].Path = path.Join(dir, entries[i].Path)
	}
	return entries, nil
}

// Tags implements TagSource.
func (f FixtureReader) Tags(repo RepoRef) ([]Tag, error) {
	raw, err := os.ReadFile(filepath.Join(f.repoDir(repo), "tags.json"))
	if err != nil {
		return nil, err
	}
	var tags map[string]string
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&tags); err != nil {
		return nil, fmt.Errorf("fixture tags: %w", err)
	}
	out := make([]Tag, 0, len(tags))
	for name, commit := range tags {
		out = append(out, Tag{Name: name, Commit: commit})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func ignoredFixtureName(name string) bool { return name == ".DS_Store" }

// gitTree returns the entries of dir merged with any virtual links in ld
// (names only) and the git tree id of dir, computed as git computes it.
func gitTree(dir string, ld *linkDir) ([]TreeEntry, string, error) {
	var entries []TreeEntry
	diskDirs := map[string]bool{}
	if dir != "" {
		items, err := os.ReadDir(dir)
		if err != nil {
			return nil, "", err
		}
		for _, item := range items {
			name := item.Name()
			if ignoredFixtureName(name) {
				continue
			}
			if ld != nil {
				if _, isLink := ld.links[name]; isLink {
					return nil, "", fmt.Errorf("fixture link %q collides with %s", name, filepath.Join(dir, name))
				}
			}
			full := filepath.Join(dir, name)
			switch {
			case item.IsDir():
				var childLD *linkDir
				if ld != nil {
					childLD = ld.dirs[name]
				}
				_, id, err := gitTree(full, childLD)
				if err != nil {
					return nil, "", err
				}
				diskDirs[name] = true
				entries = append(entries, TreeEntry{Mode: "040000", Type: "tree", SHA: id, Path: name})
			case item.Type().IsRegular():
				if ld != nil && ld.dirs[name] != nil {
					return nil, "", fmt.Errorf("fixture links under %q collide with file %s", name, full)
				}
				data, err := os.ReadFile(full)
				if err != nil {
					return nil, "", err
				}
				entries = append(entries, TreeEntry{Mode: "100644", Type: "blob", SHA: gitObjectID("blob", data), Path: name})
			default:
				return nil, "", fmt.Errorf("fixture %s is neither a file nor a directory", full)
			}
		}
	}
	if ld != nil {
		for name, childLD := range ld.dirs {
			if diskDirs[name] {
				continue
			}
			_, id, err := gitTree("", childLD)
			if err != nil {
				return nil, "", err
			}
			entries = append(entries, TreeEntry{Mode: "040000", Type: "tree", SHA: id, Path: name})
		}
		for name, target := range ld.links {
			entries = append(entries, TreeEntry{Mode: "120000", Type: "blob", SHA: gitObjectID("blob", []byte(target)), Path: name})
		}
	}
	// git orders tree entries by name, comparing a directory as if its name
	// ended in "/".
	sortName := func(e TreeEntry) string {
		if e.Type == "tree" {
			return e.Path + "/"
		}
		return e.Path
	}
	sort.Slice(entries, func(i, j int) bool { return sortName(entries[i]) < sortName(entries[j]) })
	var buf bytes.Buffer
	for _, e := range entries {
		mode := e.Mode
		if e.Type == "tree" {
			mode = "40000"
		}
		raw, _ := hex.DecodeString(e.SHA)
		buf.WriteString(mode + " " + e.Path + "\x00")
		buf.Write(raw)
	}
	// Listings are returned in tree order, as ls-tree prints them.
	return entries, gitObjectID("tree", buf.Bytes()), nil
}

func gitObjectID(kind string, data []byte) string {
	h := sha1.New() //nolint:gosec // git object ids are SHA-1 by definition
	fmt.Fprintf(h, "%s %d\x00", kind, len(data))
	h.Write(data)
	return hex.EncodeToString(h.Sum(nil))
}
