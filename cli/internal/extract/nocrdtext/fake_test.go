// SPDX-License-Identifier: AGPL-3.0-only

package nocrdtext

import (
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"sort"
	"strings"
	"testing"
	"time"
)

func hex40(s string) string {
	h := sha1.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

// file is one blob placed in a fake tree.
type file struct {
	path    string
	mode    Mode
	content string
	size    int64 // listed size; 0 means len(content)
}

func f(path, content string) file { return file{path: path, mode: ModeFile, content: content} }

// fakeSource is an in-memory object store: tags -> commits -> trees.
type fakeSource struct {
	tags      map[string]string
	trees     map[string][]file
	truncated map[string]bool
	readErr   map[string]bool // tag whose commit cannot be read
	blobs     map[string][]byte

	// branches holds refs/heads/<name> -> commit. A bare-name lookup (the way
	// a plain revision parser behaves) falls back to them; ResolveRef never
	// does for a refs/tags/ name.
	branches map[string]string
	// tagKind overrides what a tag peels to (default: a commit).
	tagKind map[string]ObjectKind
	// reads counts ReadBlob calls; readLog holds the object ids read.
	reads   int
	readLog []string
	// After moveAfter blob reads, ResolveRef answers a different commit for
	// movedTag (a tag that moves while the scan runs).
	movedTag  string
	moveAfter int
}

func newFake() *fakeSource {
	return &fakeSource{
		tags: map[string]string{}, trees: map[string][]file{},
		truncated: map[string]bool{}, readErr: map[string]bool{},
		blobs: map[string][]byte{}, branches: map[string]string{},
		tagKind: map[string]ObjectKind{},
	}
}

// commitOf is the commit id the fake gives a tag name.
func commitOf(name string) string { return hex40("commit:" + name) }

// tag adds a tag whose commit holds the given files.
func (s *fakeSource) tag(name string, files ...file) *fakeSource {
	c := commitOf(name)
	s.tags[name] = c
	s.trees[c] = files
	return s
}

func (s *fakeSource) ResolveTag(tag string) (string, error) {
	if c, ok := s.tags[tag]; ok {
		return c, nil
	}
	if c, ok := s.branches[tag]; ok { // a bare name also finds a branch
		return c, nil
	}
	return "", errors.New("tag does not resolve")
}

func (s *fakeSource) ResolveRef(ref string) (Ref, error) {
	if name, ok := strings.CutPrefix(ref, "refs/tags/"); ok {
		c, ok := s.tags[name]
		if !ok {
			return Ref{}, errors.New("tag does not resolve")
		}
		if name == s.movedTag && s.reads >= s.moveAfter {
			c = hex40("moved:" + name)
		}
		if k, ok := s.tagKind[name]; ok {
			return Ref{ObjectID: c, Kind: k}, nil
		}
		return Ref{ObjectID: c, Kind: KindCommit}, nil
	}
	if name, ok := strings.CutPrefix(ref, "refs/heads/"); ok {
		if c, ok := s.branches[name]; ok {
			return Ref{ObjectID: c, Kind: KindCommit}, nil
		}
	}
	return Ref{}, errors.New("ref does not resolve")
}

func (s *fakeSource) ListTree(commit string) (Listing, error) {
	files, ok := s.trees[commit]
	if !ok {
		return Listing{}, errors.New("missing commit")
	}
	for tag, c := range s.tags {
		if c == commit && s.readErr[tag] {
			return Listing{}, errors.New("read error")
		}
	}
	paths := make([]string, 0, len(files))
	for _, x := range files {
		paths = append(paths, x.path)
	}
	sort.Strings(paths)
	l := Listing{RootTree: hex40("tree:" + commit)}
	for _, x := range files {
		id := hex40(commit + ":" + x.path)
		s.blobs[id] = []byte(x.content)
		size := x.size
		if size == 0 {
			size = int64(len(x.content))
		}
		l.Entries = append(l.Entries, Entry{Path: x.path, Mode: x.mode, ObjectID: id, Size: size})
	}
	l.Truncated = s.truncated[commit]
	return l, nil
}

func (s *fakeSource) ReadBlob(id string) ([]byte, error) {
	s.reads++
	s.readLog = append(s.readLog, id)
	b, ok := s.blobs[id]
	if !ok {
		return nil, errors.New("missing object")
	}
	return b, nil
}

var scanTime = time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)

var testRepo = RepoRef{ID: 424242, Name: "acme/widget"}

// scanAll scans every tag the fake knows, oldest name first.
func scanAll(s *fakeSource) Result {
	var tags []string
	for t := range s.tags {
		tags = append(tags, t)
	}
	sort.Strings(tags)
	return Scan(s, testRepo, tags, scanTime)
}

func hasStop(r Result, reason StopReason) bool {
	for _, st := range r.Stops {
		if st.Reason == reason {
			return true
		}
	}
	return false
}

// wantNoRecord asserts the scan gave no positive result, named by reason.
func wantNoRecord(t *testing.T, r Result, reason StopReason) {
	t.Helper()
	if r.Positive {
		t.Fatalf("positive result where a stop %q is required", reason)
	}
	if !hasStop(r, reason) {
		t.Fatalf("no stop %q in %+v", reason, r.Stops)
	}
}

// hooked wraps the fake and lets a test change what the scanner sees, so a
// fault (missing object, short read, padded listing) is built in memory.
type hooked struct {
	*fakeSource
	list func(Listing) Listing
	read func(id string, b []byte, err error) ([]byte, error)
}

func (h hooked) ListTree(commit string) (Listing, error) {
	l, err := h.fakeSource.ListTree(commit)
	if err == nil && h.list != nil {
		l = h.list(l)
	}
	return l, err
}

func (h hooked) ReadBlob(id string) ([]byte, error) {
	b, err := h.fakeSource.ReadBlob(id)
	if h.read != nil {
		return h.read(id, b, err)
	}
	return b, err
}

// cleanTree is a tree with no token.
func cleanTree() []file {
	return []file{
		f("README.md", "A small tool.\n"),
		f("main.go", "package main\n\nfunc main() {}\n"),
		f("deploy/config.yaml", "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: x\n"),
	}
}
