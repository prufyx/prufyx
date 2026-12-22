// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// Many tests build the same fixture tree and then derive the same files from
// it. The derivations are pure functions of the tree's content, so their
// results are kept, keyed by a digest of everything in the tree. No tree, path
// or writable buffer is shared: a caller gets its own copy of the bytes.

// fixtureMemo computes the value of a key once.
type fixtureMemo[V any] struct {
	mu      sync.Mutex
	entries map[string]*fixtureMemoEntry[V]
}

type fixtureMemoEntry[V any] struct {
	once sync.Once
	ok   bool
	val  V
}

// get returns the value of key. A computation that fails or never returns is
// not kept: its caller gets its own error and every other caller computes for
// itself.
func (c *fixtureMemo[V]) get(key string, compute func() (V, error)) (V, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]*fixtureMemoEntry[V]{}
	}
	e := c.entries[key]
	if e == nil {
		e = &fixtureMemoEntry[V]{}
		c.entries[key] = e
	}
	c.mu.Unlock()
	ran := false
	var err error
	e.once.Do(func() {
		ran = true
		v, cerr := compute()
		if cerr != nil {
			err = cerr
			return
		}
		e.val, e.ok = v, true
	})
	if e.ok {
		return e.val, nil
	}
	if !ran {
		return compute()
	}
	c.mu.Lock()
	if c.entries[key] == e {
		delete(c.entries, key)
	}
	c.mu.Unlock()
	var zero V
	return zero, err
}

// treeKey digests every directory and file of a tree: name, mode and content.
// A tree it cannot describe completely (anything that is neither a directory
// nor a regular file, or anything unreadable) has no key, and nothing about it
// is kept or reused.
func treeKey(tr Tree) (string, bool) {
	h := sha256.New()
	err := filepath.WalkDir(tr.Root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(tr.Root, p)
		if err != nil {
			return err
		}
		if !d.IsDir() && !d.Type().IsRegular() {
			return fs.ErrInvalid
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		hashField(h, []byte(rel))
		hashField(h, []byte(info.Mode().String()))
		if d.IsDir() {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		hashField(h, raw)
		return nil
	})
	if err != nil {
		return "", false
	}
	return string(h.Sum(nil)), true
}

// hashField adds one length-prefixed field, so that no two different field
// lists hash the same bytes.
func hashField(h hash.Hash, b []byte) {
	var n [8]byte
	binary.BigEndian.PutUint64(n[:], uint64(len(b)))
	h.Write(n[:])
	h.Write(b)
}

var (
	floorMemo           fixtureMemo[[]byte]
	regenerateMemo      fixtureMemo[[]derivedFile]
	candidateDigestMemo fixtureMemo[string]
)

// floorOfShared is floorOf, computed once for each tree content.
func floorOfShared(tr Tree) ([]byte, error) {
	key, ok := treeKey(tr)
	if !ok {
		return floorOf(tr)
	}
	raw, err := floorMemo.get(key, func() ([]byte, error) { return floorOf(tr) })
	return bytes.Clone(raw), err
}

// candidateDigestShared is the digest of a head entry's canonical form,
// classified once for each pair of tree contents.
func candidateDigestShared(t *testing.T, base, head Tree, pack, id string) string {
	t.Helper()
	compute := func() (string, error) {
		cls, err := Classify(DefaultLayout(), base, head)
		if err != nil {
			return "", err
		}
		return CandidateDigest(cls.head[pack].Entries[id].Canonical), nil
	}
	baseKey, baseOK := treeKey(base)
	headKey, headOK := treeKey(head)
	var digest string
	var err error
	if baseOK && headOK {
		// The two tree keys have a fixed length and no name holds a zero byte.
		digest, err = candidateDigestMemo.get(baseKey+headKey+pack+"\x00"+id, compute)
	} else {
		digest, err = compute()
	}
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestFixtureTreeKeyFollowsContent(t *testing.T) {
	t.Parallel()
	tree := func() Tree {
		tr := Tree{Root: t.TempDir()}
		writeFile(t, filepath.Join(tr.Root, "a", "b.json"), []byte("one"))
		return tr
	}
	key := func(tr Tree) string {
		k, ok := treeKey(tr)
		if !ok {
			t.Fatal("no key for a plain tree")
		}
		return k
	}
	want := key(tree())
	if key(tree()) != want {
		t.Fatal("two trees of the same content have different keys")
	}
	for name, change := range map[string]func(root string) error{
		"content":         func(root string) error { return os.WriteFile(filepath.Join(root, "a", "b.json"), []byte("two"), 0o644) },
		"added file":      func(root string) error { return os.WriteFile(filepath.Join(root, "c"), nil, 0o644) },
		"added directory": func(root string) error { return os.Mkdir(filepath.Join(root, "d"), 0o755) },
		"renamed file": func(root string) error {
			return os.Rename(filepath.Join(root, "a", "b.json"), filepath.Join(root, "a", "c.json"))
		},
		"removed file": func(root string) error { return os.Remove(filepath.Join(root, "a", "b.json")) },
		"mode":         func(root string) error { return os.Chmod(filepath.Join(root, "a", "b.json"), 0o600) },
	} {
		tr := tree()
		if err := change(tr.Root); err != nil {
			t.Fatal(err)
		}
		if key(tr) == want {
			t.Errorf("%s: the key did not change", name)
		}
	}
	linked := tree()
	if err := os.Symlink("b.json", filepath.Join(linked.Root, "a", "link")); err != nil {
		t.Fatal(err)
	}
	if _, ok := treeKey(linked); ok {
		t.Fatal("a tree with a symbolic link has a key")
	}
	if _, ok := treeKey(Tree{Root: filepath.Join(t.TempDir(), "absent")}); ok {
		t.Fatal("a missing tree has a key")
	}
}

func TestFixtureMemoKeepsOnlySuccesses(t *testing.T) {
	t.Parallel()
	var memo fixtureMemo[string]
	calls := 0
	compute := func(v string, err error) func() (string, error) {
		return func() (string, error) { calls++; return v, err }
	}
	if _, err := memo.get("k", compute("bad", os.ErrNotExist)); err != os.ErrNotExist {
		t.Fatalf("error %v", err)
	}
	for _, tc := range []struct{ key, computed, want string }{{"k", "first", "first"}, {"k", "second", "first"}, {"other", "third", "third"}} {
		got, err := memo.get(tc.key, compute(tc.computed, nil))
		if err != nil || got != tc.want {
			t.Fatalf("%s: %q, %v", tc.key, got, err)
		}
	}
	if calls != 3 {
		t.Fatalf("computed %d times", calls)
	}
}

// A tree that receives kept results gets what a first computation writes, and
// a change to its files reaches no other tree.
func TestFixtureMemoHandsOutPrivateCopies(t *testing.T) {
	t.Parallel()
	first, second, third := copyKnowledge(t), copyKnowledge(t), copyKnowledge(t)
	for _, tr := range []Tree{first, second, third} {
		writeFile(t, filepath.Join(tr.Root, "private-copies-marker"), []byte("same in all three"))
	}
	regenerate(t, first)
	want, ok := treeKey(first)
	if !ok {
		t.Fatal("no key")
	}
	regenerate(t, second)
	if got, _ := treeKey(second); got != want {
		t.Fatal("a kept result differs from the computed one")
	}
	spec := DefaultLayout().Generated[0]
	writeFile(t, filepath.Join(second.Root, filepath.FromSlash(spec.JSONPath)), []byte("changed by one test"))
	regenerate(t, third)
	if got, _ := treeKey(third); got != want {
		t.Fatal("a change to one tree reached another")
	}
	floor, err := floorOfShared(first)
	if err != nil {
		t.Fatal(err)
	}
	original := bytes.Clone(floor)
	floor[0] ^= 0xff
	again, err := floorOfShared(third)
	if err != nil || !bytes.Equal(again, original) {
		t.Fatalf("a change to one floor reached another: %v", err)
	}
}
