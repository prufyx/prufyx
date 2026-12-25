// SPDX-License-Identifier: AGPL-3.0-only

package extractcli

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/safefs"
)

// cloneSource reads pinned bytes and the named tags from a local git clone.
type cloneSource struct {
	dir  string
	tags []string
}

func (c cloneSource) git(args ...string) ([]byte, error) {
	return exec.Command("git", append([]string{"-C", c.dir}, args...)...).Output()
}

func (c cloneSource) Read(_ extract.RepoRef, commit, p string) ([]byte, error) {
	out, err := c.git("cat-file", "blob", commit+":"+p)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", extract.ErrNotFound, p)
	}
	return out, nil
}

func (c cloneSource) List(_ extract.RepoRef, commit, dir string) ([]extract.TreeEntry, error) {
	args := []string{"ls-tree", "-z", commit}
	if dir != "" {
		args = append(args, "--", dir+"/")
	}
	out, err := c.git(args...)
	if err != nil {
		return nil, err
	}
	var entries []extract.TreeEntry
	for _, rec := range strings.Split(string(out), "\x00") {
		meta, p, ok := strings.Cut(rec, "\t")
		f := strings.Fields(meta)
		if !ok || len(f) != 3 {
			continue
		}
		entries = append(entries, extract.TreeEntry{Mode: f[0], Type: f[1], SHA: f[2], Path: p})
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: %s", extract.ErrNotFound, dir)
	}
	return entries, nil
}

func (c cloneSource) Tags(extract.RepoRef) ([]extract.Tag, error) {
	var out []extract.Tag
	for _, name := range c.tags {
		commit, err := c.git("rev-parse", "refs/tags/"+name+"^{commit}")
		if err != nil {
			return nil, fmt.Errorf("tag %s: %w", name, err)
		}
		out = append(out, extract.Tag{Name: name, Commit: strings.TrimSpace(string(commit))})
	}
	slices.SortFunc(out, func(a, b extract.Tag) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}

// TestLocalRun runs one registered extractor over a local clone holding only
// the named tags and writes the run directory "extract apply" reads. It is a
// maintainer's probe: the gate re-derives every rule from upstream itself. It
// is skipped unless a clone is named.
func TestLocalRun(t *testing.T) {
	dir := os.Getenv("PRUFYX_EXTRACT_CLONE")
	if dir == "" {
		t.Skip("PRUFYX_EXTRACT_CLONE is not set")
	}
	spec, ok := Catalog()[os.Getenv("PRUFYX_EXTRACT_ID")]
	if !ok {
		t.Fatal("PRUFYX_EXTRACT_ID names no extractor")
	}
	repo, err := extract.ParseRepo(spec.Repo)
	if err != nil {
		t.Fatal(err)
	}
	src := cloneSource{dir: dir, tags: strings.Split(os.Getenv("PRUFYX_EXTRACT_TAGS"), ",")}
	derivation, err := Derive(context.Background(), spec.New(2), src, src, extract.Options{Repo: repo, DerivedAt: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		t.Fatal(err)
	}
	files, err := derivation.Files()
	if err != nil {
		t.Fatal(err)
	}
	if err := safefs.WriteTree(os.Getenv("PRUFYX_EXTRACT_OUT"), files); err != nil {
		t.Fatal(err)
	}
	for _, p := range derivation.Manifest.Pairs {
		t.Logf("pair %s -> %s: %s %s", p.FromTag, p.ToTag, p.Status, p.Reason)
	}
	t.Logf("rules %d", derivation.Manifest.Totals.Rules)
}
