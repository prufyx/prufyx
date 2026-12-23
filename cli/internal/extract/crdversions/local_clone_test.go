// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// cloneReader reads pinned bytes from a local git clone.
type cloneReader struct{ dir string }

func (c cloneReader) git(args ...string) ([]byte, error) {
	return exec.Command("git", append([]string{"-C", c.dir}, args...)...).Output()
}

func (c cloneReader) Read(_ extract.RepoRef, commit, p string) ([]byte, error) {
	out, err := c.git("cat-file", "blob", commit+":"+p)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", extract.ErrNotFound, p)
	}
	return out, nil
}

func (c cloneReader) List(_ extract.RepoRef, commit, dir string) ([]extract.TreeEntry, error) {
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

// TestLocalClone runs one target over a local clone of its repository and
// logs what the extraction says. PRUFYX_CRD_HANDLED lists path parts whose
// blocking findings are treated as accepted, to tell whether they are all
// that stands in the way. It is skipped unless a clone is named.
func TestLocalClone(t *testing.T) {
	dir := os.Getenv("PRUFYX_CRD_CLONE")
	if dir == "" {
		t.Skip("PRUFYX_CRD_CLONE is not set")
	}
	var tg Target
	for _, c := range Targets {
		if c.Project == os.Getenv("PRUFYX_CRD_TARGET") {
			tg = c
		}
	}
	if tg.Project == "" {
		t.Fatal("PRUFYX_CRD_TARGET names no target")
	}
	tg.Attest = true
	r := cloneReader{dir}
	repo, err := extract.ParseRepo(tg.Repo)
	if err != nil {
		t.Fatal(err)
	}
	index := extract.ReleaseIndex{Repo: repo}
	for _, name := range strings.Split(os.Getenv("PRUFYX_CRD_TAGS"), ",") {
		out, err := r.git("rev-parse", "refs/tags/"+name+"^{commit}")
		if err != nil {
			t.Fatalf("tag %s: %v", name, err)
		}
		index.Tags = append(index.Tags, extract.Tag{Name: name, Commit: strings.TrimSpace(string(out))})
	}
	slices.SortFunc(index.Tags, func(a, b extract.Tag) int { return strings.Compare(a.Name, b.Name) })
	x := NewConcurrent(tg, 4)
	x.otherSets = os.Getenv("PRUFYX_CRD_OTHERSETS") == "1"
	pairs := x.Pairs(index)
	if len(pairs) == 0 {
		t.Fatal("no pair")
	}
	var handled []string
	if h := os.Getenv("PRUFYX_CRD_HANDLED"); h != "" {
		handled = strings.Split(h, ",")
	}
	for _, p := range pairs {
		t.Logf("pair %s -> %s", p.FromTag, p.ToTag)
		for _, side := range [][3]string{{p.FromTag, p.FromCommit, p.From}, {p.ToTag, p.ToCommit, p.To}} {
			st, err := x.readTag(context.Background(), r, repo, extract.Tag{Name: side[0], Commit: side[1]}, side[2])
			if err != nil {
				t.Fatal(err)
			}
			if !st.complete() {
				t.Logf("%s incomplete: %v", side[0], st.err)
				continue
			}
			t.Logf("%s: %d listed definitions, scan complete %v", side[0], len(st.inv.CRDs), st.scan.Complete)
			for _, v := range st.scan.Variants {
				t.Logf("  second set %s: %d files, extra %v", v.Key, len(v.Files), v.Extra)
			}
			for i := range st.scan.Findings {
				f := &st.scan.Findings[i]
				if !f.blocks() {
					continue
				}
				accepted := slices.ContainsFunc(handled, func(h string) bool { return strings.Contains(f.Path, h) })
				t.Logf("  blocking handled=%v class=%s reason=%s location=%q path=%s detail=%.300s", accepted, f.Class, f.Reason, f.Location, f.Path, f.Detail)
				if accepted {
					f.Class = ClassCRDPatch
				}
			}
		}
		res, err := x.Extract(context.Background(), r, p)
		var w *extract.Withheld
		switch {
		case errors.As(err, &w):
			t.Logf("withheld: %s", w.Reason)
		case err != nil:
			t.Fatal(err)
		default:
			t.Logf("candidates %d, attestations %d, not attested: %s", len(res.Candidates), len(res.Attestations), res.NotAttested)
			proof, ok := res.Proof.(PairProof)
			if ok && proof.Completeness != nil {
				t.Logf("attestable %v, reasons: %s", proof.Completeness.Attestable, strings.Join(proof.Completeness.Reasons, " | "))
			}
		}
	}
}
