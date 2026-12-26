// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// The list of the attesting targets the owner signed once, in one request. The
// request that approves gate files binds this file with the others of its
// folder, so a target of the list cannot change its bytes unseen.

const (
	attestingListFile   = "attesting-targets-2026-12-28.json"
	attestingListSchema = "prufyx.io/attesting-targets/v1"
)

var (
	updateAttestingTargets = flag.Bool("update-attesting-targets", false, "rewrite the list from the tree (needs the numbers of every known row)")
	// Only the person preparing the signature runs the completeness check: as a
	// lasting test it would fail when a later signed change turns a project on.
	attestingTargetsComplete = flag.Bool("attesting-targets-complete", false, "also require a row for every attesting target of the tree")
	attestingSumPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type attestingRow struct {
	Project     string `json:"project"`
	Repository  string `json:"repository"`
	Target      string `json:"target"`
	SHA256      string `json:"sha256"`
	PullRequest int    `json:"pullRequest"`
	PassLines   int    `json:"passLines"`
}

type attestingList struct {
	Schema  string         `json:"schema"`
	Note    string         `json:"note"`
	Targets []attestingRow `json:"targets"`
}

func (l attestingList) encode() []byte {
	raw, _ := json.MarshalIndent(l, "", "  ")
	return append(raw, '\n')
}

// parseAttestingList decodes strictly: no unknown field, no data after the
// list, only the canonical form (it also refuses a duplicate key or a missing
// member), complete rows, one row per project in ascending order, and every
// path that of its project.
func parseAttestingList(raw []byte) (attestingList, error) {
	var l attestingList
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return l, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return l, errors.New("data after the list")
	}
	if !bytes.Equal(l.encode(), raw) {
		return l, errors.New("not in canonical form (a duplicate key, a missing member or odd spacing)")
	}
	if l.Schema != attestingListSchema || l.Note == "" || len(l.Targets) == 0 {
		return l, errors.New("schema, note or targets are wrong or empty")
	}
	dir := DefaultLayout().Onboarding.TargetsDir
	for i, r := range l.Targets {
		if r.Project == "" || r.Repository == "" || r.Target == "" || r.PullRequest <= 0 || r.PassLines < 0 || !attestingSumPattern.MatchString(r.SHA256) {
			return l, fmt.Errorf("row %d (%q) has an empty or invalid value", i, r.Project)
		}
		if strings.Contains(r.Project, "/") || r.Target != dir+"/"+crdversions.TargetFileName(r.Project) {
			return l, fmt.Errorf("row %d: path %q does not belong to project %q", i, r.Target, r.Project)
		}
		if i > 0 && l.Targets[i-1].Project >= r.Project {
			return l, fmt.Errorf("row %d: %q is not after %q (one row per project, ascending)", i, r.Project, l.Targets[i-1].Project)
		}
	}
	return l, nil
}

// attestingPaths lists the target files that attest in tree, by project.
func attestingPaths(tree Tree, layout Layout) ([]string, error) {
	dir := layout.Onboarding.TargetsDir
	entries, err := os.ReadDir(filepath.Join(tree.Root, filepath.FromSlash(dir)))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if ok, _ := path.Match("target-*.json", e.Name()); ok && layout.attestingTarget(tree, dir+"/"+e.Name()) {
			out = append(out, dir+"/"+e.Name())
		}
	}
	sort.Slice(out, func(i, j int) bool { return attestingSlug(out[i]) < attestingSlug(out[j]) })
	return out, nil
}

func attestingSlug(rel string) string {
	return strings.TrimSuffix(strings.TrimPrefix(path.Base(rel), "target-"), ".json")
}

// problems holds the tree to the list. A target that is gone or no longer
// attests never fails: turning a project off is a tightening and needs no
// signature, so the list must not stand in its way. A target that cannot be
// read or loaded still counts, as in attestingTarget.
func (l attestingList) problems(tree Tree, layout Layout, complete bool) []string {
	var out []string
	listed := map[string]bool{}
	for _, r := range l.Targets {
		listed[r.Target] = true
		if !layout.attestingTarget(tree, r.Target) {
			continue
		}
		raw, err := tree.Read(r.Target, MaxFileBytes)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: the target cannot be read (%v): fix it, or take its row out of the list in the same change; the change needs the approval of gate files", r.Project, err))
			continue
		}
		if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != r.SHA256 {
			out = append(out, fmt.Sprintf("%s: the target changed after the owner signed the list: take its row out or renew it in the same change; both need the approval of gate files", r.Project))
		}
	}
	if complete {
		rels, err := attestingPaths(tree, layout)
		if err != nil {
			return append(out, err.Error())
		}
		for _, rel := range rels {
			if !listed[rel] {
				out = append(out, fmt.Sprintf("%s: attests but has no row: run the test with -update-attesting-targets", attestingSlug(rel)))
			}
		}
	}
	return out
}

// buildAttestingList reads project, repository, target and sha256 of every
// attesting target from the tree and keeps pullRequest and passLines of the
// known rows. A project that is not in old has no numbers: it stops there.
func buildAttestingList(tree Tree, layout Layout, old attestingList) (attestingList, error) {
	known := map[string]attestingRow{}
	for _, r := range old.Targets {
		known[r.Project] = r
	}
	rels, err := attestingPaths(tree, layout)
	if err != nil {
		return old, err
	}
	l := attestingList{Schema: attestingListSchema, Note: old.Note}
	for _, rel := range rels {
		raw, err := tree.Read(rel, MaxFileBytes)
		if err != nil {
			return old, fmt.Errorf("%s: %v", attestingSlug(rel), err)
		}
		target, err := crdversions.LoadTarget(path.Base(rel), raw)
		if err != nil {
			return old, fmt.Errorf("%s: the target does not load: %v", attestingSlug(rel), err)
		}
		if path.Base(rel) != crdversions.TargetFileName(target.Project) {
			return old, fmt.Errorf("%s: the file name does not belong to project %q", attestingSlug(rel), target.Project)
		}
		prev, ok := known[target.Project]
		if !ok {
			return old, fmt.Errorf("%s: pullRequest and passLines are missing: add its row by hand with both numbers, then run again", target.Project)
		}
		sum := sha256.Sum256(raw)
		l.Targets = append(l.Targets, attestingRow{target.Project, target.Repo, rel, hex.EncodeToString(sum[:]), prev.PullRequest, prev.PassLines})
	}
	return l, nil
}

func TestAttestingTargetsList(t *testing.T) {
	layout, tree := DefaultLayout(), Tree{Root: repoRoot}
	raw, err := os.ReadFile(attestingListFile)
	if err != nil {
		t.Fatal(err)
	}
	list, err := parseAttestingList(raw)
	if err != nil {
		t.Fatalf("%s: %v", attestingListFile, err)
	}
	if *updateAttestingTargets {
		if list, err = buildAttestingList(tree, layout, list); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(attestingListFile, list.encode(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range list.problems(tree, layout, *updateAttestingTargets || *attestingTargetsComplete) {
		t.Error(p)
	}
}

// Red first: made-up trees, one case each.
func TestAttestingTargetsListCases(t *testing.T) {
	layout := DefaultLayout()
	put := func(tree Tree, slug, extra string) {
		writeFile(t, filepath.Join(tree.Root, filepath.FromSlash(attestTargetPath(slug))), []byte(attestTarget(slug, extra)))
	}
	// listed builds a tree in which the slugs attest, and the list of it.
	listed := func(slugs ...string) (Tree, attestingList) {
		tree, old := Tree{Root: t.TempDir()}, attestingList{Note: "n"}
		for _, s := range slugs {
			put(tree, s, attestOn)
			old.Targets = append(old.Targets, attestingRow{Project: s, PullRequest: 1})
		}
		l, err := buildAttestingList(tree, layout, old)
		if err != nil {
			t.Fatal(err)
		}
		return tree, l
	}
	check := func(name string, tree Tree, l attestingList, complete bool, want string) {
		t.Helper()
		got := strings.Join(l.problems(tree, layout, complete), "\n")
		if want == "" && got != "" || want != "" && !strings.Contains(got, want) {
			t.Errorf("%s: want %q, got %q", name, want, got)
		}
	}
	tree, l := listed("acme", "beta")
	check("untouched", tree, l, true, "")
	put(tree, "acme", attestOn+` "declaredChannel": "",`)
	check("changed bytes", tree, l, false, "acme: the target changed after the owner signed the list")

	tree, l = listed("acme", "beta")
	put(tree, "gamma", attestOn)
	check("no completeness unless asked", tree, l, false, "")
	check("missing project", tree, l, true, "gamma: attests but has no row")

	tree, l = listed("acme", "beta")
	put(tree, "acme", "")
	check("target turned off stays green", tree, l, true, "")
	if err := os.Remove(filepath.Join(tree.Root, filepath.FromSlash(attestTargetPath("beta")))); err != nil {
		t.Fatal(err)
	}
	check("removed target stays green", tree, l, true, "")

	tree, l = listed("acme")
	p := filepath.Join(tree.Root, filepath.FromSlash(attestTargetPath("acme")))
	if err := os.Remove(p); err != nil || os.Mkdir(p, 0o755) != nil {
		t.Fatal("cannot make the unreadable target")
	}
	check("unreadable target", tree, l, false, "acme: the target cannot be read")

	// A new project without numbers stops the update; known rows keep theirs.
	tree, _ = listed("acme")
	put(tree, "gamma", attestOn)
	if _, err := buildAttestingList(tree, layout, attestingList{Targets: []attestingRow{{Project: "acme", PullRequest: 7, PassLines: 3}}}); err == nil || !strings.Contains(err.Error(), "gamma: pullRequest and passLines are missing") {
		t.Errorf("new project: %v", err)
	}
	built, err := buildAttestingList(tree, layout, attestingList{Targets: []attestingRow{{Project: "acme", PullRequest: 7, PassLines: 3}, {Project: "gamma", PullRequest: 8}}})
	if err != nil || built.Targets[0].PullRequest != 7 || built.Targets[0].PassLines != 3 || built.Targets[1].PullRequest != 8 {
		t.Errorf("known rows: %v %+v", err, built)
	}

	// Strict decode.
	good := attestingList{Schema: attestingListSchema, Note: "n", Targets: []attestingRow{
		{"acme", "github.com/acme/acme", attestTargetPath("acme"), strings.Repeat("a", 64), 1, 2},
		{"beta", "github.com/acme/beta", attestTargetPath("beta"), strings.Repeat("b", 64), 1, 0}}}
	if _, err := parseAttestingList(good.encode()); err != nil {
		t.Fatalf("a good list: %v", err)
	}
	mut := func(f func(*attestingList)) []byte {
		c := good
		c.Targets = append([]attestingRow(nil), good.Targets...)
		f(&c)
		return c.encode()
	}
	for name, raw := range map[string][]byte{
		"unknown field":   bytes.Replace(good.encode(), []byte(`"note"`), []byte(`"extra": 1, "note"`), 1),
		"trailing data":   append(good.encode(), '{', '}'),
		"duplicate key":   bytes.Replace(good.encode(), []byte(`"note": "n",`), []byte(`"note": "n", "note": "n",`), 1),
		"duplicate row":   mut(func(l *attestingList) { l.Targets[1] = l.Targets[0] }),
		"wrong order":     mut(func(l *attestingList) { l.Targets[0], l.Targets[1] = l.Targets[1], l.Targets[0] }),
		"empty value":     mut(func(l *attestingList) { l.Targets[0].Repository = "" }),
		"short sum":       mut(func(l *attestingList) { l.Targets[0].SHA256 = "ab" }),
		"other path":      mut(func(l *attestingList) { l.Targets[0].Target = attestTargetPath("beta") }),
		"outside path":    mut(func(l *attestingList) { l.Targets[0].Target = "x/target-acme.json" }),
		"no request":      mut(func(l *attestingList) { l.Targets[0].PullRequest = 0 }),
		"no rows":         mut(func(l *attestingList) { l.Targets = nil }),
		"wrong schema":    mut(func(l *attestingList) { l.Schema = "x" }),
		"odd spacing":     bytes.Replace(good.encode(), []byte("\n  \"note\""), []byte("\n \"note\""), 1),
		"empty file":      nil,
		"not an object":   []byte("[]\n"),
		"missing project": mut(func(l *attestingList) { l.Targets[0].Project = "" }),
	} {
		if _, err := parseAttestingList(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
