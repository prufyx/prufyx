// SPDX-License-Identifier: AGPL-3.0-only

package evidencerepin

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/repinbaselines"
)

// An owner-chosen baseline is a valid comparison for a renewal only if the
// chosen tag commit is AHEAD of the commit the citation is pinned at,
// decided by sha (design A2, B3): a tag older than the pin gives a
// FILE_IDENTICAL that proves nothing, and a diverged commit proves nothing
// either. The tests assume the ancestry is read from the GitHub compare
// endpoint, /repos/<owner>/<repo>/compare/<pinned>...<tag commit>, whose
// "status" is ahead, behind, identical or diverged.
//
// PROVENANCE: synthetic repository example/proj, tags and commits of the
// existing line fixture (releaseline_test.go); no network.

func compareKey(from, to string) string {
	return "/repos/example/proj/compare/" + from + "..." + to
}

func setCompare(f *lineFixture, from, to, status string, code int) {
	f.api.responses[compareKey(from, to)] = struct {
		body   []byte
		status int
	}{[]byte(`{"status":"` + status + `"}`), code}
}

func fileIdenticalOnOwnerChoice(w Worklist) bool {
	got := w.Citations[0]
	return got.Class == ClassFileIdentical && got.Baseline == BaselineOwnerChoice
}

func calledCompare(f *lineFixture) bool {
	for _, call := range f.api.calls {
		if strings.Contains(call, "/compare/") {
			return true
		}
	}
	return false
}

// pinnedAt returns the fixture citation pinned at pinTag, and the owner
// entry that chooses entryTag.
func pinnedAt(f *lineFixture, pinTag, entryTag string) (Citation, repinbaselines.Entry) {
	return f.citation("proj-"+pinTag+"-x", pinTag, "x.md", "same", 1, 1), baselineEntry(f, entryTag)
}

func ownerRun(t *testing.T, f *lineFixture, st *State, entry repinbaselines.Entry, c Citation) Worklist {
	t.Helper()
	return f.runWith(t, BaselineModeReleaseLine, st, BuildOptions{Baselines: baselineFile(entry)}, c)
}

// B3, control: the tag commit is ahead of the pin by sha, and repin asked
// the compare endpoint for it.
func TestOwnerBaselineTagAheadOfThePinIsComparedBySha(t *testing.T) {
	f, _ := ambiguousFixture()
	c, entry := pinnedAt(f, "v1.2.0", "v1.3.0")
	setCompare(f, f.commits["v1.2.0"], f.commits["v1.3.0"], "ahead", 200)
	w := ownerRun(t, f, newState(), entry, c)
	if !fileIdenticalOnOwnerChoice(w) {
		t.Fatalf("an owner tag ahead of the pin is not compared: %+v", w.Citations[0])
	}
	if !calledCompare(f) {
		t.Fatalf("the ancestry of the owner tag commit was not read by sha; calls: %v", f.api.calls)
	}
}

// B3: a tag commit BEHIND the pin, or DIVERGED from it, is not a baseline
// for a FILE_IDENTICAL claim.
func TestOwnerBaselineTagBehindOrDivergedFromThePinIsRefused(t *testing.T) {
	// Both pins sit on line 1.2, which two tag prefixes make ambiguous, so
	// the owner baseline (and not a release line) is what compares them.
	for _, status := range []string{"behind", "diverged"} {
		ahead, _ := ambiguousFixture()
		ahead.blob("v1.2.5", "x.md", "same")
		ac, aentry := pinnedAt(ahead, "v1.2.0", "v1.2.5")
		setCompare(ahead, ahead.commits["v1.2.0"], ahead.commits["v1.2.5"], "ahead", 200)
		if w := ownerRun(t, ahead, newState(), aentry, ac); !fileIdenticalOnOwnerChoice(w) {
			t.Fatalf("control: an owner tag ahead of the pin is not used: %+v", w.Citations[0])
		}
		f, _ := ambiguousFixture()
		f.blob("v1.2.5", "x.md", "same")
		c, entry := pinnedAt(f, "v1.2.5", "v1.2.0")
		setCompare(f, f.commits["v1.2.5"], f.commits["v1.2.0"], status, 200)
		w := ownerRun(t, f, newState(), entry, c)
		if fileIdenticalOnOwnerChoice(w) {
			t.Fatalf("%s: an owner tag %s the pin gave FILE_IDENTICAL: %+v", status, status, w.Citations[0])
		}
	}
}

// B3, fail closed: when the compare endpoint cannot say (not found, server
// error, an unknown status), the owner baseline is not used.
func TestOwnerBaselineWithAnUnreadableAncestryIsRefused(t *testing.T) {
	cases := map[string]func(f *lineFixture, from, to string){
		"not found":      func(f *lineFixture, from, to string) { setCompare(f, from, to, "ahead", 404) },
		"server error":   func(f *lineFixture, from, to string) { setCompare(f, from, to, "ahead", 500) },
		"unknown status": func(f *lineFixture, from, to string) { setCompare(f, from, to, "sideways", 200) },
		"not answered":   func(f *lineFixture, from, to string) {},
	}
	for name, set := range cases {
		f, _ := ambiguousFixture()
		c, entry := pinnedAt(f, "v1.2.0", "v1.3.0")
		set(f, f.commits["v1.2.0"], f.commits["v1.3.0"])
		w := ownerRun(t, f, newState(), entry, c)
		if fileIdenticalOnOwnerChoice(w) {
			t.Fatalf("%s: the owner baseline was used without a proven ancestry: %+v", name, w.Citations[0])
		}
	}
}

// B3: an annotated tag is dereferenced to its commit; the entry records the
// commit, and the ancestry is read for that commit, not for the tag object.
func TestOwnerBaselineAnnotatedTagIsComparedAtItsCommit(t *testing.T) {
	f, _ := ambiguousFixture()
	c, entry := pinnedAt(f, "v1.2.0", "v1.3.0")
	object := strings.Repeat("a", 40)
	f.api.responses["/repos/example/proj/git/ref/tags/v1.3.0"] = struct {
		body   []byte
		status int
	}{[]byte(`{"object":{"sha":"` + object + `","type":"tag"}}`), 200}
	f.api.responses["/repos/example/proj/git/tags/"+object] = struct {
		body   []byte
		status int
	}{[]byte(`{"object":{"sha":"` + f.commits["v1.3.0"] + `","type":"commit"}}`), 200}
	setCompare(f, f.commits["v1.2.0"], f.commits["v1.3.0"], "ahead", 200)
	w := ownerRun(t, f, newState(), entry, c)
	if !fileIdenticalOnOwnerChoice(w) || w.Citations[0].NewCommit != f.commits["v1.3.0"] {
		t.Fatalf("an annotated owner tag is not compared at its peeled commit: %+v", w.Citations[0])
	}
	if !calledCompare(f) {
		t.Fatal("the ancestry of the peeled commit was not read")
	}
	// An entry that records the tag object instead of the commit is refused.
	f2, _ := ambiguousFixture()
	c2, entry2 := pinnedAt(f2, "v1.2.0", "v1.3.0")
	entry2.Commit = object
	f2.api.responses["/repos/example/proj/git/ref/tags/v1.3.0"] = struct {
		body   []byte
		status int
	}{[]byte(`{"object":{"sha":"` + object + `","type":"tag"}}`), 200}
	f2.api.responses["/repos/example/proj/git/tags/"+object] = struct {
		body   []byte
		status int
	}{[]byte(`{"object":{"sha":"` + f2.commits["v1.3.0"] + `","type":"commit"}}`), 200}
	if w := ownerRun(t, f2, newState(), entry2, c2); w.Citations[0].Class != ClassPending {
		t.Fatalf("an entry that records the tag object was used: %+v", w.Citations[0])
	}
}

// A2: a stored owner-choice result is never resumed: a later run that finds
// the tag no longer ahead of the pin does not report the earlier result.
func TestOwnerBaselineResultIsNeverResumedFromState(t *testing.T) {
	f, _ := ambiguousFixture()
	c, entry := pinnedAt(f, "v1.2.0", "v1.3.0")
	setCompare(f, f.commits["v1.2.0"], f.commits["v1.3.0"], "ahead", 200)
	st := newState()
	if w := ownerRun(t, f, st, entry, c); !fileIdenticalOnOwnerChoice(w) {
		t.Fatalf("first run (control): %+v", w.Citations[0])
	}
	setCompare(f, f.commits["v1.2.0"], f.commits["v1.3.0"], "diverged", 200)
	if w := ownerRun(t, f, st, entry, c); fileIdenticalOnOwnerChoice(w) {
		t.Fatalf("a stored owner-choice result was resumed over a changed ancestry: %+v", w.Citations[0])
	}
}

// When the repository turns RESOLVED by a strict semver release, the owner
// choice drops: the citation is compared with the resolved release, not with
// the entry.
func TestOwnerBaselineDropsWhenTheRepositoryResolves(t *testing.T) {
	f := newLineFixture([]string{"v1.3.0", "v1.2.5", "v1.2.0"}, nil, "v1.3.0")
	f.blob("v1.2.0", "x.md", "same")
	f.blob("v1.3.0", "x.md", "same")
	c := f.citation("proj-v1-2-0-x", "v1.2.0", "x.md", "same", 1, 1)
	entry := baselineEntry(f, "v1.2.5")
	w := f.runWith(t, BaselineModeLatest, newState(), BuildOptions{Baselines: baselineFile(entry)}, c)
	got := w.Citations[0]
	if got.Baseline == BaselineOwnerChoice || got.BaselineEntryDigest != "" || w.Repos[0].OwnerBaseline != nil || w.Repos[0].Status != repoResolved {
		t.Fatalf("a resolved repository kept the owner choice: %+v / %+v", got, w.Repos[0])
	}
}
