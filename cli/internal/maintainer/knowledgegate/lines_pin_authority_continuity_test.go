// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The continuity check of a first binding through an authority row. The pin
// entry is the one statement about a project that a change cannot make without
// the gate reading the project again; a row is what a change can append. So the
// first read through a row must prove that the row's repository is the
// project's: the tags it reads hold EVERY release line of the base entry. One
// shared line is not enough (any repository with a 1.0 would pass). A reading
// that lacks a line refuses the binding: the gate names the project, the
// producer keeps it with the reason, and its entry, its capture date and its
// unbound state stay. No list of exceptions and no list of slugs: a project
// appears here as a fixture only.
//
// The check is for the first binding through a row only. A bound entry keeps the
// union rule (a release deleted upstream stays in the pin), and a first binding
// through the landscape row alone keeps the shared-line rule: the landscape is
// pinned third-party data, not a row a change appends.

// lackingBaseLineText opens the refusal of the check, in the gate and in the producer.
const lackingBaseLineText = "a first binding through an authority row needs the tags of"

func TestRepoAuthorityFirstBindingLackingABaseLineIsRefused(t *testing.T) {
	t.Parallel()
	// p/alpha shares line 1.1 with the base entry of alpha and lacks its 1.0.
	row := authFile(rowOf("alpha", "p/alpha"))
	// The head is what passed before the check: the base entry united with the
	// reading, bound to the row's repository.
	src := authTags()
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionP...),
		headBound: map[string]string{"alpha": "p/alpha"},
		baseAuth:  row, headAuth: row,
	}.run(t, src)
	wantRefused(t, err, lackingBaseLineText)
	var refused *linesRefusal
	if !errors.As(err, &refused) || len(refused.other) != 1 || len(refused.late) != 0 {
		t.Fatalf("want one refusal that names the project and no late project, got %v", err)
	}
	for _, want := range []string{"alpha: " + lackingBaseLineText, "tags of github.com/p/alpha", "they lack 1 of its 2: 1.0"} {
		if !strings.Contains(refused.other[0], want) {
			t.Errorf("the refusal %q does not say %q", refused.other[0], want)
		}
	}
	wantReads(t, src, "github.com/p/alpha")

	// A head that drops the lacking line is refused the same way: the reading is
	// what is judged, not the entry the head wrote.
	err = authCase{
		base: basePin(), head: alphaHead(alphaFreshP...),
		headBound: map[string]string{"alpha": "p/alpha"},
		baseAuth:  row, headAuth: row,
	}.run(t, authTags())
	wantRefused(t, err, lackingBaseLineText)
}

func TestRepoAuthorityProducerKeepsAFirstBindingLackingABaseLine(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), authFile(rowOf("alpha", "p/alpha")))
	was, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	// The listing shares line 1.1 with the entry of alpha and lacks its 1.0.
	live := lsRemoteOf("v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.4.0")
	got, err := RepinLines(base, map[string][]byte{"alpha": live}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got.Refreshed, "alpha") {
		t.Fatalf("refreshed %v through a row whose tags lack line 1.0 of the entry; kept %q", got.Refreshed, got.Kept["alpha"])
	}
	why := got.Kept["alpha"]
	for _, want := range []string{lackingBaseLineText, "tags of github.com/p/alpha", "they lack 1 of its 2: 1.0"} {
		if !strings.Contains(why, want) {
			t.Errorf("kept %q, want the reason to say %q", why, want)
		}
	}
	// Nothing was read into the snapshot: it is the tree's own, byte for byte,
	// so the project keeps its entry, its capture date and its unbound state.
	if !bytes.Equal(got.Pin, was) {
		t.Fatal("a refused first binding moved the snapshot")
	}
	if _, bound := pinMembers(t, got.Pin)["alpha"]["repository"]; bound {
		t.Fatal("the entry was bound although its reading lacks a base line")
	}
}

func TestRepoAuthorityFirstBindingHoldingEveryBaseLineBinds(t *testing.T) {
	t.Parallel()
	// q/alpha holds line 1.0 and line 1.1 of the base entry of alpha, and two more.
	row := authFile(rowOf("alpha", "q/alpha"))
	src := authTags()
	err := authCase{
		base: basePin(), head: alphaHead(alphaUnionP...),
		headBound: map[string]string{"alpha": "q/alpha"},
		baseAuth:  row, headAuth: row,
	}.run(t, src)
	if err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/q/alpha")

	// The producer binds the same way, and the gate takes its result.
	tags := []string{"v1.0.0", "v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.4.0"}
	base := produceTree(t)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), row)
	got, err := RepinLines(base, map[string][]byte{"alpha": lsRemoteOf(tags...)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Refreshed, []string{"alpha"}) || len(got.Kept) != 0 {
		t.Fatalf("refreshed %v kept %v", got.Refreshed, got.Kept)
	}
	if m := pinMembers(t, got.Pin); m["alpha"]["repository"] != "q/alpha" {
		t.Fatalf("alpha is bound to %v, want q/alpha", m["alpha"]["repository"])
	}
	head := produceTree(t)
	writeFile(t, filepath.Join(head.Root, filepath.FromSlash(authPath)), row)
	writeFile(t, pinPath(head), got.Pin)
	src = &pinTags{tags: map[string][]string{"github.com/q/alpha": tags, "github.com/o/beta": {"v2.0.0"}}}
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
	wantReads(t, src, "github.com/q/alpha")
}

func TestRepoAuthorityContinuityIsForTheFirstBindingOnly(t *testing.T) {
	t.Parallel()
	row := authFile(rowOf("alpha", "q/alpha"))
	union := alphaHead("1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0")
	// A bound entry: its repository lost 1.0 upstream, and the union keeps it.
	lost := &pinTags{tags: map[string][]string{"github.com/q/alpha": {"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0"}}}
	err := authCase{
		base: basePin(), head: union,
		baseBound: map[string]string{"alpha": "q/alpha"}, headBound: map[string]string{"alpha": "q/alpha"},
		baseAuth: row, headAuth: row,
	}.run(t, lost)
	if err != nil {
		t.Fatalf("a bound entry is held to the check of a first binding: %v", err)
	}
	wantReads(t, lost, "github.com/q/alpha")

	// A first binding through the landscape row alone: no row, so the
	// shared-line rule, as every entry before the member existed.
	legacy := &pinTags{tags: map[string][]string{"github.com/o/alpha": {"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0"}}}
	err = authCase{
		base: basePin(), head: union,
		headBound: map[string]string{"alpha": "o/alpha"},
	}.run(t, legacy)
	if err != nil {
		t.Fatalf("a first binding through the landscape row is held to the check of a row: %v", err)
	}
	wantReads(t, legacy, "github.com/o/alpha")
}
