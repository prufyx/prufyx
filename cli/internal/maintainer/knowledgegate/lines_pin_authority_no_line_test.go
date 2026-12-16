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

// An entry without a release line has nothing to hold a repository with: the
// check that a first binding through an authority row holds every release line
// of the entry would hold nothing, and any repository a row names could be
// bound to the project. So such an entry is not bound through a row: the gate
// refuses the change and the producer keeps the project, each with its own
// text, and the project is named and stays unbound, with its entry and its
// capture date. The refusal is for the first binding through a row only: a
// first binding through the landscape row alone is no row's doing, and a bound
// entry is past its first binding.

// noLineText opens the refusal, in the gate and in the producer.
const noLineText = "a first binding through an authority row needs the entry to hold a release line"

// qAlphaTags are the tags of q/alpha: line 1.0 and line 1.1 of the base entry
// of alpha, and two more lines. They are everything a first binding needs.
var qAlphaTags = []string{"v1.0.0", "v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.4.0"}

// qAlphaReading is the entry the tags of q/alpha give.
func qAlphaReading() []string {
	return []string{"1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.4.0"}
}

// noLinePin is the base pin with the entry of alpha without a release line.
func noLinePin() coveragereport.LinesFile {
	base := basePin()
	base.Projects["alpha"] = entryOf()
	return base
}

func TestRepoAuthorityFirstBindingOfAnEntryWithoutALineIsRefused(t *testing.T) {
	t.Parallel()
	// The head is what passed before the refusal: the reading of the row's
	// repository, bound to it, on a later date.
	row := firstBindingRow()
	src := authTags()
	err := authCase{
		base: noLinePin(), head: alphaHead(qAlphaReading()...),
		headBound: map[string]string{"alpha": "q/alpha"},
		baseAuth:  row, headAuth: row,
	}.run(t, src)
	wantRefused(t, err, noLineText)
	var refused *linesRefusal
	if !errors.As(err, &refused) || len(refused.other) != 1 || len(refused.late) != 0 {
		t.Fatalf("want one refusal that names the project and no late project, got %v", err)
	}
	for _, want := range []string{"alpha: " + noLineText, "github.com/q/alpha"} {
		if !strings.Contains(refused.other[0], want) {
			t.Errorf("the refusal %q does not say %q", refused.other[0], want)
		}
	}
	wantReads(t, src, "github.com/q/alpha")

	// A first binding through the landscape row alone is no row's doing: the
	// entry without a line is bound to the repository the landscape names.
	src = authTags()
	err = authCase{
		base: noLinePin(), head: alphaHead("1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.9.0"),
		headBound: map[string]string{"alpha": "o/alpha"},
	}.run(t, src)
	if err != nil {
		t.Fatalf("a first binding through the landscape row alone is refused: %v", err)
	}
	wantReads(t, src, "github.com/o/alpha")

	// A bound entry is past its first binding: bound to the repository of the
	// row, with no line, it takes the reading as before.
	bound := map[string]string{"alpha": "q/alpha"}
	src = authTags()
	err = authCase{
		base: noLinePin(), head: alphaHead(qAlphaReading()...),
		baseBound: bound, headBound: bound,
		baseAuth: row, headAuth: row,
	}.run(t, src)
	if err != nil {
		t.Fatalf("a bound entry without a line is held to the check of a first binding: %v", err)
	}
	wantReads(t, src, "github.com/q/alpha")
}

func TestRepoAuthorityProducerKeepsAFirstBindingOfAnEntryWithoutALine(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	pin := readPin(t, base)
	pin.Projects["alpha"] = entryOf()
	writePin(t, base, pin)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), firstBindingRow())
	was, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	// The listing of the row's repository holds every tag a first binding
	// needs; the entry has no line any of them could be held against.
	got, err := RepinLines(base, map[string][]byte{"alpha": lsRemoteOf(qAlphaTags...)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(got.Refreshed, "alpha") {
		t.Fatalf("refreshed %v through a row although the entry has no release line; kept %q", got.Refreshed, got.Kept["alpha"])
	}
	why := got.Kept["alpha"]
	for _, want := range []string{noLineText, "github.com/q/alpha"} {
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
		t.Fatal("the entry was bound although it holds no release line")
	}
}
