// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// The refusal of a first binding that lacks release lines names at most
// lackingNamed of them, then their number: an entry with a long history does not
// print every other line it holds. The gate and the producer word it the same.

// lackingNamed is how many lacking release lines a refusal names.
const lackingNamed = 5

// pAlphaTags are the tags of p/alpha: line 1.1 (three patches), line 1.2 and
// line 1.4, and no line 1.0.
var pAlphaTags = []string{"v1.1.0", "v1.1.1", "v1.1.2", "v1.2.0", "v1.4.0"}

// nineLineEntry is the entry of alpha with nine release lines, 1.0 to 1.8, one
// release each. The tags of p/alpha hold three of the lines, so a first binding
// through a row to p/alpha lacks six.
func nineLineEntry() coveragereport.ProjectLines {
	return entryOf("1.0.0", "1.1.0", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "1.8.0")
}

// nineLinePin is the base pin with that entry for alpha.
func nineLinePin() coveragereport.LinesFile {
	base := basePin()
	base.Projects["alpha"] = nineLineEntry()
	return base
}

// nineLineHead is the head that passed before the continuity check: the base
// entry united with the reading of p/alpha, bound to it.
func nineLineHead() coveragereport.LinesFile {
	return alphaHead("1.0.0", "1.1.0", "1.1.1", "1.1.2", "1.2.0", "1.3.0", "1.4.0", "1.5.0", "1.6.0", "1.7.0", "1.8.0")
}

// sixLackingWords is how the refusal names them: five lines, then the count.
const sixLackingWords = "they lack 6 of its 9: 1.0, 1.3, 1.5, 1.6, 1.7, and 1 more"

func TestRepoAuthorityFirstBindingLackingNamesFiveLinesAndTheirNumber(t *testing.T) {
	t.Parallel()
	row := authFile(rowOf("alpha", "p/alpha"))
	src := authTags()
	err := authCase{
		base: nineLinePin(), head: nineLineHead(),
		headBound: map[string]string{"alpha": "p/alpha"},
		baseAuth:  row, headAuth: row,
	}.run(t, src)
	wantRefused(t, err, lackingBaseLineText)
	var refused *linesRefusal
	if !errors.As(err, &refused) || len(refused.other) != 1 || len(refused.late) != 0 {
		t.Fatalf("want one refusal that names the project and no late project, got %v", err)
	}
	why := refused.other[0]
	if !strings.Contains(why, sixLackingWords) {
		t.Errorf("the refusal %q does not name five lines and their number", why)
	}
	if strings.Contains(why, "1.8") {
		t.Errorf("the refusal names a sixth line: %q", why)
	}
	wantReads(t, src, "github.com/p/alpha")
}

func TestRepoAuthorityProducerLackingReasonNamesFiveLinesAndTheirNumber(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	pin := readPin(t, base)
	pin.Projects["alpha"] = nineLineEntry()
	writePin(t, base, pin)
	writeFile(t, filepath.Join(base.Root, filepath.FromSlash(authPath)), authFile(rowOf("alpha", "p/alpha")))
	was, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := RepinLines(base, map[string][]byte{"alpha": lsRemoteOf(pAlphaTags...)}, pinNew)
	if err != nil {
		t.Fatal(err)
	}
	why := got.Kept["alpha"]
	if !strings.Contains(why, sixLackingWords) {
		t.Errorf("kept %q, want the reason to name five lines and their number", why)
	}
	if strings.Contains(why, "1.8") {
		t.Errorf("the reason names a sixth line: %q", why)
	}
	// The project keeps its entry, its capture date and its unbound state.
	if !bytes.Equal(got.Pin, was) {
		t.Fatal("a refused first binding moved the snapshot")
	}
	if _, bound := pinMembers(t, got.Pin)["alpha"]["repository"]; bound {
		t.Fatal("the entry was bound although its reading lacks six of its lines")
	}
}
