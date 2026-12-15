// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// lsRemoteOf is a listing as git ls-remote --tags prints it.
func lsRemoteOf(tags ...string) []byte {
	var b strings.Builder
	for _, tag := range tags {
		b.WriteString(strings.Repeat("a", 40) + "\trefs/tags/" + tag + "\n")
	}
	return []byte(b.String())
}

// produceTree is a base tree: the shipped packs and targets with the pin of
// basePin, a catalogue without gamma, one addition, zed, and an empty floor.
func produceTree(t *testing.T) Tree {
	t.Helper()
	tr := shippedSlice(t)
	writeFloor(t, tr, coveragereport.Baseline{})
	writePin(t, tr, basePin())
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(pinLandscapePath)), admitLandscape(deltaRow,
		[2]string{"epsilon", "https://github.com/o/epsilon"}, [2]string{"zed", "https://github.com/o/zed"}))
	putAdditions(t, tr, "2026-11-07", "zed")
	return tr
}

// produceListings are the listings of the capture: the tags of admitSource and
// some that must change nothing.
func produceListings() map[string][]byte {
	src := admitSource()
	return map[string][]byte{
		"alpha": lsRemoteOf(src.tags["github.com/o/alpha"][:5]...),
		"delta": lsRemoteOf(append(src.tags["github.com/o/delta"], "v0.2.1^{}")...),
		// no repository in the catalogue
		"gamma": lsRemoteOf("v3.0.0", "v3.1.0"),
		// an addition
		"zed": lsRemoteOf("v1.0.0"),
		// not in the catalogue
		"omega": lsRemoteOf("v1.0.0"),
		// no release among the tags
		"epsilon": lsRemoteOf("nightly"),
	}
}

func TestRepinLinesIsAcceptedByTheGate(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	got, err := RepinLines(base, produceListings(), pinNew)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Refreshed, []string{"alpha"}) || !slices.Equal(got.Added, []string{"delta"}) {
		t.Fatalf("refreshed %v added %v", got.Refreshed, got.Added)
	}
	if kept := slices.Sorted(maps.Keys(got.Kept)); !slices.Equal(kept, []string{"epsilon", "gamma", "omega", "zed"}) {
		t.Fatalf("kept %v", got.Kept)
	}
	pin, err := coveragereport.ParseLines(got.Pin)
	if err != nil {
		t.Fatal(err)
	}
	if pin.CapturedOn != pinNew || pin.Projects["beta"].CapturedOn != pinOld || pin.Projects["gamma"].CapturedOn != pinOld || pin.Projects["alpha"].CapturedOn != "" {
		t.Fatalf("dates: %s %+v", pin.CapturedOn, pin.Projects)
	}
	canon, err := coveragereport.ParseLines(got.Canonical)
	if err != nil {
		t.Fatal(err)
	}
	if len(canon.Projects) != len(pin.Projects)+1 || canon.Projects["zed"].CapturedOn != "2026-11-07" || canon.PinnedOn != pinNew {
		t.Fatalf("canonical: %+v", canon)
	}

	head := produceTree(t)
	writeFile(t, pinPath(head), got.Pin)
	src := admitSource()
	if err := linesIntegrity(base, head, src, pinNow); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(src.calls, []string{"github.com/o/alpha", "github.com/o/delta"}) {
		t.Fatalf("read %v", src.calls)
	}

	again, err := RepinLines(base, produceListings(), pinNew)
	if err != nil || !bytes.Equal(again.Pin, got.Pin) || !bytes.Equal(again.Canonical, got.Canonical) {
		t.Fatalf("not deterministic: %v", err)
	}
}

// A pinned project whose listing the gate would refuse keeps its entry and date.
func TestRepinLinesKeepsWhatTheGateWouldRefuse(t *testing.T) {
	t.Parallel()
	base := produceTree(t)
	for name, listing := range map[string][]byte{
		"empty":              nil,
		"another repository": lsRemoteOf("v9.0.0"),
	} {
		got, err := RepinLines(base, map[string][]byte{"alpha": listing}, pinNew)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		was, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		// Nothing was read into the snapshot, so not even its dates move.
		if len(got.Refreshed) != 0 || got.Kept["alpha"] == "" || !bytes.Equal(got.Pin, was) {
			t.Fatalf("%s: %v\n%s", name, got.Kept, got.Pin)
		}
	}
}

// When no project moves or is added (held, late or kept), the pin is the current
// one byte for byte and no file date moves: the gate refuses a date that no
// listing was read on.
func TestRepinLinesWithNothingReadMovesNoDate(t *testing.T) {
	t.Parallel()
	check := func(t *testing.T, base Tree, got LinesRepin, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		was, err := base.Read(coveragereport.PinnedLinesPath, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		if len(got.Refreshed) != 0 || len(got.Added) != 0 || !bytes.Equal(got.Pin, was) {
			t.Fatalf("refreshed %v added %v\n%s", got.Refreshed, got.Added, got.Pin)
		}
		canon, err := coveragereport.ParseLines(got.Canonical)
		if err != nil {
			t.Fatal(err)
		}
		pin, err := coveragereport.ParseLines(was)
		if err != nil {
			t.Fatal(err)
		}
		if canon.CapturedOn != pin.CapturedOn {
			t.Fatalf("the canonical file claims a capture on %s", canon.CapturedOn)
		}
	}
	t.Run("late", func(t *testing.T) {
		t.Parallel()
		base := produceTree(t)
		first := map[string][]byte{"delta": lsRemoteOf("v0.1.0")}
		got, err := RepinLinesRechecked(base, first, map[string][]byte{"delta": lsRemoteOf("v0.1.0", "v0.1.1")}, pinNew)
		check(t, base, got, err)
		if got.Late["delta"] == "" {
			t.Fatalf("late %v", got.Late)
		}
	})
	t.Run("kept", func(t *testing.T) {
		t.Parallel()
		base := produceTree(t)
		got, err := RepinLines(base, map[string][]byte{"omega": lsRemoteOf("v1.0.0")}, pinNew)
		check(t, base, got, err)
		if got.Kept["omega"] == "" {
			t.Fatalf("kept %v", got.Kept)
		}
	})
	t.Run("held", func(t *testing.T) {
		t.Parallel()
		c := newHoldCase(t)
		got, err := RepinLines(c.base, map[string][]byte{c.drops: c.listings[c.drops]}, gateDate(t).UTC().Format("2006-01-02"))
		check(t, c.base, got, err)
		if got.Held[c.drops] == "" {
			t.Fatalf("held %v", got.Held)
		}
	})
}

func TestRepinLinesRefusals(t *testing.T) {
	t.Parallel()
	ok := map[string][]byte{"delta": lsRemoteOf("v0.1.0")}
	cases := []struct {
		name     string
		listings map[string][]byte
		date     string
		want     string
	}{
		{"no listings", nil, pinNew, "no tag listings"},
		{"not a date", ok, "2026-12-32", "not a date"},
		{"no date", ok, "", "not a date"},
		{"before the base pin", ok, "2026-12-09", "before the pinned snapshot's evaluation date"},
		{"bad slug", map[string][]byte{"../x": nil}, pinNew, "bad project slug"},
		{"not a listing", map[string][]byte{"delta": []byte("one two three\n")}, pinNew, "not a tag listing"},
		{"not a commit", map[string][]byte{"delta": []byte("abc refs/tags/v1.0.0\n")}, pinNew, "not a tag listing"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got, err := RepinLines(produceTree(t), c.listings, c.date)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if got.Pin != nil {
				t.Fatal("a refused run returned a pin")
			}
		})
	}

	// A base without a readable catalogue or pin refuses.
	for name, rel := range map[string]string{"catalogue": pinLandscapePath, "pin": coveragereport.PinnedLinesPath} {
		tr := produceTree(t)
		writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(rel)), []byte("{"))
		if _, err := RepinLines(tr, ok, pinNew); err == nil {
			t.Fatalf("unreadable %s accepted", name)
		}
	}
}
