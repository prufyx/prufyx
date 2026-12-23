// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/changelogentries"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/maintainer/coveragereport"
)

// These tests cover what one Verify keeps: the coverage report by its input
// bytes, and the whole-pack strict check of Classify by the pack bytes. The
// checks made inside one report computation and by the coverage floor's tree
// clock are not covered by the memo and are not counted here.

// gateWork runs Verify on the trees and counts the work it reports.
func gateWork(t *testing.T, opts Options) map[string]int {
	t.Helper()
	counts := map[string]int{}
	opts.workProbe = func(work string) { counts[work]++ }
	runGate(t, opts)
	return counts
}

func countingMemo() (*verifyMemo, map[string]int) {
	counts := map[string]int{}
	return newVerifyMemo(func(work string) { counts[work]++ }), counts
}

func appendByte(t *testing.T, tr Tree, rel string) {
	t.Helper()
	raw, err := tr.Read(rel, MaxFileBytes)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(rel)), append(raw, '\n'))
}

func oneTargetFile(t *testing.T, tr Tree) string {
	t.Helper()
	dir := defaultOnboardingLayout().TargetsDir
	targets, err := treeTargets(tr, dir)
	if err != nil || len(targets) == 0 {
		t.Fatalf("targets: %d %v", len(targets), err)
	}
	names := make([]string, 0, len(targets))
	for name := range targets {
		names = append(names, name)
	}
	slices.Sort(names)
	return dir + "/" + names[0]
}

// reportTree is a copy of the knowledge with every input of the report in it.
func reportTree(t *testing.T) Tree {
	t.Helper()
	tr := copyKnowledge(t)
	onboardingRepoFiles(t, tr)
	return tr
}

func TestVerifyComputesTheReportOncePerInputs(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	if got := gateWork(t, Options{Base: base, Head: head})[workReport]; got != 1 {
		t.Fatalf("%d report computations in one Verify, want 1", got)
	}
}

func TestVerifyChecksEachDistinctPackOnce(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	// Both packs are the same bytes in base and head: one check each.
	if got := gateWork(t, Options{Base: base, Head: head})[workPackCheck]; got != 2 {
		t.Fatalf("%d whole-pack checks in one Verify, want 2", got)
	}
	// One byte more in the head's pack is other bytes and is checked too.
	appendByte(t, head, cncfRulesPath)
	regenerate(t, head)
	if got := gateWork(t, Options{Base: base, Head: head})[workPackCheck]; got != 3 {
		t.Fatalf("%d whole-pack checks with a changed head pack, want 3", got)
	}
}

func TestVerifyKeepsNothingAfterTheCall(t *testing.T) {
	t.Parallel()
	base, head := trees(t)
	opts := Options{Layout: DefaultLayout(), Base: base, Head: head}
	first := gateWork(t, opts)
	second := gateWork(t, opts)
	if !reflect.DeepEqual(first, second) || first[workReport] == 0 || first[workPackCheck] == 0 {
		t.Fatalf("the second Verify did not do the work again: %v then %v", first, second)
	}
	if opts.Layout.Onboarding.memo != nil {
		t.Fatal("Verify left its memo in the caller's layout")
	}
}

// Every byte input of a report is part of its key.
func TestReportKeyCoversEveryInput(t *testing.T) {
	t.Parallel()
	full := func() *reportInputs {
		return &reportInputs{
			lines: []byte("l"), pack: []byte("p"), inventory: []byte("i"), community: []byte("c"), additions: []byte("a"), changelog: []byte("g"),
			targets: map[string][]byte{"target-a.json": []byte("t")}, table: tableRead{raw: []byte("b")},
		}
	}
	base := full().key()
	edits := map[string]func(in *reportInputs){
		"lines":             func(in *reportInputs) { in.lines = []byte("x") },
		"pack":              func(in *reportInputs) { in.pack = []byte("x") },
		"inventory":         func(in *reportInputs) { in.inventory = []byte("x") },
		"community":         func(in *reportInputs) { in.community = []byte("x") },
		"additions":         func(in *reportInputs) { in.additions = []byte("x") },
		"additions absent":  func(in *reportInputs) { in.additions = nil },
		"changelog":         func(in *reportInputs) { in.changelog = []byte("x") },
		"changelog absent":  func(in *reportInputs) { in.changelog = nil },
		"target bytes":      func(in *reportInputs) { in.targets["target-a.json"] = []byte("x") },
		"target name":       func(in *reportInputs) { in.targets = map[string][]byte{"target-x.json": []byte("t")} },
		"target added":      func(in *reportInputs) { in.targets["target-b.json"] = []byte{} },
		"table":             func(in *reportInputs) { in.table.raw = []byte("x") },
		"bytes moved along": func(in *reportInputs) { in.lines, in.pack = []byte("lp"), []byte{} },
	}
	for name, edit := range edits {
		in := full()
		edit(in)
		if in.key() == base {
			t.Errorf("%s: the key did not move", name)
		}
	}
	// A field added to reportInputs must be added to the key and to the list
	// above.
	if n := reflect.TypeOf(reportInputs{}).NumField(); n != 15 {
		t.Fatalf("reportInputs has %d fields: cover the new one in the key and here", n)
	}
}

// A byte changed between two calls of one Verify is seen by the second call,
// for every input of the report.
func TestReportIsRecomputedWhenAnInputChanges(t *testing.T) {
	t.Parallel()
	additions := coveragereport.PinnedAdditionsPath
	for name, change := range map[string]func(t *testing.T, tr Tree){
		"lines":     func(t *testing.T, tr Tree) { appendByte(t, tr, coveragereport.PinnedLinesPath) },
		"pack":      func(t *testing.T, tr Tree) { appendByte(t, tr, cncfRulesPath) },
		"inventory": func(t *testing.T, tr Tree) { appendByte(t, tr, inventoryJSON) },
		"community": func(t *testing.T, tr Tree) { appendByte(t, tr, commRulesPath) },
		"additions": func(t *testing.T, tr Tree) {
			if tr.Exists(additions) {
				appendByte(t, tr, additions)
				return
			}
			writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(additions)), nil)
		},
		"a CRD target": func(t *testing.T, tr Tree) { appendByte(t, tr, oneTargetFile(t, tr)) },
		"changelog targets": func(t *testing.T, tr Tree) {
			full := filepath.Join(tr.Root, filepath.FromSlash(changelogentries.TargetsPath))
			if !tr.Exists(changelogentries.TargetsPath) {
				t.Skip("the knowledge copy has no changelog targets")
			}
			if err := os.Remove(full); err != nil {
				t.Fatal(err)
			}
		},
		"table": func(t *testing.T, tr Tree) { appendByte(t, tr, defaultTablePath) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			tr := reportTree(t)
			memo, counts := countingMemo()
			for range 2 {
				if _, _, _, err := reportThrough(memo, tr, defaultTablePath); err != nil {
					t.Fatal(err)
				}
			}
			if counts[workReport] != 1 {
				t.Fatalf("%d computations of unchanged inputs, want 1", counts[workReport])
			}
			change(t, tr)
			got, gotInventory, gotNow, gotErr := reportThrough(memo, tr, defaultTablePath)
			want, wantInventory, wantNow, wantErr := coverageReportOf(tr, defaultTablePath)
			// The inventory is handed back from the read, not computed from.
			if counts[workReport] != 2 {
				t.Fatalf("%d computations after a change, want 2", counts[workReport])
			}
			if !reflect.DeepEqual(got, want) || !reflect.DeepEqual(gotInventory, wantInventory) || !gotNow.Equal(wantNow) || errorText(gotErr) != errorText(wantErr) {
				t.Fatalf("the answer is not that of the changed tree: %v, want %v", gotErr, wantErr)
			}
		})
	}
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// An input that cannot be read is an error even when the same report was
// computed before with that input absent.
func TestUnreadableInputIsNotAnsweredFromTheMemo(t *testing.T) {
	t.Parallel()
	tr := reportTree(t)
	full := filepath.Join(tr.Root, filepath.FromSlash(changelogentries.TargetsPath))
	if err := os.Remove(full); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	memo, _ := countingMemo()
	if _, _, _, err := reportThrough(memo, tr, defaultTablePath); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(tr.Root, filepath.FromSlash(defaultTablePath)), full); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := reportThrough(memo, tr, defaultTablePath); err == nil {
		t.Fatal("a link in place of the changelog targets was answered from the memo")
	}
}

func TestReportIsSharedByContentNotByPath(t *testing.T) {
	t.Parallel()
	first := reportTree(t)
	second := copyTree(t, first)
	memo, counts := countingMemo()
	for _, tr := range []Tree{first, second} {
		if _, _, _, err := reportThrough(memo, tr, defaultTablePath); err != nil {
			t.Fatal(err)
		}
	}
	if counts[workReport] != 1 {
		t.Fatalf("%d computations of two trees with equal bytes, want 1", counts[workReport])
	}
}

func TestFailuresAreNotMemoized(t *testing.T) {
	t.Parallel()
	memo, counts := countingMemo()
	for range 2 {
		if _, err := memo.checkPack([]byte(`{"a":1,"a":2}`)); err == nil {
			t.Fatal("an ambiguous pack passed")
		}
	}
	tr := reportTree(t)
	writeFile(t, filepath.Join(tr.Root, filepath.FromSlash(cncfRulesPath)), []byte("not a pack"))
	for range 2 {
		if _, _, _, err := reportThrough(memo, tr, defaultTablePath); err == nil {
			t.Fatal("a report of a broken pack was computed")
		}
	}
	if counts[workPackCheck] != 2 || counts[workReport] != 2 {
		t.Fatalf("failed work was not done again: %v", counts)
	}
}

// The renderers that share one report leave it as it was computed.
func TestSharedReportIsNotChangedByItsReaders(t *testing.T) {
	t.Parallel()
	tr := reportTree(t)
	memo, _ := countingMemo()
	ol := defaultOnboardingLayout()
	ol.memo = memo
	if _, err := coverageBlock(tr, ol); err != nil {
		t.Fatal(err)
	}
	if _, err := crdBlock(tr, ol); err != nil {
		t.Fatal(err)
	}
	if _, err := countsThrough(memo, tr, defaultTablePath); err != nil {
		t.Fatal(err)
	}
	got, _, _, err := reportThrough(memo, tr, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	want, _, _, err := coverageReportOf(tr, defaultTablePath)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatal("a reader changed the shared report")
	}
}

// A pack that passed once says nothing about other bytes: other bytes are
// answered in the same words with and without the memo.
func TestPackRefusalsAreTheSameThroughTheMemo(t *testing.T) {
	t.Parallel()
	base, _ := trees(t)
	for _, spec := range DefaultLayout().Packs {
		good, err := base.Read(spec.Path, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		memo, _ := countingMemo()
		if _, err := parsePackThrough(memo, spec, good); err != nil {
			t.Fatal(err)
		}
		var doc map[string]json.RawMessage
		if err := json.Unmarshal(good, &doc); err != nil {
			t.Fatal(err)
		}
		open := good[1:]
		refused := 0
		for name, bad := range map[string][]byte{
			"repeated member": append([]byte(`{"schema":"s",`), open...),
			"case variant":    append([]byte(`{"Entries":[],`), open...),
			"unknown member":  append([]byte(`{"other":1,`), open...),
			"trailing data":   append(slices.Clone(good), '1'),
			"not an object":   []byte(`[]`),
			"null":            []byte(`null`),
			"empty":           {},
		} {
			_, want := parsePack(spec, bad)
			_, got := parsePackThrough(memo, spec, bad)
			if errorText(got) != errorText(want) {
				t.Errorf("%s, %s: through the memo %v, without %v", spec.Name, name, got, want)
			}
			if want != nil {
				refused++
			}
		}
		// The pack loader itself reads a null community pack; every other
		// one of these is refused.
		if refused < 6 {
			t.Errorf("%s: only %d of the broken packs were refused", spec.Name, refused)
		}
	}
}

// The view of a checked pack is the view of its bytes, and a token that was
// never checked is refused.
func TestCheckedViewIsTheView(t *testing.T) {
	t.Parallel()
	base, _ := trees(t)
	for _, spec := range DefaultLayout().Packs {
		if spec.ViewChecked == nil {
			t.Fatalf("%s has no view of a checked pack", spec.Name)
		}
		raw, err := base.Read(spec.Path, MaxFileBytes)
		if err != nil {
			t.Fatal(err)
		}
		token, err := lineattest.CheckPack(raw)
		if err != nil {
			t.Fatal(err)
		}
		members, entries, err := spec.ViewChecked(token)
		if err != nil {
			t.Fatal(err)
		}
		wantMembers, wantEntries, err := spec.View(raw)
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(members, wantMembers) || !reflect.DeepEqual(entries, wantEntries) {
			t.Fatalf("%s: the two views differ", spec.Name)
		}
		if _, _, err := spec.ViewChecked(lineattest.CheckedPack{}); err == nil {
			t.Fatalf("%s: an unchecked token was viewed", spec.Name)
		}
	}
}
