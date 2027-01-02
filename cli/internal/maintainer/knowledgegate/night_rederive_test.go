// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/extract"
	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// The scheduled run (--rederive-all) compares the facts of a line
// attestation, not the extractor identity it was made with. The request path
// (a change run) keeps refusing any other identity and comparing whole bytes.

const argoSecondCommit = "0000000000000000000000000000000000902000"

// nightTags is a source whose tag list differs from the wrapped one: it adds
// tags and hides others. Files and trees are read from the wrapped source.
type nightTags struct {
	Source
	add  map[string]string
	hide map[string]bool
}

func (s nightTags) Tags(r extract.RepoRef) ([]extract.Tag, error) {
	tags, err := s.Source.Tags(r)
	if err != nil {
		return nil, err
	}
	var out []extract.Tag
	for _, tg := range tags {
		if !s.hide[tg.Name] {
			out = append(out, tg)
		}
	}
	for name, commit := range s.add {
		out = append(out, extract.Tag{Name: name, Commit: commit})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// argoNewerRelease is the Argo CD fixture with a second final release of line
// 90.2, published after the records were made (same commit as 90.2.0, as the
// fixture's 90.1.1 is for 90.1.0).
func argoNewerRelease() Source {
	return nightTags{Source: argoFixture, add: map[string]string{"v90.2.1": argoSecondCommit}}
}

// argoOnlyNewer is the fixture with 90.2.1 as the only final release of 90.2.
func argoOnlyNewer() Source {
	return nightTags{Source: argoFixture, add: map[string]string{"v90.2.1": argoSecondCommit}, hide: map[string]bool{"v90.2.0": true}}
}

// argoAttestationsFrom is the attestations of the CRD extractor over src, as
// JSON values, derived at the time the gate fixtures use.
func argoAttestationsFrom(t *testing.T, src Source) []map[string]any {
	t.Helper()
	tg, ok := crdversions.TargetFor("argo-cd")
	if !ok || !tg.Attest {
		t.Fatal("argo-cd does not attest")
	}
	repo, err := extract.ParseRepo(tg.Repo)
	if err != nil {
		t.Fatal(err)
	}
	out, err := extract.Run(context.Background(), crdversions.New(tg), src, src, extract.Options{Repo: repo, DerivedAt: gateNow.Add(-time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := extract.Canonical(out.Attestations)
	if err != nil {
		t.Fatal(err)
	}
	var atts []map[string]any
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.UseNumber()
	if err := dec.Decode(&atts); err != nil {
		t.Fatal(err)
	}
	return atts
}

// nightHead is a pack holding the attestations of lines 90.1 (as the fixture
// derives it) and 90.2 (derived over recorded, then tampered).
func nightHead(t *testing.T, recorded Source, tamper func(a map[string]any)) Tree {
	t.Helper()
	atts := argoAttestationsFrom(t, recorded)
	_, head := crdAttestedTrees(t, func(base90_1 map[string]any, _ []map[string]any) []map[string]any {
		a := attestationOfLine(atts, "90.2")
		if a == nil {
			t.Fatal("no attestation of line 90.2")
		}
		if tamper != nil {
			tamper(a)
		}
		return []map[string]any{base90_1, a}
	})
	return head
}

func nightRun(t *testing.T, head Tree, src Source) *Report {
	t.Helper()
	return runGate(t, Options{Base: head, Head: head, Source: src, RederiveAll: true})
}

func setExtractor(key, value string) func(a map[string]any) {
	return func(a map[string]any) {
		a["evidence"].(map[string]any)["extractor"].(map[string]any)[key] = value
	}
}

func composeEdits(fs ...func(a map[string]any)) func(a map[string]any) {
	return func(a map[string]any) {
		for _, f := range fs {
			f(a)
		}
	}
}

func setSourceDigest(a map[string]any) {
	a["evidence"].(map[string]any)["sources"].([]any)[0].(map[string]any)["contentDigest"] = zeroDigest
}

func setFirstToCommit(a map[string]any) {
	a["releases"].(map[string]any)["to"].([]any)[0].(map[string]any)["commit"] = "0000000000000000000000000000000000909999"
}

func dropSource(a map[string]any) {
	ev := a["evidence"].(map[string]any)
	ev["sources"] = ev["sources"].([]any)[:1]
}

func printed(r *Report) string {
	var b bytes.Buffer
	printChecks(&b, r)
	return b.String()
}

func requireNightClass(t *testing.T, r *Report, wantOK bool, counts string) {
	t.Helper()
	c, ok := check(r, "rederive-all")
	if !ok {
		t.Fatal("no rederive-all check")
	}
	if c.OK != wantOK || !strings.Contains(c.Detail, counts) {
		t.Fatalf("rederive-all ok=%v, want ok=%v with %q: %s", c.OK, wantOK, counts, c.Detail)
	}
}

// (a), (b): the request path refuses an older version or another code digest
// although every fact equals, whole bytes compared. A changed record of a
// scheduled run is a request too.
func TestRequestPathRefusesOtherExtractorIdentityWithEqualFacts(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(a map[string]any){
		"older version":     setExtractor("version", "0.0.1"),
		"other code digest": setExtractor("codeDigest", zeroDigest),
	} {
		for _, night := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rederive-all=%v", name, night), func(t *testing.T) {
				base, head := crdAttestedTrees(t, func(base90_1 map[string]any, derived []map[string]any) []map[string]any {
					a := attestationOfLine(derived, "90.2")
					edit(a)
					return []map[string]any{base90_1, a}
				})
				r := runGate(t, Options{Base: base, Head: head, Source: argoFixture, Author: DefaultBotLogin, RederiveAll: night})
				requireFail(t, r, "this gate runs")
				if c := change(t, r, crdAttestationID("90.2")); c.OK || !strings.HasPrefix(c.Detail, "re-derivation failed: the ") || !strings.Contains(c.Detail, "this gate runs ") {
					t.Fatalf("admitted or wrong reason: ok=%v detail=%s", c.OK, c.Detail)
				}
			})
		}
	}
}

// (c), (d): a stale extractor version or code digest with equal facts is a
// note on the scheduled run, not a failure.
func TestNightNoteForOtherExtractorIdentityWithEqualFacts(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(a map[string]any){
		"older version":     setExtractor("version", "0.0.1"),
		"other code digest": setExtractor("codeDigest", zeroDigest),
		"both":              composeEdits(setExtractor("version", "0.0.1"), setExtractor("codeDigest", zeroDigest)),
	} {
		t.Run(name, func(t *testing.T) {
			r := nightRun(t, nightHead(t, argoFixture, edit), argoFixture)
			requireNightClass(t, r, true, "notes 1, newer-releases 0, red 0")
			requireAdmittedButUnsplit(t, r)
			out := printed(r)
			if !strings.Contains(out, "NOTE rederive ") || !strings.Contains(out, argoComponent) {
				t.Fatalf("the note is not named:\n%s", out)
			}
		})
	}
}

// (e), (f): anything besides the identity that differs stays red, and an
// extractor of another id is never excused.
func TestNightStaysRedOnChangedFacts(t *testing.T) {
	t.Parallel()
	stale := setExtractor("version", "0.0.1")
	for name, edit := range map[string]func(a map[string]any){
		"older version and changed source digest": composeEdits(stale, setSourceDigest),
		"older version and a removed source":        composeEdits(stale, dropSource),
		"older version and changed release":       composeEdits(stale, setFirstToCommit),
		"source digest alone":                     setSourceDigest,
		"other extractor id":                      setExtractor("id", "crd.version-removal.istio"),
		"other extractor id and older version":    composeEdits(setExtractor("id", "crd.version-removal.istio"), stale),
	} {
		t.Run(name, func(t *testing.T) {
			r := nightRun(t, nightHead(t, argoFixture, edit), argoFixture)
			c, ok := check(r, "rederive-all")
			if !ok || c.OK || r.Passed() {
				t.Fatalf("a changed fact passed: %+v", c)
			}
			if !strings.Contains(c.Detail, "notes 0, newer-releases 0, red 1") {
				t.Fatalf("counts: %s", c.Detail)
			}
		})
	}
}

// (g): a release of the line published after the record was made, and
// nothing else differing, goes to the renewal list without failing the night.
func TestNightNewerReleasesAreNotRed(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(a map[string]any){
		"newer release":                   nil,
		"newer release and older version": setExtractor("version", "0.0.1"),
	} {
		t.Run(name, func(t *testing.T) {
			r := nightRun(t, nightHead(t, argoFixture, edit), argoNewerRelease())
			requireNightClass(t, r, true, "notes 0, newer-releases 1, red 0")
			requireAdmittedButUnsplit(t, r)
			out := printed(r)
			if !strings.Contains(out, "NEWER-RELEASES rederive ") || !strings.Contains(out, "90.2.1") || !strings.Contains(out, argoComponent) {
				t.Fatalf("the newer release is not named:\n%s", out)
			}
		})
	}
}

// (h), (i), (j) and the like: the newer-release class is strict.
func TestNightNewerReleasesClassIsStrict(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		recorded Source
		edit     func(a map[string]any)
		derived  Source
	}{
		"a changed recorded release next to a newer one": {argoFixture, setFirstToCommit, argoNewerRelease()},
		"a recorded release missing in the derivation":   {argoNewerRelease(), nil, argoFixture},
		"a newer release that is not the greatest":       {argoOnlyNewer(), nil, argoNewerRelease()},
		"a newer release and a changed source digest":    {argoFixture, setSourceDigest, argoNewerRelease()},
		"a newer release and a removed source":             {argoFixture, dropSource, argoNewerRelease()},
	} {
		t.Run(name, func(t *testing.T) {
			r := nightRun(t, nightHead(t, tc.recorded, tc.edit), tc.derived)
			c, ok := check(r, "rederive-all")
			if !ok || c.OK || r.Passed() {
				t.Fatalf("passed: %+v", c)
			}
			if !strings.Contains(c.Detail, "notes 0, newer-releases 0, red 1") {
				t.Fatalf("counts: %s", c.Detail)
			}
		})
	}
}

// (k): the report prints every failure, not the first ten.
func TestNightReportPrintsEveryFailure(t *testing.T) {
	t.Parallel()
	_, head, entries := mechanicalTrees(t, func(entries []map[string]any) {
		for _, e := range entries {
			ruleOf(e)["nextAction"] = "Changed."
		}
	})
	// Thirteen rules the extractor does not derive join the derived ones: each
	// a copy of a derived rule under another id, so each fails re-derivation.
	const extra = 13
	pack := readPack(t, head, cncfRulesPath)
	for i := 0; i < extra; i++ {
		clone := deepCopy(entries[i%len(entries)]).(map[string]any)
		ruleOf(clone)["id"] = fmt.Sprintf("%s-copy-%d", ruleID(entries[i%len(entries)]), i)
		pack.entries = append(pack.entries, clone)
	}
	pack.sortByID()
	pack.write(t, head, cncfRulesPath)
	want := len(entries) + extra
	r := runGate(t, Options{Base: head, Head: head, Source: extract.FixtureReader{Root: servedFixture}, RederiveAll: true})
	var total, failed int
	c, _ := check(r, "rederive-all")
	if _, err := fmt.Sscanf(c.Detail, "%d mechanical rules re-derived, %d failed", &total, &failed); err != nil || failed != want {
		t.Fatalf("check %q: %v", c.Detail, err)
	}
	lines := 0
	for _, l := range strings.Split(printed(r), "\n") {
		if strings.HasPrefix(l, "FAIL rederive ") {
			lines++
		}
	}
	if lines != failed {
		t.Fatalf("%d failure lines for %d failures", lines, failed)
	}
}

// (l): a failing line names the fields that differ.
func TestNightReportNamesTheDifferingFields(t *testing.T) {
	t.Parallel()
	r := nightRun(t, nightHead(t, argoFixture, func(a map[string]any) {
		a["evidence"].(map[string]any)["sources"].([]any)[0].(map[string]any)["endLine"] = json.Number("2")
	}), argoFixture)
	var line string
	for _, l := range strings.Split(printed(r), "\n") {
		if strings.HasPrefix(l, "FAIL rederive ") {
			line = l
		}
	}
	if line == "" || !strings.Contains(line, "evidence.sources[0].endLine") {
		t.Fatalf("no failure line naming the field:\n%s", printed(r))
	}
}
