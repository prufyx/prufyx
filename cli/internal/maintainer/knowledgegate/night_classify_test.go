// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

const (
	nightC1 = "1111111111111111111111111111111111111111"
	nightC2 = "2222222222222222222222222222222222222222"
	nightC3 = "3333333333333333333333333333333333333333"
)

func nightRecord() lineattest.LineAttestation {
	return lineattest.LineAttestation{
		Component: "pkg:github/example/project", Line: "1.23", FactFamily: lineattest.FamilyCustomResourceVersions, Completeness: lineattest.Completeness,
		RuleIDs: []string{},
		Releases: &lineattest.Releases{
			From: []lineattest.Release{{Version: "1.22.0", Commit: nightC1}},
			To:   []lineattest.Release{{Version: "1.23.0", Commit: nightC2}},
		},
		Evidence: lineattest.Evidence{
			Basis:      constraintengine.BasisMechanical,
			Extractor:  &constraintengine.Extractor{ID: "crd.example", Version: "1.0.0", CodeDigest: "sha256:" + strings.Repeat("a", 64)},
			DerivedAt:  "2026-10-03T11:00:00Z",
			ReviewedAt: "2026-10-03T11:00:00Z",
			ValidUntil: "2027-01-01T11:00:00Z",
			Sources: []constraintengine.SourceEvidence{
				{ID: "crds-1-22", URL: "https://example.test/blob/" + nightC1 + "/a.yaml", Revision: nightC1, ContentDigest: "sha256:" + strings.Repeat("b", 64), StartLine: 1, EndLine: 9},
				{ID: "crds-1-23", URL: "https://example.test/blob/" + nightC2 + "/a.yaml", Revision: nightC2, ContentDigest: "sha256:" + strings.Repeat("c", 64), StartLine: 1, EndLine: 9},
			},
		},
	}
}

func nightClone(t *testing.T, a lineattest.LineAttestation) lineattest.LineAttestation {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	var out lineattest.LineAttestation
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

// nightDerived is the record as a newer build derives it: another version and
// code digest, and a final release 1.23.1 published later, cited at its own
// commit.
func nightDerived(t *testing.T, edit func(a *lineattest.LineAttestation)) lineattest.LineAttestation {
	t.Helper()
	a := nightClone(t, nightRecord())
	a.Evidence.Extractor.Version = "2.0.0"
	a.Evidence.Extractor.CodeDigest = "sha256:" + strings.Repeat("d", 64)
	a.Releases.To = append(a.Releases.To, lineattest.Release{Version: "1.23.1", Commit: nightC3})
	a.Evidence.Sources = append(a.Evidence.Sources, constraintengine.SourceEvidence{ID: "crds-1-23-1", URL: "https://example.test/blob/" + nightC3 + "/a.yaml", Revision: nightC3, ContentDigest: "sha256:" + strings.Repeat("e", 64), StartLine: 1, EndLine: 9})
	if edit != nil {
		edit(&a)
	}
	return a
}

func TestClassifyAttestationNote(t *testing.T) {
	t.Parallel()
	d := nightClone(t, nightRecord())
	d.Evidence.Extractor.Version = "2.0.0"
	class, text, _ := classifyAttestation(nightRecord(), d)
	if class != nightNote || !strings.Contains(text, "recorded version 1.0.0, running version 2.0.0") || !strings.Contains(text, "pkg:github/example/project line 1.23") {
		t.Fatalf("%q %q", class, text)
	}

	// The same build derives the same record: nothing to accept.
	if class, _, _ := classifyAttestation(nightRecord(), nightRecord()); class != "" {
		t.Fatalf("equal records are classed %q", class)
	}
}

func TestClassifyAttestationNewerReleases(t *testing.T) {
	t.Parallel()
	class, text, _ := classifyAttestation(nightRecord(), nightDerived(t, nil))
	if class != nightNewerReleases || !strings.Contains(text, "1.23.1") {
		t.Fatalf("%q %q", class, text)
	}

	// An install profile of the newer release belongs to it alone.
	withProfile := func(a *lineattest.LineAttestation) {
		a.InstallProfiles = []lineattest.InstallProfile{{Version: "1.23.1", Commit: nightC3, ID: "default", Artifacts: []lineattest.InstallArtifact{}, Served: []string{}}}
	}
	if class, _, _ := classifyAttestation(nightRecord(), nightDerived(t, withProfile)); class != nightNewerReleases {
		t.Fatalf("a profile of the newer release: %q", class)
	}

	// A profile of a recorded release is a fact the record lacks.
	onRecorded := func(a *lineattest.LineAttestation) {
		a.InstallProfiles = []lineattest.InstallProfile{{Version: "1.23.0", Commit: nightC2, ID: "default", Artifacts: []lineattest.InstallArtifact{}, Served: []string{}}}
	}
	if class, _, _ := classifyAttestation(nightRecord(), nightDerived(t, onRecorded)); class != "" {
		t.Fatalf("a profile of a recorded release: %q", class)
	}
}

func TestClassifyAttestationNewerReleasesIsStrict(t *testing.T) {
	t.Parallel()
	for name, edit := range map[string]func(a *lineattest.LineAttestation){
		"a source that is not the newer release's own": func(a *lineattest.LineAttestation) {
			a.Evidence.Sources[2].Revision = nightC2
		},
		"a changed recorded release commit": func(a *lineattest.LineAttestation) {
			a.Releases.To[0].Commit = nightC1
		},
		"a changed source digest": func(a *lineattest.LineAttestation) {
			a.Evidence.Sources[0].ContentDigest = "sha256:" + strings.Repeat("0", 64)
		},
		"a changed rule list": func(a *lineattest.LineAttestation) {
			a.RuleIDs = []string{"rule-x"}
		},
		"other releases.from": func(a *lineattest.LineAttestation) {
			a.Releases.From = append(a.Releases.From, lineattest.Release{Version: "1.22.1", Commit: nightC3})
		},
		"another extractor id": func(a *lineattest.LineAttestation) {
			a.Evidence.Extractor.ID = "crd.other"
		},
		"a newer release below the greatest recorded": func(a *lineattest.LineAttestation) {
			a.Releases.To = []lineattest.Release{{Version: "1.23.0", Commit: nightC2}, {Version: "1.23.0-rc.1", Commit: nightC3}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			class, _, differing := classifyAttestation(nightRecord(), nightDerived(t, edit))
			if class != "" || differing == "" {
				t.Fatalf("classed %q, differing %q", class, differing)
			}
		})
	}

	// A recorded release the derivation no longer finds.
	d := nightDerived(t, nil)
	rec := nightClone(t, d)
	d.Releases.To = d.Releases.To[1:]
	if class, _, _ := classifyAttestation(rec, d); class != "" {
		t.Fatalf("a missing recorded release: %q", class)
	}

	// The greatest recorded release is above the extra one.
	rec = nightClone(t, nightRecord())
	rec.Releases.To = []lineattest.Release{{Version: "1.23.1", Commit: nightC3}}
	if class, _, _ := classifyAttestation(rec, nightDerived(t, nil)); class != "" {
		t.Fatalf("an extra release below the recorded one: %q", class)
	}
}

func TestDifferingFieldsNamesPathsAndIndexes(t *testing.T) {
	t.Parallel()
	a, err := attestationFacts(nightRecord())
	if err != nil {
		t.Fatal(err)
	}
	d := nightClone(t, nightRecord())
	d.Evidence.Sources[1].EndLine = 12
	d.Releases.To = append(d.Releases.To, lineattest.Release{Version: "1.23.1", Commit: nightC3})
	d.Evidence.Sources[0].URL = "https://example.test/" + strings.Repeat("x", 100)
	b, err := attestationFacts(d)
	if err != nil {
		t.Fatal(err)
	}
	got := differingFields(a, b)
	for _, want := range []string{"evidence.sources[1].endLine (recorded 9, derived 12)", "releases.to (recorded 1 entries, derived 2)", "evidence.sources[0].url"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not named in %q", want, got)
		}
	}
	if strings.Contains(got, strings.Repeat("x", 90)) {
		t.Errorf("a long value is shown: %q", got)
	}
}

func TestAttestationFactsClearOnlyTheBuildAndTheTimes(t *testing.T) {
	t.Parallel()
	a := nightRecord()
	b := nightClone(t, a)
	b.Evidence.Extractor.Version, b.Evidence.Extractor.CodeDigest = "9", "sha256:"+strings.Repeat("f", 64)
	b.Evidence.DerivedAt, b.Evidence.ValidUntil = "2030-01-01T00:00:00Z", "2030-02-01T00:00:00Z"
	fa, _ := attestationFacts(a)
	fb, _ := attestationFacts(b)
	if string(fa) != string(fb) {
		t.Fatalf("facts differ:\n%s\n%s", fa, fb)
	}
	for name, edit := range map[string]func(x *lineattest.LineAttestation){
		"extractor id": func(x *lineattest.LineAttestation) { x.Evidence.Extractor.ID = "crd.other" },
		"reviewedAt":   func(x *lineattest.LineAttestation) { x.Evidence.ReviewedAt = "2030-01-01T00:00:00Z" },
		"line":         func(x *lineattest.LineAttestation) { x.Line = "1.24" },
	} {
		c := nightClone(t, a)
		edit(&c)
		if fc, _ := attestationFacts(c); string(fc) == string(fa) {
			t.Errorf("%s is not part of the facts", name)
		}
	}
}
