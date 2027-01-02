// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// The newer-releases class judges each release list on its own: releases.from
// and releases.to may each have final releases newer than every recorded one
// of the same list.

const argoFirstCommit = "0000000000000000000000000000000000901000"

func argoWithTags(add map[string]string, hide ...string) Source {
	h := map[string]bool{}
	for _, n := range hide {
		h[n] = true
	}
	return nightTags{Source: argoFixture, add: add, hide: h}
}

// argoExtraFrom has a third final release of line 90.1, the line before 90.2.
func argoExtraFrom() Source {
	return argoWithTags(map[string]string{"v90.1.2": argoFirstCommit})
}

// argoExtraBoth has a newer release in both lists of line 90.2's record.
func argoExtraBoth() Source {
	return argoWithTags(map[string]string{"v90.1.2": argoFirstCommit, "v90.2.1": argoSecondCommit})
}

// nightHeadLists is a pack holding line 90.1 as derived (over derived, so it
// is equal at night) and line 90.2 derived over recorded, then tampered.
func nightHeadLists(t *testing.T, recorded, derived Source, tamper func(a map[string]any)) Tree {
	t.Helper()
	atts90_1 := argoAttestationsFrom(t, derived)
	atts90_2 := argoAttestationsFrom(t, recorded)
	_, head := crdAttestedTrees(t, func(_ map[string]any, _ []map[string]any) []map[string]any {
		a1, a2 := attestationOfLine(atts90_1, "90.1"), attestationOfLine(atts90_2, "90.2")
		if a1 == nil || a2 == nil {
			t.Fatal("a line is not attested")
		}
		if tamper != nil {
			tamper(a2)
		}
		return []map[string]any{a1, a2}
	})
	return head
}

func setFirstFromCommit(a map[string]any) {
	a["releases"].(map[string]any)["from"].([]any)[0].(map[string]any)["commit"] = "0000000000000000000000000000000000909999"
}

func TestNightNewerReleasesInEitherList(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		recorded, derived Source
		edit              func(a map[string]any)
		missing           string
	}{
		"extras only in from":                {argoFixture, argoExtraFrom(), nil, "90.1.2"},
		"extras in from and to":              {argoFixture, argoExtraBoth(), nil, "90.2.1"},
		"extras only in to":                  {argoFixture, argoNewerRelease(), nil, "90.2.1"},
		"extras in both and an older build":  {argoFixture, argoExtraBoth(), setExtractor("version", "0.0.1"), "90.1.2"},
	} {
		t.Run(name, func(t *testing.T) {
			r := nightRun(t, nightHeadLists(t, tc.recorded, tc.derived, tc.edit), tc.derived)
			requireNightClass(t, r, true, "notes 0, newer-releases 1, red 0")
			if out := printed(r); !strings.Contains(out, "NEWER-RELEASES rederive ") || !strings.Contains(out, tc.missing) {
				t.Fatalf("the newer releases are not named:\n%s", out)
			}
		})
	}
}

func TestNightNewerReleasesInEitherListIsStrict(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		recorded, derived Source
		edit              func(a map[string]any)
	}{
		"a changed recorded from release and an extra in to":   {argoFixture, argoNewerRelease(), setFirstFromCommit},
		"a changed recorded to release and an extra in from":   {argoFixture, argoExtraFrom(), setFirstToCommit},
		"a recorded from release missing in the derivation":    {argoExtraFrom(), argoFixture, nil},
		"an extra in from that is not its greatest":            {argoWithTags(nil, "v90.1.0"), argoFixture, nil},
		"an extra in to that is not its greatest":              {argoOnlyNewer(), argoNewerRelease(), nil},
		"extras in both and a changed source digest":           {argoFixture, argoExtraBoth(), setSourceDigest},
		"extras in both and a removed source":                  {argoFixture, argoExtraBoth(), dropSource},
		"extras in both and a changed recorded to release":     {argoFixture, argoExtraBoth(), setFirstToCommit},
		"extras in both and a changed recorded from release":   {argoFixture, argoExtraBoth(), setFirstFromCommit},
	} {
		t.Run(name, func(t *testing.T) {
			r := nightRun(t, nightHeadLists(t, tc.recorded, tc.derived, tc.edit), tc.derived)
			c, ok := check(r, "rederive-all")
			if !ok || c.OK || r.Passed() || !strings.Contains(c.Detail, "notes 0, newer-releases 0, red 1") {
				t.Fatalf("not red: %+v", c)
			}
		})
	}
}

// A touched record with newer releases in both lists is judged strictly.
func TestNightPassTouchedRecordWithExtrasInBothListsIsRed(t *testing.T) {
	t.Parallel()
	atts := argoAttestationsFrom(t, argoFixture)
	base, head := crdAttestedTrees(t, func(base90_1 map[string]any, _ []map[string]any) []map[string]any {
		return []map[string]any{base90_1, attestationOfLine(atts, "90.2")}
	})
	c := nightPass(t, base, head, argoExtraBoth())
	// Line 90.1 is in no change and only lacks a newer release; line 90.2 is
	// touched and is the one red record.
	if c.OK || !strings.Contains(c.Detail, "red 1") || !strings.Contains(c.Detail, crdAttestationID("90.2")) {
		t.Fatalf("a touched record passed: %+v", c)
	}
}

// The request path: a change that adds a record lacking newer releases in both
// lists is refused, whole bytes compared.
func TestRequestPathRefusesARecordLackingNewerReleases(t *testing.T) {
	t.Parallel()
	atts := argoAttestationsFrom(t, argoFixture)
	base, head := crdAttestedTrees(t, func(base90_1 map[string]any, _ []map[string]any) []map[string]any {
		return []map[string]any{base90_1, attestationOfLine(atts, "90.2")}
	})
	r := runGate(t, Options{Base: base, Head: head, Source: argoExtraBoth(), Author: DefaultBotLogin, RederiveAll: true})
	if c := change(t, r, crdAttestationID("90.2")); c.OK || !strings.Contains(c.Detail, "differs from what extractor") {
		t.Fatalf("admitted or wrong reason: ok=%v %s", c.OK, c.Detail)
	}
}

func TestClassifyAttestationEachListOnItsOwn(t *testing.T) {
	t.Parallel()
	// Newer releases of the from line only.
	d := nightClone(t, nightRecord())
	d.Releases.From = append(d.Releases.From, lineattest.Release{Version: "1.22.1", Commit: nightC3})
	d.Evidence.Sources = append(d.Evidence.Sources, constraintengine.SourceEvidence{ID: "crds-1-22-1", URL: "https://example.test/blob/" + nightC3 + "/a.yaml", Revision: nightC3, ContentDigest: "sha256:" + strings.Repeat("e", 64), StartLine: 1, EndLine: 9})
	class, text, _ := classifyAttestation(nightRecord(), d)
	if class != nightNewerReleases || !strings.Contains(text, "1.22.1") {
		t.Fatalf("extras in from: %q %q", class, text)
	}

	// Both lists; the from extra is below the greatest recorded of the to
	// list, and it is judged against its own list only.
	d.Releases.To = append(d.Releases.To, lineattest.Release{Version: "1.23.1", Commit: "4444444444444444444444444444444444444444"})
	if class, text, _ := classifyAttestation(nightRecord(), d); class != nightNewerReleases || !strings.Contains(text, "1.22.1") || !strings.Contains(text, "1.23.1") {
		t.Fatalf("extras in both: %q %q", class, text)
	}

	// A commit used by a recorded release of the other list stays cited.
	d2 := nightDerived(t, func(a *lineattest.LineAttestation) {
		a.Releases.From = append(a.Releases.From, lineattest.Release{Version: "1.22.1", Commit: nightC2})
	})
	if class, _, _ := classifyAttestation(nightRecord(), d2); class != nightNewerReleases {
		t.Fatalf("a from extra at a commit a recorded to release uses: %q", class)
	}

	// Not greater than the greatest recorded of its own list.
	rec := nightClone(t, nightRecord())
	rec.Releases.From = []lineattest.Release{{Version: "1.22.1", Commit: nightC1}}
	d3 := nightClone(t, rec)
	d3.Releases.From = []lineattest.Release{{Version: "1.22.0", Commit: nightC3}, {Version: "1.22.1", Commit: nightC1}}
	if class, _, _ := classifyAttestation(rec, d3); class != "" {
		t.Fatalf("a from extra below the greatest recorded of from: %q", class)
	}

	// Only final X.Y.Z releases count, in either list.
	for _, v := range []string{"1.23.1-rc.1", "1.23.1+build", "1.23"} {
		d4 := nightDerived(t, func(a *lineattest.LineAttestation) { a.Releases.To[1].Version = v })
		if class, _, _ := classifyAttestation(nightRecord(), d4); class != "" {
			t.Fatalf("extra %q: %q", v, class)
		}
	}
	d5 := nightClone(t, nightRecord())
	d5.Releases.From = append(d5.Releases.From, lineattest.Release{Version: "1.22.1-rc.1", Commit: nightC3})
	if class, _, _ := classifyAttestation(nightRecord(), d5); class != "" {
		t.Fatalf("a prerelease extra in from: %q", class)
	}
}
