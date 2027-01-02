// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// Condition 10: the form does not widen what competes with a definition.
// supersedes() is as before: a v1beta1 definition is left out only beside a
// listed v1 definition of its name, group and kind.
func TestFormNotCompeting(t *testing.T) {
	const a, b = "deploy/crds/a.yaml", "deploy/crds/b.yaml"
	const copyPath = "config/manifests/crd.yaml"
	const name = "alphas." + synthGroup
	form := legacyVersionOnly("Alpha", "v1")
	// world runs the pair of two releases that hold the same files, and
	// returns it derived with its run.
	world := func(t *testing.T, tg Target, files map[string]string) (extract.PairRecord, PairProof, *extract.Output) {
		t.Helper()
		out := runSynth(t, tg, newSynth(release{"v1.0.0", files}, release{"v1.1.0", files}))
		p, proof := derivedPair(t, out, "1.0.0", "1.1.0")
		if proof.To == nil || proof.To.Scan == nil {
			t.Fatal("no scan at the later release")
		}
		return p, proof, out
	}
	// stopped is the pair of two releases that hold the same files, read
	// without a claim on its outcome.
	stopped := func(t *testing.T, files map[string]string) extract.PairRecord {
		t.Helper()
		p, _ := pairOf(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
		return p
	}

	t.Run("SupersededCopy", func(t *testing.T) {
		// A form copy outside the listed paths beside a listed v1
		// definition that serves more: a legacy copy with the reason
		// v1beta1-superseded and its detail in the proof, as before; never a
		// conflict, never attested.
		p, proof, out := world(t, attestingTarget(), map[string]string{a: crd("Alpha", "v1beta1", "v1"), copyPath: form})
		f := findingOf(proof.To.Scan, copyPath)
		if len(p.Rules) != 0 || f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacySuperseded || f.Detail != legacyHead+name+": versions v1:served here, v1:served,v1beta1:served in "+a || !proof.To.Scan.Clean() || proof.Completeness.Attestable || !slices.Contains(proof.Completeness.Reasons, legacyLeftOut("v1.1.0", 1)) {
			t.Fatalf("rules %d, finding %+v, completeness %+v", len(p.Rules), f, proof.Completeness)
		}
		if att := pairAttestation(t, out, "1.0.0", "1.1.0"); att.Status != extract.PairNotAttested {
			t.Fatalf("attestation %+v", att)
		}
	})

	t.Run("ListedBesideV1", func(t *testing.T) {
		// The form listed beside a v1 definition of the same name, group
		// and kind: left out, as a complete note naming what it serves; the
		// v1 definition is the source. The pair is never attestable, and
		// the oracle says so over a pair marked attestable.
		p, proof, out := world(t, attestingTarget(), map[string]string{a: form, b: crd("Alpha", "v1")})
		note := LegacyNote{Path: a, Document: 1, Name: name, Complete: true, Served: []string{synthGroup + "/v1/Alpha"}, SourcePath: b, SourceDocument: 1}
		if len(p.Rules) != 0 || len(proof.From.Legacy) != 1 || len(proof.To.Legacy) != 1 {
			t.Fatalf("rules %d, notes %d and %d: %+v", len(p.Rules), len(proof.From.Legacy), len(proof.To.Legacy), proof.To.Legacy)
		}
		if !legacySameNotes(proof.From.Legacy, []LegacyNote{note}) || !legacySameNotes(proof.To.Legacy, []LegacyNote{note}) {
			t.Fatalf("note %+v, want %+v", proof.To.Legacy[0], note)
		}
		rec := legacyFileRecord(proof.To, a)
		if rec.Legacy != 1 || rec.CRDs != 0 || len(proof.To.CRDs) != 1 || proof.To.CRDs[0].SourceAPIVersion != "" || proof.To.CRDs[0].Path != b {
			t.Fatalf("file record %+v and %d definitions", rec, len(proof.To.CRDs))
		}
		if c := proof.Completeness; c.Attestable || !slices.Equal(c.Reasons, []string{legacyLeftOut("v1.0.0", 1), legacyLeftOut("v1.1.0", 1)}) {
			t.Fatalf("completeness %+v", c)
		}
		if att := pairAttestation(t, out, "1.0.0", "1.1.0"); att.Status != extract.PairNotAttested || !strings.Contains(att.Reason, legacyLeftOut("v1.1.0", 1)) {
			t.Fatalf("attestation %+v", att)
		}
		if got := legacyDiffs(p, PairProof{From: proof.From, Completeness: &Completeness{Attestable: true}}); len(got) != 1 {
			t.Fatalf("the oracle does not report a pair marked attestable over the note: %v", got)
		}
		if got := legacyDiffs(p, proof); len(got) != 0 {
			t.Fatalf("the oracle reports the real proof: %v", got)
		}
	})

	t.Run("SameNameOtherKind", func(t *testing.T) {
		// The form beside a v1 definition of the same name and another
		// kind: the release stops, with the reason of a name defined twice.
		p := stopped(t, map[string]string{a: form, b: strings.Replace(crd("Alpha", "v1"), "kind: Alpha", "kind: Alphax", 1)})
		if want := "at v1.0.0: CustomResourceDefinition " + name + " is defined in both " + a + " and " + b; p.Status != extract.PairWithheld || p.Reason != want {
			t.Fatalf("pair %s, want the stop %q", withheldWhy(p), want)
		}
	})

	t.Run("TwoForms", func(t *testing.T) {
		// Two forms of one name in two listed files: the release stops.
		p := stopped(t, map[string]string{a: form, b: form})
		if want := "at v1.0.0: CustomResourceDefinition " + name + " is defined in both " + a + " and " + b; p.Status != extract.PairWithheld || p.Reason != want {
			t.Fatalf("pair %s, want the stop %q", withheldWhy(p), want)
		}
	})

	t.Run("CopyConflict", func(t *testing.T) {
		// The form listed and a copy elsewhere in the tree that serves
		// another set, a complete v1beta1 one or a v1 one: a conflict. The
		// scan is not clean, and the copy is never a superseded one.
		for _, tc := range []struct{ name, copy, detail string }{
			{"complete v1beta1 copy", legacyCRD("Alpha", "v2", "v1"), "apiextensions.k8s.io/v1beta1 copy: " + name + ": versions v1:served,v2:served here, v1:served in " + a},
			{"v1 copy", crd("Alpha", "v2", "v1"), name + ": versions v1:served,v2:served here, v1:served in " + a},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s := newSynth(release{"v1.0.0", map[string]string{a: form, copyPath: tc.copy}}, release{"v1.1.0", map[string]string{a: form, copyPath: tc.copy}})
				p, _ := pairOf(t, runSynth(t, synthTarget(), s), "1.0.0", "1.1.0")
				if want := "at v1.0.0: " + copyPath + " defines " + name + " differently from the listed paths (" + tc.detail + ")"; p.Status != extract.PairWithheld || p.Reason != want {
					t.Fatalf("pair %s, want the conflict %q", withheldWhy(p), want)
				}
				tg := synthTarget()
				repo, err := extract.ParseRepo(tg.Repo)
				must(t, err)
				x := New(tg).WithIndex(syntheticOwnership(tg, synthGroup))
				inv, err := x.inventory(s, repo, "v1.0.0", commitOf("v1.0.0"), "1.0.0")
				must(t, err)
				sc, err := x.scan(context.Background(), s, repo, commitOf("v1.0.0"), inv)
				must(t, err)
				f := findingOf(sc, copyPath)
				if f == nil || f.Class != ClassConflict || sc.Clean() {
					t.Fatalf("finding %+v, clean %v", f, sc.Clean())
				}
			})
		}
	})

	t.Run("AgreeingCopy", func(t *testing.T) {
		// The form listed and an agreeing copy elsewhere in the tree: a
		// legacy copy with the reason v1beta1-same-serving, a clean scan, a
		// derived and attested pair.
		for _, tc := range []struct{ name, copy string }{
			{"form copy", form},
			{"complete v1beta1 copy", legacyCRD("Alpha", "v1")},
		} {
			t.Run(tc.name, func(t *testing.T) {
				p, proof, out := world(t, attestingTarget(), map[string]string{a: form, copyPath: tc.copy})
				f := findingOf(proof.To.Scan, copyPath)
				if len(p.Rules) != 0 || f == nil || f.Class != ClassLegacyCopy || f.Reason != ReasonLegacy+"-same-serving" || f.Detail != "apiextensions.k8s.io/v1beta1 definitions with the versions and served flags of the listed paths" || !proof.To.Scan.Clean() || !proof.Completeness.Attestable {
					t.Fatalf("rules %d, finding %+v, completeness %+v", len(p.Rules), f, proof.Completeness)
				}
				if att := pairAttestation(t, out, "1.0.0", "1.1.0"); att.Status != extract.PairAttested {
					t.Fatalf("attestation %+v", att)
				}
			})
		}
	})
}

// Condition 11: the direction of a removal over the form, on files of the
// fixture's shape. For the form, the earlier file is cited at the line of
// its spec.version key; a v1 definition is cited at the lines it writes.
func TestSpecVersionFormRemoval(t *testing.T) {
	const a, name = "deploy/crds/a.yaml", "alphas." + synthGroup
	// run reads the pair of two releases that hold from and to at a.
	run := func(t *testing.T, tg Target, from, to string) (extract.PairRecord, PairProof, *extract.Output) {
		t.Helper()
		out := runSynth(t, tg, newSynth(release{"v1.0.0", map[string]string{a: from}}, release{"v1.1.0", map[string]string{a: to}}))
		p, proof := derivedPair(t, out, "1.0.0", "1.1.0")
		return p, proof, out
	}
	// one checks the pair's single removal and its rule: the member, the
	// reason, the line cited at each release and whether the version was a
	// storage version at a release read. With sameLine the earlier file is
	// the form, whose entry is the one line of its key.
	one := func(t *testing.T, p extract.PairRecord, proof PairProof, version, reason string, from, to int, sameLine, storage bool) {
		t.Helper()
		if len(proof.Removals) != 1 || len(p.Rules) != 1 || !proof.Lines.LineWide {
			t.Fatalf("%d removals, %d rules, line wide %v", len(proof.Removals), len(p.Rules), proof.Lines.LineWide)
		}
		rm := proof.Removals[0]
		if rm.CRD != name || rm.Version != version || rm.Member != synthGroup+"/"+version+"/Alpha" || rm.Reason != reason || rm.FromTag != "v1.0.0" || rm.FromPath != a || rm.FromStartLine != from || rm.ToPath != a || rm.ToLine != to || rm.WasStorage != storage {
			t.Fatalf("removal %+v", rm)
		}
		if sameLine && rm.FromEndLine != from || !sameLine && rm.FromEndLine < from {
			t.Fatalf("removal cites %d-%d for the line %d: %+v", rm.FromStartLine, rm.FromEndLine, from, rm)
		}
	}

	t.Run("EarlierFormLaterV1", func(t *testing.T) {
		from := legacyVersionOnly("Alpha", "v1alpha1")
		p, proof, _ := run(t, synthTarget(), from, crd("Alpha", "v1"))
		one(t, p, proof, "v1alpha1", ReasonAbsent, lineNumberOf(t, from, "  version: v1alpha1", 0), 0, true, true)
	})

	t.Run("EarlierV1TwoLaterForm", func(t *testing.T) {
		// The wrong pass: the later form serves v1 only, so v1beta1 is
		// removed. A reader that took the form for both versions, or for
		// none, would fail here.
		from := crd("Alpha", "v1beta1", "v1")
		p, proof, _ := run(t, synthTarget(), from, legacyVersionOnly("Alpha", "v1"))
		one(t, p, proof, "v1beta1", ReasonAbsent, lineNumberOf(t, from, "- name: v1beta1", 0), 0, false, false)
	})

	t.Run("FormBothOtherName", func(t *testing.T) {
		from := legacyVersionOnly("Alpha", "v1alpha1")
		p, proof, _ := run(t, synthTarget(), from, legacyVersionOnly("Alpha", "v1"))
		one(t, p, proof, "v1alpha1", ReasonAbsent, lineNumberOf(t, from, "  version: v1alpha1", 0), 0, true, true)
		if !slices.Equal(proof.StorageChanges, []StorageChange{{CRD: name, Earlier: "v1alpha1", Later: "v1"}}) {
			t.Fatalf("storage changes %+v", proof.StorageChanges)
		}
	})

	t.Run("LaterV1Unserved", func(t *testing.T) {
		from, to := legacyVersionOnly("Alpha", "v1alpha1"), crd("Alpha", "v1alpha1:off", "v1")
		p, proof, _ := run(t, synthTarget(), from, to)
		one(t, p, proof, "v1alpha1", ReasonUnserved, lineNumberOf(t, from, "  version: v1alpha1", 0), lineNumberOf(t, to, "served: false", 0), true, true)
	})

	t.Run("FormBothSame", func(t *testing.T) {
		// The same form on both lines: derived, no removal, and attestable
		// when every other term of completeness holds.
		form := legacyVersionOnly("Alpha", "v1")
		p, proof, out := run(t, attestingTarget(), form, form)
		if len(proof.Removals) != 0 || len(p.Rules) != 0 || !proof.Completeness.Attestable {
			t.Fatalf("%d removals, %d rules, completeness %+v", len(proof.Removals), len(p.Rules), proof.Completeness)
		}
		if att := pairAttestation(t, out, "1.0.0", "1.1.0"); att.Status != extract.PairAttested {
			t.Fatalf("attestation %+v", att)
		}
		// Beside a v1 definition of its name the form is left out, and the
		// pair is not attestable.
		files := map[string]string{a: form, "deploy/crds/b.yaml": crd("Alpha", "v1")}
		p, proof = derivedPair(t, runSynth(t, attestingTarget(), newSynth(release{"v1.0.0", files}, release{"v1.1.0", files})), "1.0.0", "1.1.0")
		if len(proof.Removals) != 0 || len(p.Rules) != 0 || proof.Completeness.Attestable || !slices.Contains(proof.Completeness.Reasons, legacyLeftOut("v1.1.0", 1)) {
			t.Fatalf("%d removals, %d rules, completeness %+v", len(proof.Removals), len(p.Rules), proof.Completeness)
		}
	})
}

// Condition 11, the other direction: a pair the reader derives without the
// form keeps its removals.
func TestSpecVersionFormRemovalNoPairOnMainLosesARemoval(t *testing.T) {
	const a, m = "deploy/crds/a.yaml", synthGroup + "/"
	for _, tc := range []struct {
		name     string
		from, to string
		want     []string
	}{
		{"v1 to v1", crd("Alpha", "v1beta1", "v1"), crd("Alpha", "v1"), []string{m + "v1beta1/Alpha:" + ReasonAbsent}},
		{"complete v1beta1 to v1", betaCRD("Alpha", "v1beta1", "v1"), crd("Alpha", "v1"), []string{m + "v1beta1/Alpha:" + ReasonAbsent}},
		{"unserved in the later v1", crd("Alpha", "v1beta1", "v1"), crd("Alpha", "v1beta1:off", "v1"), []string{m + "v1beta1/Alpha:" + ReasonUnserved}},
		{"two removals between complete v1beta1 definitions", betaCRD("Alpha", "v1alpha1", "v1beta1", "v1"), betaCRD("Alpha", "v1"), []string{m + "v1alpha1/Alpha:" + ReasonAbsent, m + "v1beta1/Alpha:" + ReasonAbsent}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, proof := derivedPair(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", map[string]string{a: tc.from}}, release{"v1.1.0", map[string]string{a: tc.to}})), "1.0.0", "1.1.0")
			got := []string{}
			for _, rm := range proof.Removals {
				if rm.FromStartLine < 1 || rm.FromEndLine < rm.FromStartLine {
					t.Fatalf("a removal cites line 0 or a reversed span: %+v", rm)
				}
				got = append(got, rm.Member+":"+rm.Reason)
			}
			slices.Sort(got)
			if !slices.Equal(got, tc.want) || len(p.Rules) != 1 {
				t.Fatalf("removals %v and %d rules, want %v and one rule", got, len(p.Rules), tc.want)
			}
		})
	}
}

// sameHistory reports whether two storage histories hold the same records.
func sameHistory(a, b []StorageHistory) bool {
	return slices.EqualFunc(a, b, func(x, y StorageHistory) bool { return x.CRD == y.CRD && slices.Equal(x.Versions, y.Versions) })
}

// Condition 12: the version the form states is the storage version, and a
// storage change from or to the form is recorded as for a written flag.
func TestSpecVersionFormStorageHistory(t *testing.T) {
	const a, name = "deploy/crds/a.yaml", "alphas." + synthGroup
	run := func(t *testing.T, from, to string) PairProof {
		t.Helper()
		_, proof := derivedPair(t, runSynth(t, synthTarget(), newSynth(release{"v1.0.0", map[string]string{a: from}}, release{"v1.1.0", map[string]string{a: to}})), "1.0.0", "1.1.0")
		return proof
	}
	for _, tc := range []struct {
		name            string
		from, to        string
		change          StorageChange
		storageVersions []string
	}{
		{"form to a v1 definition with another storage version", legacyVersionOnly("Alpha", "v1"), crd("Alpha", "v1", "v2"), StorageChange{CRD: name, Earlier: "v1", Later: "v2"}, []string{"v1", "v2"}},
		{"form to a form of another version", legacyVersionOnly("Alpha", "v1alpha1"), legacyVersionOnly("Alpha", "v1"), StorageChange{CRD: name, Earlier: "v1alpha1", Later: "v1"}, []string{"v1", "v1alpha1"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			proof := run(t, tc.from, tc.to)
			if !slices.Equal(proof.StorageChanges, []StorageChange{tc.change}) || !sameHistory(proof.StorageHistory, []StorageHistory{{CRD: name, Versions: tc.storageVersions}}) {
				t.Fatalf("storage changes %+v, history %+v", proof.StorageChanges, proof.StorageHistory)
			}
		})
	}
	// As for a written flag: the same two releases with complete v1beta1
	// definitions give the same storage change and history, and the removed
	// version is a storage version in both.
	form, written := run(t, legacyVersionOnly("Alpha", "v1alpha1"), legacyVersionOnly("Alpha", "v1")), run(t, legacyCRD("Alpha", "v1alpha1"), legacyCRD("Alpha", "v1"))
	if !slices.Equal(form.StorageChanges, written.StorageChanges) || !sameHistory(form.StorageHistory, written.StorageHistory) || len(form.Removals) != 1 || len(written.Removals) != 1 || !form.Removals[0].WasStorage || !written.Removals[0].WasStorage {
		t.Fatalf("form: changes %+v, history %+v; written flags: changes %+v, history %+v", form.StorageChanges, form.StorageHistory, written.StorageChanges, written.StorageHistory)
	}
}
