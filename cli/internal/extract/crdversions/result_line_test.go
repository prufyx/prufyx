// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The run's result line reports the attestations of a run and, among them,
// the attested pairs that hold a finding of class unattributed, by where the
// finding lies: the open tree, and a directory the default exclusions name.
// The proof reports the two places; the run counts the attested pairs (the
// line itself is pinned in extractcli). A pair gained through such a finding
// is a gained attestation and nothing else: the rules and the vectors of the
// run are those of the same pair without the file.
//
// These tests are written before the change that gives the proof its report.
// They name the method through an interface of their own, so they compile
// against the package as it is and fail by assertion until the change lands;
// the rows that pass today pin what must stay so.

// uaSplitter is what the run's result line asks of the proof of an attested
// pair: whether the proof holds an unattributed finding in the open tree and
// under a default-excluded directory.
type uaSplitter interface {
	UnattributedFindings() (openTree, defaultDir bool)
}

// uaSplit reads the two places from the pair's proof.
func uaSplit(t *testing.T, proof PairProof) (openTree, defaultDir bool) {
	t.Helper()
	sp, ok := any(proof).(uaSplitter)
	if !ok {
		t.Fatal("the proof does not report its unattributed findings")
	}
	return sp.UnattributedFindings()
}

// The proof of an attested pair reports the place of each unattributed
// finding it holds. The pair is attested in every row that holds such a file.
func TestUnattributedResultLine(t *testing.T) {
	kite := crdIn(otherGroup, "Kite", "v1")
	const open, dflt = "kustomize/base/crds.yaml", "examples/x/crds.yaml"
	type row struct {
		name  string
		files map[string]string
		open  bool
		dflt  bool
	}
	for _, tc := range []row{
		{"a finding in the open tree", map[string]string{open: kite}, true, false},
		{"a finding under a default-excluded directory", map[string]string{dflt: kite}, false, true},
		{"a finding at each place", map[string]string{open: kite, dflt: kite}, true, true},
		{"no such finding", nil, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, proof, out := uaPair(t, uaListedDoc, uaGroups(synthGroup), tc.files, tc.files)
			// The pair gained through the finding is an attestation.
			if got := out.Manifest.Totals.Attestations; got != 1 {
				t.Fatalf("%d attestations, want 1 (pair %s %q)", got, p.Status, p.Reason)
			}
			o, d := uaSplit(t, proof)
			if o != tc.open || d != tc.dflt {
				t.Fatalf("the proof reports %v in the open tree and %v under a default-excluded directory, want %v and %v", o, d, tc.open, tc.dflt)
			}
		})
	}
	// The report is a property of the proof, the count one of the run: a pair
	// of a target that does not attest holds the finding and reports it, and
	// states no attestation, so the result line counts nothing.
	t.Run("a target that does not attest", func(t *testing.T) {
		alpha := crd("Alpha", "v1")
		out := runSynth(t, synthTarget(), newSynth(
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": alpha, open: kite}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": alpha, open: kite}},
		))
		p, proof := pairOf(t, out, "1.0.0", "1.1.0")
		if got := out.Manifest.Totals.Attestations; got != 0 || p.Attestation == nil || p.Attestation.Status != extract.PairNotAttested {
			t.Fatalf("%d attestations, pair %+v: want none attested", got, p.Attestation)
		}
		if o, d := uaSplit(t, proof); !o || d {
			t.Fatalf("the proof reports %v in the open tree and %v under a default-excluded directory, want true and false", o, d)
		}
	})
}

// A pair gained through an unattributed finding moves the attestation and no
// other number of the run: with and without the file the pairs, the derived
// and the withheld pairs, the rules, the vectors and the attestations are
// equal. The listed definition drops a version between the releases, so the
// pair holds a rule and its vectors in both runs.
func TestUnattributedPairMovesNoRuleOrVector(t *testing.T) {
	const open = "kustomize/base/crds.yaml"
	before, after := crd("Alpha", "v1beta1", "v1"), crd("Alpha", "v1")
	run := func(files map[string]string) extract.Totals {
		out := uaRun(t, uaGroups(synthGroup), nil,
			release{"v1.0.0", uaTree(before, files)}, release{"v1.1.0", uaTree(after, files)})
		return out.Manifest.Totals
	}
	quiet, gained := run(nil), run(map[string]string{open: crdIn(otherGroup, "Kite", "v1")})
	if quiet.Rules == 0 || quiet.Vectors == 0 || quiet.Attestations != 1 {
		t.Fatalf("the pair without the file holds no rule, no vector or no attestation: %+v", quiet)
	}
	// The numbers of the result line and the attestation count, one by one.
	for _, n := range []struct {
		name string
		read func(extract.Totals) int
	}{
		{"pairs", func(tt extract.Totals) int { return tt.Pairs }},
		{"derived", func(tt extract.Totals) int { return tt.Derived }},
		{"withheld", func(tt extract.Totals) int { return tt.Withheld }},
		{"rules", func(tt extract.Totals) int { return tt.Rules }},
		{"vectors", func(tt extract.Totals) int { return tt.Vectors }},
		{"attestations", func(tt extract.Totals) int { return tt.Attestations }},
	} {
		if q, g := n.read(quiet), n.read(gained); q != g {
			t.Fatalf("%s: %d without the file, %d with it (totals %+v against %+v)", n.name, q, g, quiet, gained)
		}
	}
}
