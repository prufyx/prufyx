// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"encoding/json"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The run's result line reports the attestations of a run and, among them,
// the attested pairs that hold a finding of class unattributed, by where the
// finding lies: the open tree, and a directory the default exclusions name. A
// pair gained through such a finding is a gained attestation and nothing
// else: the rules and the vectors of the run are those of the same pair
// without the file.
//
// These tests are written before the change that puts the two numbers in the
// totals. They read the totals as the manifest writes them, so they compile
// against the package as it is and fail by assertion until the change lands;
// the rows that pass today pin what must stay so.

// uaTotals is the totals of a run as its manifest writes them.
func uaTotals(t *testing.T, out *extract.Output) map[string]float64 {
	t.Helper()
	raw, err := json.Marshal(out.Manifest.Totals)
	must(t, err)
	var totals map[string]float64
	must(t, json.Unmarshal(raw, &totals))
	return totals
}

// uaTotal checks one number of the totals; a key the manifest does not write
// reads as zero.
func uaTotal(t *testing.T, totals map[string]float64, key string, want float64) {
	t.Helper()
	if totals[key] != want {
		t.Fatalf("totals %v: %s is %v, want %v", totals, key, totals[key], want)
	}
}

// The attested pairs that hold an unattributed finding, counted by the place
// of the finding. The pair is attested in every row that holds such a file.
func TestUnattributedResultLine(t *testing.T) {
	kite := crdIn(otherGroup, "Kite", "v1")
	const open, dflt = "kustomize/base/crds.yaml", "examples/x/crds.yaml"
	type row struct {
		name  string
		files map[string]string
		open  float64
		dflt  float64
	}
	for _, tc := range []row{
		{"a finding in the open tree", map[string]string{open: kite}, 1, 0},
		{"a finding under a default-excluded directory", map[string]string{dflt: kite}, 0, 1},
		{"a finding at each place", map[string]string{open: kite, dflt: kite}, 1, 1},
		{"no such finding", nil, 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := uaRun(t, uaGroups(synthGroup), nil,
				release{"v1.0.0", uaTree(uaListedDoc, tc.files)}, release{"v1.1.0", uaTree(uaListedDoc, tc.files)})
			totals := uaTotals(t, out)
			uaTotal(t, totals, "attestations", 1)
			uaTotal(t, totals, "unattributedOpenTree", tc.open)
			uaTotal(t, totals, "unattributedDefaultDir", tc.dflt)
		})
	}
	// The count is of attested pairs only: a pair the file keeps from being
	// attested, and a pair of a target that does not attest, hold the finding
	// and are not counted.
	t.Run("a pair the file keeps from being attested", func(t *testing.T) {
		files := map[string]string{open: crd("Gamma", "v1")}
		out := uaRun(t, uaGroups(synthGroup), nil,
			release{"v1.0.0", uaTree(uaListedDoc, files)}, release{"v1.1.0", uaTree(uaListedDoc, files)})
		totals := uaTotals(t, out)
		uaTotal(t, totals, "pairs", 1)
		uaTotal(t, totals, "attestations", 0)
		uaTotal(t, totals, "unattributedOpenTree", 0)
		uaTotal(t, totals, "unattributedDefaultDir", 0)
	})
	t.Run("a target that does not attest", func(t *testing.T) {
		alpha := crd("Alpha", "v1")
		out := runSynth(t, synthTarget(), newSynth(
			release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": alpha, open: kite}},
			release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": alpha, open: kite}},
		))
		totals := uaTotals(t, out)
		uaTotal(t, totals, "pairs", 1)
		uaTotal(t, totals, "attestations", 0)
		uaTotal(t, totals, "unattributedOpenTree", 0)
		uaTotal(t, totals, "unattributedDefaultDir", 0)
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
	// The numbers of the result line and the attestation count, one by one:
	// the totals gain fields with the change.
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
