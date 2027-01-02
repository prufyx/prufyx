// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"context"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract/extractcli"
)

// A record a change touches is judged exactly as the request path judges it,
// whatever mode the run is in: the facts classes apply to records in no
// change only. Here the re-derivation pass runs over a classification whose
// change set holds the record, and the record did not go through rederive
// (as a tightening edit or a stopped change does not).
func nightPass(t *testing.T, base, head Tree, src Source) Check {
	t.Helper()
	cls, err := Classify(DefaultLayout(), base, head)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{Layout: DefaultLayout(), Source: src, Catalog: extractcli.Catalog(), Now: gateNow}
	r := &Report{}
	r.rederiveAll(context.Background(), cls, nil, opts)
	if len(r.Checks) != 1 {
		t.Fatalf("checks %+v", r.Checks)
	}
	return r.Checks[0]
}

func TestNightPassJudgesATouchedRecordStrictly(t *testing.T) {
	t.Parallel()
	stale := setExtractor("version", "0.0.1")
	for name, tc := range map[string]struct {
		recorded, derived Source
		edit              func(a map[string]any)
	}{
		"older version and equal facts": {argoFixture, argoFixture, stale},
		"a newer release":               {argoFixture, argoNewerRelease(), nil},
	} {
		t.Run(name, func(t *testing.T) {
			atts := argoAttestationsFrom(t, tc.recorded)
			// The base holds line 90.1 only: the change adds 90.2, touching it.
			base, head := crdAttestedTrees(t, func(base90_1 map[string]any, _ []map[string]any) []map[string]any {
				a := attestationOfLine(atts, "90.2")
				if tc.edit != nil {
					tc.edit(a)
				}
				return []map[string]any{base90_1, a}
			})
			c := nightPass(t, base, head, tc.derived)
			if c.OK || !strings.Contains(c.Detail, "notes 0, newer-releases 0, red 1") {
				t.Fatalf("a touched record passed: %+v", c)
			}
			// The same record in no change is judged by its facts.
			c = nightPass(t, head, head, tc.derived)
			want := "notes 1, newer-releases 0, red 0"
			if tc.edit == nil {
				want = "notes 0, newer-releases 1, red 0"
			}
			if !c.OK || !strings.Contains(c.Detail, want) {
				t.Fatalf("an untouched record: %+v, want %s", c, want)
			}
		})
	}
}
