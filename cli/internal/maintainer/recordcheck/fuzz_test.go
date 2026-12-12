// SPDX-License-Identifier: AGPL-3.0-only

package recordcheck

import (
	"bytes"
	"testing"
)

// FuzzDecodeRecord: the decoder never panics, and whatever it accepts is
// already in the one canonical byte form with a matching digest.
func FuzzDecodeRecord(f *testing.F) {
	fx := newFixture(f)
	f.Add(fx.bytes)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"attempts":2,"attempts":2}`))
	f.Add([]byte(`{"Attempts":2}`))
	f.Add([]byte("\xff\xfe"))
	f.Add(bytes.Repeat([]byte("["), 100))
	f.Fuzz(func(t *testing.T, in []byte) {
		rec, err := DecodeRecord(in)
		if err != nil {
			return
		}
		again, err := CanonicalBytes(rec)
		if err != nil || !bytes.Equal(again, in) {
			t.Fatalf("accepted bytes are not canonical")
		}
		if d, err := ComputeDigest(rec); err != nil || d != rec.RecordDigest {
			t.Fatalf("accepted record has a wrong digest")
		}
		if rec.Totals.High != 0 || rec.Totals.Medium != 0 || rec.State != StateConfirmed || !rec.Fidelity.equal(FixedBudget()) {
			t.Fatalf("accepted record breaks a fixed property")
		}
	})
}

// FuzzVerifyResults: whatever bytes stand in for a results file, Verify never
// panics and never admits a pair that is not the golden pair.
func FuzzVerifyResults(f *testing.F) {
	fx := newFixture(f)
	f.Add(fx.runs[0].Results)
	f.Add([]byte(`{"schema":"prufyx.io/kind-val-results/v2"}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, in []byte) {
		v := Verify(fx.bytes, Run{Runner: "box-a", Results: in}, fx.runs[1], fx.pins)
		if v.Outcome == Admit && !bytes.Equal(in, fx.runs[0].Results) {
			t.Fatalf("admitted a results file that is not the golden one")
		}
	})
}
