// SPDX-License-Identifier: AGPL-3.0-only

package relnotes

import (
	"errors"
	"testing"
	"time"
)

// Every function that takes a record, an index, a date or a version is handed
// the zero value and the empty string: none of them panics, none reads a zero
// record as valid, current or inside a step.
func TestZeroArguments(t *testing.T) {
	var r Record
	if err := r.Validate(); !errors.Is(err, ErrInvalid) {
		t.Errorf("a zero record validates: %v", err)
	}
	if _, err := RecordDigest(r); err == nil {
		t.Error("a zero record has a digest")
	}
	if _, err := Marshal([]Record{r}); err == nil {
		t.Error("a zero record marshals")
	}
	if r.Current(time.Time{}) || r.Current(time.Now()) {
		t.Error("a zero record is current")
	}
	if _, ok := r.End(); ok {
		t.Error("a zero record has an end")
	}
	if _, ok := r.Step("", ""); ok {
		t.Error("a zero record answers a step")
	}
	if _, ok := r.Step("1.0.0", "2.0.0"); ok {
		t.Error("a record with no release answers a step")
	}
	if _, ok := (Record{Releases: []Release{{Version: "1.0.0"}}}).Step("", ""); ok {
		t.Error("an empty step is inside a record")
	}
	if got := r.Address(Release{}); got != Address("", "") {
		t.Errorf("address of zero values %q", got)
	}
	if _, ok := ParseVersion(""); ok {
		t.Error("the empty version parses")
	}
	var zero Index
	if _, ok := zero.For(""); ok || zero.Len() != 0 {
		t.Error("a zero index answers")
	}
	if _, ok := NewIndex(nil).For("pkg:github/a/b"); ok {
		t.Error("an empty index answers")
	}
	for _, in := range []string{"", " ", "null", "[]", "{}", "[null]", "[{}]"} {
		if records, err := Parse([]byte(in)); err == nil && len(records) != 0 {
			t.Errorf("%q parsed to %d records", in, len(records))
		}
	}
}
