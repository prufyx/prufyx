// SPDX-License-Identifier: AGPL-3.0-only

package hoprecord

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func reasonIs(t *testing.T, err error, want Reason) {
	t.Helper()
	if err == nil {
		t.Fatalf("accepted; want refusal %s", want)
	}
	if got := ReasonOf(err); got != want {
		t.Fatalf("reason %s; want %s", got, want)
	}
}

func TestDecodeFixtureRecord(t *testing.T) {
	b := newFx().record()
	r, err := DecodeRecord(b)
	if err != nil {
		t.Fatal(err)
	}
	again, err := CanonicalBytes(r)
	if err != nil || !bytes.Equal(again, b) {
		t.Fatal("canonical form is not stable")
	}
	if !bytes.HasSuffix(b, []byte("}\n")) || bytes.HasSuffix(b, []byte("\n\n")) {
		t.Fatal("not exactly one trailing newline")
	}
}

func TestDecodeRefusals(t *testing.T) {
	good := string(newFx().record())
	head := `{"attempts":2,`
	if !strings.HasPrefix(good, head) {
		t.Fatalf("fixture does not start with %s", head)
	}
	swap := func(from, to string) []byte { return []byte(strings.Replace(good, from, to, 1)) }
	cases := []struct {
		name string
		in   []byte
		why  Reason
	}{
		{"repeated key", swap(head, head+`"attempts":2,`), ReasonInvalidRecord},
		{"case-variant key", swap(head, head+`"ATTEMPTS":2,`), ReasonInvalidRecord},
		{"unknown field", swap(head, head+`"zzz":1,`), ReasonInvalidRecord},
		{"pretty printed", enc(json.RawMessage(good)), ReasonNotCanonical},
		{"no trailing newline", []byte(strings.TrimRight(good, "\n")), ReasonNotCanonical},
		{"two trailing newlines", []byte(good + "\n"), ReasonNotCanonical},
		{"oversize", append([]byte(good), bytes.Repeat([]byte(" "), 1<<20)...), ReasonInvalidRecord},
		{"empty", nil, ReasonInvalidRecord},
		{"not utf-8", append([]byte(good[:len(good)-1]), 0xff, '\n'), ReasonInvalidRecord},
		{"wrong schema", swap("prufyx.io/hop-record/v1", "prufyx.io/hop-record/v2"), ReasonInvalidRecord},
		{"budget changed", swap("multi-replica-failover", "none"), ReasonFidelity},
		{"stubbed null", swap(`"stubbed":[]`, `"stubbed":null`), ReasonInvalidRecord},
		{"trailing value", []byte(good + "{}\n"), ReasonInvalidRecord},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := DecodeRecord(c.in)
			reasonIs(t, err, c.why)
		})
	}
}

// The strict scan is proved on its own: the same documents pass the standard
// decoder, so a refusal can only come from the guard.
func TestScanStrict(t *testing.T) {
	nest := func(n int) string { return strings.Repeat("[", n) + strings.Repeat("]", n) }
	// The outer object is level 1: 47 arrays make 48 levels, 48 arrays make 49.
	ok := []string{`{"a":"b"}`, `{"a":` + nest(maxJSONDepth-1) + `}`, nest(maxJSONDepth)}
	bad := []string{
		`{"a":` + nest(maxJSONDepth) + `}`,
		nest(maxJSONDepth + 1),
		"{\"a\":\"\xff\"}",
		`{"a":1}{"a":1}`,
		`{"a":1} x`,
		`{"a":1,"a":2}`,
		`{"a":1,"A":2}`,
		`{"o":{"k":1,"k":2}}`,
		`[{"k":1,"K":2}]`,
	}
	for _, s := range ok {
		if err := scanStrict([]byte(s)); err != nil {
			t.Errorf("%.30q refused", s)
		}
	}
	for _, s := range bad {
		if err := scanStrict([]byte(s)); err == nil {
			t.Errorf("%.30q accepted", s)
		}
		if strings.Contains(s, "\xff") || strings.Count(s, "[") >= maxJSONDepth {
			var v any
			if json.Unmarshal([]byte(s), &v) != nil {
				t.Errorf("%.30q is not accepted by the standard decoder; the test proves nothing", s)
			}
		}
	}
}

func TestDigestMismatch(t *testing.T) {
	good := string(newFx().record())
	i := strings.Index(good, `"recordDigest":"`) + len(`"recordDigest":"`)
	flip := "0"
	if good[i] == '0' {
		flip = "1"
	}
	_, err := DecodeRecord([]byte(good[:i] + flip + good[i+1:]))
	reasonIs(t, err, ReasonDigest)
}

// Every word that could carry a decision is refused as a key, in any case, at
// depth 1 and at depth 5.
func TestBannedKeys(t *testing.T) {
	good := string(newFx().record())
	head := `{"attempts":2,`
	for _, w := range []string{"verdict", "verdicts", "blocker", "blockers", "grade", "grades", "exitCode", "exit_code", "exit",
		"decision", "decisions", "capability", "capabilities", "safe", "pass", "passes", "passed", "count", "counts", "sameBox"} {
		for _, key := range []string{w, strings.ToUpper(w), strings.ToUpper(w[:1]) + w[1:]} {
			one := head + `"` + key + `":1,`
			five := head + `"x":{"a":{"b":{"c":{"` + key + `":1}}}},`
			arr := head + `"x":[{"` + key + `":1}],`
			for name, ins := range map[string]string{"depth1": one, "depth5": five, "inArray": arr} {
				_, err := DecodeRecord([]byte(strings.Replace(good, head, ins, 1)))
				if ReasonOf(err) != ReasonForbiddenField {
					t.Errorf("%s %s: reason %v", name, key, err)
				}
			}
		}
	}
}

// No field of the schema is named like a decision word.
func TestRecordHasNoDecisionField(t *testing.T) {
	var walk func(reflect.Type)
	walk = func(ty reflect.Type) {
		for ty.Kind() == reflect.Slice || ty.Kind() == reflect.Ptr {
			ty = ty.Elem()
		}
		if ty.Kind() != reflect.Struct {
			return
		}
		for i := 0; i < ty.NumField(); i++ {
			f := ty.Field(i)
			name := strings.Split(f.Tag.Get("json"), ",")[0]
			if name == "" || forbiddenKeys[strings.ToLower(strings.ReplaceAll(name, "_", ""))] {
				t.Errorf("field %s has json name %q", f.Name, name)
			}
			walk(f.Type)
		}
	}
	walk(reflect.TypeOf(Record{}))
}

func TestWording(t *testing.T) {
	r, err := DecodeRecord(newFx().record())
	if err != nil {
		t.Fatal(err)
	}
	want := "Upgrade test on a kind cluster (not production fidelity): demo-app chart 1.0.0 -> 1.1.0, reached readiness on kind under the stated values; probes met: " +
		"deploy-available-from, deploy-available-to, service-readable, seed-writable, seed-after-readable, seed-after-created"
	got, err := Wording(r)
	if err != nil || got != want {
		t.Fatalf("got %q, %v", got, err)
	}
	if err := CheckWording(r, want); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{want + ".", strings.Replace(want, "reached", "passed", 1), strings.Replace(want, "(not", "(Not", 1), ""} {
		reasonIs(t, CheckWording(r, bad), ReasonWording)
	}
	// The sentence is rendered from the record alone: another record, another
	// sentence, and the sentence of one is refused for the other.
	other, err := DecodeRecord(resign(t, newFx().record(), func(x *Record) { x.Pair.ChartTo = "1.2.0" }))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := Wording(other); !strings.Contains(s, "1.0.0 -> 1.2.0,") {
		t.Fatalf("not rendered from the record: %q", s)
	}
	reasonIs(t, CheckWording(other, want), ReasonWording)
	_, err = Wording(Record{})
	reasonIs(t, err, ReasonInvalidRecord)
	for _, w := range []string{"pass", "safe", "tested-ok", "count"} {
		if strings.Contains(strings.ToLower(WordingTemplate), w) || strings.Contains(strings.ToLower(got), w) {
			t.Errorf("template or sentence holds %q", w)
		}
	}
}

// A name that holds a forbidden word never reaches the sentence.
func TestForbiddenWordsInNames(t *testing.T) {
	good := newFx().record()
	for _, f := range []func(*Record, string){
		func(r *Record, w string) { r.Pair.Project = "x-" + w },
		func(r *Record, w string) { r.Probes[0].ID = w + "-probe" },
		func(r *Record, w string) { r.Pair.ChartFrom = "1.0.0-" + w },
	} {
		for _, w := range []string{"pass", "safe", "count", "tested-ok", "SAFE"} {
			_, err := DecodeRecord(resign(t, good, func(r *Record) { f(r, w) }))
			reasonIs(t, err, ReasonInvalidRecord)
		}
	}
}

func TestZeroVerdictRefuses(t *testing.T) {
	var v Verdict
	if v.Outcome != Refuse || v.Admitted() {
		t.Fatal("zero verdict admits")
	}
	if _, ok := v.Record(); ok {
		t.Fatal("zero verdict holds a record")
	}
	if (Verdict{Outcome: Admit}).Admitted() {
		t.Fatal("an admit without a record is admitted")
	}
}
