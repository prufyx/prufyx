// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

// canonicalVectors are five reference vectors of the canonicalization
// repository (cyberphone/json-canonicalization, testdata), as Go string
// literals: the input document, then its canonical form.
var canonicalVectors = []struct {
	// name of the vector.
	name string
	// input is the document.
	input string
	// want is its canonical form.
	want string
}{
	{"values", "{\n  \"numbers\": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],\n  \"string\": \"\\u20ac$\\u000F\\u000aA'\\u0042\\u0022\\u005c\\\\\\\"\\/\",\n  \"literals\": [null, true, false]\n}\n", "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\"string\":\"\u20ac$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}"},
	{"arrays", "[\n  56,\n  {\n    \"d\": true,\n    \"10\": null,\n    \"1\": [ ]\n  }\n]\n", "[56,{\"1\":[],\"10\":null,\"d\":true}]"},
	{"french", "{\n  \"peach\": \"This sorting order\",\n  \"pe\u0301che\u0301\": \"is wrong according to French\",\n  \"pe\u0302che\": \"but canonicalization MUST\",\n  \"sin\":   \"ignore locale\"\n}\n", "{\"peach\":\"This sorting order\",\"pe\u0301che\u0301\":\"is wrong according to French\",\"pe\u0302che\":\"but canonicalization MUST\",\"sin\":\"ignore locale\"}"},
	{"structures", "{\n  \"1\": {\"f\": {\"f\": \"hi\",\"F\": 5} ,\"\\n\": 56.0},\n  \"10\": { },\n  \"\": \"empty\",\n  \"a\": { },\n  \"111\": [ {\"e\": \"yes\",\"E\": \"no\"} ],\n  \"A\": { }\n}\n", "{\"\":\"empty\",\"1\":{\"\\n\":56,\"f\":{\"F\":5,\"f\":\"hi\"}},\"10\":{},\"111\":[{\"E\":\"no\",\"e\":\"yes\"}],\"A\":{},\"a\":{}}"},
	{"unicode", "{\n  \"Unnormalized Unicode\":\"A\\u030a\"\n}\n", "{\"Unnormalized Unicode\":\"A\u030a\"}"},
}

// The canonical form is the RFC 8785 form: the reference vectors hold, and
// the form is idempotent. The vector "values" holds 1E30, a whole number
// above 2^53: the bound is on the value, so that vector is refused, and it
// holds without that number.
func TestCanonicalJSONReferenceVectors(t *testing.T) {
	for _, v := range canonicalVectors {
		if v.name == "values" {
			if got, err := canonicalJSON([]byte(v.input)); err == nil {
				t.Errorf("values: 1E30 was digested: %s", got)
			}
			got, err := canonicalJSON([]byte(strings.Replace(v.input, "1E30, ", "", 1)))
			if want := strings.Replace(v.want, "1e+30,", "", 1); err != nil || string(got) != want {
				t.Errorf("values without 1E30: %s, %v; want %s", got, err, want)
			}
			continue
		}
		got, err := canonicalJSON([]byte(v.input))
		if err != nil || string(got) != v.want {
			t.Errorf("%s: %s, %v; want %s", v.name, got, err, v.want)
			continue
		}
		if again, err := canonicalJSON(got); err != nil || !bytes.Equal(again, got) {
			t.Errorf("%s: not idempotent: %s, %v", v.name, again, err)
		}
	}
}

// Numbers take the shortest decimal form that reads back as the same
// double, by the rules of the ECMAScript Number::toString.
func TestCanonicalNumbers(t *testing.T) {
	for raw, want := range map[string]string{"0": "0", "-0": "0", "1.0": "1", "56.0": "56", "100": "100", "1e15": "1000000000000000", "9007199254740991": "9007199254740991", "9007199254740992": "9007199254740992", "1e-6": "0.000001", "1e-7": "1e-7", "-2.5": "-2.5"} {
		got, err := canonicalJSON([]byte(raw))
		if err != nil || string(got) != want {
			t.Errorf("%s: %s, %v; want %s", raw, got, err, want)
		}
	}
}

// Four inputs are refused instead of digested: text that is not valid UTF-8;
// a string with a \u escape of a surrogate that is not part of a pair, also
// next to a genuine U+FFFD; a whole number above 2^53 in absolute value,
// however it is written; and an object that names a member twice. So is a
// number that is not finite.
func TestCanonicalRefusals(t *testing.T) {
	for _, raw := range []string{
		"\"\xff\"",
		// Lone surrogates, and one next to a genuine U+FFFD, as an escape
		// and as bytes.
		"\"\\ud800\"",
		"\"a\\udfffb\"",
		"\"\\udc00\"",
		"\"\\ud800\\u0041\"",
		"\"\\ud800 x\"",
		"\"\\ud800\\n\"",
		"{\"a\":\"\\ud800\",\"b\":\"\\ufffd\"}",
		"{\"a\":\"\\ud800\",\"b\":\"\uFFFD\"}",
		"[\"\\ud83d\",\"\\ud83d\\ude00\"]",
		// Whole numbers above 2^53, by value.
		"9007199254740993",
		"-9007199254740993",
		"[9007199254740993]",
		"9007199254740993.0",
		"1e17",
		"-1e17",
		"1e20",
		"[1.5e300]",
		"99999999999999999999",
		// An exponent beyond what an integer holds is never computed: the
		// number is beyond a double and refused as not finite. One that
		// reaches less far than its literal is long is still tested: a
		// mantissa of 800 digits with a three-digit exponent is a whole
		// number above 2^53.
		"1e" + strings.Repeat("9", 20),
		"-1E" + strings.Repeat("9", 25),
		"1." + strings.Repeat("0", 800) + "1e+900",
		// A member named twice in one object.
		"{\"a\":1,\"a\":2}",
		"{\"a\":{\"b\":1,\"b\":2}}",
		"[[{\"x\":1,\"x\":2}]]",
		"{\"a\":[1],\"a\":2}",
		"{\"\":1,\"\":2}",
		// Not finite, not JSON.
		"1e400",
		"{",
		"null x",
		"",
	} {
		if got, err := canonicalJSON([]byte(raw)); err == nil {
			t.Errorf("%q was digested to %s", raw, got)
		}
	}
	// U+FFFD itself is fine when the input holds it, or its escape; so are a
	// surrogate pair written as escapes, an escaped backslash before a u, a
	// name that two objects share, and a name equal to its value.
	for _, raw := range []string{"\"\uFFFD\"", "\"\\ufffd\"", "\"\\uFFFD\"", "\"\\ud83d\\ude00\"", "\"\\\\ud800\"", "{\"a\":{\"x\":1},\"b\":{\"x\":2}}", "[{\"a\":1},{\"a\":2}]", "{\"a\":\"a\"}", "{\"a\":{}}"} {
		if _, err := canonicalJSON([]byte(raw)); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
	// A surrogate pair is one character.
	if got, err := canonicalJSON([]byte("\"\U0001F600\"")); err != nil || got[1] == '\\' {
		t.Errorf("surrogate pair: %q, %v", got, err)
	}
}

// An exponent with many digits is read from the text and never computed, from
// a claims file or a run file alike: each number answers at once. 1e999999999
// is beyond a double and refused; 1e-999999999 is zero as a double, so it is
// digested to 0 or refused; 1E400 is refused as the whole number above 2^53
// it is, tested as before since its exponent reaches less far than its
// literal is long.
func TestHugeExponentIsNeverComputed(t *testing.T) {
	type answer struct {
		got string
		err error
	}
	atOnce := func(raw string) answer {
		done := make(chan answer, 1)
		go func() {
			got, err := canonicalJSON([]byte(raw))
			done <- answer{string(got), err}
		}()
		select {
		case a := <-done:
			return a
		case <-time.After(10 * time.Second):
			return answer{err: fmt.Errorf("%s was not answered at once", raw)}
		}
	}
	for _, raw := range []string{"1e999999999", "1E400"} {
		if a := atOnce(raw); a.err == nil {
			t.Errorf("%s: digested to %s", raw, a.got)
		}
	}
	if a := atOnce("1e-999999999"); a.err == nil && a.got != "0" {
		t.Errorf("1e-999999999: %s, %v", a.got, a.err)
	}
}

// Strings are written as a JavaScript engine writes them; members are
// sorted by the code units of their UTF-16 names.
func TestCanonicalStringsAndOrder(t *testing.T) {
	for raw, want := range map[string]string{
		`"<>&\/\u007f\u2028"`: "\"<>&/\u007f\u2028\"",

		`"\u0001\b\f\r\t\"\\"`: "\"\\u0001\\b\\f\\r\\t\\\"\\\\\"",

		`{"b":1,"a":2,"":3,"A":4,"Z":5,"q":6,"z":7,"aa":8}`: `{"":3,"A":4,"Z":5,"a":2,"aa":8,"b":1,"q":6,"z":7}`,

		"{\"\u00e9\":1,\"z\":2,\"e\u0301\":3}": "{\"e\u0301\":3,\"z\":2,\"\u00e9\":1}",
	} {
		got, err := canonicalJSON([]byte(raw))
		if err != nil || string(got) != want {
			t.Errorf("%q: %s, %v; want %s", raw, got, err, want)
		}
	}
}

// The digest is over the canonical form: two spellings of one value share it.
func TestCanonicalDigest(t *testing.T) {
	a, _ := canonicalDigest([]byte(`{ "b" : [1.0, 2E0], "a" : "x" }`))
	b, _ := canonicalDigest([]byte(`{"a":"x","b":[1,2]}`))
	c, _ := canonicalDigest([]byte(`{"a":"x","b":[1,3]}`))
	if !isDigest(a) || a != b || a == c {
		t.Fatalf("digests %s %s %s", a, b, c)
	}
	if d, err := canonicalDigest([]byte(`{"n":9007199254740993}`)); err == nil || d != "" {
		t.Fatalf("a value that cannot be digested got %q, %v", d, err)
	}
}
