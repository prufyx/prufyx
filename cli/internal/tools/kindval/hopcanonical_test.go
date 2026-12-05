// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"testing"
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

// The canonical form is the RFC 8785 form: the five reference vectors hold,
// and the form is idempotent.
func TestCanonicalJSONReferenceVectors(t *testing.T) {
	for _, v := range canonicalVectors {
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
	for raw, want := range map[string]string{"0": "0", "-0": "0", "1.0": "1", "56.0": "56", "100": "100", "1e21": "1e+21", "1e20": "100000000000000000000", "1e-6": "0.000001", "1e-7": "1e-7", "-2.5": "-2.5", "1.5e300": "1.5e+300", "9007199254740992": "9007199254740992"} {
		got, err := canonicalJSON([]byte(raw))
		if err != nil || string(got) != want {
			t.Errorf("%s: %s, %v; want %s", raw, got, err, want)
		}
	}
}

// Three inputs are refused instead of digested: text that is not valid
// UTF-8, a string that decodes to U+FFFD from a lone surrogate, and an
// integer above 2^53 in absolute value; so is a number that is not finite.
func TestCanonicalRefusals(t *testing.T) {
	for _, raw := range []string{"\"\xff\"", "\"\\ud800\"", "\"a\\udfffb\"", "9007199254740993", "-9007199254740993", "[9007199254740993]", "1e400", "{", "null x", ""} {
		if got, err := canonicalJSON([]byte(raw)); err == nil {
			t.Errorf("%q was digested to %s", raw, got)
		}
	}
	// U+FFFD itself is fine when the input holds it, or its escape.
	for _, raw := range []string{"\"\uFFFD\"", "\"\\ufffd\"", "\"\\uFFFD\""} {
		if _, err := canonicalJSON([]byte(raw)); err != nil {
			t.Errorf("%q refused: %v", raw, err)
		}
	}
	// A surrogate pair is one character.
	if got, err := canonicalJSON([]byte("\"\U0001F600\"")); err != nil || got[1] == '\\' {
		t.Errorf("surrogate pair: %q, %v", got, err)
	}
}

// Strings are written as a JavaScript engine writes them; members are
// sorted by the code units of their UTF-16 names.
func TestCanonicalStringsAndOrder(t *testing.T) {
	for raw, want := range map[string]string{
		`"<>&\/\u007f\u2028"`: "\"<>&/\u007f\u2028\"",

		`"\u0001\b\f\r\t\"\\"`: "\"\\u0001\\b\\f\\r\\t\\\"\\\\\"",

		`{"b":1,"a":2,"":3,"A":4,"Z":5,"a":6,"z":7,"aa":8}`: `{"":3,"A":4,"Z":5,"a":6,"aa":8,"b":1,"z":7}`,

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
