// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// A mapping key that repeats is read as one key when the decoded values of
// its entries are equal at every depth, and refused when they are not.

func TestDecodeIdenticalDuplicateKeyAccepted(t *testing.T) {
	deep := "a:\n  b:\n    c:\n      d:\n        e: 1\n"
	for _, tc := range []struct {
		name string
		doc  string
		want any
	}{
		{"scalars", "top:\n  k: v\n  k: v\n", map[string]any{"top": map[string]any{"k": "v"}}},
		{"nested maps", "top:\n  k:\n    x: 1\n    y:\n      z: s\n  k:\n    x: 1\n    y:\n      z: s\n",
			map[string]any{"top": map[string]any{"k": map[string]any{"x": jn("1"), "y": map[string]any{"z": "s"}}}}},
		{"same members, other order", "top:\n  k:\n    x: 1\n    y: 2\n  k:\n    y: 2\n    x: 1\n",
			map[string]any{"top": map[string]any{"k": map[string]any{"x": jn("1"), "y": jn("2")}}}},
		{"sequences", "top:\n  k: [a, b, {c: d}]\n  k: [a, b, {c: d}]\n",
			map[string]any{"top": map[string]any{"k": []any{"a", "b", map[string]any{"c": "d"}}}}},
		{"five levels deep", "top:\n  k:\n" + indent(deep, 4) + "  k:\n" + indent(deep, 4),
			map[string]any{"top": map[string]any{"k": map[string]any{"a": map[string]any{"b": map[string]any{"c": map[string]any{"d": map[string]any{"e": jn("1")}}}}}}}},
		{"empty maps", "top:\n  k: {}\n  k: {}\n", map[string]any{"top": map[string]any{"k": map[string]any{}}}},
		{"nulls", "top:\n  k: null\n  k: ~\n", map[string]any{"top": map[string]any{"k": nil}}},
		{"the shape of a generated schema", schemaShape(`
            annotations:
              description: a
              type: object
              properties:
                x:
                  type: string
            finalizers:
              type: array
              items:
                type: string
            annotations:
              description: a
              type: object
              properties:
                x:
                  type: string
            name:
              type: string
`), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, values, err := decodeStrict([]byte(tc.doc))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if len(values) != 1 {
				t.Fatalf("%d documents", len(values))
			}
			if tc.want != nil && !reflect.DeepEqual(values[0], tc.want) {
				t.Fatalf("decoded %#v, want %#v", values[0], tc.want)
			}
		})
	}
}

func TestDecodeDifferingDuplicateKeyRefused(t *testing.T) {
	for _, tc := range []struct{ name, doc string }{
		{"scalar values differ", "top:\n  k: v\n  k: w\n"},
		{"one nested value differs at depth 3", "top:\n  k:\n    a:\n      b: 1\n  k:\n    a:\n      b: 2\n"},
		{"sequences of different length", "top:\n  k: [a, b]\n  k: [a, b, c]\n"},
		{"same elements, other order", "top:\n  k: [a, b]\n  k: [b, a]\n"},
		{"int against string", "top:\n  k: 1\n  k: \"1\"\n"},
		{"bool against string", "top:\n  k: true\n  k: \"true\"\n"},
		{"null against empty map", "top:\n  k: null\n  k: {}\n"},
		{"null against empty string", "top:\n  k: null\n  k: \"\"\n"},
		{"one body has an extra key", "top:\n  k:\n    x: 1\n  k:\n    x: 1\n    y: 2\n"},
		{"a third copy that differs", "top:\n  k: v\n  k: v\n  k: w\n"},
		{"identical duplicate at the top level, then a different one", "k: v\nk: v\nm: 1\nm: 2\n"},
		{"one identical pair and one differing pair", "top:\n  a: 1\n  a: 1\n  b: 1\n  b: 2\n"},
		{"differing pair inside an identical pair", "top:\n  k:\n    x: 1\n    x: 2\n  k:\n    x: 1\n    x: 2\n"},
		{"differing pair in a second document", "a: 1\na: 1\n---\nb: 1\nb: 2\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, values, err := decodeStrict([]byte(tc.doc))
			if err == nil || values != nil {
				t.Fatalf("accepted %#v", values)
			}
			if !errors.Is(err, errStrict) {
				t.Fatalf("the refusal is not the strict-subset refusal: %v", err)
			}
		})
	}
}

// Anything else the strict subset refuses is refused inside a repeated key
// too.
func TestDecodeDuplicateKeyStillRefusesTheRest(t *testing.T) {
	for _, tc := range []struct{ name, doc string }{
		{"anchor on the second body", "top:\n  k:\n    x: 1\n  k: &a\n    x: 1\n"},
		{"merge key in both bodies", "top:\n  k:\n    <<: {x: 1}\n  k:\n    <<: {x: 1}\n"},
		{"custom tag in both bodies", "top:\n  k: !custom v\n  k: !custom v\n"},
		{"duplicate merge key (refused by the merge-key rule, not the repeat rule)", "top:\n  <<: {x: 1}\n  <<: {x: 1}\n"},
		{"alias in the second body", "base: &a v\ntop:\n  k: v\n  k: *a\n"},
		{"non-string key in the second body", "top:\n  k:\n    x: 1\n  k:\n    1: y\n"},
		{"boolean key in the second body", "top:\n  k:\n    x: 1\n  k:\n    true: 1\n"},
		{"empty key in both bodies", "top:\n  k:\n    \"\": 1\n  k:\n    \"\": 1\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, values, err := decodeStrict([]byte(tc.doc)); err == nil {
				t.Fatalf("accepted %#v", values)
			}
		})
	}
}

// The detail says which key and that the bodies differ; an accepted
// duplicate is recorded on the file's record, where a count can read it.
func TestDuplicateKeyDetailAndRecord(t *testing.T) {
	ok := crd("Thing", "v1") + "        properties:\n          note:\n            type: string\n          note:\n            type: string\n"
	rec, crds, err := parseFile("deploy/crds/a.yaml", []byte(ok))
	if err != nil || len(crds) != 1 {
		t.Fatalf("an identical duplicate inside a schema: %v %v", crds, err)
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"duplicateKeys"`, `identical duplicate key`, `note`, "spec.versions[0]", "properties"} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("record %s lacks %q", raw, want)
		}
	}
	clean, _, err := parseFile("deploy/crds/a.yaml", []byte(crd("Thing", "v1")))
	cleanRaw, _ := json.Marshal(clean)
	if err != nil || strings.Contains(string(cleanRaw), "duplicateKeys") {
		t.Fatalf("a file without a duplicate carries a note: %s %v", cleanRaw, err)
	}

	bad := crd("Thing", "v1") + "        properties:\n          note:\n            type: string\n          note:\n            type: integer\n"
	_, crds, err = parseFile("deploy/crds/a.yaml", []byte(bad))
	if err == nil || len(crds) != 0 {
		t.Fatalf("a differing duplicate was read: %v %v", crds, err)
	}
	for _, want := range []string{"strict YAML subset", `duplicate key "note"`, "bodies differ"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("detail %q lacks %q", err.Error(), want)
		}
	}
	// A refusal that is not a duplicate carries no duplicate wording.
	_, _, err = parseFile("deploy/crds/a.yaml", []byte(strings.Replace(crd("Thing", "v1"), "  scope: Namespaced", "  scope: &s Namespaced", 1)))
	if err == nil || strings.Contains(err.Error(), "bodies differ") {
		t.Fatalf("anchor refusal: %v", err)
	}
}

// Repeat cases the first table lacks: a third identical copy, a repeat in a
// flow mapping, in a sequence item, in the second document, and the spellings
// that decode to the same value.
func TestDecodeIdenticalRepeatMoreShapes(t *testing.T) {
	for _, tc := range []struct {
		name, doc string
		want      any
	}{
		{"an identical third copy", "top:\n  k: v\n  k: v\n  k: v\n", map[string]any{"top": map[string]any{"k": "v"}}},
		{"flow mapping", "top: {k: 1, k: 1}\n", map[string]any{"top": map[string]any{"k": jn("1")}}},
		{"inside a sequence item", "top:\n  - a: 1\n    a: 1\n  - b: 2\n", map[string]any{"top": []any{map[string]any{"a": jn("1")}, map[string]any{"b": jn("2")}}}},
		{"top level of the second document", "x: 1\n---\nk: v\nk: v\n", nil},
		{"True and true", "top:\n  k: True\n  k: true\n", map[string]any{"top": map[string]any{"k": true}}},
		// Pinned: a timestamp-looking scalar is read as the string it is
		// written as, so the plain and the quoted spelling are one value.
		{"a plain timestamp and the same text quoted", "top:\n  k: 2020-01-01\n  k: \"2020-01-01\"\n", map[string]any{"top": map[string]any{"k": "2020-01-01"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, values, err := decodeStrict([]byte(tc.doc))
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if tc.want != nil && !reflect.DeepEqual(values[0], tc.want) {
				t.Fatalf("decoded %#v, want %#v", values[0], tc.want)
			}
		})
	}
}

func TestDecodeDifferingRepeatMoreShapes(t *testing.T) {
	for _, tc := range []struct{ name, doc string }{
		// Pinned: numbers compare by their written form, so these are
		// different values and the file is refused (fail closed).
		{"1 and 1.0", "top:\n  k: 1\n  k: 1.0\n"},
		{"1 and 0x1", "top:\n  k: 1\n  k: 0x1\n"},
		{"1 and 01", "top:\n  k: 1\n  k: 01\n"},
		{"flow mapping differs", "top: {k: 1, k: 2}\n"},
		{"inside a sequence item", "top:\n  - a: 1\n    a: 2\n"},
		{"second document, differing", "x: 1\n---\nk: v\nk: w\n"},
		{"an identical pair then a differing third copy", "top:\n  k: v\n  k: v\n  k: w\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, values, err := decodeStrict([]byte(tc.doc)); err == nil || !errors.Is(err, errStrict) {
				t.Fatalf("accepted %#v, err %v", values, err)
			}
		})
	}
}

// Every class of refusal also reaches the reader of a file (parseFile), with
// the key named, and every class of acceptance reads the definition.
func TestDuplicateKeyClassesThroughParseFile(t *testing.T) {
	block := func(a, b string) string {
		return crd("Thing", "v1") + "        properties:\n          note:\n" + indent(a, 12) + "          note:\n" + indent(b, 12)
	}
	for _, tc := range []struct {
		name, a, b string
		ok         bool
	}{
		{"equal maps", "type: string\n", "type: string\n", true},
		{"equal sequences", "enum: [a, b]\n", "enum: [a, b]\n", true},
		{"scalar differs", "type: string\n", "type: integer\n", false},
		{"int against string", "default: 1\n", "default: \"1\"\n", false},
		{"null against empty map", "default: null\n", "default: {}\n", false},
		{"sequence length", "enum: [a]\n", "enum: [a, b]\n", false},
		{"sequence order", "enum: [a, b]\n", "enum: [b, a]\n", false},
		{"extra key", "type: string\n", "type: string\nformat: x\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, crds, err := parseFile("deploy/crds/a.yaml", []byte(block(tc.a, tc.b)))
			if tc.ok {
				if err != nil || len(crds) != 1 {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || len(crds) != 0 {
				t.Fatalf("read %v", crds)
			}
			for _, want := range []string{"strict YAML subset", `duplicate key "note"`, "bodies differ"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("detail %q lacks %q", err.Error(), want)
				}
			}
		})
	}
	// A differing repeat in a second document, and a third copy that differs.
	second := crd("Thing", "v1") + "---\nk: 1\nk: 2\n"
	if _, _, err := parseFile("deploy/crds/a.yaml", []byte(second)); err == nil || !strings.Contains(err.Error(), "bodies differ") {
		t.Fatalf("second document: %v", err)
	}
	third := crd("Thing", "v1") + "        properties:\n          n: {type: string}\n          n: {type: string}\n          n: {type: integer}\n"
	if _, _, err := parseFile("deploy/crds/a.yaml", []byte(third)); err == nil || !strings.Contains(err.Error(), "bodies differ") {
		t.Fatalf("third copy: %v", err)
	}
}

// A repeat of the whole versions list, equal, does not cut the cited range
// of the last version short.
func TestRepeatedVersionsKeyKeepsTheCitedRange(t *testing.T) {
	one := crd("Thing", "v1")
	versions := one[strings.Index(one, "  versions:\n"):]
	_, crds, err := parseFile("deploy/crds/a.yaml", []byte(one+versions))
	if err != nil || len(crds) != 1 || len(crds[0].Versions) != 1 {
		t.Fatalf("read %v, err %v", crds, err)
	}
	secondKey := strings.Count(one, "\n") + 1 // the line of the repeated `versions:` key
	if got := crds[0].Versions[0].EndLine; got < secondKey {
		t.Fatalf("the range of the version ends at line %d, before the repeated key at line %d", got, secondKey)
	}
}

// A key is clipped at a rune boundary.
func TestClipKeyKeepsRunes(t *testing.T) {
	long := "a" + strings.Repeat("é", 100) // 201 bytes; byte 128 is inside a rune
	got := clipKey(long)
	if !utf8.ValidString(got) || len(got) > maxDuplicateNoteKey || !strings.HasPrefix(long, got) || len(got) < maxDuplicateNoteKey-3 {
		t.Fatalf("clipped to %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
	if clipKey("short") != "short" {
		t.Fatal("a short key changed")
	}
}

func jn(s string) any { return json.Number(s) }

func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	var b strings.Builder
	for _, l := range strings.SplitAfter(s, "\n") {
		if l != "" {
			b.WriteString(pad + l)
		}
	}
	return b.String()
}

// schemaShape puts props under template.properties.metadata.properties of a
// small schema document, as a generated definition does.
func schemaShape(props string) string {
	return "schema:\n  properties:\n    template:\n      properties:\n        metadata:\n          properties:" + props
}
