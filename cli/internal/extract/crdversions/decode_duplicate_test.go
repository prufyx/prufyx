// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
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
		{"duplicate merge key", "top:\n  <<: {x: 1}\n  <<: {x: 1}\n"},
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
