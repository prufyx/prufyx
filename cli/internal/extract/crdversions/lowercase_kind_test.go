// SPDX-License-Identifier: AGPL-3.0-only

package crdversions

import (
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/extract"
)

// The API server checks spec.names.kind lower-cased, so a definition may
// name its kind with a lower-case first letter ("postgresql"). It is read as
// written, by both readers.
func TestLowerCaseKindIsRead(t *testing.T) {
	for _, kind := range []string{"postgresql", "operatorConfiguration", "k8sThing"} {
		t.Run(kind, func(t *testing.T) {
			_, crds, err := parseFile("deploy/crds/a.yaml", []byte(crd(kind, "v1")))
			if err != nil || len(crds) != 1 || crds[0].Kind != kind {
				t.Fatalf("v1: crds %+v err %v", crds, err)
			}
			_, crds, _, err = parseInventoryFile("deploy/crds/a.yaml", []byte(betaCRD(kind, "v1")))
			if err != nil || len(crds) != 1 || crds[0].Kind != kind {
				t.Fatalf("v1beta1: crds %+v err %v", crds, err)
			}
		})
	}
}

// Every other shape stays refused, by both readers and by the identity
// check of a listed document that is not read.
func TestKindStaysBounded(t *testing.T) {
	for name, kind := range map[string]string{
		"leading digit":     `"9lives"`,
		"leading hyphen":    `"-post"`,
		"hyphen":            `"post-gresql"`,
		"underscore":        `"post_gresql"`,
		"dot":               `"post.gresql"`,
		"slash":             `"post/gresql"`,
		"space":             `"post gresql"`,
		"trailing newline":  `"postgresql\n"`,
		"non-ASCII first":   "\"\u017fql\"",
		"non-ASCII inside":  "\"po\u212ata\"",
		"empty":             `""`,
		"sixty-four bytes":  `"p` + strings.Repeat("a", 63) + `"`,
		"not a string":      "7",
		"absent kind value": "null",
	} {
		t.Run(name, func(t *testing.T) {
			sub := func(text string) []byte {
				out := strings.Replace(text, "    kind: Gadget\n", "    kind: "+kind+"\n", 1)
				if out == text {
					t.Fatal("kind line not replaced")
				}
				return []byte(out)
			}
			if _, _, err := parseFile("a.yaml", sub(crd("Gadget", "v1"))); err == nil || !strings.Contains(err.Error(), "spec.names.kind") {
				t.Fatalf("v1: %v", err)
			}
			if _, _, _, err := parseInventoryFile("a.yaml", sub(betaCRD("Gadget", "v1"))); err == nil {
				t.Fatal("v1beta1 accepted")
			}
		})
	}
}

// The templated spec include reads its joined definition with the same
// reader, so it takes the same kinds.
func TestSpecIncludeLowerCaseKind(t *testing.T) {
	sh := &specIncludeShape{CRD: "widgets." + synthGroup, Path: "hack/widgets_spec.yaml", Indent: 2}
	frag := func(kind string) []byte {
		return []byte("group: " + synthGroup + "\nnames:\n  kind: " + kind + "\n  plural: widgets\nscope: Namespaced\nversions:\n- name: v1\n  served: true\n  storage: true\n")
	}
	if crds := joinSpecInclude(sh, "hack/widgets_spec.yaml", frag("widget")); len(crds) != 1 || crds[0].Kind != "widget" {
		t.Fatalf("crds %+v", crds)
	}
	for _, kind := range []string{"9widget", "wid-get", "wid_get"} {
		if crds := joinSpecInclude(sh, "hack/widgets_spec.yaml", frag(kind)); crds != nil {
			t.Fatalf("kind %q read: %+v", kind, crds)
		}
	}
}

// A kind that changes only in case between two releases is another identity:
// the pair is withheld and gives no rule.
func TestCaseOnlyKindRenameIsWithheld(t *testing.T) {
	for name, kinds := range map[string][2]string{
		"to lower case": {"Postgresql", "postgresql"},
		"to upper case": {"postgresql", "Postgresql"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSynth(
				release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd(kinds[0], "v1beta1", "v1")}},
				release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd(kinds[1], "v1")}},
			)
			out := runSynth(t, synthTarget(), s)
			p, _ := pairOf(t, out, "1.0.0", "1.1.0")
			if p.Status != extract.PairWithheld || !strings.Contains(p.Reason, "names "+synthGroup+"/"+kinds[0]) || len(out.Entries) != 0 {
				t.Fatalf("pair %+v entries %d", p, len(out.Entries))
			}
		})
	}
}

// Two definitions of one group whose kinds differ only in case stay two: the
// removal of one names it alone, under its own bytes.
func TestKindsDifferingOnlyInCaseStayApart(t *testing.T) {
	// The second definition needs a name of its own.
	other := func(versions ...string) string {
		return strings.ReplaceAll(crd("widget", versions...), "widgets", "otherwidgets")
	}
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("Widget", "v1beta1", "v1"), "deploy/crds/b.yaml": other("v1beta1", "v1")}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("Widget", "v1beta1", "v1"), "deploy/crds/b.yaml": other("v1")}},
	)
	out := runSynth(t, synthTarget(), s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(proof.Removals) != 1 || len(out.Entries) != 1 {
		t.Fatalf("pair %+v removals %+v entries %d", p, proof.Removals, len(out.Entries))
	}
	e := ruleOf(t, out, "argo-cd.crd-version-removal.otherwidgets-synth-example-io.1-0-0-to-1-1-0")
	if got := e.Rule.SetCondition.Members; len(got) != 1 || got[0] != synthGroup+"/v1beta1/widget" {
		t.Fatalf("members %v", got)
	}
}

// A removed version of a lower-case kind is a member under the kind's own
// bytes: never re-cased.
func TestLowerCaseKindRemoval(t *testing.T) {
	s := newSynth(
		release{"v1.0.0", map[string]string{"deploy/crds/a.yaml": crd("postgresql", "v1beta1", "v1")}},
		release{"v1.1.0", map[string]string{"deploy/crds/a.yaml": crd("postgresql", "v1")}},
	)
	out := runSynth(t, synthTarget(), s)
	p, proof := pairOf(t, out, "1.0.0", "1.1.0")
	if p.Status != extract.PairDerived || len(proof.Removals) != 1 {
		t.Fatalf("pair %+v removals %+v", p, proof.Removals)
	}
	e := ruleOf(t, out, "argo-cd.crd-version-removal.postgresqls-synth-example-io.1-0-0-to-1-1-0")
	if got := e.Rule.SetCondition.Members; len(got) != 1 || got[0] != synthGroup+"/v1beta1/postgresql" {
		t.Fatalf("members %v", got)
	}
}
