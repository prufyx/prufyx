// SPDX-License-Identifier: AGPL-3.0-only

package kubernetesknowledge

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

const (
	testCommit = "d25610acbea3cd0e57f924f9f6bd9df99a7e33a3"
	widget     = "pkg:github/example/widget"
)

func testDigest() string { return "sha256:" + strings.Repeat("a", 64) }

// windowRule is a synthetic window row for pkg:github/example/widget, line
// 3.5, window 1.27 to 1.30, kind supported, in the shape the engine admits.
func windowRule(t *testing.T, id string, edit func(map[string]any)) json.RawMessage {
	t.Helper()
	source := func(name string, line int) map[string]any {
		return map[string]any{"id": name, "url": "https://github.com/example/widget/blob/" + testCommit + "/docs/compat.md", "revision": testCommit, "contentDigest": testDigest(), "startLine": line, "endLine": line}
	}
	rule := map[string]any{
		"id": id, "operator": constraintengine.OperatorKubernetesWindow,
		"subject": map[string]any{"component": widget, "line": "3.5", "patchFrom": "3.5.0"},
		"window": map[string]any{
			"kMin": "1.27", "kMax": "1.30", "statementKind": constraintengine.WindowKindSupported,
			"quote":       map[string]any{"sourceId": "src-2-row", "lines": []string{"| 3.5 | 1.27 - 1.30 |"}},
			"headerQuote": map[string]any{"sourceId": "src-1-header", "lines": []string{"| widget | kubernetes |"}},
		},
		"evidence":   map[string]any{"state": "active", "reviewedAt": "2026-12-01T00:00:00Z", "validUntil": "2027-02-01T00:00:00Z", "sources": []any{source("src-1-header", 10), source("src-2-row", 12)}},
		"reasonCode": constraintengine.ReasonKubernetesWindowRow, "nextAction": "see the upstream-stated Kubernetes window for this project line",
	}
	if edit != nil {
		edit(rule)
	}
	raw, err := json.Marshal(rule)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func packWith(t *testing.T, rules ...json.RawMessage) []byte {
	t.Helper()
	entries := make([]map[string]any, 0, len(rules))
	for _, rule := range rules {
		var shape struct {
			Subject struct {
				Component string `json:"component"`
			} `json:"subject"`
		}
		if err := json.Unmarshal(rule, &shape); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, map[string]any{"project": shape.Subject.Component, "description": "synthetic window row", "rule": rule})
	}
	pack := map[string]any{"schema": PackSchema, "revision": "kubernetes-window-rules-test", "policyId": PolicyID, "policyDigest": digest([]byte(PolicyDeclaration)), "entries": entries}
	raw, err := json.Marshal(pack)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestShippedPackIsEmptyAndItsAttestationIsCurrent(t *testing.T) {
	raw, err := os.ReadFile("data/rules.json")
	if err != nil {
		t.Fatal(err)
	}
	report, err := CheckPackFiles(raw)
	if err != nil || report.Entries == 0 || len(report.Components) == 0 {
		t.Fatalf("the shipped pack must be admitted and hold its reviewed rows: %+v %v", report, err)
	}
	embedded, err := EmbeddedRulePack()
	if err != nil || !bytes.Equal(embedded, raw) {
		t.Fatalf("the embedded pack differs from the file: %v", err)
	}
	attestation, err := BuildAttestationFromFiles(raw)
	if err != nil || attestation.RuleCount != report.Entries || len(attestation.Components) != len(report.Components) {
		t.Fatalf("attestation of the shipped pack: %+v %v", attestation, err)
	}
	built, err := json.MarshalIndent(attestation, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	committed, err := os.ReadFile("data/corpus-attestation.json")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(append(built, '\n'), committed) {
		t.Fatalf("the committed attestation is not the one the pack yields; regenerate it with the maintainer corpus-attestation command (pack kubernetes-window)\n%s", built)
	}
	if _, err := ParseAttestation(committed); err != nil {
		t.Fatalf("the committed attestation does not parse: %v", err)
	}
	if digestOf, _ := ExternalCapabilityDigest(); digestOf != constraintengine.EngineContractDigestKubernetesWindow() || digestOf == constraintengine.EngineContractDigest() {
		t.Fatal("the pack must be bound to the window contract, never to the contract of the other packs")
	}
}

func TestPackAdmitsAReviewedRowAndRefusesEverythingElse(t *testing.T) {
	good := windowRule(t, "widget-3-5", nil)
	if report, err := CheckPackFiles(packWith(t, good)); err != nil || report.Entries != 1 || len(report.Components) != 1 {
		t.Fatalf("a reviewed window row must be admitted: %+v %v", report, err)
	}
	cases := map[string]func() []byte{
		"mechanical basis": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) {
				// Otherwise valid for the engine, which admits a mechanical
				// window rule: only the pack refuses it.
				e := r["evidence"].(map[string]any)
				e["basis"], e["derivedAt"] = constraintengine.BasisMechanical, "2026-01-01T00:00:00Z"
				e["extractor"] = map[string]any{"id": "widget.window", "version": "1.0.0", "codeDigest": testDigest()}
			}))
		},
		"consensus basis": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) { r["evidence"].(map[string]any)["basis"] = "consensus" }))
		},
		"lead basis": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) { r["evidence"].(map[string]any)["basis"] = "lead" }))
		},
		"pinned lease": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) { r["evidence"].(map[string]any)["lease"] = constraintengine.LeasePinned }))
		},
		"lease longer than 90 days": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) { r["evidence"].(map[string]any)["validUntil"] = "2027-06-01T00:00:00Z" }))
		},
		"not a window rule": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) { r["operator"] = "require_component_version" }))
		},
		"subject kubernetes": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", func(r map[string]any) {
				r["subject"].(map[string]any)["component"] = "pkg:github/kubernetes/kubernetes"
			}))
		},
		"duplicate key": func() []byte {
			return packWith(t, windowRule(t, "widget-3-5", nil), windowRule(t, "widget-3-5b", nil))
		},
		"out of order": func() []byte {
			return packWith(t, windowRule(t, "widget-3-6", func(r map[string]any) {
				s := r["subject"].(map[string]any)
				s["line"], s["patchFrom"] = "3.6", "3.6.0"
			}), windowRule(t, "widget-3-5", nil))
		},
		"project differs from the subject": func() []byte {
			raw := packWith(t, good)
			return bytes.Replace(raw, []byte(`"project":"`+widget+`"`), []byte(`"project":"pkg:github/example/other"`), 1)
		},
		"unknown member": func() []byte {
			return bytes.Replace(packWith(t, good), []byte(`"entries"`), []byte(`"extra":1,"entries"`), 1)
		},
		"another pack's schema": func() []byte {
			return bytes.Replace(packWith(t, good), []byte(PackSchema), []byte("prufyx.io/cncf-source-rule-pack/v1alpha2"), 1)
		},
		"repeated member": func() []byte {
			return bytes.Replace(packWith(t, good), []byte(`"entries"`), []byte(`"revision":"x","entries"`), 1)
		},
	}
	for name, build := range cases {
		if _, err := CheckPackFiles(build()); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: want a refusal, got %v", name, err)
		}
	}
}

func TestAdmittedViewsRoundTrip(t *testing.T) {
	raw := packWith(t, windowRule(t, "widget-3-5", nil))
	members, entries, err := AdmittedPackView(raw)
	if err != nil || len(entries) != 1 || len(members) != 4 {
		t.Fatalf("view: %d members %d entries %v", len(members), len(entries), err)
	}
	if _, ok := members["entries"]; ok {
		t.Fatal("entries are not a member")
	}
	again, err := AdmittedEntry(entries[0])
	if err != nil || !bytes.Equal(again, entries[0]) {
		t.Fatalf("an admitted entry must re-encode to itself: %v", err)
	}
	if _, _, err := AdmittedPackView(append(raw, []byte(" {}")...)); err == nil {
		t.Fatal("trailing data must be refused")
	}
}

func TestParseAttestationRefusals(t *testing.T) {
	good, err := BuildAttestationFromFiles(packWith(t, windowRule(t, "widget-3-5", nil)))
	if err != nil {
		t.Fatal(err)
	}
	mutate := map[string]func(a *Attestation){
		"wrong schema":               func(a *Attestation) { a.Schema = "x" },
		"wrong attestation":          func(a *Attestation) { a.Attestation = "x" },
		"count zero with components": func(a *Attestation) { a.RuleCount = 0 },
		"components without a count": func(a *Attestation) { a.RuleCount, a.Components = 1, nil },
		"unsorted components":        func(a *Attestation) { a.RuleCount, a.Components = 2, []string{"b", "a"} },
		"changed limitation":         func(a *Attestation) { a.Limitations = append([]string{"x"}, a.Limitations[1:]...) },
		"missing limitations":        func(a *Attestation) { a.Limitations = nil },
		"more components than rules": func(a *Attestation) { a.Components = []string{"a", "b"} },
	}
	for name, edit := range mutate {
		a := good
		a.Components = append([]string(nil), good.Components...)
		edit(&a)
		raw, _ := json.Marshal(a)
		if _, err := ParseAttestation(raw); err == nil {
			t.Errorf("%s: want a refusal", name)
		}
	}
	raw, _ := json.Marshal(good)
	if _, err := ParseAttestation(raw); err != nil {
		t.Fatalf("the good attestation must parse: %v", err)
	}
}
