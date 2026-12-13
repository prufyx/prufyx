// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// Fixtures only: the shapes of cert-manager (lines 1.17 to 1.21) and strimzi
// are stated here; no pack data and no rule file is read or changed.

const (
	fxWithdrawnAt = "2026-12-06T00:00:00Z"
	fxDerivedAt   = "2026-12-12T06:00:00Z"
	fxNow         = "2026-12-13T12:00:00Z"
)

type fxLine struct {
	name, component, slug, previous, line string
}

var fxLines = []fxLine{
	{"cert-manager 1.17", "pkg:github/cert-manager/cert-manager", "cert_manager", "1.16", "1.17"},
	{"cert-manager 1.18", "pkg:github/cert-manager/cert-manager", "cert_manager", "1.17", "1.18"},
	{"cert-manager 1.19", "pkg:github/cert-manager/cert-manager", "cert_manager", "1.18", "1.19"},
	{"cert-manager 1.21", "pkg:github/cert-manager/cert-manager", "cert_manager", "1.20", "1.21"},
	// Which four of the five withdrawn strimzi lines the current extractor
	// attests again is not measured; these four are a fixture shape.
	{"strimzi 0.51", "pkg:github/strimzi/strimzi-kafka-operator", "strimzi", "0.50", "0.51"},
	{"strimzi 1.1", "pkg:github/strimzi/strimzi-kafka-operator", "strimzi", "1.0", "1.1"},
	{"strimzi 1.2", "pkg:github/strimzi/strimzi-kafka-operator", "strimzi", "1.1", "1.2"},
	{"strimzi 1.3", "pkg:github/strimzi/strimzi-kafka-operator", "strimzi", "1.2", "1.3"},
}

func fxExtractor(c fxLine) constraintengine.Extractor {
	return constraintengine.Extractor{
		ID:         "crd.version-removal." + strings.ReplaceAll(c.slug, "_", "-"),
		Version:    "2.18.0",
		CodeDigest: "sha256:" + strings.Repeat("a", 64),
	}
}

func fxRuleID(c fxLine) string {
	return fmt.Sprintf("%s.crd-version-removal.fixture.%s-0-to-%s-0", strings.ReplaceAll(c.slug, "_", "-"), strings.ReplaceAll(c.previous, ".", "-"), strings.ReplaceAll(c.line, ".", "-"))
}

// fxRule is a withdrawn mechanical rule of the pack for the line's scope.
func fxRule(c fxLine) json.RawMessage {
	return json.RawMessage(fmt.Sprintf(`{"id":%q,"operator":"forbid_set_member","subject":{"component":%q,"from":%q,"to":%q},`+
		`"setCondition":{"component":%q,"factId":"component.%s.custom_resource_versions_set","side":"proposed","members":["fixture.io/v1/Thing"]},`+
		`"evidence":{"state":"withdrawn"}}`, fxRuleID(c), c.component, c.previous+".0", c.line+".0", c.component, c.slug))
}

// fxCandidate is the attestation the current extractor emits for the line.
func fxCandidate(c fxLine, ruleIDs []string) lineattest.LineAttestation {
	ex := fxExtractor(c)
	return lineattest.LineAttestation{
		Component:    c.component,
		Line:         c.line,
		FactFamily:   lineattest.FamilyCustomResourceVersions,
		Completeness: lineattest.Completeness,
		RuleIDs:      ruleIDs,
		Releases: &lineattest.Releases{
			From: []lineattest.Release{{Version: c.previous + ".0", Commit: strings.Repeat("1", 40)}},
			To:   []lineattest.Release{{Version: c.line + ".0", Commit: strings.Repeat("2", 40)}},
		},
		Evidence: lineattest.Evidence{
			Basis:      constraintengine.BasisMechanical,
			Extractor:  &ex,
			DerivedAt:  fxDerivedAt,
			ReviewedAt: fxDerivedAt,
			ValidUntil: "2027-02-10T06:00:00Z",
			Sources: []constraintengine.SourceEvidence{{
				ID: "crd-1", URL: "https://github.com/fixture/project/blob/" + strings.Repeat("3", 40) + "/deploy/crds/thing.yaml",
				Revision: strings.Repeat("3", 40), ContentDigest: "sha256:" + strings.Repeat("b", 64), StartLine: 1, EndLine: 10,
			}},
		},
	}
}

func fxRaw(t *testing.T, a lineattest.LineAttestation) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func fxInput(t *testing.T, c fxLine) ReadmitInput {
	t.Helper()
	now, err := time.Parse(time.RFC3339, fxNow)
	if err != nil {
		t.Fatal(err)
	}
	return ReadmitInput{
		Withdrawn: []WithdrawnLine{{
			Key:          lineattest.Key{Component: c.component, Line: c.line, Family: lineattest.FamilyCustomResourceVersions},
			PreviousLine: c.previous, Reason: ReasonExtractorDrift, WithdrawnAt: fxWithdrawnAt,
		}},
		Rules:     []json.RawMessage{fxRule(c)},
		Candidate: fxRaw(t, fxCandidate(c, []string{fxRuleID(c)})),
		Extractor: fxExtractor(c),
		Now:       now,
	}
}

// The fixtures are valid on their own: the candidate passes the attestation
// contract and the rule-set check, and a candidate that leaves out the
// withdrawn rule does not. This test passes today; it keeps the failing tests
// below from failing for a fixture error.
func TestReadmitFixturesAreValid(t *testing.T) {
	for _, c := range fxLines {
		t.Run(c.name, func(t *testing.T) {
			in := fxInput(t, c)
			if _, err := lineattest.Parse(append(append([]byte("["), in.Candidate...), ']')); err != nil {
				t.Fatalf("candidate: %v", err)
			}
			problems, err := lineattest.CheckRuleSets([]lineattest.LineAttestation{fxCandidate(c, []string{fxRuleID(c)})}, in.Rules)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range problems {
				if p.Kind != lineattest.ProblemRuleNotLineWide {
					t.Fatalf("fixture rule set: %+v", p)
				}
			}
			problems, err = lineattest.CheckRuleSets([]lineattest.LineAttestation{fxCandidate(c, []string{})}, in.Rules)
			if err != nil {
				t.Fatal(err)
			}
			missing := false
			for _, p := range problems {
				missing = missing || p.Kind == lineattest.ProblemMissingRule
			}
			if !missing {
				t.Fatal("a candidate that omits the withdrawn rule is not reported")
			}
		})
	}
}

// (a) A line the current extractor attests again, with the same scope and hop
// and a withdrawn record for extractor drift, leaves the table and joins the
// pack.
func TestReadmitAdmitsReattestedLine(t *testing.T) {
	for _, c := range fxLines {
		t.Run(c.name, func(t *testing.T) {
			in := fxInput(t, c)
			res, err := Readmit(in)
			if err != nil {
				t.Fatalf("not admitted: %v", err)
			}
			want := lineattest.Key{Component: c.component, Line: c.line, Family: lineattest.FamilyCustomResourceVersions}
			if res.Readmitted != want {
				t.Errorf("readmitted %v, want %v", res.Readmitted, want)
			}
			if len(res.Withdrawn) != 0 {
				t.Errorf("the table still holds %v", res.Withdrawn)
			}
			if len(res.Attestations) != 1 || res.Attestations[0].Key() != want {
				t.Errorf("attestations %v", res.Attestations)
			}
		})
	}
}

// (b) to (f) and the rule-set refusal: every one is refused with its own typed
// error, the table is not touched, and nothing is admitted.
func TestReadmitRefusals(t *testing.T) {
	cm := fxLines[0]
	sz := fxLines[5]
	otherFamily := func(in *ReadmitInput, c fxLine) {
		a := fxCandidate(c, []string{fxRuleID(c)})
		a.FactFamily = lineattest.FamilyCustomResourceVersions
		raw := fxRaw(t, a)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		m["factFamily"] = "helm.values"
		in.Candidate, _ = json.Marshal(m)
	}
	cases := []struct {
		name string
		c    fxLine
		edit func(in *ReadmitInput, c fxLine)
		want error
	}{
		{"b: other family, same component and line", cm, otherFamily, ErrChangedKey},
		{"b: hop starts from another line", cm, func(in *ReadmitInput, c fxLine) {
			a := fxCandidate(c, []string{fxRuleID(c)})
			a.Releases.From = []lineattest.Release{{Version: "1.15.0", Commit: strings.Repeat("1", 40)}}
			in.Candidate = fxRaw(t, a)
		}, ErrChangedKey},
		{"b: table names another previous line", sz, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].PreviousLine = "0.49"
		}, ErrChangedKey},
		{"c: extra member on the attestation", cm, func(in *ReadmitInput, c fxLine) {
			var m map[string]any
			_ = json.Unmarshal(in.Candidate, &m)
			m["note"] = "carried over from the withdrawn review"
			in.Candidate, _ = json.Marshal(m)
		}, ErrExtraFields},
		{"c: extra member in the evidence", sz, func(in *ReadmitInput, c fxLine) {
			var m map[string]any
			_ = json.Unmarshal(in.Candidate, &m)
			m["evidence"].(map[string]any)["reviewer"] = "someone"
			in.Candidate, _ = json.Marshal(m)
		}, ErrExtraFields},
		{"d: withdrawn for an evidence error", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].Reason = ReasonEvidenceError
		}, ErrOtherReason},
		{"d: withdrawn with no reason", sz, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].Reason = ""
		}, ErrOtherReason},
		{"e: evidence expired", cm, func(in *ReadmitInput, c fxLine) {
			a := fxCandidate(c, []string{fxRuleID(c)})
			a.Evidence.ValidUntil = "2026-12-13T00:00:00Z"
			in.Candidate = fxRaw(t, a)
		}, ErrEvidenceNotCurrent},
		{"e: derived before the withdrawal", cm, func(in *ReadmitInput, c fxLine) {
			a := fxCandidate(c, []string{fxRuleID(c)})
			a.Evidence.DerivedAt, a.Evidence.ReviewedAt = "2026-12-05T06:00:00Z", "2026-12-05T06:00:00Z"
			a.Evidence.ValidUntil = "2027-02-03T06:00:00Z"
			in.Candidate = fxRaw(t, a)
		}, ErrEvidenceNotCurrent},
		{"e: not at the current extractor build", sz, func(in *ReadmitInput, c fxLine) {
			a := fxCandidate(c, []string{fxRuleID(c)})
			a.Evidence.Extractor.Version = "2.17.0"
			in.Candidate = fxRaw(t, a)
		}, ErrEvidenceNotCurrent},
		{"e: reviewed basis is not a re-attestation", cm, func(in *ReadmitInput, c fxLine) {
			a := fxCandidate(c, []string{fxRuleID(c)})
			a.Evidence.Basis, a.Evidence.Extractor, a.Evidence.DerivedAt = constraintengine.BasisReviewed, nil, ""
			in.Candidate = fxRaw(t, a)
		}, ErrEvidenceNotCurrent},
		{"f: the table lists the id twice", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn = append(in.Withdrawn, in.Withdrawn[0])
		}, ErrDuplicateID},
		{"f: the pack already holds the id", sz, func(in *ReadmitInput, c fxLine) {
			in.Pack = []lineattest.LineAttestation{fxCandidate(c, []string{fxRuleID(c)})}
		}, ErrDuplicateID},
		{"not in the table", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn = nil
		}, ErrNotWithdrawn},
		{"rule set: the withdrawn twin is left out of ruleIds", cm, func(in *ReadmitInput, c fxLine) {
			in.Candidate = fxRaw(t, fxCandidate(c, []string{}))
		}, ErrRuleSet},
		{"rule set: a rule the pack does not hold is listed", sz, func(in *ReadmitInput, c fxLine) {
			in.Candidate = fxRaw(t, fxCandidate(c, []string{fxRuleID(c), "strimzi.crd-version-removal.fixture.unknown-0-to-1-1-0"}))
		}, ErrRuleSet},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := fxInput(t, tc.c)
			tc.edit(&in, tc.c)
			tableBefore := append([]WithdrawnLine(nil), in.Withdrawn...)
			res, err := Readmit(in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if len(res.Attestations) != 0 || res.Readmitted != (lineattest.Key{}) {
				t.Errorf("a refusal admitted something: %+v", res)
			}
			if fmt.Sprint(in.Withdrawn) != fmt.Sprint(tableBefore) {
				t.Errorf("a refusal changed the table")
			}
		})
	}
}

// (g) After re-admission the attestation still lists the id of the withdrawn
// rule the pack holds for its scope: the pack's rule-set check finds no
// missing or extra rule.
func TestReadmitKeepsWithdrawnRuleListed(t *testing.T) {
	for _, c := range fxLines {
		t.Run(c.name, func(t *testing.T) {
			in := fxInput(t, c)
			res, err := Readmit(in)
			if err != nil {
				t.Fatalf("not admitted: %v", err)
			}
			if len(res.Attestations) != 1 {
				t.Fatalf("attestations %v", res.Attestations)
			}
			listed := false
			for _, id := range res.Attestations[0].RuleIDs {
				listed = listed || id == fxRuleID(c)
			}
			if !listed {
				t.Fatalf("ruleIds %v do not list %s", res.Attestations[0].RuleIDs, fxRuleID(c))
			}
			problems, err := lineattest.CheckRuleSets(res.Attestations, in.Rules)
			if err != nil {
				t.Fatal(err)
			}
			for _, p := range problems {
				if p.Kind != lineattest.ProblemRuleNotLineWide {
					t.Errorf("rule-set problem after re-admission: %+v", p)
				}
			}
		})
	}
}
