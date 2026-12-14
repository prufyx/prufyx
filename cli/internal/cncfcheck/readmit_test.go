// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"bytes"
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
// are stated here; no pack data and no rule file is read or changed. Every
// instant is generated from one base time taken when the tests start, never
// dated by hand, so the candidate stays inside the freshness bound.

var fxBase = time.Now().UTC().Truncate(time.Second)

func fxStamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

var (
	fxNow         = fxBase
	fxWithdrawnAt = fxStamp(fxBase.Add(-10 * 24 * time.Hour))
	fxDerivedAt   = fxStamp(fxBase.Add(-2 * time.Hour))
	fxValidUntil  = fxStamp(fxBase.Add(-2*time.Hour + 60*24*time.Hour))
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

// fxNextLine is the line after c.line.
func fxNextLine(t *testing.T, c fxLine) string {
	t.Helper()
	var major, minor int
	if _, err := fmt.Sscanf(c.line, "%d.%d", &major, &minor); err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%d.%d", major, minor+1)
}

// fxRule is a withdrawn mechanical rule of the pack for the line's scope. It
// is line-wide: its range holds the whole previous line on the from side and
// the whole line on the to side, the shape the pack loader requires.
func fxRule(t *testing.T, c fxLine) json.RawMessage {
	t.Helper()
	return json.RawMessage(fmt.Sprintf(`{"id":%q,"operator":"forbid_set_member","subject":{"component":%q,"from":%q,"to":%q},`+
		`"range":{"from":{"gte":%q,"lt":%q},"to":{"gte":%q,"lt":%q}},`+
		`"setCondition":{"component":%q,"factId":"component.%s.custom_resource_versions_set","side":"proposed","members":["fixture.io/v1/Thing"]},`+
		`"evidence":{"state":"withdrawn"}}`, fxRuleID(c), c.component, c.previous+".0", c.line+".0",
		c.previous+".0", c.line+".0", c.line+".0", fxNextLine(t, c)+".0",
		c.component, c.slug))
}

// fxAnchorRule is the same rule narrowed to its anchor pair: not line-wide.
func fxAnchorRule(c fxLine) json.RawMessage {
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
			ValidUntil: fxValidUntil,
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

// fxSetTimes sets derivedAt (and reviewedAt, equal for a mechanical record) and
// validUntil.
func fxSetTimes(a *lineattest.LineAttestation, derived, until time.Time) {
	a.Evidence.DerivedAt, a.Evidence.ReviewedAt, a.Evidence.ValidUntil = fxStamp(derived), fxStamp(derived), fxStamp(until)
}

func fxInput(t *testing.T, c fxLine) ReadmitInput {
	t.Helper()
	return ReadmitInput{
		Withdrawn: []WithdrawnLine{{
			Key:          lineattest.Key{Component: c.component, Line: c.line, Family: lineattest.FamilyCustomResourceVersions},
			PreviousLine: c.previous, Reason: ReasonExtractorDrift, WithdrawnAt: fxWithdrawnAt,
		}},
		Rules:     []json.RawMessage{fxRule(t, c)},
		Candidate: fxRaw(t, fxCandidate(c, []string{fxRuleID(c)})),
		Extractor: fxExtractor(c),
		Now:       fxNow,
	}
}

// The fixtures are valid on their own: the candidate passes the attestation
// contract and the rule-set check with no problem of any kind, and a candidate
// that leaves out the withdrawn rule, or a rule that is not line-wide, does not.
// This test passes before Readmit exists; it keeps the tests below from failing
// for a fixture error.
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
			if len(problems) != 0 {
				t.Fatalf("fixture rule set: %+v", problems)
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
			problems, err = lineattest.CheckRuleSets([]lineattest.LineAttestation{fxCandidate(c, []string{fxRuleID(c)})}, []json.RawMessage{fxAnchorRule(c)})
			if err != nil {
				t.Fatal(err)
			}
			narrow := false
			for _, p := range problems {
				narrow = narrow || p.Kind == lineattest.ProblemRuleNotLineWide
			}
			if !narrow {
				t.Fatal("an anchor-pair rule is not reported as not line-wide")
			}
		})
	}
}

// (a) A line the current extractor attests again, with the same scope and hop
// and a withdrawn record for extractor drift, joins the pack. The table is an
// input only and is not changed.
func TestReadmitAdmitsReattestedLine(t *testing.T) {
	for _, c := range fxLines {
		t.Run(c.name, func(t *testing.T) {
			in := fxInput(t, c)
			tableBefore := fmt.Sprint(in.Withdrawn)
			res, err := Readmit(in)
			if err != nil {
				t.Fatalf("not admitted: %v", err)
			}
			want := lineattest.Key{Component: c.component, Line: c.line, Family: lineattest.FamilyCustomResourceVersions}
			if res.Readmitted != want {
				t.Errorf("readmitted %v, want %v", res.Readmitted, want)
			}
			if res.Unchanged {
				t.Errorf("a first admission is not a no-op")
			}
			if len(res.Attestations) != 1 || res.Attestations[0].Key() != want {
				t.Errorf("attestations %v", res.Attestations)
			}
			if len(in.Withdrawn) != 1 || fmt.Sprint(in.Withdrawn) != tableBefore {
				t.Errorf("the withdrawal table changed: %v", in.Withdrawn)
			}
		})
	}
}

// (f) Readmit twice: the second run is a no-op, never a second record, and
// the attestation set has the same bytes.
func TestReadmitTwiceIsANoOp(t *testing.T) {
	for _, c := range fxLines {
		t.Run(c.name, func(t *testing.T) {
			in := fxInput(t, c)
			first, err := Readmit(in)
			if err != nil {
				t.Fatalf("first: %v", err)
			}
			in.Pack = first.Attestations
			second, err := Readmit(in)
			if err != nil {
				t.Fatalf("second run: %v", err)
			}
			if !second.Unchanged {
				t.Errorf("a repeat run is not reported as a no-op")
			}
			a, _ := json.Marshal(first.Attestations)
			b, _ := json.Marshal(second.Attestations)
			if !bytes.Equal(a, b) || len(second.Attestations) != 1 {
				t.Errorf("second run changed the set: %s vs %s", a, b)
			}
		})
	}
}

// Every refusal has its own typed error, the table is not touched, and
// nothing is admitted.
func TestReadmitRefusals(t *testing.T) {
	cm := fxLines[0]
	sz := fxLines[5]
	rawWith := func(in *ReadmitInput, c fxLine, edit func(a *lineattest.LineAttestation)) {
		a := fxCandidate(c, []string{fxRuleID(c)})
		edit(&a)
		in.Candidate = fxRaw(t, a)
	}
	otherFamily := func(in *ReadmitInput, c fxLine) {
		var m map[string]any
		_ = json.Unmarshal(in.Candidate, &m)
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
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				a.Releases.From = []lineattest.Release{{Version: "1.15.0", Commit: strings.Repeat("1", 40)}}
			})
		}, ErrChangedKey},
		{"b: hop ends on another line", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				a.Releases.To = []lineattest.Release{{Version: "1.22.0", Commit: strings.Repeat("2", 40)}}
			})
		}, ErrChangedKey},
		{"b: no releases", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) { a.Releases = nil })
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
		{"invalid: not an object", cm, func(in *ReadmitInput, c fxLine) { in.Candidate = json.RawMessage(`[1]`) }, ErrInvalidCandidate},
		{"invalid: trailing data", cm, func(in *ReadmitInput, c fxLine) {
			in.Candidate = append(append(json.RawMessage(nil), in.Candidate...), []byte(` {}`)...)
		}, ErrInvalidCandidate},
		{"invalid: rule ids not ascending", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) { a.RuleIDs = []string{"zz.b", "zz.a"} })
		}, ErrInvalidCandidate},
		{"d: withdrawn for an evidence error", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].Reason = ReasonEvidenceError
		}, ErrOtherReason},
		{"d: withdrawn with no reason", sz, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].Reason = ""
		}, ErrOtherReason},
		{"table: withdrawnAt does not parse", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].WithdrawnAt = "yesterday"
		}, ErrInvalidTable},
		{"e: evidence expired", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				fxSetTimes(a, fxBase.Add(-2*time.Hour), fxBase.Add(-time.Hour))
			})
		}, ErrEvidenceNotCurrent},
		{"e: validUntil equals now", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) { fxSetTimes(a, fxBase.Add(-2*time.Hour), fxBase) })
		}, ErrEvidenceNotCurrent},
		{"e: derived at the withdrawal instant", cm, func(in *ReadmitInput, c fxLine) {
			d := fxBase.Add(-2 * time.Hour)
			in.Withdrawn[0].WithdrawnAt = fxStamp(d)
		}, ErrEvidenceNotCurrent},
		{"e: derived before the withdrawal", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].WithdrawnAt = fxStamp(fxBase.Add(-time.Hour))
		}, ErrEvidenceNotCurrent},
		{"e: derived after now", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				fxSetTimes(a, fxBase.Add(time.Minute), fxBase.Add(24*time.Hour))
			})
		}, ErrEvidenceNotCurrent},
		{"e: older than the gate bound", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				fxSetTimes(a, fxBase.Add(-freshnessBound-time.Second), fxBase.Add(24*time.Hour))
			})
		}, ErrEvidenceNotCurrent},
		{"e: extractor version differs", sz, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) { a.Evidence.Extractor.Version = "2.17.0" })
		}, ErrEvidenceNotCurrent},
		{"e: extractor id differs", sz, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) { a.Evidence.Extractor.ID = "crd.version-removal.other" })
		}, ErrEvidenceNotCurrent},
		{"e: extractor code digest differs", sz, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				a.Evidence.Extractor.CodeDigest = "sha256:" + strings.Repeat("c", 64)
			})
		}, ErrEvidenceNotCurrent},
		{"e: another component's extractor", sz, func(in *ReadmitInput, c fxLine) {
			other := fxExtractor(cm)
			rawWith(in, c, func(a *lineattest.LineAttestation) { a.Evidence.Extractor = &other })
		}, ErrEvidenceNotCurrent},
		{"e: no extractor given to the decision", cm, func(in *ReadmitInput, c fxLine) {
			in.Extractor = constraintengine.Extractor{}
		}, ErrEvidenceNotCurrent},
		{"e: reviewed basis is not a re-attestation", cm, func(in *ReadmitInput, c fxLine) {
			rawWith(in, c, func(a *lineattest.LineAttestation) {
				a.Evidence.Basis, a.Evidence.Extractor, a.Evidence.DerivedAt = constraintengine.BasisReviewed, nil, ""
			})
		}, ErrEvidenceNotCurrent},
		{"f: the table lists the id twice", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn = append(in.Withdrawn, in.Withdrawn[0])
		}, ErrDuplicateID},
		{"f: the pack holds a different attestation of the key", sz, func(in *ReadmitInput, c fxLine) {
			held := fxCandidate(c, []string{fxRuleID(c)})
			fxSetTimes(&held, fxBase.Add(-3*time.Hour), fxBase.Add(24*time.Hour))
			in.Pack = []lineattest.LineAttestation{held}
		}, ErrDuplicateID},
		{"not in the table", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn = nil
		}, ErrNotWithdrawn},
		{"not in the table: another line is", cm, func(in *ReadmitInput, c fxLine) {
			in.Withdrawn[0].Key.Line = "1.18"
			in.Withdrawn[0].Key.Component = "pkg:github/other/project"
		}, ErrNotWithdrawn},
		{"rule set: the withdrawn twin is left out of ruleIds", cm, func(in *ReadmitInput, c fxLine) {
			in.Candidate = fxRaw(t, fxCandidate(c, []string{}))
		}, ErrRuleSet},
		{"rule set: a rule the pack does not hold is listed", sz, func(in *ReadmitInput, c fxLine) {
			in.Candidate = fxRaw(t, fxCandidate(c, []string{fxRuleID(c), "strimzi.crd-version-removal.fixture.unknown-0-to-1-1-0"}))
		}, ErrRuleSet},
		{"rule set: the listed twin is not line-wide", cm, func(in *ReadmitInput, c fxLine) {
			in.Rules = []json.RawMessage{fxAnchorRule(c)}
		}, ErrRuleSet},
		{"rule set: a problem in another attestation of the pack", sz, func(in *ReadmitInput, c fxLine) {
			// The pack holds an attestation of another line whose ruleIds
			// name a rule the pack does not hold.
			other := fxCandidate(fxLines[1], []string{"cert-manager.crd-version-removal.fixture.absent"})
			in.Pack = []lineattest.LineAttestation{other}
		}, ErrRuleSet},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := fxInput(t, tc.c)
			tc.edit(&in, tc.c)
			tableBefore := append([]WithdrawnLine(nil), in.Withdrawn...)
			packBefore := len(in.Pack)
			res, err := Readmit(in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
			if len(res.Attestations) != 0 || res.Readmitted != (lineattest.Key{}) || res.Unchanged {
				t.Errorf("a refusal admitted something: %+v", res)
			}
			if fmt.Sprint(in.Withdrawn) != fmt.Sprint(tableBefore) || len(in.Pack) != packBefore {
				t.Errorf("a refusal changed an input")
			}
		})
	}
}

// (g) After re-admission the attestation still lists the id of the withdrawn
// rule the pack holds for its scope: the pack's rule-set check finds no
// problem of any kind.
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
			if len(problems) != 0 {
				t.Errorf("rule-set problems after re-admission: %+v", problems)
			}
		})
	}
}

// An admitted attestation joins an existing pack in canonical order and the
// pack's other records are kept.
func TestReadmitKeepsPackAndOrder(t *testing.T) {
	a, b := fxLines[0], fxLines[1]
	in := fxInput(t, b)
	in.Rules = append(in.Rules, fxRule(t, a))
	in.Pack = []lineattest.LineAttestation{fxCandidate(a, []string{fxRuleID(a)})}
	res, err := Readmit(in)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Attestations) != 2 || res.Attestations[0].Line != "1.17" || res.Attestations[1].Line != "1.18" {
		t.Fatalf("attestations %v", res.Attestations)
	}
	if len(in.Pack) != 1 {
		t.Fatalf("the input pack was changed")
	}
}
