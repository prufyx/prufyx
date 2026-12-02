// SPDX-License-Identifier: AGPL-3.0-only

package upgradeplan

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/providerfacts"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

func TestPartialProjectionPreservesAggregatedEvidence(t *testing.T) {
	for _, outcome := range []string{VerdictUnknown, VerdictBlocked, VerdictUnsupported} {
		t.Run(outcome, func(t *testing.T) {
			r := report()
			// Use Kubernetes here to exercise provider attachment before projection.
			r.Verdict = scanreport.VerdictUnknown
			r.Findings = nil
			r.Paths[1].Hops[1].Status = scanreport.HopNoData
			r.Paths[1].Hops[1].InputDigest = "input"
			r.Paths[1].Hops[1].EngineContractDigest = "contract"
			source := constraintengine.SourceEvidence{ID: "cited", URL: "https://example.test/source", Revision: "revision", ContentDigest: "digest", StartLine: 3, EndLine: 7}
			r.Notices = []scanreport.Notice{{Component: "kubernetes", RuleID: "notice", Text: "cited notice", Hop: scanreport.HopRef{Index: 2}, Citations: []constraintengine.SourceEvidence{source}}}
			r.Gaps = []scanreport.Gap{
				{Component: "kubernetes", Hop: &scanreport.HopRef{Index: 1}, Reason: "PREFIX_UNKNOWN", Detail: "missing prefix", Action: "verify each release line"},
				{Component: "kubernetes", Hop: &scanreport.HopRef{WholeUpgrade: true}, Reason: "WHOLE_UNKNOWN", Action: "review upstream guide"},
				{Component: "absent", Reason: "UNPLACED", Action: "collect evidence"},
			}
			if outcome == VerdictBlocked {
				r.Findings = []scanreport.Finding{{Component: "kubernetes", RuleID: "blocker", Title: "whole blocker", Fix: "fix it", Hop: scanreport.HopRef{WholeUpgrade: true}, Citations: []constraintengine.SourceEvidence{source}}}
			}
			if outcome == VerdictUnsupported {
				r.Unsupported = []scanreport.Unsupported{{Component: "kubernetes", RuleID: "unsupported", Reason: "whole unsupported", Fix: "supported configuration", Hop: scanreport.HopRef{WholeUpgrade: true}, Citations: []constraintengine.SourceEvidence{source}}}
			}
			r.Provider = &providerfacts.Section{Provider: "eks", Lines: []providerfacts.LineFacts{{Line: "1.29", Findings: []providerfacts.Finding{{Rule: "provider", Text: "advisory"}}}}}
			before := Build(r, []string{"latest"}, Capabilities{})
			jump := scanreport.Jump{Scope: scanreport.ChangeListPartialScope}
			r.Paths[1].Jump = &jump
			after := Build(r, []string{"latest"}, Capabilities{})
			if after.Verdict != before.Verdict || after.Verdict != outcome || after.ExitCode != before.ExitCode {
				t.Fatalf("aggregate changed: before=%s/%d after=%s/%d", before.Verdict, before.ExitCode, after.Verdict, after.ExitCode)
			}
			if len(after.Explanations) != 2 || len(after.Stages) != 2 || after.Stages[0].Index != 1 || after.Stages[1].Index != 2 {
				t.Fatalf("projection: %+v", after)
			}
			if !reflect.DeepEqual(before.Gaps, after.Gaps) || !reflect.DeepEqual(before.Provider, after.Provider) || !reflect.DeepEqual(before.Provenance, after.Provenance) {
				t.Fatal("plan evidence changed")
			}
			for i, e := range after.Explanations {
				// Compare every serialized evidence field, including future additions.
				wantRaw, _ := json.Marshal(before.Stages[i])
				gotRaw, _ := json.Marshal(e)
				var want, got map[string]any
				if err := json.Unmarshal(wantRaw, &want); err != nil {
					t.Fatal(err)
				}
				if err := json.Unmarshal(gotRaw, &got); err != nil {
					t.Fatal(err)
				}
				if _, ok := got["index"]; ok {
					t.Fatal("explanation has execution index")
				}
				if _, ok := got["order"]; ok {
					t.Fatal("explanation has execution order")
				}
				delete(want, "index")
				delete(want, "order")
				delete(got, "originalIndex")
				delete(got, "scope")
				delete(got, "note")
				if e.OriginalIndex != i+1 || e.Scope != scanreport.ChangeListPartialScope || !reflect.DeepEqual(got, want) {
					t.Fatalf("evidence changed: want=%s got=%s", wantRaw, gotRaw)
				}
			}
			for i, s := range after.Stages {
				want := before.Stages[i+2]
				want.Index = i + 1
				if !reflect.DeepEqual(s, want) {
					t.Fatal("ordinary evidence changed during renumbering")
				}
			}
			if after.Routes[0].Hops != 0 || len(after.Routes[0].Stops) != 0 || len(after.Routes[0].HopTable) != 0 || !reflect.DeepEqual(after.Routes[0].Jump, &jump) || !reflect.DeepEqual(after.Routes[1], before.Routes[1]) {
				t.Fatal("route projection changed ordinary route or retained partial steps")
			}
			if after.Undecided != 2 || !strings.Contains(after.Headline, "2 hops in 2 stages; 2 partial evidence records") {
				t.Fatal(after.Headline)
			}
			for _, format := range []string{"human", "markdown"} {
				raw, err := Render(after, format)
				if err != nil {
					t.Fatal(err)
				}
				text := string(raw)
				for _, want := range []string{"Partial evidence", partialEvidenceNote, "verify each release line", "review upstream guide", source.URL, source.Revision, source.ContentDigest} {
					if !strings.Contains(text, want) {
						t.Fatalf("%s lost %q: %s", format, want, raw)
					}
				}
				if strings.Contains(text, "Stage 1  kubernetes") {
					t.Fatal("partial evidence is an action stage")
				}
			}
			// Removing every actionable stage cannot erase a blocker or turn
			// unsupported/unknown evidence into PASS.
			r.Paths = r.Paths[1:]
			allPartial := Build(r, nil, Capabilities{})
			if len(allPartial.Stages) != 0 || allPartial.Undecided != 0 || allPartial.Verdict != outcome || allPartial.ExitCode != before.ExitCode || len(allPartial.Explanations) != 2 {
				t.Fatalf("all-partial evidence changed aggregate: %+v", allPartial)
			}
		})
	}
}

func TestPartialProjectionLegacyDecoder(t *testing.T) {
	r := scanreport.Report{Verdict: scanreport.VerdictUnknown, Paths: []scanreport.Path{{Component: "in-toto", From: "2.3.0", To: "3.1.0", Hops: []scanreport.Hop{hop(7, "2.3.0", "3.0.0", scanreport.HopNoData), hop(9, "3.0.0", "3.1.0", scanreport.HopPartial)}, Jump: &scanreport.Jump{Scope: scanreport.ChangeListPartialScope}}}, Notices: []scanreport.Notice{{Component: "in-toto", RuleID: "suffix", Hop: scanreport.HopRef{Index: 9}, Text: "source-bound suffix"}}}
	p := Build(r, nil, Capabilities{})
	raw, err := Render(p, "json")
	if err != nil {
		t.Fatal(err)
	}
	var legacy struct {
		Schema   string
		Verdict  string
		ExitCode int
		Stages   []Stage
		Routes   []Route
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.Schema != Schema || legacy.Verdict != VerdictUnknown || legacy.ExitCode != ExitUnknown || len(legacy.Stages) != 0 || len(legacy.Routes) != 1 || legacy.Routes[0].Hops != 0 || len(legacy.Routes[0].HopTable) != 0 || len(legacy.Routes[0].Stops) != 0 || legacy.Routes[0].Jump.Scope != scanreport.ChangeListPartialScope {
		t.Fatalf("old consumer sees actionable partial steps or changed verdict: %s", raw)
	}
	if p.Explanations[1].NoticeEvidence[0].Hop.Index != 9 || p.Explanations[1].OriginalIndex != 2 {
		t.Fatal("scan hop identity rewritten")
	}
	var roundTrip Plan
	if err := json.Unmarshal(raw, &roundTrip); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(roundTrip.Explanations, p.Explanations) {
		t.Fatal("explanation round trip lost evidence")
	}
}

func TestOrdinaryProjectionUnchanged(t *testing.T) {
	p := Build(report(), nil, Capabilities{})
	before, _ := Render(p, "json")
	humanBefore, _ := Render(p, "human")
	projectExplanations(&p, 2)
	after, _ := Render(p, "json")
	humanAfter, _ := Render(p, "human")
	if string(before) != string(after) || string(humanBefore) != string(humanAfter) || !strings.Contains(string(humanAfter), "Stage 1  kubernetes") || strings.Contains(string(after), `"explanations"`) {
		t.Fatal("ordinary projection changed output")
	}
}
