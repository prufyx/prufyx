// SPDX-License-Identifier: AGPL-3.0-only

package rangepropose

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// targetOnly cites the changelog on the from side (listed, not counted) and
// the code on the to side, so only the to side holds a counted source.
func targetOnly(f *fixture) map[string]any {
	notes := f.source("old-notes", "v1.4.1", "CHANGELOG.md", 1, 1)
	return rule("flag-removed", "1.4.1", "1.5.0", []src{notes, f.both()[1]})
}

func wantTargetSeries(t *testing.T, r Report) TargetSeries {
	t.Helper()
	if len(r.TargetSeries) != 1 || len(r.Proposals) != 0 || len(r.NeedsReview) != 0 || len(r.Refused) != 0 {
		t.Fatalf("want one target-series candidate, got %s", marshal(t, r))
	}
	return r.TargetSeries[0]
}

func TestToSideOnlyStableSpanIsATargetSeriesCandidate(t *testing.T) {
	f := newFixture(t, standard())
	r := run(t, options(t, f.bare(), targetOnly(f)))
	ts := wantTargetSeries(t, r)
	if ts.Status != StatusTargetSeries || ts.Candidate.ReviewStatus != StatusTargetSeries || StatusTargetSeries != "target-series-candidate" {
		t.Fatalf("status: %+v", ts)
	}
	if want := []string{"span-stable-only", "from-side-unverified", "target-series"}; !slices.Equal(ts.Flags, want) {
		t.Fatalf("flags: %v", ts.Flags)
	}
	got := marshal(t, ts.Candidate)
	want := `{"reviewStatus":"target-series-candidate","from":{"gte":"1.4.0","lt":"1.5.0"},"to":{"gte":"1.5.0","lt":"1.6.0"},"bounds":[` +
		`{"bound":"from.gte","basis":"REVIEWER_MUST_DECIDE"},{"bound":"from.lt","basis":"REVIEWER_MUST_DECIDE"},` +
		`{"bound":"to.gte","basis":"TARGET_SERIES","sourceId":"new-flags"},{"bound":"to.lt","basis":"TARGET_SERIES","sourceId":"new-flags"}]}`
	if got != want {
		t.Fatalf("candidate\n%s\nwant\n%s", got, want)
	}
	if !strings.Contains(ts.BasisNote, "from side is unverified") || len(ts.Sources) != 1 || len(ts.Sources[0].Observations) != 2 ||
		ts.BaseEntryDigest == "" || len(ts.TagSets) != 2 {
		t.Fatalf("evaluated: %s", marshal(t, ts))
	}
	// The class is never a proposal and the engine refuses its range as written.
	if err := candidateInEngine(t, targetOnly(f), asMap(t, ts.Candidate)); err == nil {
		t.Fatal("the engine accepted a target-series candidate range")
	}
	out, err := Files(r)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(out[ProposalsFile], []byte(`"targetSeriesCandidates": [`)) || !bytes.Contains(out[ProposalsFile], []byte(`"proposals": []`)) ||
		bytes.Contains(out[ReviewFile], []byte("flag-removed")) {
		t.Fatalf("outputs: %s\n%s", out[ProposalsFile], out[ReviewFile])
	}
}

func TestTargetOnlyWithAnotherReasonStaysInReview(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	when := []any{map[string]any{"side": "proposed", "component": testComponent, "factId": "component.demo.mode", "boolValue": true}}
	t.Run("appliesWhen", func(t *testing.T) {
		r := targetOnly(f)
		r["appliesWhen"] = when
		v := wantReview(t, run(t, options(t, clone, r)), ReasonAppliesWhen)
		if len(v.Reasons) != 2 || v.Reasons[1].Code != ReasonTargetOnly {
			t.Fatalf("reasons: %s", marshal(t, v.Reasons))
		}
	})
	t.Run("operator", func(t *testing.T) {
		r := targetOnly(f)
		delete(r, "condition")
		r["operator"] = "forbid_target_version"
		v := wantReview(t, run(t, options(t, clone, r)), ReasonOperator)
		if len(v.Reasons) != 2 || v.Reasons[1].Code != ReasonTargetOnly {
			t.Fatalf("reasons: %s", marshal(t, v.Reasons))
		}
	})
	t.Run("unchecked source", func(t *testing.T) {
		r := targetOnly(f)
		sources := r["evidence"].(map[string]any)["sources"].([]src)
		r["evidence"].(map[string]any)["sources"] = append(sources, sourceAt("extra", "acme/other", strings.Repeat("a", 40), "x.go", "x\n", 1, 1))
		v := wantReview(t, run(t, options(t, clone, r)), ReasonUncheckedSource)
		if len(v.Reasons) != 2 || v.Reasons[1].Code != ReasonTargetOnly {
			t.Fatalf("reasons: %s", marshal(t, v.Reasons))
		}
	})
	t.Run("unstable to side", func(t *testing.T) {
		unstable := newFixture(t, with(standard(), "v1.5.1", "flags.go", newCode+"// changed\n"))
		v := wantReview(t, run(t, options(t, unstable.bare(), targetOnly(unstable))), ReasonSpanNotStable)
		if len(v.Reasons) != 2 || v.Reasons[1].Code != ReasonTargetOnly {
			t.Fatalf("reasons: %s", marshal(t, v.Reasons))
		}
	})
}

func TestSourcesOnBothSidesAreStillAnOrdinaryProposal(t *testing.T) {
	f := newFixture(t, standard())
	r := run(t, options(t, f.bare(), rule("flag-removed", "1.4.1", "1.5.0", f.both())))
	wantProposal(t, r)
	if len(r.TargetSeries) != 0 {
		t.Fatalf("target-series: %s", marshal(t, r.TargetSeries))
	}
}

func TestTargetSeriesCandidateOverlapIsRefused(t *testing.T) {
	f := newFixture(t, standard())
	clone := f.bare()
	// Against an ordinary proposal of the same constraint key.
	a := targetOnly(f)
	b := rule("b", "1.4.2", "1.5.1", f.both())
	r := run(t, options(t, clone, a, b))
	if len(r.Proposals) != 0 || len(r.TargetSeries) != 0 || len(r.NeedsReview) != 0 || len(r.Refused) != 2 ||
		r.Refused[0].Code != CodeOverlap || r.Refused[1].Code != CodeOverlap {
		t.Fatalf("target-series against a proposal: %s", marshal(t, r))
	}
	// Against another target-series candidate.
	c := rule("c", "1.4.2", "1.5.1", []src{f.source("old-notes", "v1.4.1", "CHANGELOG.md", 1, 1), f.both()[1]})
	r = run(t, options(t, clone, a, c))
	if len(r.Proposals) != 0 || len(r.TargetSeries) != 0 || len(r.Refused) != 2 || r.Refused[0].Code != CodeOverlap || r.Refused[1].Code != CodeOverlap {
		t.Fatalf("two target-series candidates: %s", marshal(t, r))
	}
	// Another fact constrains something else, so nothing collides.
	other := rule("b", "1.4.2", "1.5.1", f.both())
	other["condition"].(map[string]any)["factId"] = "component.demo.other"
	r = run(t, options(t, clone, targetOnly(f), other))
	if len(r.Proposals) != 1 || len(r.TargetSeries) != 1 || len(r.Refused) != 0 {
		t.Fatalf("different facts: %s", marshal(t, r))
	}
}

func TestOutputsWithoutTargetSeriesAreUnchanged(t *testing.T) {
	r := Report{Binding: Binding{RulesCommit: "c", RulesFileDigest: "d", ToolRevision: "t"}, Proposals: []Proposal{}, NeedsReview: []Review{},
		Refused: []Refused{}, TargetSeries: []TargetSeries{}}
	out, err := Files(r)
	if err != nil {
		t.Fatal(err)
	}
	wantProposals := "{\n" +
		"  \"schema\": \"" + CandidatesSchema + "\",\n" +
		"  \"status\": \"unreviewed-proposal\",\n" +
		"  \"disclaimer\": \"" + Disclaimer + "\",\n" +
		"  \"coverageNote\": \"" + coverageNote + "\",\n" +
		"  \"binding\": {\n" +
		"    \"rulesCommit\": \"c\",\n" +
		"    \"rulesFileDigest\": \"d\",\n" +
		"    \"toolRevision\": \"t\"\n" +
		"  },\n" +
		"  \"proposals\": []\n" +
		"}\n"
	if got := string(out[ProposalsFile]); got != wantProposals {
		t.Fatalf("proposals file\n%s\nwant\n%s", got, wantProposals)
	}
	wantSummary := "Unreviewed range proposals: " + Disclaimer + ".\n" +
		"rules commit c\n" +
		"unreviewed proposals 0, needs review 0, refused 0; not candidates: already ranged 0, not active 0\n"
	if got := string(out[SummaryFile]); got != wantSummary {
		t.Fatalf("summary\n%s\nwant\n%s", got, wantSummary)
	}
	// A nil slice is the same as an empty one.
	r.TargetSeries = nil
	if again, err := Files(r); err != nil || !bytes.Equal(again[ProposalsFile], out[ProposalsFile]) || string(again[SummaryFile]) != wantSummary {
		t.Fatalf("nil slice: %v", err)
	}
}

func TestSummaryCountsTargetSeriesCandidates(t *testing.T) {
	f := newFixture(t, standard())
	r := run(t, options(t, f.bare(), targetOnly(f)))
	summary := Summary(r)
	if !strings.Contains(summary, "\ntarget-series candidates 1\n") || !strings.Contains(summary, StatusTargetSeries+" flag-removed ") ||
		!strings.Contains(summary, "unreviewed proposals 0, needs review 0, refused 0;") {
		t.Fatalf("summary: %s", summary)
	}
}
