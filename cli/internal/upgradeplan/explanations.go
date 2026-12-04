// SPDX-License-Identifier: AGPL-3.0-only

package upgradeplan

import (
	"fmt"

	"github.com/prufyx/prufyx/cli/internal/providerfacts"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

const partialEvidenceNote = "Endpoints identify cited evidence; they do not establish upgrade steps or sequencing."

// Explanation carries all stage evidence except its execution index and order.
// OriginalIndex identifies its location before projection, for provenance only.
type Explanation struct {
	OriginalIndex        int                     `json:"originalIndex"`
	Scope                string                  `json:"scope"`
	Note                 string                  `json:"note"`
	Component            string                  `json:"component"`
	From                 string                  `json:"from"`
	To                   string                  `json:"to"`
	InputDigest          string                  `json:"inputDigest,omitempty"`
	EngineContractDigest string                  `json:"engineContractDigest,omitempty"`
	NoticeEvidence       []scanreport.Notice     `json:"noticeEvidence,omitempty"`
	HopStatus            string                  `json:"hopStatus"`
	Verdict              string                  `json:"verdict"`
	Findings             []Finding               `json:"findings"`
	Unsupported          []Finding               `json:"unsupported"`
	Notices              []string                `json:"notices"`
	Reasons              []string                `json:"reasons"`
	Gaps                 []Gap                   `json:"gaps"`
	WholeUpgrade         bool                    `json:"wholeUpgrade,omitempty"`
	Provider             []providerfacts.Finding `json:"provider,omitempty"`
}

// projectExplanations runs only after aggregation and provider placement. It
// changes presentation collections and counts, never verdicts or evidence.
func projectExplanations(plan *Plan, components int) {
	partial := map[string]bool{}
	for i := range plan.Routes {
		r := &plan.Routes[i]
		if r.Jump != nil && r.Jump.Scope == scanreport.ChangeListPartialScope {
			partial[r.Component] = true
			r.Stops = []string{}
			r.HopTable = nil
			r.Hops = 0
		}
	}
	if len(partial) == 0 {
		return
	}
	stages := make([]Stage, 0, len(plan.Stages))
	for _, s := range plan.Stages {
		if partial[s.Component] {
			plan.Explanations = append(plan.Explanations, Explanation{
				OriginalIndex: s.Index, Scope: scanreport.ChangeListPartialScope, Note: partialEvidenceNote,
				Component: s.Component, From: s.From, To: s.To, InputDigest: s.InputDigest,
				EngineContractDigest: s.EngineContractDigest, NoticeEvidence: s.NoticeEvidence,
				HopStatus: s.HopStatus, Verdict: s.Verdict, Findings: s.Findings, Unsupported: s.Unsupported,
				Notices: s.Notices, Reasons: s.Reasons, Gaps: s.Gaps, WholeUpgrade: s.WholeUpgrade, Provider: s.Provider,
			})
			continue
		}
		s.Index = len(stages) + 1
		stages = append(stages, s)
	}
	plan.Stages = stages
	counts := map[string]int{}
	for _, s := range stages {
		counts[s.Verdict]++
	}
	plan.Undecided = len(stages) - counts[VerdictPass]
	plan.Headline = fmt.Sprintf("Upgrade plan: %d components, %d hops in %d stages; %d partial evidence records. Verdict: %s (stages: BLOCKED %d, UNSUPPORTED %d, UNKNOWN %d, PASS %d).",
		components, hopCount(plan.Routes), len(stages), len(plan.Explanations), plan.Verdict,
		counts[VerdictBlocked], counts[VerdictUnsupported], counts[VerdictUnknown], counts[VerdictPass])
	plan.Notes = append(plan.Notes, "The complete verdict includes partial evidence; stage counts exclude it. An empty stages array does not establish PASS.")
}
