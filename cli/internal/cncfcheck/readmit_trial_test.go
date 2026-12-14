// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// A report-only dry run of Readmit over every row of the withdrawal table. It
// reads the output directories of "extract run" for the twelve components and
// the embedded pack, calls Readmit for each row, and writes one table. It
// changes nothing and is skipped unless READMIT_TRIAL_DIR names the input.
//
// Layout of READMIT_TRIAL_DIR: run-<id>/{attestations.json,manifest.json,
// covered.json} and rc-<id>.txt for every extractor id crd.version-removal.<id>.
// READMIT_TRIAL_OUT names the file the table is written to (default: the log).

var trialIDs = map[string]string{
	"pkg:github/cert-manager/cert-manager":         "cert-manager",
	"pkg:github/chaosblade-io/chaosblade-operator": "chaosblade-operator",
	"pkg:github/cloudnative-pg/cloudnative-pg":     "cloudnativepg",
	"pkg:github/crossplane/crossplane":             "crossplane",
	"pkg:github/istio/istio":                       "istio",
	"pkg:github/kubernetes-sigs/gateway-api":       "gateway-api",
	"pkg:github/longhorn/longhorn":                 "longhorn",
	"pkg:github/openkruise/kruise":                 "openkruise",
	"pkg:github/ricoberger/vault-secrets-operator": "vault-secrets-operator",
	"pkg:github/rook/rook":                         "rook",
	"pkg:github/strimzi/strimzi-kafka-operator":    "strimzi",
	"pkg:github/velero-io/velero":                  "velero",
}

var trialRefusals = []struct {
	err  error
	name string
}{
	{ErrNotWithdrawn, "ErrNotWithdrawn"}, {ErrInvalidTable, "ErrInvalidTable"}, {ErrChangedKey, "ErrChangedKey"},
	{ErrExtraFields, "ErrExtraFields"}, {ErrInvalidCandidate, "ErrInvalidCandidate"}, {ErrOtherReason, "ErrOtherReason"},
	{ErrEvidenceNotCurrent, "ErrEvidenceNotCurrent"}, {ErrDuplicateID, "ErrDuplicateID"}, {ErrRuleSet, "ErrRuleSet"},
}

func trialRefusalName(err error) string {
	for _, r := range trialRefusals {
		if errors.Is(err, r.err) {
			return r.name
		}
	}
	return "other: " + err.Error()
}

type trialPair struct {
	Attestation struct {
		Line   string `json:"line"`
		Reason string `json:"reason"`
		Status string `json:"status"`
	} `json:"attestation"`
	From   string `json:"from"`
	To     string `json:"to"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type trialManifest struct {
	DerivedAt string                     `json:"derivedAt"`
	Extractor constraintengine.Extractor `json:"extractor"`
	Pairs     []trialPair                `json:"pairs"`
}

type trialNote struct {
	Code   string `json:"code"`
	RuleID string `json:"ruleId"`
	To     string `json:"to"`
}

func trialReasonCode(p trialPair) string {
	r := p.Attestation.Reason
	switch {
	case p.Status == "withheld":
		return "PAIR_WITHHELD: " + p.Reason
	case strings.Contains(r, "anchor pair only"):
		return "LINE_ANCHOR_ONLY (a rule holds for the anchor pair only)"
	case strings.Contains(r, "does not establish the whole lines"):
		return "WHOLE_LINE_NOT_ESTABLISHED: " + strings.TrimPrefix(r, "the derivation does not establish the whole lines: ")
	case r == "":
		return "NOT_ATTESTED (no reason recorded), pair status " + p.Status
	}
	return "NOT_ATTESTED: " + r
}

func TestReadmitTrial42(t *testing.T) {
	dir := os.Getenv("READMIT_TRIAL_DIR")
	if dir == "" {
		t.Skip("READMIT_TRIAL_DIR not set")
	}
	b, err := load()
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	rules := b.packRules()
	var pack []lineattest.LineAttestation
	if len(b.pack.LineAttestations) > 0 {
		if pack, err = lineattest.Parse(b.pack.LineAttestations); err != nil {
			t.Fatalf("pack attestations: %v", err)
		}
	}
	byKey, byID, err := lineattest.RulesByScope(rules)
	if err != nil {
		t.Fatalf("rules by scope: %v", err)
	}
	state := map[string]string{}
	for _, raw := range rules {
		var r struct {
			ID       string `json:"id"`
			Evidence struct {
				State string `json:"state"`
			} `json:"evidence"`
		}
		if json.Unmarshal(raw, &r) == nil {
			state[r.ID] = r.Evidence.State
		}
	}

	comps := make([]string, 0, len(withdrawnLineReviews))
	for c := range withdrawnLineReviews {
		comps = append(comps, c)
	}
	sort.Strings(comps)

	var table []WithdrawnLine
	for _, c := range comps {
		for _, l := range withdrawnLineReviews[c] {
			prev, _ := lineattest.PreviousLine(c, l)
			table = append(table, WithdrawnLine{Key: lineattest.Key{Component: c, Line: l, Family: lineattest.FamilyCustomResourceVersions}, PreviousLine: prev, Reason: ReasonExtractorDrift, WithdrawnAt: reviewWithdrawnAt})
		}
	}
	if len(table) != 42 {
		t.Fatalf("table has %d rows, want 42", len(table))
	}

	var sb strings.Builder
	sb.WriteString("component\tline\trun\tattests-now\twhy-not\tskipped-twin-note\treadmit\tcand-ruleIds\tpack-rules-for-scope\twithdrawn-twins\tpublic-effect\n")
	counts := map[string]int{}
	for _, row := range table {
		id := trialIDs[row.Key.Component]
		short := strings.TrimPrefix(row.Key.Component, "pkg:github/")
		cols := []string{short, row.Key.Line}
		rcRaw, rcErr := os.ReadFile(filepath.Join(dir, "rc-"+id+".txt"))
		rc := strings.TrimSpace(string(rcRaw))
		if rcErr != nil || rc != "0" {
			cols = append(cols, "rc="+rc, "no", "RUN_DID_NOT_COMPLETE (rc "+rc+"); see run log", "-", "not run", "-", "-", "-", "none (stays UNKNOWN)")
			counts["no:RUN_DID_NOT_COMPLETE"]++
			sb.WriteString(strings.Join(cols, "\t") + "\n")
			continue
		}
		run := filepath.Join(dir, "run-"+id)
		var man trialManifest
		mraw, err := os.ReadFile(filepath.Join(run, "manifest.json"))
		if err != nil || json.Unmarshal(mraw, &man) != nil {
			t.Fatalf("manifest of %s: %v", id, err)
		}
		var cands []json.RawMessage
		// A run that attests nothing writes no attestations file.
		araw, err := os.ReadFile(filepath.Join(run, "attestations.json"))
		if errors.Is(err, os.ErrNotExist) {
			err = nil
		} else if err == nil {
			err = json.Unmarshal(araw, &cands)
		}
		if err != nil {
			t.Fatalf("attestations of %s: %v", id, err)
		}
		var notes struct {
			Notes []trialNote `json:"notes"`
		}
		if craw, err := os.ReadFile(filepath.Join(run, "covered.json")); err == nil {
			_ = json.Unmarshal(craw, &notes)
		}
		skipped := []string{}
		for _, n := range notes.Notes {
			if l, ok := lineattest.LineOf(strings.TrimPrefix(n.To, "v")); ok && l == row.Key.Line {
				skipped = append(skipped, n.Code+" "+n.RuleID)
			}
		}
		skip := "-"
		if len(skipped) > 0 {
			skip = strings.Join(skipped, "; ")
		}

		var cand json.RawMessage
		for _, c := range cands {
			var k struct {
				Component  string `json:"component"`
				Line       string `json:"line"`
				FactFamily string `json:"factFamily"`
			}
			if json.Unmarshal(c, &k) == nil && k.Component == row.Key.Component && k.Line == row.Key.Line && k.FactFamily == row.Key.Family {
				cand = c
			}
		}
		if cand == nil {
			why := "NO_PAIR_FOR_LINE (the run has no pair that ends on this line)"
			for _, p := range man.Pairs {
				if p.Attestation.Line == row.Key.Line {
					why = trialReasonCode(p)
				}
			}
			cols = append(cols, "rc=0", "no", why, skip, "not run (no candidate)", "-", "-", "-", "none (stays UNKNOWN)")
			counts["no:"+strings.SplitN(why, ":", 2)[0]]++
			sb.WriteString(strings.Join(cols, "\t") + "\n")
			continue
		}

		var parsed struct {
			RuleIDs []string `json:"ruleIds"`
		}
		_ = json.Unmarshal(cand, &parsed)
		packIDs := byKey[row.Key]
		var twins []string
		for _, rid := range packIDs {
			if state[rid] == "withdrawn" {
				twins = append(twins, rid)
			}
		}
		_ = byID
		now, err := constraintengine.ParseUTC(man.DerivedAt)
		if err != nil {
			t.Fatalf("derivedAt of %s: %v", id, err)
		}
		res, rerr := Readmit(ReadmitInput{Withdrawn: table, Pack: pack, Rules: rules, Candidate: cand, Extractor: man.Extractor, Now: now})
		outcome := "ADMISSIBLE"
		if rerr != nil {
			outcome = "REFUSED " + trialRefusalName(rerr)
		} else if res.Unchanged {
			outcome = "ADMISSIBLE (no-op, pack holds it)"
		}
		effect := "possible: no rule in the pack for the scope, the line would be attested with an empty list (INFER)"
		switch {
		case len(twins) > 0:
			effect = "no: lists a withdrawn twin, the hop stays a gap, UNKNOWN (INFER)"
		case len(packIDs) > 0:
			effect = "possible: active rules only (INFER)"
		}
		if rerr != nil {
			effect = "none (refused)"
			counts["refused:"+trialRefusalName(rerr)]++
		} else {
			counts["admissible"]++
			if len(twins) > 0 {
				counts["admissible-with-withdrawn-twin"]++
			} else if len(packIDs) == 0 {
				counts["admissible-empty-list"]++
			} else {
				counts["admissible-active-rules"]++
			}
		}
		cols = append(cols, "rc=0", "yes", "-", skip, outcome, fmt.Sprint(len(parsed.RuleIDs)), fmt.Sprint(len(packIDs)), fmt.Sprint(len(twins)), effect)
		sb.WriteString(strings.Join(cols, "\t") + "\n")
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	sb.WriteString("\nTOTALS\n")
	for _, k := range keys {
		sb.WriteString(fmt.Sprintf("%s\t%d\n", k, counts[k]))
	}
	if out := os.Getenv("READMIT_TRIAL_OUT"); out != "" {
		if err := os.WriteFile(out, []byte(sb.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Log("\n" + sb.String())
}
