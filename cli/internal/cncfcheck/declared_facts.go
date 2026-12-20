// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// DeclaredFact is what the input declared for one fact that a claim's rule
// reads through its applicability (appliesWhen). The claim holds only while
// that declaration is true: the input is declared, not observed. State is
// the state the input gave the fact (declared, missing, unsupported or
// conflict), or absent when the input does not carry the fact; the value is
// present only for a declared one.
type DeclaredFact struct {
	RuleID    string `json:"ruleId"`
	Side      string `json:"side"`
	Component string `json:"component"`
	FactID    string `json:"factId"`
	State     string `json:"state"`
	BoolValue *bool  `json:"boolValue,omitempty"`
	EnumValue string `json:"enumValue,omitempty"`
}

// declaredFactAbsent is the state of a fact the input does not carry.
const declaredFactAbsent = "absent"

type declaredRuleShape struct {
	ID          string           `json:"id"`
	AppliesWhen []conditionShape `json:"appliesWhen"`
}

type declaredInputShape struct {
	Current  declaredSideShape `json:"current"`
	Proposed declaredSideShape `json:"proposed"`
}

type declaredSideShape struct {
	Components []declaredComponentShape `json:"components"`
}

type declaredComponentShape struct {
	Component string              `json:"component"`
	Facts     []declaredFactShape `json:"facts"`
}

type declaredFactShape struct {
	ID        string `json:"id"`
	State     string `json:"state"`
	BoolValue *bool  `json:"boolValue,omitempty"`
	EnumValue string `json:"enumValue,omitempty"`
}

// declaredFacts lists, per claim in claim order and per applicability of the
// claim's rule in rule order, what the input declared for the applicability's
// fact. rules are the rule documents the claims were evaluated from. A rule
// without an applicability, a claim whose rule is not among them, or an
// input that does not decode adds nothing, so a report without such a claim
// has no member and keeps its bytes.
//
// The input is read from the bytes the engine parsed. The one rewrite before
// evaluation (relnotes_sets.go) changes release-notes set facts only, never
// an enum or bool fact an applicability reads, so the value printed is the
// one the engine evaluated.
func declaredFacts(rules []json.RawMessage, claims []constraintengine.Claim, inputRaw []byte) []DeclaredFact {
	if len(rules) == 0 || len(claims) == 0 {
		return nil
	}
	applicabilities := make(map[string][]conditionShape, len(rules))
	for _, raw := range rules {
		var shape declaredRuleShape
		if json.Unmarshal(raw, &shape) != nil {
			return nil
		}
		applicabilities[shape.ID] = shape.AppliesWhen
	}
	var input declaredInputShape
	decoded := false
	var out []DeclaredFact
	for _, claim := range claims {
		conds := applicabilities[claim.RuleID]
		if len(conds) == 0 {
			continue
		}
		if !decoded {
			if json.Unmarshal(inputRaw, &input) != nil {
				return nil
			}
			decoded = true
		}
		for _, cond := range conds {
			d := DeclaredFact{RuleID: claim.RuleID, Side: cond.Side, Component: cond.Component, FactID: cond.FactID, State: declaredFactAbsent}
			if fact, found := declaredFactOf(input, cond); found {
				d.State, d.BoolValue, d.EnumValue = fact.State, fact.BoolValue, fact.EnumValue
			}
			out = append(out, d)
		}
	}
	return out
}

// declaredFactOf is the fact cond names, as the input declares it.
func declaredFactOf(input declaredInputShape, cond conditionShape) (declaredFactShape, bool) {
	side := input.Current
	if cond.Side == "proposed" {
		side = input.Proposed
	}
	for _, component := range side.Components {
		if component.Component != cond.Component {
			continue
		}
		for _, fact := range component.Facts {
			if fact.ID == cond.FactID {
				return fact, true
			}
		}
	}
	return declaredFactShape{}, false
}
