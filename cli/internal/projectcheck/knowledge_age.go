// SPDX-License-Identifier: AGPL-3.0-only

package projectcheck

import (
	"encoding/json"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

// EmbeddedKnowledgeAge is the end dates of the embedded project pack's active
// rules that have one. A rule whose evidence is not active never counts, as at
// run time.
func EmbeddedKnowledgeAge() ([]knowledgeage.Source, error) {
	b, err := load()
	if err != nil {
		return nil, err
	}
	ends, err := ruleEnds(b.pack.Entries)
	if err != nil {
		return nil, err
	}
	return []knowledgeage.Source{{ID: "embedded-projects", Expiries: ends}}, nil
}

// ruleEnds fails on a missing or unreadable end of a rule that needs one.
func ruleEnds(entries []entry) ([]time.Time, error) {
	var ends []time.Time
	for _, e := range entries {
		var shape struct {
			Evidence struct {
				State      string `json:"state"`
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		}
		if json.Unmarshal(e.Rule, &shape) != nil || shape.Evidence.State != "active" {
			continue
		}
		if none, err := constraintengine.RuleWithoutEnd(e.Rule); err != nil {
			return nil, ErrIntegrity
		} else if none {
			continue
		}
		end, err := time.Parse(time.RFC3339, shape.Evidence.ValidUntil)
		if err != nil {
			return nil, ErrIntegrity
		}
		ends = append(ends, end.UTC())
	}
	return ends, nil
}
