// SPDX-License-Identifier: AGPL-3.0-only

package projectcheck

import (
	"encoding/json"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
)

// EmbeddedKnowledgeEntries lists the end dates EmbeddedKnowledgeAge reports,
// one entry each, with the rule's id and origin (an absent basis is
// reviewed, as the rule contract defines). It selects the same rules and
// fails on a selected rule without an id. It is a maintainer view only: the
// release gate does not use it.
func EmbeddedKnowledgeEntries() ([]knowledgeage.Entry, error) {
	b, err := load()
	if err != nil {
		return nil, err
	}
	return knowledgeEntries(b.pack.Entries)
}

func knowledgeEntries(entries []entry) ([]knowledgeage.Entry, error) {
	var out []knowledgeage.Entry
	for _, e := range entries {
		var shape struct {
			ID       string `json:"id"`
			Evidence struct {
				State      string `json:"state"`
				Basis      string `json:"basis"`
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
		if shape.ID == "" {
			return nil, ErrIntegrity
		}
		out = append(out, knowledgeage.Entry{
			Kind:       knowledgeage.KindProjectRule,
			ID:         shape.ID,
			Origin:     knowledgeage.OriginOfBasis(constraintengine.EffectiveBasis(shape.Evidence.Basis)),
			ValidUntil: end.UTC(),
		})
	}
	return out, nil
}
