// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// EmbeddedEvidenceEntries lists the end dates EmbeddedEvidenceAge reports,
// one entry each, with the entry's kind, identifier and origin. It selects
// the same evidence (active, not pinned rules; applicable section items) and
// fails on anything it cannot read or identify. It is a maintainer view only:
// the release gate does not use it.
func EmbeddedEvidenceEntries() ([]knowledgeage.Entry, error) {
	b, err := load()
	if err != nil {
		return nil, err
	}
	out, err := ruleEntries(b.pack.Entries)
	if err != nil {
		return nil, err
	}
	for _, section := range []struct {
		raw  json.RawMessage
		kind string
	}{
		{b.pack.LineAttestations, knowledgeage.KindLineAttestation},
		{b.pack.ServedAPIs, knowledgeage.KindServedAPIList},
		{b.pack.PathPolicies, knowledgeage.KindPathPolicy},
	} {
		more, err := sectionEntries(section.raw, section.kind)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// ruleEntries is strictRuleEnds with each rule's id and origin. A rule
// without an id is an error. An absent basis is reviewed, as the rule
// contract defines (constraintengine.EffectiveBasis).
func ruleEntries(entries []Entry) ([]knowledgeage.Entry, error) {
	var out []knowledgeage.Entry
	for _, entry := range entries {
		var shape struct {
			ID       string `json:"id"`
			Evidence struct {
				State      string `json:"state"`
				Lease      string `json:"lease"`
				Basis      string `json:"basis"`
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		}
		if json.Unmarshal(entry.Rule, &shape) != nil {
			return nil, ErrIntegrity
		}
		if shape.Evidence.State != "active" {
			continue
		}
		if none, err := constraintengine.RuleWithoutEnd(entry.Rule); err != nil {
			return nil, ErrIntegrity
		} else if none {
			continue
		}
		end, err := time.Parse(time.RFC3339, shape.Evidence.ValidUntil)
		if err != nil {
			return nil, ErrIntegrity
		}
		if shape.Evidence.Lease == constraintengine.LeasePinned {
			continue
		}
		if shape.ID == "" {
			return nil, ErrIntegrity
		}
		out = append(out, knowledgeage.Entry{
			Kind:       knowledgeage.KindRule,
			ID:         shape.ID,
			Origin:     knowledgeage.OriginOfBasis(constraintengine.EffectiveBasis(shape.Evidence.Basis)),
			ValidUntil: end.UTC(),
		})
	}
	return out, nil
}

// sectionEntries is sectionEnds with each item's identifier and origin. A
// line attestation is identified by component, line and fact family, a
// served-API list by component and line, a path policy by component and
// policy; an item missing one of them is an error. A line attestation and a
// served-API list must name their basis (an absent one is unknown); a path
// policy without a basis is reviewed, as its format defines.
func sectionEntries(section json.RawMessage, kind string) ([]knowledgeage.Entry, error) {
	if len(section) == 0 {
		return nil, nil
	}
	var items []struct {
		Component  string `json:"component"`
		Line       string `json:"line"`
		FactFamily string `json:"factFamily"`
		Policy     string `json:"policy"`
		Evidence   struct {
			State      string `json:"state"`
			Basis      string `json:"basis"`
			ValidUntil string `json:"validUntil"`
		} `json:"evidence"`
	}
	if err := json.Unmarshal(section, &items); err != nil {
		return nil, ErrIntegrity
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(section, &raws); err != nil {
		return nil, ErrIntegrity
	}
	var out []knowledgeage.Entry
	for i, item := range items {
		if item.Evidence.State != "" && item.Evidence.State != "active" {
			continue
		}
		if kind == knowledgeage.KindLineAttestation {
			if none, err := lineattest.RecordWithoutEnd(raws[i]); err != nil {
				return nil, ErrIntegrity
			} else if none {
				continue
			}
		}
		end, err := time.Parse(time.RFC3339, item.Evidence.ValidUntil)
		if err != nil {
			return nil, ErrIntegrity
		}
		var parts []string
		basis := item.Evidence.Basis
		switch kind {
		case knowledgeage.KindLineAttestation:
			parts = []string{item.Component, item.Line, item.FactFamily}
		case knowledgeage.KindServedAPIList:
			parts = []string{item.Component, item.Line}
		case knowledgeage.KindPathPolicy:
			parts = []string{item.Component, item.Policy}
			basis = constraintengine.EffectiveBasis(basis)
		default:
			return nil, ErrIntegrity
		}
		for _, part := range parts {
			if part == "" {
				return nil, ErrIntegrity
			}
		}
		out = append(out, knowledgeage.Entry{
			Kind:       kind,
			ID:         strings.Join(parts, " "),
			Origin:     knowledgeage.OriginOfBasis(basis),
			ValidUntil: end.UTC(),
		})
	}
	return out, nil
}
