// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"encoding/json"
	"time"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/distribution"
	"github.com/prufyx/prufyx/cli/internal/knowledgeage"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// activeRuleEnds lists the end dates of the entries' active rules. A rule
// whose evidence is withdrawn is not active and never counts; a date that
// does not parse as UTC RFC 3339 was already refused at admission and is
// left out.
func activeRuleEnds(entries []Entry) []time.Time {
	var ends []time.Time
	for _, entry := range entries {
		var shape struct {
			Evidence struct {
				State      string `json:"state"`
				Lease      string `json:"lease"`
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		}
		if json.Unmarshal(entry.Rule, &shape) != nil || shape.Evidence.State != "active" || shape.Evidence.Lease == constraintengine.LeasePinned {
			continue
		}
		if end, err := time.Parse(time.RFC3339, shape.Evidence.ValidUntil); err == nil {
			ends = append(ends, end.UTC())
		}
	}
	return ends
}

// pinnedRuleReviews lists the reviewedAt of the entries' active rules that
// hold a pinned lease: the evidence that does not end on time and is kept
// current by the pinned citation check instead. They are reported apart from
// the end dates and never count as an expiry.
func pinnedRuleReviews(entries []Entry) []time.Time {
	var reviews []time.Time
	for _, entry := range entries {
		var shape struct {
			Evidence struct {
				State      string `json:"state"`
				Lease      string `json:"lease"`
				ReviewedAt string `json:"reviewedAt"`
			} `json:"evidence"`
		}
		if json.Unmarshal(entry.Rule, &shape) != nil || shape.Evidence.State != "active" || shape.Evidence.Lease != constraintengine.LeasePinned {
			continue
		}
		if at, err := time.Parse(time.RFC3339, shape.Evidence.ReviewedAt); err == nil {
			reviews = append(reviews, at.UTC())
		}
	}
	return reviews
}

// sectionEnds lists the end dates of the evidence in one optional pack
// section (line attestations, served-API lists, path policies). An item
// without an evidence state (mechanical evidence) is applicable; an item
// with a state other than "active" is not and never counts. An item whose
// date is missing or not UTC RFC 3339 is an error, so a gate built on this
// fails closed; only a line attestation whose family may omit its end is
// left out.
func sectionEnds(section json.RawMessage) ([]time.Time, error) {
	if len(section) == 0 {
		return nil, nil
	}
	var raws []json.RawMessage
	if err := json.Unmarshal(section, &raws); err != nil {
		return nil, ErrIntegrity
	}
	var ends []time.Time
	for _, raw := range raws {
		var item struct {
			Evidence struct {
				State      string `json:"state"`
				ValidUntil string `json:"validUntil"`
			} `json:"evidence"`
		}
		if json.Unmarshal(raw, &item) != nil {
			return nil, ErrIntegrity
		}
		if item.Evidence.State != "" && item.Evidence.State != "active" {
			continue
		}
		if none, err := lineattest.RecordWithoutEnd(raw); err != nil {
			return nil, ErrIntegrity
		} else if none {
			continue
		}
		end, err := time.Parse(time.RFC3339, item.Evidence.ValidUntil)
		if err != nil {
			return nil, ErrIntegrity
		}
		ends = append(ends, end.UTC())
	}
	return ends, nil
}

// strictRuleEnds is activeRuleEnds, except that an unparseable date is an
// error instead of being left out.
func strictRuleEnds(entries []Entry) ([]time.Time, error) {
	var ends []time.Time
	for _, entry := range entries {
		var shape struct {
			Evidence struct {
				State      string `json:"state"`
				Lease      string `json:"lease"`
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
		// A pinned rule has no end to report: it is counted in its own
		// bucket (pinnedRuleReviews), never as an expiry ten years out.
		if shape.Evidence.Lease == constraintengine.LeasePinned {
			continue
		}
		ends = append(ends, end.UTC())
	}
	return ends, nil
}

// EmbeddedKnowledgeAge is the end dates of the embedded pack's active rules.
func EmbeddedKnowledgeAge() ([]knowledgeage.Source, error) {
	b, err := load()
	if err != nil {
		return nil, err
	}
	return []knowledgeage.Source{{ID: "embedded", Expiries: activeRuleEnds(b.pack.Entries), Pinned: pinnedRuleReviews(b.pack.Entries)}}, nil
}

// EmbeddedEvidenceAge is the end dates of all evidence the embedded pack
// carries: its active rules and its applicable line attestations, served-API
// lists and path policies, everything that makes an answer UNKNOWN or not
// current once it ends. Unlike EmbeddedKnowledgeAge it fails on a date it
// cannot parse, so a release gate built on it fails closed.
func EmbeddedEvidenceAge() ([]knowledgeage.Source, error) {
	b, err := load()
	if err != nil {
		return nil, err
	}
	ends, err := strictRuleEnds(b.pack.Entries)
	if err != nil {
		return nil, err
	}
	for _, section := range []json.RawMessage{b.pack.LineAttestations, b.pack.ServedAPIs, b.pack.PathPolicies} {
		more, err := sectionEnds(section)
		if err != nil {
			return nil, err
		}
		ends = append(ends, more...)
	}
	return []knowledgeage.Source{{ID: "embedded", Expiries: ends, Pinned: pinnedRuleReviews(b.pack.Entries)}}, nil
}

// KnowledgeAge is the end dates of the active rules of the knowledge this
// snapshot serves: the embedded pack, or each opened envelope of a store
// (an envelope shared by several projects is listed once).
func (k *ScanKnowledge) KnowledgeAge() []knowledgeage.Source {
	if k.selected == nil {
		return []knowledgeage.Source{{ID: "embedded", Expiries: activeRuleEnds(k.b.pack.Entries), Pinned: pinnedRuleReviews(k.b.pack.Entries)}}
	}
	seen := map[string]bool{}
	var out []knowledgeage.Source
	for _, b := range k.selected {
		if seen[b.packDigest] {
			continue
		}
		seen[b.packDigest] = true
		out = append(out, knowledgeage.Source{ID: b.packDigest, Expiries: activeRuleEnds(b.pack.Entries), Pinned: pinnedRuleReviews(b.pack.Entries)})
	}
	return knowledgeage.Merge(out)
}

// GuardEnds is the end dates of every piece of evidence in this knowledge that
// keeps an end: active rules, line attestations, served-API lists, path
// policies and distribution records. The --now guard of a scan reads it, and
// an error means no PASS.
func (k *ScanKnowledge) GuardEnds() ([]knowledgeage.Source, error) {
	bundles := []bundle{k.b}
	for _, b := range k.selected {
		bundles = append(bundles, b)
	}
	var out []knowledgeage.Source
	seen := map[string]bool{}
	for _, b := range bundles {
		if k.selected != nil && seen[b.packDigest] {
			continue
		}
		seen[b.packDigest] = true
		ends, err := strictRuleEnds(b.pack.Entries)
		if err != nil {
			return nil, err
		}
		for _, section := range []json.RawMessage{b.pack.LineAttestations, b.pack.ServedAPIs, b.pack.PathPolicies} {
			more, err := sectionEnds(section)
			if err != nil {
				return nil, err
			}
			ends = append(ends, more...)
		}
		more, err := distributionEnds(b.pack.Distributions)
		if err != nil {
			return nil, err
		}
		id := b.packDigest
		if k.selected == nil {
			id = "embedded"
		}
		out = append(out, knowledgeage.Source{ID: id, Expiries: append(ends, more...)})
	}
	return knowledgeage.Merge(out), nil
}

// distributionEnds lists the end dates of the active distribution records and
// applicability statements.
func distributionEnds(section json.RawMessage) ([]time.Time, error) {
	if len(section) == 0 {
		return nil, nil
	}
	parsed, err := distribution.Parse(section)
	if err != nil {
		return nil, ErrIntegrity
	}
	evidence := make([]distribution.Evidence, 0, len(parsed.Records)+len(parsed.Applicability))
	for _, r := range parsed.Records {
		evidence = append(evidence, r.Evidence)
	}
	for _, a := range parsed.Applicability {
		evidence = append(evidence, a.Evidence)
	}
	var ends []time.Time
	for _, e := range evidence {
		if e.State != "active" {
			continue
		}
		end, err := time.Parse(time.RFC3339, e.ValidUntil)
		if err != nil {
			return nil, ErrIntegrity
		}
		ends = append(ends, end.UTC())
	}
	return ends, nil
}

// KnowledgeAge is the end dates of the active rules of the envelope.
func (b ExternalBundle) KnowledgeAge() knowledgeage.Source {
	return knowledgeage.Source{ID: b.bundleDigest, Expiries: activeRuleEnds(b.pack.Entries), Pinned: pinnedRuleReviews(b.pack.Entries)}
}
