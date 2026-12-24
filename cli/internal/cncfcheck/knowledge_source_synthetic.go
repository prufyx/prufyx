// SPDX-License-Identifier: AGPL-3.0-only

//go:build prufyx_synthetic_knowledge

package cncfcheck

import (
	"encoding/json"
	"sort"
	"strings"
	"sync"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// This file is compiled only with the prufyx_synthetic_knowledge build tag,
// which no release build sets. It lets end-to-end tests run the real command
// routes against synthetic rules and facts that are never published.

// load memoizes the bundle per generation: every UseSynthetic* call and every
// restore bumps the generation, so a cached production bundle never reaches a
// synthetic run (nor the reverse), while loads inside one generation share one
// parse and strict validation of the pack and registry.
func load() (bundle, error) {
	syntheticKnowledge.Lock()
	if syntheticKnowledge.memo == nil || syntheticKnowledge.memoGeneration != syntheticKnowledge.generation {
		syntheticKnowledge.memo = &bundleMemo{}
		syntheticKnowledge.memoGeneration = syntheticKnowledge.generation
	}
	memo := syntheticKnowledge.memo
	syntheticKnowledge.Unlock()
	return memo.get(loadUncached)
}

var syntheticKnowledge struct {
	sync.Mutex
	pack           []byte
	definitions    []constraintengine.FactDefinition
	generation     uint64
	memo           *bundleMemo
	memoGeneration uint64
}

func packagedRulePack() ([]byte, error) {
	syntheticKnowledge.Lock()
	defer syntheticKnowledge.Unlock()
	if syntheticKnowledge.pack != nil {
		return append([]byte(nil), syntheticKnowledge.pack...), nil
	}
	return packagedFiles.ReadFile("data/rules.json")
}

func additionalDefinitions() []constraintengine.FactDefinition {
	syntheticKnowledge.Lock()
	defer syntheticKnowledge.Unlock()
	return append([]constraintengine.FactDefinition(nil), syntheticKnowledge.definitions...)
}

// UseSyntheticKnowledge adds definitions to the compiled registry and entries
// to the embedded pack, under revision "synthetic-test-only", until the
// returned restore function runs. The resulting knowledge must pass every
// check the embedded knowledge passes.
func UseSyntheticKnowledge(definitions []constraintengine.FactDefinition, entries []Entry) (func(), error) {
	return UseSyntheticRecords(definitions, entries, SyntheticRecords{})
}

// SyntheticRecords are the optional record sections of a synthetic pack, as
// raw JSON documents (line attestations, upgrade-path policies, served-API
// lists). Each is admitted by exactly the checks the embedded pack's
// sections pass; a section that fails them makes UseSyntheticRecords fail.
type SyntheticRecords struct {
	LineAttestations json.RawMessage
	PathPolicies     json.RawMessage
	ServedAPIs       json.RawMessage
}

// UseSyntheticRecords is UseSyntheticKnowledge with record sections added to
// the pack, so a test can run the real loader, the real scan and the real
// pack schema level over knowledge that is never published.
func UseSyntheticRecords(definitions []constraintengine.FactDefinition, entries []Entry, records SyntheticRecords) (func(), error) {
	return useSynthetic(definitions, entries, records, false)
}

// UseSyntheticKnowledgeReplacing is UseSyntheticKnowledge where a synthetic
// custom-resource version-removal entry (rule id containing
// ".crd-version-removal.") whose rule id the embedded pack already holds
// replaces that entry instead of colliding with it: a test that re-derives
// a published rule (under its own derivation time) evaluates its own
// derivation, not both. Any other entry is refused (ErrInvalid); no other
// embedded entry is removed.
func UseSyntheticKnowledgeReplacing(definitions []constraintengine.FactDefinition, entries []Entry) (func(), error) {
	return useSynthetic(definitions, entries, SyntheticRecords{}, true)
}

func useSynthetic(definitions []constraintengine.FactDefinition, entries []Entry, records SyntheticRecords, replace bool) (func(), error) {
	raw, err := packagedFiles.ReadFile("data/rules.json")
	if err != nil {
		return nil, err
	}
	var pack rulePack
	if err := strictJSON(raw, &pack); err != nil {
		return nil, err
	}
	if replace {
		synthetic := map[string]bool{}
		for _, entry := range entries {
			var shape struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(entry.Rule, &shape); err != nil || !strings.Contains(shape.ID, ".crd-version-removal.") {
				return nil, ErrInvalid
			}
			synthetic[shape.ID] = true
		}
		kept := make([]Entry, 0, len(pack.Entries))
		for _, entry := range pack.Entries {
			var shape struct {
				ID string `json:"id"`
			}
			if err := json.Unmarshal(entry.Rule, &shape); err != nil {
				return nil, ErrInvalid
			}
			if !synthetic[shape.ID] {
				kept = append(kept, entry)
			}
		}
		pack.Entries = kept
	}
	pack.Entries = append(pack.Entries, entries...)
	return installSyntheticPack(pack, definitions, records)
}

// UseSyntheticCrossingReplacement is a test-only in-place widening fixture.
// It requires the exact compiled old entry, one occurrence, the same rule ID,
// and identical canonical content after removing the one added crossing field.
// Production admission and overlap checks remain unchanged.
func UseSyntheticCrossingReplacement(before, after Entry, records SyntheticRecords) (func(), error) {
	beforeID, err := ruleEntryID(before)
	if err != nil {
		return nil, ErrInvalid
	}
	afterID, err := ruleEntryID(after)
	if err != nil || beforeID != afterID {
		return nil, ErrInvalid
	}
	var oldRule, newRule map[string]json.RawMessage
	if json.Unmarshal(before.Rule, &oldRule) != nil || json.Unmarshal(after.Rule, &newRule) != nil {
		return nil, ErrInvalid
	}
	if _, present := oldRule["crossing"]; present {
		return nil, ErrInvalid
	}
	added, present := newRule["crossing"]
	if !present || string(added) == "null" {
		return nil, ErrInvalid
	}
	delete(newRule, "crossing")
	unchanged := after
	unchanged.Rule, err = json.Marshal(newRule)
	if err != nil || canonicalEntry(unchanged) != canonicalEntry(before) {
		return nil, ErrInvalid
	}
	raw, err := packagedFiles.ReadFile("data/rules.json")
	if err != nil {
		return nil, err
	}
	var pack rulePack
	if strictJSON(raw, &pack) != nil {
		return nil, ErrInvalid
	}
	count := 0
	for i, e := range pack.Entries {
		id, err := ruleEntryID(e)
		if err != nil {
			return nil, ErrInvalid
		}
		if id == beforeID {
			count++
			if canonicalEntry(e) != canonicalEntry(before) {
				return nil, ErrIntegrity
			}
			pack.Entries[i] = after
		}
	}
	if count != 1 {
		return nil, ErrInvalid
	}
	return installSyntheticPack(pack, nil, records)
}

// UseSyntheticRangeWidening is a test-only in-place widening fixture for
// reviewed ranges. Every given entry must be an embedded entry, without a
// range, to which only a range was added. The embedded pack's record sections
// are kept, and nothing else changes.
func UseSyntheticRangeWidening(widened []Entry) (func(), error) {
	raw, err := packagedFiles.ReadFile("data/rules.json")
	if err != nil {
		return nil, err
	}
	var pack rulePack
	if strictJSON(raw, &pack) != nil || len(widened) == 0 {
		return nil, ErrInvalid
	}
	for _, after := range widened {
		afterID, err := ruleEntryID(after)
		if err != nil {
			return nil, ErrInvalid
		}
		var rule map[string]json.RawMessage
		if json.Unmarshal(after.Rule, &rule) != nil {
			return nil, ErrInvalid
		}
		if added, present := rule["range"]; !present || string(added) == "null" {
			return nil, ErrInvalid
		}
		delete(rule, "range")
		unchanged := after
		if unchanged.Rule, err = json.Marshal(rule); err != nil {
			return nil, ErrInvalid
		}
		count := 0
		for i, e := range pack.Entries {
			id, err := ruleEntryID(e)
			if err != nil {
				return nil, ErrInvalid
			}
			if id == afterID {
				if canonicalEntry(e) != canonicalEntry(unchanged) {
					return nil, ErrIntegrity
				}
				count++
				pack.Entries[i] = after
			}
		}
		if count != 1 {
			return nil, ErrInvalid
		}
	}
	return installSyntheticPack(pack, nil, SyntheticRecords{LineAttestations: pack.LineAttestations, PathPolicies: pack.PathPolicies, ServedAPIs: pack.ServedAPIs})
}

func installSyntheticPack(pack rulePack, definitions []constraintengine.FactDefinition, records SyntheticRecords) (func(), error) {
	pack.LineAttestations, pack.PathPolicies, pack.ServedAPIs = records.LineAttestations, records.PathPolicies, records.ServedAPIs
	ruleIDs := make([]string, len(pack.Entries))
	for index, entry := range pack.Entries {
		var shape struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(entry.Rule, &shape); err != nil {
			return nil, ErrInvalid
		}
		ruleIDs[index] = shape.ID
	}
	sort.Sort(entriesByRuleID{pack.Entries, ruleIDs})
	registry, err := constraintengine.NewCompiledRegistry(append(packagedDefinitions(), definitions...))
	if err != nil {
		return nil, err
	}
	rules := make([]json.RawMessage, 0, len(pack.Entries))
	for _, entry := range pack.Entries {
		rules = append(rules, entry.Rule)
	}
	schema, err := requiredPackSchema(pack)
	if err != nil {
		return nil, err
	}
	pack.Schema = schema
	pack.Revision, pack.RegistryDigest = "synthetic-test-only", registry.Digest()
	encoded, err := json.Marshal(pack)
	if err != nil {
		return nil, err
	}
	restore := func() {
		syntheticKnowledge.Lock()
		syntheticKnowledge.pack, syntheticKnowledge.definitions = nil, nil
		syntheticKnowledge.generation++
		syntheticKnowledge.Unlock()
	}
	syntheticKnowledge.Lock()
	syntheticKnowledge.pack, syntheticKnowledge.definitions = encoded, append([]constraintengine.FactDefinition(nil), definitions...)
	syntheticKnowledge.generation++
	syntheticKnowledge.Unlock()
	if _, err := load(); err != nil {
		restore()
		return nil, err
	}
	return restore, nil
}

type entriesByRuleID struct {
	entries []Entry
	ids     []string
}

func (s entriesByRuleID) Len() int           { return len(s.entries) }
func (s entriesByRuleID) Less(i, j int) bool { return s.ids[i] < s.ids[j] }
func (s entriesByRuleID) Swap(i, j int) {
	s.entries[i], s.entries[j] = s.entries[j], s.entries[i]
	s.ids[i], s.ids[j] = s.ids[j], s.ids[i]
}
