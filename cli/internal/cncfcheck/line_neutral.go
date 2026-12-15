// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import (
	"fmt"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// The line-neutral table names the bundle facts whose meaning does not depend
// on which patch of a release line is being read: they are what the operator
// declares about the environment (its identity or its intent), not behaviour of
// one version. The range proposer reads the table, and only the table, to
// evaluate a conditional rule on a whole line.
//
// An absent fact is not line-neutral. The table is code, with no logic: it is
// a gate path, so every change needs the owner approval of its exact bytes.
// It is no field of constraintengine.FactDefinition and no part of the
// registry digest, so it moves no pack and no replay contract. An entry makes
// no compatibility claim and moves no pair by itself.

// LineNeutralClass is the closed set of reasons a fact may be declared
// line-neutral.
type LineNeutralClass string

const (
	// ClassDeclaredIdentity: the operator states what the deployed thing is.
	ClassDeclaredIdentity LineNeutralClass = "declared-identity"
	// ClassDeclaredIntent: the operator states what the deployment is meant to do.
	ClassDeclaredIntent LineNeutralClass = "declared-intent"
	// ClassDeclaredInputPresence: the operator states that an input is present.
	ClassDeclaredInputPresence LineNeutralClass = "declared-input-presence"
)

// LineNeutralKey names one fact. A struct, never a joined string: a component
// holds slashes, so a joined key could collide with another fact.
type LineNeutralKey struct{ Component, FactID string }

// LineNeutralEntry is the class of a declaration and a one-line reason.
type LineNeutralEntry struct {
	Class  LineNeutralClass
	Reason string
}

// LineNeutralFact is one validated entry.
type LineNeutralFact struct {
	Key   LineNeutralKey
	Entry LineNeutralEntry
}

// lineNeutralTable is the reviewed table. Not here on purpose: fluentd
// component.fluentd.current_default_used, whose "reviewed current default" is
// not shown to read the same on every tag of a line.
var lineNeutralTable = map[LineNeutralKey]LineNeutralEntry{
	{"pkg:github/falcosecurity/falco", "component.falco.distribution"}: {
		ClassDeclaredIdentity, "the operator states whether the build is the official upstream one"},
	{"pkg:github/falcosecurity/falco", "component.falco.execution_surface"}: {
		ClassDeclaredIdentity, "the operator states which program runs the rules"},
	{"pkg:github/jaegertracing/jaeger", "component.jaeger.explicit_config_provided"}: {
		ClassDeclaredInputPresence, "the caller states that an explicit storage configuration was supplied; it reads the same on every tag of the line"},
	{"pkg:github/jaegertracing/jaeger", "component.jaeger.non_memory_storage_required"}: {
		ClassDeclaredIntent, "the operator states that storage other than memory is required"},
	{"pkg:github/jaegertracing/jaeger", "component.jaeger.official_jaeger_distribution"}: {
		ClassDeclaredIdentity, "the operator states whether the distribution is the official one"},
}

func lessKey(a, b LineNeutralKey) bool {
	if a.Component != b.Component {
		return a.Component < b.Component
	}
	return a.FactID < b.FactID
}

// ValidateLineNeutral refuses a table with an entry that names a fact or a
// component the registry does not hold, a fact that is not a bool or an enum, a
// class outside the closed set, or an empty or multi-line reason. A stale entry
// therefore fails loudly instead of declaring nothing.
func ValidateLineNeutral(table map[LineNeutralKey]LineNeutralEntry, defs []constraintengine.FactDefinition) error {
	byID := map[string]constraintengine.FactDefinition{}
	for _, d := range defs {
		byID[d.ID] = d
	}
	keys := make([]LineNeutralKey, 0, len(table))
	for k := range table {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return lessKey(keys[i], keys[j]) })
	for _, k := range keys {
		e := table[k]
		name := fmt.Sprintf("line-neutral entry %q of %q", k.FactID, k.Component)
		d, ok := byID[k.FactID]
		switch {
		case k.Component == "" || k.FactID == "":
			return fmt.Errorf("%s: empty component or fact id", name)
		case !ok:
			return fmt.Errorf("%s: the registry holds no such fact", name)
		case d.Component != k.Component:
			return fmt.Errorf("%s: the registry holds this fact for component %q", name, d.Component)
		case d.Type != constraintengine.FactBool && d.Type != constraintengine.FactEnum:
			return fmt.Errorf("%s: only a bool or enum fact can be declared", name)
		case e.Class != ClassDeclaredIdentity && e.Class != ClassDeclaredIntent && e.Class != ClassDeclaredInputPresence:
			return fmt.Errorf("%s: class %q is not in the closed set", name, e.Class)
		case strings.TrimSpace(e.Reason) == "" || strings.ContainsAny(e.Reason, "\r\n"):
			return fmt.Errorf("%s: the reason must be one non-empty line", name)
		}
	}
	return nil
}

// LineNeutralFacts returns the reviewed table in key order after checking every
// entry against this build's compiled registry. A stale or unknown entry is an
// error, not a skipped entry.
func LineNeutralFacts() ([]LineNeutralFact, error) {
	if err := ValidateLineNeutral(lineNeutralTable, compiledDefinitions()); err != nil {
		return nil, err
	}
	out := make([]LineNeutralFact, 0, len(lineNeutralTable))
	for k, e := range lineNeutralTable {
		out = append(out, LineNeutralFact{Key: k, Entry: e})
	}
	sort.Slice(out, func(i, j int) bool { return lessKey(out[i].Key, out[j].Key) })
	return out, nil
}
