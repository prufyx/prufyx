// SPDX-License-Identifier: AGPL-3.0-only

package cncfcheck

import "github.com/prufyx/prufyx/cli/internal/constraintengine"

// LineNeutralClass is the closed set of reasons a fact may be declared
// line-neutral.
type LineNeutralClass string

const (
	ClassDeclaredIdentity      LineNeutralClass = "declared-identity"
	ClassDeclaredIntent        LineNeutralClass = "declared-intent"
	ClassDeclaredInputPresence LineNeutralClass = "declared-input-presence"
)

// LineNeutralKey names one fact. A struct, never a joined string.
type LineNeutralKey struct{ Component, FactID string }

// LineNeutralEntry is the class of a declaration and a one-line reason.
type LineNeutralEntry struct {
	Class  LineNeutralClass
	Reason string
}

// LineNeutralFact is one validated entry, in key order.
type LineNeutralFact struct {
	Key   LineNeutralKey
	Entry LineNeutralEntry
}

// lineNeutralTable is stubbed empty.
var lineNeutralTable = map[LineNeutralKey]LineNeutralEntry{}

// ValidateLineNeutral is stubbed: it checks nothing.
func ValidateLineNeutral(table map[LineNeutralKey]LineNeutralEntry, defs []constraintengine.FactDefinition) error {
	return nil
}

// lessKey is stubbed.
func lessKey(a, b LineNeutralKey) bool { return false }

// LineNeutralFacts is stubbed: it returns nothing.
func LineNeutralFacts() ([]LineNeutralFact, error) { return nil, nil }
