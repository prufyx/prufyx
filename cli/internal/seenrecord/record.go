// SPDX-License-Identifier: AGPL-3.0-only

// Package seenrecord reads records of what was seen on a test cluster and
// makes the words that would be printed for them. A record is an observation:
// never a verdict, never a PASS, never a BLOCKED. No command imports this
// package.
package seenrecord

import "errors"

// ErrRefused reports a record that is not exactly of the known form.
var ErrRefused = errors.New("seen record refused")

const (
	fileMax     = 64 << 10
	findingsMax = 20
)

// Record is one record that passed Parse. Only Parse makes one that says
// anything.
type Record struct{}

// Parse returns the record of data, or ErrRefused.
func Parse(data []byte) (Record, error) { return Record{}, ErrRefused }

// ParseSet returns every record, or ErrRefused when any one is refused.
func ParseSet(files ...[]byte) ([]Record, error) { return nil, ErrRefused }

// Step is one component going from one exact version to another.
type Step struct{ Project, From, To string }

// Object is one object found in the user's files. StoredVersions is what a
// definition's status lists, empty when the files do not say.
type Object struct {
	File, APIVersion, Kind, Name string
	StoredVersions               []string
}

// Finding is words to print. It carries no verdict.
type Finding struct {
	Words       string
	Conditional bool
}

// Findings returns what the records say about exactly this step.
func Findings(records []Record, step Step, objects []Object) []Finding { return nil }
