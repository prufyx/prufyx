// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"regexp"
	"slices"
	"strings"
	"time"
)

// The run registry is the ledger of the operator of the boxes: it says which
// run files were registered to which box instance, under which public alias,
// and when the instance was held. The verify command reads it as a whole before
// it looks at a single run. What it shows is that two run files were registered
// to two box instances by the operator of the boxes, and it is
// not a proof of two machines.
// It names runs by the sha256 of their bytes, never by a path, and it holds no
// real name in this repository: the real registry is private.

const (
	hrSchema     = "prufyx.io/hop-run-registry/v1"
	hrMaxEntries = 4096
	hrMaxRuns    = 4096
)

var (
	hrInstance = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	hrDigest   = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

type hrEntry struct {
	Alias    string   `json:"alias"`
	Instance string   `json:"instance"`
	From     string   `json:"from"`
	Until    string   `json:"until"`
	Runs     []string `json:"runs"`
}

type hrRegistry struct {
	Schema  string    `json:"schema"`
	Writer  string    `json:"writer"`
	Entries []hrEntry `json:"entries"`
}

// hrParse reads the registry bytes under the strict rules and checks the whole
// registry. It returns a closed refusal code, or "" for a registry that holds.
func hrParse(data []byte) (hrRegistry, string) {
	var r hrRegistry
	if hwStrictRead(data, &r) != nil || r.Schema != hrSchema || !hwID.MatchString(r.Writer) || len(r.Entries) == 0 || len(r.Entries) > hrMaxEntries {
		return r, "registry-invalid"
	}
	runs := 0
	for _, e := range r.Entries {
		from, err1 := time.Parse(time.RFC3339, e.From)
		until, err2 := time.Parse(time.RFC3339, e.Until)
		runs += len(e.Runs)
		if !hwID.MatchString(e.Alias) || !hrInstance.MatchString(e.Instance) || err1 != nil || err2 != nil || until.Before(from) || len(e.Runs) == 0 || runs > hrMaxRuns {
			return r, "registry-invalid"
		}
		for _, d := range e.Runs {
			if !hrDigest.MatchString(d) {
				return r, "registry-invalid"
			}
		}
	}
	// An instance identifier is compared without regard to case: Box1 and box1
	// are one instance.
	instanceOf, aliasOf, seen := map[string]string{}, map[string]string{}, map[string]bool{}
	aliases, instances := map[string]int{}, map[string]bool{}
	for _, e := range r.Entries {
		inst := strings.ToLower(e.Instance)
		switch {
		case e.Alias == r.Writer || inst == strings.ToLower(r.Writer):
			return r, "writer-is-alias"
		case slices.Contains(append([]string{inst, e.From, e.Until}, e.Runs...), e.Alias):
			return r, "alias-equals-text"
		case instanceOf[e.Alias] != "" && instanceOf[e.Alias] != inst:
			return r, "alias-has-two-instances"
		case aliasOf[inst] != "" && aliasOf[inst] != e.Alias:
			return r, "instance-shared"
		}
		instanceOf[e.Alias], aliasOf[inst] = inst, e.Alias
		aliases[e.Alias]++
		instances[inst] = true
		for _, d := range e.Runs {
			if seen[d] {
				return r, "run-registered-twice"
			}
			seen[d] = true
		}
	}
	// An alias is never the instance identifier of any entry, and one alias is
	// one entry.
	for _, e := range r.Entries {
		if instances[e.Alias] || aliases[e.Alias] > 1 {
			return r, "alias-equals-text"
		}
	}
	return r, ""
}

// find returns the one entry that lists a run digest, or false.
func (r hrRegistry) find(digest string) (hrEntry, bool) {
	var found hrEntry
	n := 0
	for _, e := range r.Entries {
		for _, d := range e.Runs {
			if d == digest {
				found, n = e, n+1
			}
		}
	}
	return found, n == 1
}

// holds reports whether a time lies inside the window the box was held, ends
// included.
func (e hrEntry) holds(at time.Time) bool {
	from, err1 := time.Parse(time.RFC3339, e.From)
	until, err2 := time.Parse(time.RFC3339, e.Until)
	return err1 == nil && err2 == nil && !at.Before(from) && !at.After(until)
}
