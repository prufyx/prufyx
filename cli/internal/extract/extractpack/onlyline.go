// SPDX-License-Identifier: AGPL-3.0-only

package extractpack

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/lineattest"
)

// ErrOnlyLine marks a refused --only-line: it was not asked with a renewal, it
// names a line the run does not carry, or a named line has nothing to renew.
var ErrOnlyLine = errors.New("extract apply: --only-line refused")

// lineID names a line the way --only-line does: "<component> <line>".
func lineID(component, line string) string { return component + " " + line }

// restrictTo keeps, of the run, only the attestations of the named lines and
// the rules tied to them. A rule is tied to a line by the scope the pack's own
// attestation check uses (lineattest.ScopeOf: its subject component and the
// line of its target release); a rule with no scope cannot be tied to a line
// and is never part of a filtered renewal. It returns the line of every kept
// rule, and refuses a name the run carries no attestation or rule for.
func (r *Run) restrictTo(lines []string) (map[string]string, error) {
	want := map[string]bool{}
	for _, l := range lines {
		want[l] = true
	}
	known := map[string]bool{}
	for _, a := range r.Attestations {
		known[lineID(a.Component, a.Line)] = true
	}
	ruleLine := map[string]string{}
	kept := r.Entries[:0:0]
	for _, e := range r.Entries {
		var one struct {
			Rule json.RawMessage `json:"rule"`
		}
		if err := json.Unmarshal(e, &one); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRun, err)
		}
		s, err := lineattest.ScopeOf(one.Rule)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrRun, err)
		}
		if s.Line == "" {
			continue
		}
		id := lineID(s.Component, s.Line)
		known[id] = true
		if want[id] {
			ruleLine[s.ID] = id
			kept = append(kept, e)
		}
	}
	for l := range want {
		if !known[l] {
			return nil, fmt.Errorf("%w: the run carries no line %q (a line is named \"<component> <line>\")", ErrOnlyLine, l)
		}
	}
	r.Entries = kept
	atts := r.Attestations[:0:0]
	for _, a := range r.Attestations {
		if want[lineID(a.Component, a.Line)] {
			atts = append(atts, a)
		}
	}
	r.Attestations = atts
	return ruleLine, nil
}

// allRenewed refuses when a named line had nothing renewed: no silent skip.
func allRenewed(lines []string, ruleLine map[string]string, rep *Report) error {
	done := map[string]bool{}
	for _, id := range rep.RenewedRules {
		done[ruleLine[id]] = true
	}
	for _, k := range rep.AttRenewed {
		if f := strings.Fields(k); len(f) >= 2 {
			done[lineID(f[0], f[1])] = true
		}
	}
	var idle []string
	for _, l := range lines {
		if !done[l] {
			idle = append(idle, fmt.Sprintf("%q", l))
		}
	}
	if len(idle) == 0 {
		return nil
	}
	sort.Strings(idle)
	return fmt.Errorf("%w: nothing to renew for %s", ErrOnlyLine, strings.Join(idle, ", "))
}
