// SPDX-License-Identifier: AGPL-3.0-only

// Package pathorder orders the routes of an upgrade into one path.
//
// A route is the hops of one component as the scan plans them. Kubernetes
// hops move one by one and are the timeline: after k Kubernetes hops the plan
// is in slot k (slot 0 is before the first hop, slot n after the last).
// Every other route moves as a whole inside one slot. A position is the
// Kubernetes hops taken and the routes done; a move takes the next
// Kubernetes hop or a route that is not done. Search runs a depth-first
// search with backtracking from the position where nothing is taken, tries
// the Kubernetes hop first and then the routes by component name, and takes
// a move only when no rule that applies to it is BLOCKED at that slot's
// bundle state. An UNKNOWN or UNSUPPORTED claim never blocks a move. A
// position from which no completion exists is remembered and never expanded
// again.
//
// The package never decides that anything is safe and never emits a pass of
// its own: it places hops and quotes the claims of the Judge, which is the
// only seam to the engine. A rule that reads a fact is not decided here and
// is listed as not evaluated. A rule that overlaps a hop without covering it
// applies to some releases of that hop only: it never orders anything and is
// listed as undecided.
//
// A route with a hop that has no engine version (a whole major line as an
// end) is neither ordered nor evaluated: Search leaves it out of Steps,
// names it in Result.Unplaced and sets Result.Partial. A partial result is
// never a feasible path, and the Kubernetes route is treated like any other.
//
// No BLOCKED or UNKNOWN claim is ever hidden. A claim of a rule that does not
// order (a rule with facts, a rule that applies to some releases of a hop
// only) is kept on the step as observed, and never orders anything.
//
// Search is pure: the same input gives the same result.
package pathorder

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// Operators of the rules a bundle state decides.
const (
	OperatorRequireComponentVersion    = "require_component_version"
	OperatorRequireIntermediateVersion = "require_intermediate_version"
	OperatorForbidTargetVersion        = "forbid_target_version"
)

// Claim statuses of the engine.
const (
	StatusPass        = "PASS"
	StatusBlocked     = "BLOCKED"
	StatusUnsupported = "UNSUPPORTED"
	StatusUnknown     = "UNKNOWN"
	StatusNotice      = "NOTICE"
)

// DefaultLimit is the number of expanded positions one search run stops at
// when Input.Limit is 0. Each run counts on its own.
const DefaultLimit = 200000

// State is a bundle state: component to the version the engine reads, an
// exact release, or M.m.0 for a component a hop left on a minor line.
type State map[string]string

// Transition is one transition the engine reads: the component at its two
// ends, over the bundle state.
type Transition struct {
	Component string
	From      string
	To        string
}

// Dependency is the component version a require_component_version rule
// reads. Side is current or proposed.
type Dependency struct {
	Side       string
	Component  string
	Comparison string
	Version    string
}

// Rule is one rule of a project as the Judge lists it. Facts are the facts
// the rule reads; a rule with facts is not decided by a bundle state.
// Intermediate is the version a require_intermediate_version rule needs on
// the way. PinnedFrom says that a forbid_target_version rule forbids one
// exact transition, the direct upgrade from that release.
type Rule struct {
	ID           string
	Operator     string
	Transition   constraintengine.RuleTransition
	Intermediate string
	PinnedFrom   bool
	Dependency   *Dependency
	Facts        []string
}

// Claim quotes what the engine said of one rule.
type Claim struct {
	RuleID     string
	Status     string
	ReasonCode string
	NextAction string
}

// UnevaluatedRule is a rule that overlaps a route and that Search does not
// evaluate for the order: it reads a fact, its operator does not order a
// route, or it speaks about the whole Kubernetes upgrade. The claims the
// Judge returns for it are observed on the step.
type UnevaluatedRule struct {
	ID    string
	Facts []string
}

// Judge is the only seam to the engine. Rules lists the rules of a project.
// Evaluate returns the claims of the project's rules for one transition at
// one state. Search takes from them the claims of the rules a bundle state
// decides and that apply to the transition; the claims of the other rules
// are observed on the steps and never order anything.
type Judge interface {
	Rules(project string) []Rule
	Evaluate(project string, t Transition, state State) ([]Claim, error)
}

// Route is the hops of one component as the scan plans them. Kubernetes
// marks the route whose hops are the timeline.
type Route struct {
	Component  string
	Hops       []upgradepath.Hop
	Kubernetes bool
}

// Input is one search. Routes are sorted by component name whatever order
// they are listed in. State is the bundle state before the upgrade, every
// component named with --from, bystanders included. Limit is the number of
// expanded positions one search run stops at, the main search and each
// diagnostic run alike, each with its own count; 0 means DefaultLimit.
type Input struct {
	Routes []Route
	State  State
	Judge  Judge
	Limit  int
}

// Step is one hop of one component in the slot its route runs in. From and
// To are the engine versions of the hop's ends. Claims are the claims of
// the hop's rules at that slot's state and, on the last hop of a route, of
// the route's rules; Search adds no claim of its own. Observed are the
// claims of rules that do not order the hop: every claim but a PASS that the
// Judge gave for the hop's transition (on the last hop, also for the route's
// pair) other than the ordering claims and the claims of the rules in Via
// and Satisfied, that is the claims of rules that read a fact, of rules that
// apply to some releases of the hop only, of rules of another hop, and of
// rules the Judge named without listing them. A PASS is not repeated, since
// it would read as a pass of a hop the rule does not cover; nothing else is
// dropped, and nothing in Observed ever orders. Via names the intermediate
// rules whose line this hop reaches. Satisfied names the forbidden targets a
// route with several hops satisfies by not taking that transition. The rules
// in Via and Satisfied are satisfied by the shape of the route, a stop on a
// line or a path that is not the direct transition, so the engine is not
// asked for them and there is no claim of theirs to quote. After names the
// rules BLOCKED in every earlier slot and Before the rules BLOCKED in every
// later slot, along the path; both are empty for a Kubernetes hop, whose slot
// the timeline fixes. Undecided names the rules that never order the hop:
// those that overlap it without covering it, and those UNKNOWN where it runs.
// Unevaluated lists the rules with facts, or over the whole Kubernetes
// upgrade, that overlap the route.
type Step struct {
	Component   string
	Hop         int
	From        string
	To          string
	Slot        int
	StateBefore State
	StateAfter  State
	Claims      []Claim
	Observed    []Claim
	Via         []string
	Satisfied   []string
	After       []string
	Before      []string
	Undecided   []string
	Unevaluated []UnevaluatedRule
}

// TriedState is one state in which a route's move was refused, with the
// claims that refused it. Hop is the hop that was refused, -1 for the route
// as a whole.
type TriedState struct {
	Slot   int
	Hop    int
	State  State
	Claims []Claim
}

// Conflict is a route that no order places, not even hop by hop: every rule
// that blocks it, and each state in which its move was refused.
type Conflict struct {
	Component string
	RuleIDs   []string
	Tried     []TriedState
}

// ModelLimit is a route that can be placed hop by hop but not as a whole: a
// limit of the model, not a finding of the knowledge. HopSlots is the slot
// each hop would take. RuleIDs are the rules of the route that are BLOCKED
// in some state.
type ModelLimit struct {
	Component string
	HopSlots  []int
	RuleIDs   []string
}

// UnplacedRoute is a route Search did not order, with the first of its hops
// that has no engine version (a whole major line as an end). The caller
// places it.
type UnplacedRoute struct {
	Component string
	Hop       int
}

// Result is what Search found.
//
// Feasible means only that an order exists: the search found a path in which
// no ordering rule blocks a move. It says nothing about the claims, and it is
// not a verdict: a feasible result carries BLOCKED and UNKNOWN claims
// wherever the Judge gave them. Neither is HasOpen a verdict. The plan's
// verdict comes from the worst claim.
//
// HasOpen is true when any step carries something that is not closed: a
// claim in Claims whose status is neither PASS nor NOTICE, an entry in
// Undecided or in Unevaluated, or an entry in Observed, which never holds a
// PASS. Every status other than PASS and NOTICE counts as open, so a status
// this package does not know is never read as closed.
//
// When Feasible, Steps is that path. Otherwise Steps holds the default order
// (Kubernetes hops, then routes by name) with the claims of the default
// slots, Default is true, and Conflicts (the knowledge blocks every order)
// or ModelLimits (only the whole-route rule blocks it) says why; when the
// limit is reached neither is diagnosed, LimitReached is true and
// BlockedEverywhere names the ordering rules BLOCKED in every slot. Unplaced
// lists the routes Search did not order; it is always present, empty when
// every route was ordered. When it is not empty, Partial is true and
// Feasible is false: Steps covers the other routes only, and a partial result
// is never a feasible path. Positions is the number of positions expanded
// over every run; the limit of Input counts per run.
type Result struct {
	Steps             []Step
	Feasible          bool
	HasOpen           bool
	Default           bool
	Partial           bool
	LimitReached      bool
	Conflicts         []Conflict
	ModelLimits       []ModelLimit
	BlockedEverywhere []string
	Unplaced          []UnplacedRoute
	Positions         int
}

// Errors for input Search cannot read; each is wrapped with what it names.
var (
	ErrNoJudge         = errors.New("pathorder: no judge")
	ErrLimit           = errors.New("pathorder: negative limit")
	ErrNameless        = errors.New("pathorder: a route without a component")
	ErrDuplicateRoute  = errors.New("pathorder: two routes for one component")
	ErrTwoKubernetes   = errors.New("pathorder: two Kubernetes routes")
	ErrNoHops          = errors.New("pathorder: a route without hops")
	ErrTooManyHops     = errors.New("pathorder: a route with more than 255 hops")
	ErrBrokenRoute     = errors.New("pathorder: hops that do not chain")
	ErrStateMismatch   = errors.New("pathorder: the state names another start version than the route")
	ErrRuleListedTwice = errors.New("pathorder: a rule listed twice")
)

// Search orders the routes of in into one path. An error of the Judge ends
// the search with that error and no result.
func Search(in Input) (Result, error) {
	if in.Judge == nil {
		return Result{}, ErrNoJudge
	}
	if in.Limit < 0 {
		return Result{}, ErrLimit
	}
	limit := in.Limit
	if limit == 0 {
		limit = DefaultLimit
	}
	s, err := newSession(in, limit)
	if err != nil {
		return Result{}, err
	}
	return s.search()
}

// isOrderingOperator reports whether op is one of the three operators a
// bundle state decides.
func isOrderingOperator(op string) bool {
	switch op {
	case OperatorRequireComponentVersion, OperatorRequireIntermediateVersion, OperatorForbidTargetVersion:
		return true
	}
	return false
}

// isUndecided reports whether a claim of this status decides nothing.
func isUndecided(status string) bool {
	switch status {
	case StatusPass, StatusBlocked, StatusUnsupported, StatusNotice:
		return false
	}
	return true
}

// lineOf is the minor line of a version or of a line: "1.17.2" and "1.17"
// give "1.17", "2" gives "2". It is empty when v has neither shape.
func lineOf(v string) string {
	parts := strings.Split(v, ".")
	switch {
	case len(parts) >= 2:
		return parts[0] + "." + parts[1]
	case v != "":
		return v
	}
	return ""
}

// stateKey is a canonical string of a state, so that two equal states have
// the same key whatever the map order.
func stateKey(st State) string {
	keys := make([]string, 0, len(st))
	for c := range st {
		keys = append(keys, c)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, c := range keys {
		b.WriteString(c)
		b.WriteByte('=')
		b.WriteString(st[c])
		b.WriteByte(0)
	}
	return b.String()
}

// cloneState copies a state, nil included.
func cloneState(st State) State {
	out := make(State, len(st))
	for c, v := range st {
		out[c] = v
	}
	return out
}

// withVersion is a copy of st with the component at version.
func withVersion(st State, component, version string) State {
	out := cloneState(st)
	out[component] = version
	return out
}

// sortClaims orders claims by rule id.
func sortClaims(claims []Claim) {
	sort.SliceStable(claims, func(i, j int) bool { return claims[i].RuleID < claims[j].RuleID })
}

// statusRank orders the claim statuses from worst to best: BLOCKED, then
// UNKNOWN, then UNSUPPORTED, then NOTICE, then PASS. A status outside this
// vocabulary ranks with UNKNOWN, so that it is never read as closed.
func statusRank(status string) int {
	switch status {
	case StatusBlocked:
		return 0
	case StatusUnknown:
		return 1
	case StatusUnsupported:
		return 2
	case StatusNotice:
		return 3
	case StatusPass:
		return 4
	}
	return 1
}

// normalizeClaims keeps one claim per rule id and drops claims without one.
// Of two claims with one rule id the one with the worst status stays; of two
// with one status the first stays. The result is sorted by rule id.
func normalizeClaims(claims []Claim) []Claim {
	out := make([]Claim, 0, len(claims))
	at := make(map[string]int, len(claims))
	for _, c := range claims {
		if c.RuleID == "" {
			continue
		}
		if i, dup := at[c.RuleID]; dup {
			if statusRank(c.Status) < statusRank(out[i].Status) {
				out[i] = c
			}
			continue
		}
		at[c.RuleID] = len(out)
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	sortClaims(out)
	return out
}

// wrapNames wraps an error with what it names.
func wrapNames(err error, what string) error {
	return fmt.Errorf("%w: %s", err, what)
}
