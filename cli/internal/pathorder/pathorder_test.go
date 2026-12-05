// SPDX-License-Identifier: AGPL-3.0-only

package pathorder

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// fakeJudge decides the three bundle operators from the rule alone, the way
// the engine reads them over a bundle state, and counts its calls by
// project, transition and whole state. Like the engine it returns a claim
// for every rule of the project: one it cannot read, because the declared
// transition is not the rule's, is UNKNOWN. force pins the status of a rule
// by id, to stand in for a judge that says BLOCKED of a rule Search does
// not evaluate for the order. extra adds claims to every answer for a
// project, to stand in for a judge that names a rule Rules did not list.
type fakeJudge struct {
	rules   map[string][]Rule
	extra   map[string][]Claim
	calls   map[string]int
	results map[string]string
	force   map[string]string
	fail    error
}

func newFake(rules map[string][]Rule) *fakeJudge {
	return &fakeJudge{rules: rules, calls: map[string]int{}, results: map[string]string{}}
}

func (f *fakeJudge) Rules(project string) []Rule { return f.rules[project] }

func (f *fakeJudge) Evaluate(project string, t Transition, state State) ([]Claim, error) {
	key := project + " " + t.From + " " + t.To + " " + stateKey(state)
	f.calls[key]++
	if f.fail != nil {
		return nil, f.fail
	}
	var claims []Claim
	var statuses []string
	for _, r := range f.rules[project] {
		c := f.decide(r, t, state)
		claims = append(claims, c)
		statuses = append(statuses, r.ID+"="+c.Status)
	}
	claims = append(claims, f.extra[project]...)
	f.results[key] = strings.Join(statuses, ",")
	return claims, nil
}

func (f *fakeJudge) decide(r Rule, t Transition, state State) Claim {
	c := Claim{RuleID: r.ID, Status: StatusUnknown, ReasonCode: "RULE_TRANSITION_NOT_REVIEWED"}
	if r.Transition.Match(t.From, t.To) != constraintengine.MatchNone {
		c = f.decideMatching(r, state)
	}
	if forced, ok := f.force[r.ID]; ok {
		c.Status = forced
	}
	return c
}

func (f *fakeJudge) decideMatching(r Rule, state State) Claim {
	c := Claim{RuleID: r.ID, Status: StatusUnknown}
	switch {
	case len(r.Facts) > 0:
		c.ReasonCode = "RULE_FACT_UNAVAILABLE"
	case r.Operator == OperatorRequireComponentVersion:
		if r.Dependency == nil {
			c.ReasonCode = "RULE_DEPENDENCY_MISSING"
			return c
		}
		v, ok := state[r.Dependency.Component]
		if !ok {
			c.ReasonCode = "RULE_DEPENDENCY_COMPONENT_MISSING"
			return c
		}
		cmp, comparable := constraintengine.CompareVersions(floor(v), r.Dependency.Version)
		if !comparable {
			c.ReasonCode = "RULE_DEPENDENCY_VERSION_NOT_COMPARABLE"
			return c
		}
		switch {
		case r.Dependency.Comparison == "gte" && cmp >= 0, r.Dependency.Comparison == "lt" && cmp < 0:
			c.Status = StatusPass
		default:
			c.Status = StatusBlocked
		}
	case r.Operator == OperatorRequireIntermediateVersion, r.Operator == OperatorForbidTargetVersion:
		c.Status = StatusBlocked
	default:
		c.ReasonCode = "RULE_OPERATOR_UNSUPPORTED"
	}
	return c
}

// floor is the minor line of a release, as the engine floors a dependency.
func floor(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 3 {
		return v
	}
	return parts[0] + "." + parts[1] + ".0"
}

// Fixtures.

func exact(v string) upgradepath.Endpoint { return upgradepath.Endpoint{Version: v} }

func line(l string) upgradepath.Endpoint { return upgradepath.Endpoint{Line: l} }

func hop(from, to upgradepath.Endpoint) upgradepath.Hop {
	return upgradepath.Hop{From: from, To: to}
}

func app(component string, hops ...upgradepath.Hop) Route {
	return Route{Component: component, Hops: hops}
}

// kubeTwo is Kubernetes 1.29.15 -> 1.30 -> 1.31.1: slot 0 at 1.29.15, slot
// 1 at 1.30.0, slot 2 at 1.31.1.
func kubeTwo() Route {
	return Route{
		Component:  "kubernetes",
		Kubernetes: true,
		Hops:       []upgradepath.Hop{hop(exact("1.29.15"), line("1.30")), hop(line("1.30"), exact("1.31.1"))},
	}
}

func anchor(component, from, to string) constraintengine.RuleTransition {
	return constraintengine.RuleTransition{Component: component, From: from, To: to}
}

// dep is a require_component_version rule on Kubernetes.
func dep(id, component, from, to, side, comparison, version string) Rule {
	return depOn(id, component, from, to, side, "kubernetes", comparison, version)
}

// depOn is a require_component_version rule on another component.
func depOn(id, component, from, to, side, on, comparison, version string) Rule {
	return Rule{
		ID:         id,
		Operator:   OperatorRequireComponentVersion,
		Transition: anchor(component, from, to),
		Dependency: &Dependency{Side: side, Component: on, Comparison: comparison, Version: version},
	}
}

func forbid(id, component, from, to string, pinned bool) Rule {
	return Rule{ID: id, Operator: OperatorForbidTargetVersion, Transition: anchor(component, from, to), PinnedFrom: pinned}
}

func intermediate(id, component, from, to, version string) Rule {
	return Rule{ID: id, Operator: OperatorRequireIntermediateVersion, Transition: anchor(component, from, to), Intermediate: version}
}

// twoApplications: argo needs cert-manager 1.18.0 once it is upgraded.
func twoApplications() ([]Route, State, map[string][]Rule) {
	routes := []Route{
		kubeTwo(),
		app("argo", hop(exact("1.0.0"), exact("2.0.0"))),
		app("cert-manager", hop(exact("1.17.4"), exact("1.18.6"))),
	}
	state := State{"kubernetes": "1.29.15", "argo": "1.0.0", "cert-manager": "1.17.4"}
	rules := map[string][]Rule{"argo": {
		depOn("argo.needs-cert-manager", "argo", "1.0.0", "2.0.0", "proposed", "cert-manager", "gte", "1.18.0"),
	}}
	return routes, state, rules
}

// longhornNeedsBothSides: a route with a current-side upper bound and a
// proposed-side lower bound as route rules has no whole slot.
func longhornNeedsBothSides() (Route, map[string][]Rule) {
	route := app("longhorn", hop(exact("1.8.0"), line("1.9")), hop(line("1.9"), exact("1.10.0")))
	rules := map[string][]Rule{"longhorn": {
		dep("longhorn.current-kubernetes", "longhorn", "1.8.0", "1.10.0", "current", "lt", "1.31.0"),
		dep("longhorn.proposed-kubernetes", "longhorn", "1.8.0", "1.10.0", "proposed", "gte", "1.31.0"),
	}}
	return route, rules
}

// Checks.

// order is the path as "component:hop@slot", in order.
func order(steps []Step) string {
	parts := make([]string, 0, len(steps))
	for _, s := range steps {
		parts = append(parts, fmt.Sprintf("%s:%d@%d", s.Component, s.Hop, s.Slot))
	}
	return strings.Join(parts, " ")
}

func stepOf(t *testing.T, steps []Step, component string, hop int) Step {
	t.Helper()
	for _, s := range steps {
		if s.Component == component && s.Hop == hop {
			return s
		}
	}
	t.Fatalf("no step %s:%d in %s", component, hop, order(steps))
	return Step{}
}

func wantStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%s = %q, want %q", what, got, want)
	}
}

func wantClaim(t *testing.T, step Step, id, status string) Claim {
	t.Helper()
	for _, c := range step.Claims {
		if c.RuleID == id {
			if c.Status != status {
				t.Fatalf("%s:%d claim %s is %s, want %s", step.Component, step.Hop, id, c.Status, status)
			}
			return c
		}
	}
	t.Fatalf("%s:%d carries no claim for %s", step.Component, step.Hop, id)
	return Claim{}
}

func noClaim(t *testing.T, step Step, id string) {
	t.Helper()
	for _, c := range step.Claims {
		if c.RuleID == id {
			t.Fatalf("%s:%d carries claim %s (%s), want none", step.Component, step.Hop, id, c.Status)
		}
	}
}

func noCallFor(t *testing.T, judge *fakeJudge, project string) {
	t.Helper()
	for key := range judge.calls {
		if strings.HasPrefix(key, project+" ") {
			t.Fatalf("the judge was called for %s: %q", project, key)
		}
	}
}

func wantFeasible(t *testing.T, res Result, judge *fakeJudge) {
	t.Helper()
	if !res.Feasible || res.Default || res.LimitReached {
		t.Fatalf("Feasible = %v, Default = %v, LimitReached = %v; want true, false, false", res.Feasible, res.Default, res.LimitReached)
	}
	if res.Partial || len(res.Unplaced) != 0 {
		t.Fatalf("a feasible path is Partial = %v with Unplaced %v", res.Partial, res.Unplaced)
	}
	if res.Unplaced == nil {
		t.Fatal("Unplaced is nil, want an empty slice")
	}
	if len(res.Conflicts) != 0 || len(res.ModelLimits) != 0 || res.BlockedEverywhere != nil {
		t.Fatalf("a feasible path reports Conflicts %v, ModelLimits %v, BlockedEverywhere %v", res.Conflicts, res.ModelLimits, res.BlockedEverywhere)
	}
	if res.Steps == nil {
		t.Fatal("no steps")
	}
	if judge != nil && judge.fail == nil {
		for _, st := range res.Steps {
			for _, c := range st.Claims {
				if c.Status == StatusBlocked {
					t.Fatalf("a feasible path carries a BLOCKED claim: %s on %s:%d", c.RuleID, st.Component, st.Hop)
				}
			}
		}
	}
}

func wantDefault(t *testing.T, res Result) {
	t.Helper()
	if res.Feasible || !res.Default {
		t.Fatalf("Feasible = %v, Default = %v; want false, true", res.Feasible, res.Default)
	}
	if res.Partial || res.Unplaced == nil || len(res.Unplaced) != 0 {
		t.Fatalf("an infeasible result over every route is Partial = %v with Unplaced %v", res.Partial, res.Unplaced)
	}
	if res.Steps == nil {
		t.Fatal("no steps in the default order")
	}
}

// wantObserved is a claim of the rule on the step's Observed list.
func wantObserved(t *testing.T, step Step, id, status string) {
	t.Helper()
	for _, c := range step.Observed {
		if c.RuleID == id {
			if c.Status != status {
				t.Fatalf("%s:%d observes %s as %s, want %s", step.Component, step.Hop, id, c.Status, status)
			}
			return
		}
	}
	t.Fatalf("%s:%d does not observe %s", step.Component, step.Hop, id)
}

func noObserved(t *testing.T, step Step) {
	t.Helper()
	if len(step.Observed) != 0 {
		t.Fatalf("%s:%d observes %v, want nothing", step.Component, step.Hop, step.Observed)
	}
}

func TestSearchOrders(t *testing.T) {
	kube := kubeTwo()
	routes8, state8, rules8 := twoApplications()
	cases := []struct {
		name   string
		routes []Route
		state  State
		rules  map[string][]Rule
		order  string
		open   bool
		check  func(t *testing.T, res Result, judge *fakeJudge)
	}{
		{
			name:   "lower bound: the route waits for the first slot above it",
			routes: []Route{kube, app("rook", hop(exact("1.19.11"), exact("1.20.7")))},
			state:  State{"kubernetes": "1.29.15", "rook": "1.19.11"},
			rules: map[string][]Rule{"rook": {
				dep("rook.minimum-kubernetes", "rook", "1.19.11", "1.20.7", "proposed", "gte", "1.31.0"),
			}},
			order: "kubernetes:0@0 kubernetes:1@1 rook:0@2",
			open:  false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				step := stepOf(t, res.Steps, "rook", 0)
				wantStrings(t, "rook After", step.After, []string{"rook.minimum-kubernetes"})
				wantStrings(t, "rook Before", step.Before, nil)
				wantStrings(t, "rook Undecided", step.Undecided, nil)
				wantClaim(t, step, "rook.minimum-kubernetes", StatusPass)
				wantStrings(t, "rook StateBefore", statePairs(step.StateBefore), []string{"kubernetes=1.31.1", "rook=1.19.11"})
				wantStrings(t, "rook StateAfter", statePairs(step.StateAfter), []string{"kubernetes=1.31.1", "rook=1.20.7"})
				if step.From != "1.19.11" || step.To != "1.20.7" || step.Slot != 2 {
					t.Fatalf("rook step is %s -> %s in slot %d", step.From, step.To, step.Slot)
				}
				first := stepOf(t, res.Steps, "kubernetes", 0)
				if first.From != "1.29.15" || first.To != "1.30.0" || first.Slot != 0 {
					t.Fatalf("kubernetes step 0 is %s -> %s in slot %d", first.From, first.To, first.Slot)
				}
				wantStrings(t, "kubernetes StateAfter", statePairs(first.StateAfter), []string{"kubernetes=1.30.0", "rook=1.19.11"})
				wantStrings(t, "kubernetes After", first.After, nil)
				wantStrings(t, "kubernetes Before", first.Before, nil)
				// An ordering rule is quoted once, in Claims.
				noObserved(t, step)
				noObserved(t, first)
			},
		},
		{
			name:   "upper bound: the route runs before the Kubernetes line that blocks it",
			routes: []Route{kube, app("cert-manager", hop(exact("1.17.4"), exact("1.18.6")))},
			state:  State{"kubernetes": "1.29.15", "cert-manager": "1.17.4"},
			rules: map[string][]Rule{"cert-manager": {
				dep("cert-manager.below-1-31", "cert-manager", "1.17.4", "1.18.6", "proposed", "lt", "1.31.0"),
			}},
			order: "kubernetes:0@0 cert-manager:0@1 kubernetes:1@1",
			open:  false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				step := stepOf(t, res.Steps, "cert-manager", 0)
				wantStrings(t, "cert-manager After", step.After, nil)
				wantStrings(t, "cert-manager Before", step.Before, []string{"cert-manager.below-1-31"})
				wantClaim(t, step, "cert-manager.below-1-31", StatusPass)
				if step.Slot != 1 {
					t.Fatalf("cert-manager sits in slot %d, want 1", step.Slot)
				}
			},
		},
		{
			name: "both bounds, on two routes",
			routes: []Route{
				kube,
				app("rook", hop(exact("1.19.11"), exact("1.20.7"))),
				app("cert-manager", hop(exact("1.17.4"), exact("1.18.6"))),
			},
			state: State{"kubernetes": "1.29.15", "rook": "1.19.11", "cert-manager": "1.17.4"},
			rules: map[string][]Rule{
				"rook":         {dep("rook.minimum-kubernetes", "rook", "1.19.11", "1.20.7", "proposed", "gte", "1.31.0")},
				"cert-manager": {dep("cert-manager.below-1-31", "cert-manager", "1.17.4", "1.18.6", "proposed", "lt", "1.31.0")},
			},
			order: "kubernetes:0@0 cert-manager:0@1 kubernetes:1@1 rook:0@2",
			open:  false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				rook := stepOf(t, res.Steps, "rook", 0)
				wantStrings(t, "rook After", rook.After, []string{"rook.minimum-kubernetes"})
				wantStrings(t, "rook Before", rook.Before, nil)
				cm := stepOf(t, res.Steps, "cert-manager", 0)
				wantStrings(t, "cert-manager After", cm.After, nil)
				wantStrings(t, "cert-manager Before", cm.Before, []string{"cert-manager.below-1-31"})
			},
		},
		{
			name:   "a rule UNKNOWN in every slot never orders and is undecided",
			routes: []Route{kube, app("velero", hop(exact("1.16.2"), exact("1.17.2")))},
			state:  State{"kubernetes": "1.29.15", "velero": "1.16.2"},
			rules: map[string][]Rule{"velero": {
				depOn("velero.needs-minio", "velero", "1.16.2", "1.17.2", "proposed", "minio", "gte", "1.10.0"),
			}},
			order: "kubernetes:0@0 kubernetes:1@1 velero:0@2",
			open:  true,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				step := stepOf(t, res.Steps, "velero", 0)
				wantStrings(t, "velero Undecided", step.Undecided, []string{"velero.needs-minio"})
				wantStrings(t, "velero After", step.After, nil)
				wantStrings(t, "velero Before", step.Before, nil)
				claim := wantClaim(t, step, "velero.needs-minio", StatusUnknown)
				if claim.ReasonCode != "RULE_DEPENDENCY_COMPONENT_MISSING" {
					t.Fatalf("reason = %q", claim.ReasonCode)
				}
			},
		},
		{
			name: "a forbidden target with a pinned from is satisfied by a route that splits the pair",
			routes: []Route{kube, app("rook",
				hop(exact("1.18.11"), line("1.19")),
				hop(line("1.19"), exact("1.20.7")))},
			state: State{"kubernetes": "1.29.15", "rook": "1.18.11"},
			rules: map[string][]Rule{"rook": {
				forbid("rook.direct-minor-skip", "rook", "1.18.11", "1.20.7", true),
			}},
			order: "kubernetes:0@0 kubernetes:1@1 rook:0@2 rook:1@2",
			open:  false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				first := stepOf(t, res.Steps, "rook", 0)
				second := stepOf(t, res.Steps, "rook", 1)
				wantStrings(t, "rook:0 Satisfied", first.Satisfied, nil)
				wantStrings(t, "rook:1 Satisfied", second.Satisfied, []string{"rook.direct-minor-skip"})
				noClaim(t, first, "rook.direct-minor-skip")
				noClaim(t, second, "rook.direct-minor-skip")
				if first.To != "1.19.0" || second.From != "1.19.0" {
					t.Fatalf("the intermediate ends are %s and %s", first.To, second.From)
				}
				wantStrings(t, "rook:0 StateAfter", statePairs(first.StateAfter), []string{"kubernetes=1.31.1", "rook=1.19.0"})
			},
		},
		{
			name:   "one application needs the other's version in the same slot",
			routes: routes8,
			state:  state8,
			rules:  rules8,
			order:  "kubernetes:0@0 kubernetes:1@1 cert-manager:0@2 argo:0@2",
			open:   false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				argo := stepOf(t, res.Steps, "argo", 0)
				wantStrings(t, "argo After", argo.After, []string{"argo.needs-cert-manager"})
				wantStrings(t, "argo Before", argo.Before, nil)
				wantClaim(t, argo, "argo.needs-cert-manager", StatusPass)
				wantStrings(t, "argo StateBefore", statePairs(argo.StateBefore), []string{"argo=1.0.0", "cert-manager=1.18.6", "kubernetes=1.31.1"})
				cm := stepOf(t, res.Steps, "cert-manager", 0)
				if len(cm.Claims) != 0 {
					t.Fatalf("cert-manager carries claims %v", cm.Claims)
				}
				wantStrings(t, "cert-manager StateAfter", statePairs(cm.StateAfter), []string{"argo=1.0.0", "cert-manager=1.18.6", "kubernetes=1.31.1"})
			},
		},
		{
			name: "an intermediate whose line the route stops on is via",
			routes: []Route{kube, app("velero",
				hop(exact("1.16.2"), line("1.17")),
				hop(line("1.17"), exact("1.18.0")))},
			state: State{"kubernetes": "1.29.15", "velero": "1.16.2"},
			rules: map[string][]Rule{"velero": {
				intermediate("velero.intermediate-1-17", "velero", "1.16.2", "1.18.0", "1.17"),
			}},
			order: "kubernetes:0@0 kubernetes:1@1 velero:0@2 velero:1@2",
			open:  false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				first := stepOf(t, res.Steps, "velero", 0)
				second := stepOf(t, res.Steps, "velero", 1)
				wantStrings(t, "velero:0 Via", first.Via, []string{"velero.intermediate-1-17"})
				wantStrings(t, "velero:1 Via", second.Via, nil)
				wantStrings(t, "velero:0 Claims", claimsOf(first), nil)
				wantStrings(t, "velero:1 Claims", claimsOf(second), nil)
				if first.From != "1.16.2" || first.To != "1.17.0" || second.From != "1.17.0" || second.To != "1.18.0" {
					t.Fatalf("the hops are %s -> %s and %s -> %s", first.From, first.To, second.From, second.To)
				}
				wantStrings(t, "velero:0 StateAfter", statePairs(first.StateAfter), []string{"kubernetes=1.31.1", "velero=1.17.0"})
				wantStrings(t, "velero:1 StateAfter", statePairs(second.StateAfter), []string{"kubernetes=1.31.1", "velero=1.18.0"})
			},
		},
		{
			name: "a rule that overlaps a hop without covering it is undecided and never an order",
			routes: []Route{kube, app("etcd",
				hop(exact("3.5.3"), line("3.6")),
				hop(line("3.6"), exact("3.7.1")))},
			state: State{"kubernetes": "1.29.15", "etcd": "3.5.3"},
			rules: map[string][]Rule{"etcd": {
				forbid("etcd.direct-3-5-3-to-3-6-2", "etcd", "3.5.3", "3.6.2", false),
			}},
			order: "kubernetes:0@0 kubernetes:1@1 etcd:0@2 etcd:1@2",
			open:  true,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				first := stepOf(t, res.Steps, "etcd", 0)
				second := stepOf(t, res.Steps, "etcd", 1)
				wantStrings(t, "etcd:0 Undecided", first.Undecided, []string{"etcd.direct-3-5-3-to-3-6-2"})
				wantStrings(t, "etcd:1 Undecided", second.Undecided, nil)
				wantStrings(t, "etcd:0 After", first.After, nil)
				wantStrings(t, "etcd:0 Before", first.Before, nil)
				wantStrings(t, "etcd:0 Claims", claimsOf(first), nil)
				wantStrings(t, "etcd:1 Claims", claimsOf(second), nil)
				// The rule's claim for the hop's transition is observed, and
				// stays out of the claims that order.
				wantObserved(t, first, "etcd.direct-3-5-3-to-3-6-2", StatusUnknown)
				noObserved(t, second)
			},
		},
		{
			name:   "a rule with facts that overlaps the route is unevaluated",
			routes: []Route{kube, app("cilium", hop(exact("1.16.0"), exact("1.17.0")))},
			state:  State{"kubernetes": "1.29.15", "cilium": "1.16.0"},
			rules: map[string][]Rule{"cilium": {
				{ID: "cilium.crd-versions", Operator: "forbid_predicate_value", Transition: anchor("cilium", "1.16.0", "1.17.0"), Facts: []string{"custom_resource_versions"}},
			}},
			order: "kubernetes:0@0 kubernetes:1@1 cilium:0@2",
			open:  true,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				step := stepOf(t, res.Steps, "cilium", 0)
				wantUnevaluated(t, step.Unevaluated, []UnevaluatedRule{{ID: "cilium.crd-versions", Facts: []string{"custom_resource_versions"}}})
				wantStrings(t, "cilium Claims", claimsOf(step), nil)
				wantStrings(t, "cilium Undecided", step.Undecided, nil)
				// The rule is not evaluated for the order; its UNKNOWN
				// claim is still kept on the step.
				wantObserved(t, step, "cilium.crd-versions", StatusUnknown)
				kubeSteps := stepsOf(res.Steps, "kubernetes")
				for _, ks := range kubeSteps {
					if len(ks.Unevaluated) != 0 {
						t.Fatalf("kubernetes:%d lists %v", ks.Hop, ks.Unevaluated)
					}
					noObserved(t, ks)
				}
			},
		},
		{
			name:   "no Kubernetes route: one slot, two applications ordered by a rule between them",
			routes: []Route{app("argo", hop(exact("1.0.0"), exact("2.0.0"))), app("cert-manager", hop(exact("1.17.4"), exact("1.18.6")))},
			state:  State{"argo": "1.0.0", "cert-manager": "1.17.4"},
			rules: map[string][]Rule{"argo": {
				depOn("argo.needs-cert-manager", "argo", "1.0.0", "2.0.0", "proposed", "cert-manager", "gte", "1.18.0"),
			}},
			order: "cert-manager:0@0 argo:0@0",
			open:  false,
			check: func(t *testing.T, res Result, _ *fakeJudge) {
				argo := stepOf(t, res.Steps, "argo", 0)
				wantStrings(t, "argo After", argo.After, nil)
				wantStrings(t, "argo Before", argo.Before, nil)
				wantClaim(t, argo, "argo.needs-cert-manager", StatusPass)
				wantStrings(t, "argo StateBefore", statePairs(argo.StateBefore), []string{"argo=1.0.0", "cert-manager=1.18.6"})
				if res.Positions != 2 {
					t.Fatalf("Positions = %d, want 2", res.Positions)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			judge := newFake(tc.rules)
			res, err := Search(Input{Routes: tc.routes, State: tc.state, Judge: judge})
			if err != nil {
				t.Fatal(err)
			}
			wantFeasible(t, res, judge)
			if got := order(res.Steps); got != tc.order {
				t.Fatalf("order = %q, want %q", got, tc.order)
			}
			if res.HasOpen != tc.open {
				t.Fatalf("HasOpen = %v, want %v", res.HasOpen, tc.open)
			}
			tc.check(t, res, judge)
		})
	}
}

// statePairs is a state as sorted "component=version" strings.
func statePairs(st State) []string {
	out := make([]string, 0, len(st))
	for c, v := range st {
		out = append(out, c+"="+v)
	}
	sort.Strings(out)
	return out
}

// claimsOf is a step's claims as "rule=status".
func claimsOf(step Step) []string {
	out := make([]string, 0, len(step.Claims))
	for _, c := range step.Claims {
		out = append(out, c.RuleID+"="+c.Status)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func stepsOf(steps []Step, component string) []Step {
	var out []Step
	for _, s := range steps {
		if s.Component == component {
			out = append(out, s)
		}
	}
	return out
}

func wantUnevaluated(t *testing.T, got, want []UnevaluatedRule) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Unevaluated = %v, want %v", got, want)
	}
}

func TestSearchConflicts(t *testing.T) {
	kube := kubeTwo()
	blockedClaim := func(id string) []Claim {
		return []Claim{{RuleID: id, Status: StatusBlocked}}
	}
	cases := []struct {
		name       string
		routes     []Route
		state      State
		rules      map[string][]Rule
		order      string
		blocked    string // the default step that carries the BLOCKED claim
		conflicts  []Conflict
		everywhere []string
	}{
		{
			name:   "a forbidden target on a route that is that single hop",
			routes: []Route{kube, app("rook", hop(exact("1.18.11"), exact("1.20.7")))},
			state:  State{"kubernetes": "1.29.15", "rook": "1.18.11"},
			rules: map[string][]Rule{"rook": {
				forbid("rook.direct-minor-skip", "rook", "1.18.11", "1.20.7", true),
			}},
			order:   "kubernetes:0@0 kubernetes:1@1 rook:0@2",
			blocked: "rook:0",
			conflicts: []Conflict{{
				Component: "rook",
				RuleIDs:   []string{"rook.direct-minor-skip"},
				Tried: []TriedState{
					{Slot: 0, Hop: -1, State: State{"kubernetes": "1.29.15", "rook": "1.18.11"}, Claims: blockedClaim("rook.direct-minor-skip")},
					{Slot: 1, Hop: -1, State: State{"kubernetes": "1.30.0", "rook": "1.18.11"}, Claims: blockedClaim("rook.direct-minor-skip")},
					{Slot: 2, Hop: -1, State: State{"kubernetes": "1.31.1", "rook": "1.18.11"}, Claims: blockedClaim("rook.direct-minor-skip")},
				},
			}},
			everywhere: []string{"rook.direct-minor-skip"},
		},
		{
			name: "the same rule without a pinned from is a hop rule of the last hop",
			routes: []Route{kube, app("rook",
				hop(exact("1.18.11"), line("1.19")),
				hop(line("1.19"), exact("1.20.7")))},
			state: State{"kubernetes": "1.29.15", "rook": "1.18.11"},
			rules: map[string][]Rule{"rook": {
				forbid("rook.ranged-skip", "rook", "1.18.11", "1.20.7", false),
			}},
			order:   "kubernetes:0@0 kubernetes:1@1 rook:0@2 rook:1@2",
			blocked: "rook:1",
			conflicts: []Conflict{{
				Component: "rook",
				RuleIDs:   []string{"rook.ranged-skip"},
				Tried: []TriedState{
					{Slot: 0, Hop: 1, State: State{"kubernetes": "1.29.15", "rook": "1.19.0"}, Claims: blockedClaim("rook.ranged-skip")},
					{Slot: 1, Hop: 1, State: State{"kubernetes": "1.30.0", "rook": "1.19.0"}, Claims: blockedClaim("rook.ranged-skip")},
					{Slot: 2, Hop: 1, State: State{"kubernetes": "1.31.1", "rook": "1.19.0"}, Claims: blockedClaim("rook.ranged-skip")},
				},
			}},
			everywhere: []string{"rook.ranged-skip"},
		},
		{
			name: "an intermediate whose line the route does not stop on",
			routes: []Route{kube, app("velero",
				hop(exact("1.16.2"), exact("1.16.8")),
				hop(exact("1.16.8"), exact("1.18.0")))},
			state: State{"kubernetes": "1.29.15", "velero": "1.16.2"},
			rules: map[string][]Rule{"velero": {
				intermediate("velero.intermediate-1-17", "velero", "1.16.2", "1.18.0", "1.17"),
			}},
			order:   "kubernetes:0@0 kubernetes:1@1 velero:0@2 velero:1@2",
			blocked: "velero:1",
			conflicts: []Conflict{{
				Component: "velero",
				RuleIDs:   []string{"velero.intermediate-1-17"},
				Tried: []TriedState{
					{Slot: 0, Hop: 1, State: State{"kubernetes": "1.29.15", "velero": "1.16.8"}, Claims: blockedClaim("velero.intermediate-1-17")},
					{Slot: 1, Hop: 1, State: State{"kubernetes": "1.30.0", "velero": "1.16.8"}, Claims: blockedClaim("velero.intermediate-1-17")},
					{Slot: 2, Hop: 1, State: State{"kubernetes": "1.31.1", "velero": "1.16.8"}, Claims: blockedClaim("velero.intermediate-1-17")},
				},
			}},
			everywhere: []string{"velero.intermediate-1-17"},
		},
		{
			name: "a Kubernetes hop that a rule blocks in its only slot",
			routes: []Route{
				{Component: "kubernetes", Kubernetes: true, Hops: []upgradepath.Hop{
					hop(exact("1.29.15"), exact("1.30.4")),
					hop(exact("1.30.4"), exact("1.31.1")),
				}},
				app("rook", hop(exact("1.19.11"), exact("1.20.7"))),
			},
			state: State{"kubernetes": "1.29.15", "rook": "1.19.11"},
			rules: map[string][]Rule{"kubernetes": {
				forbid("kubernetes.control-plane-no-minor-skip", "kubernetes", "1.30.4", "1.31.1", true),
			}},
			order:   "kubernetes:0@0 kubernetes:1@1 rook:0@2",
			blocked: "kubernetes:1",
			conflicts: []Conflict{{
				Component: "kubernetes",
				RuleIDs:   []string{"kubernetes.control-plane-no-minor-skip"},
				Tried: []TriedState{
					{Slot: 1, Hop: 1, State: State{"kubernetes": "1.30.4", "rook": "1.19.11"}, Claims: blockedClaim("kubernetes.control-plane-no-minor-skip")},
					{Slot: 1, Hop: 1, State: State{"kubernetes": "1.30.4", "rook": "1.20.7"}, Claims: blockedClaim("kubernetes.control-plane-no-minor-skip")},
				},
			}},
			everywhere: []string{"kubernetes.control-plane-no-minor-skip"},
		},
		{
			// The ends are lines, so no hop is covered; a route of one hop
			// is the pair, and the rule forbids that transition.
			name:   "a pinned forbidden target on a route of one hop is a hop rule of that hop",
			routes: []Route{kube, app("rook", hop(line("1.19"), line("1.20")))},
			state:  State{"kubernetes": "1.29.15"},
			rules: map[string][]Rule{"rook": {
				forbid("rook.pinned-skip", "rook", "1.19.0", "1.20.0", true),
			}},
			order:   "kubernetes:0@0 kubernetes:1@1 rook:0@2",
			blocked: "rook:0",
			conflicts: []Conflict{{
				Component: "rook",
				RuleIDs:   []string{"rook.pinned-skip"},
				Tried: []TriedState{
					{Slot: 0, Hop: -1, State: State{"kubernetes": "1.29.15", "rook": "1.19.0"}, Claims: blockedClaim("rook.pinned-skip")},
					{Slot: 1, Hop: -1, State: State{"kubernetes": "1.30.0", "rook": "1.19.0"}, Claims: blockedClaim("rook.pinned-skip")},
					{Slot: 2, Hop: -1, State: State{"kubernetes": "1.31.1", "rook": "1.19.0"}, Claims: blockedClaim("rook.pinned-skip")},
				},
			}},
			everywhere: []string{"rook.pinned-skip"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Search(Input{Routes: tc.routes, State: tc.state, Judge: newFake(tc.rules)})
			if err != nil {
				t.Fatal(err)
			}
			wantDefault(t, res)
			if res.LimitReached {
				t.Fatal("LimitReached is true")
			}
			if got := order(res.Steps); got != tc.order {
				t.Fatalf("default order = %q, want %q", got, tc.order)
			}
			parts := strings.SplitN(tc.blocked, ":", 2)
			step := stepOf(t, res.Steps, parts[0], atoiHop(t, parts[1]))
			wantClaim(t, step, tc.conflicts[0].RuleIDs[0], StatusBlocked)
			wantStrings(t, tc.blocked+" Satisfied", step.Satisfied, nil)
			if !res.HasOpen {
				t.Fatal("HasOpen is false beside a BLOCKED claim")
			}
			for _, conflict := range tc.conflicts {
				for _, tr := range conflict.Tried {
					for _, c := range tr.Claims {
						if c.Status != StatusBlocked {
							t.Fatalf("a tried state carries %s as %s", c.RuleID, c.Status)
						}
					}
				}
			}
			if !reflect.DeepEqual(res.Conflicts, tc.conflicts) {
				t.Fatalf("Conflicts = %s, want %s", formatConflicts(res.Conflicts), formatConflicts(tc.conflicts))
			}
			wantStrings(t, "BlockedEverywhere", res.BlockedEverywhere, tc.everywhere)
			if len(res.ModelLimits) != 0 {
				t.Fatalf("ModelLimits = %v, want none", res.ModelLimits)
			}
			if res.Positions == 0 {
				t.Fatal("no position was expanded")
			}
		})
	}
}

func atoiHop(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, r := range s {
		if r < '0' || r > '9' {
			t.Fatalf("not a hop number: %q", s)
		}
		n = n*10 + int(r-'0')
	}
	return n
}

func formatConflicts(cs []Conflict) string {
	var out []string
	for _, c := range cs {
		var tried []string
		for _, tr := range c.Tried {
			tried = append(tried, fmt.Sprintf("{%d %d %v %v}", tr.Slot, tr.Hop, statePairs(tr.State), claimsList(tr.Claims)))
		}
		out = append(out, fmt.Sprintf("{%s %v [%s]}", c.Component, c.RuleIDs, strings.Join(tried, " ")))
	}
	return strings.Join(out, " ")
}

func claimsList(claims []Claim) []string {
	out := make([]string, 0, len(claims))
	for _, c := range claims {
		out = append(out, c.RuleID+"="+c.Status)
	}
	return out
}

func TestSearchModelLimit(t *testing.T) {
	kube := kubeTwo()
	longhorn, longhornRules := longhornNeedsBothSides()
	state := State{"kubernetes": "1.29.15", "longhorn": "1.8.0"}

	t.Run("alone", func(t *testing.T) {
		rules := map[string][]Rule{"longhorn": longhornRules["longhorn"]}
		res, err := Search(Input{Routes: []Route{kube, longhorn}, State: state, Judge: newFake(rules)})
		if err != nil {
			t.Fatal(err)
		}
		wantDefault(t, res)
		if res.LimitReached {
			t.Fatal("LimitReached is true")
		}
		if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1 longhorn:0@2 longhorn:1@2" {
			t.Fatalf("default order = %q", got)
		}
		want := []ModelLimit{{Component: "longhorn", HopSlots: []int{1, 2}, RuleIDs: []string{"longhorn.current-kubernetes", "longhorn.proposed-kubernetes"}}}
		if !reflect.DeepEqual(res.ModelLimits, want) {
			t.Fatalf("ModelLimits = %v, want %v", res.ModelLimits, want)
		}
		if len(res.Conflicts) != 0 {
			t.Fatalf("Conflicts = %s, want none", formatConflicts(res.Conflicts))
		}
		wantStrings(t, "BlockedEverywhere", res.BlockedEverywhere, nil)
		last := stepOf(t, res.Steps, "longhorn", 1)
		wantClaim(t, last, "longhorn.current-kubernetes", StatusBlocked)
		wantClaim(t, last, "longhorn.proposed-kubernetes", StatusPass)
		first := stepOf(t, res.Steps, "longhorn", 0)
		wantStrings(t, "longhorn:0 Claims", claimsOf(first), nil)
		wantStrings(t, "longhorn:0 Satisfied", first.Satisfied, nil)
	})

	t.Run("beside a rule that blocks in the default slot", func(t *testing.T) {
		cm := app("cert-manager", hop(exact("1.17.4"), exact("1.18.6")))
		rules := map[string][]Rule{
			"longhorn":     longhornRules["longhorn"],
			"cert-manager": {dep("cert-manager.below-1-31", "cert-manager", "1.17.4", "1.18.6", "proposed", "lt", "1.31.0")},
		}
		full := State{"kubernetes": "1.29.15", "longhorn": "1.8.0", "cert-manager": "1.17.4"}
		res, err := Search(Input{Routes: []Route{cm, longhorn, kube}, State: full, Judge: newFake(rules)})
		if err != nil {
			t.Fatal(err)
		}
		wantDefault(t, res)
		if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1 cert-manager:0@2 longhorn:0@2 longhorn:1@2" {
			t.Fatalf("default order = %q", got)
		}
		cmStep := stepOf(t, res.Steps, "cert-manager", 0)
		wantClaim(t, cmStep, "cert-manager.below-1-31", StatusBlocked)
		wantStrings(t, "cert-manager Before", cmStep.Before, nil)
		want := []ModelLimit{{Component: "longhorn", HopSlots: []int{1, 2}, RuleIDs: []string{"longhorn.current-kubernetes", "longhorn.proposed-kubernetes"}}}
		if !reflect.DeepEqual(res.ModelLimits, want) {
			t.Fatalf("ModelLimits = %v, want %v", res.ModelLimits, want)
		}
		if len(res.Conflicts) != 0 {
			t.Fatalf("Conflicts = %s, want none", formatConflicts(res.Conflicts))
		}
		wantStrings(t, "BlockedEverywhere", res.BlockedEverywhere, nil)
	})
}

func TestSearchLimit(t *testing.T) {
	routes := []Route{
		kubeTwo(),
		app("rook", hop(exact("1.19.11"), exact("1.20.7"))),
		app("velero", hop(exact("1.16.2"), exact("1.17.2"))),
	}
	state := State{"kubernetes": "1.29.15", "rook": "1.19.11", "velero": "1.16.2"}
	// rook.minimum-kubernetes is BLOCKED in slot 0 only; velero.forbidden-target in every slot.
	rules := map[string][]Rule{
		"rook":   {dep("rook.minimum-kubernetes", "rook", "1.19.11", "1.20.7", "proposed", "gte", "1.30.0")},
		"velero": {forbid("velero.forbidden-target", "velero", "1.16.2", "1.17.2", true)},
	}
	res, err := Search(Input{Routes: routes, State: state, Judge: newFake(rules), Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	wantDefault(t, res)
	if !res.LimitReached {
		t.Fatal("LimitReached is false")
	}
	if res.Positions != 2 {
		t.Fatalf("Positions = %d, want 2", res.Positions)
	}
	if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1 rook:0@2 velero:0@2" {
		t.Fatalf("default order = %q", got)
	}
	rook := stepOf(t, res.Steps, "rook", 0)
	wantClaim(t, rook, "rook.minimum-kubernetes", StatusPass)
	velero := stepOf(t, res.Steps, "velero", 0)
	wantClaim(t, velero, "velero.forbidden-target", StatusBlocked)
	// The claims of the other default slots were evaluated: the rule blocked
	// in one default slot only is not a conflict whatever the order.
	wantStrings(t, "BlockedEverywhere", res.BlockedEverywhere, []string{"velero.forbidden-target"})
	if len(res.Conflicts) != 0 || len(res.ModelLimits) != 0 {
		t.Fatalf("a limit hit reports Conflicts %s and ModelLimits %v", formatConflicts(res.Conflicts), res.ModelLimits)
	}
	// Rook's rule is BLOCKED in slot 0 and PASS in slot 1, so it does not
	// block every earlier slot; Velero's blocks all three.
	wantStrings(t, "rook After", rook.After, nil)
	wantStrings(t, "velero After", velero.After, []string{"velero.forbidden-target"})
}

func TestSearchDeterministic(t *testing.T) {
	longhorn, longhornRules := longhornNeedsBothSides()
	cmRule := dep("cert-manager.below-1-31", "cert-manager", "1.17.4", "1.18.6", "proposed", "lt", "1.31.0")
	routes := []Route{
		kubeTwo(),
		app("cert-manager", hop(exact("1.17.4"), exact("1.18.6"))),
		app("argo", hop(exact("1.0.0"), exact("2.0.0"))),
		longhorn,
	}
	state := State{"kubernetes": "1.29.15", "cert-manager": "1.17.4", "argo": "1.0.0", "longhorn": "1.8.0"}
	rules := map[string][]Rule{
		"cert-manager": {cmRule},
		"argo":         {depOn("argo.needs-cert-manager", "argo", "1.0.0", "2.0.0", "proposed", "cert-manager", "gte", "1.18.0")},
		"longhorn":     {longhornRules["longhorn"][0], longhornRules["longhorn"][1]},
	}
	shuffledRoutes := []Route{routes[3], routes[1], routes[0], routes[2]}
	shuffledRules := map[string][]Rule{
		"longhorn":     {rules["longhorn"][1], rules["longhorn"][0]},
		"argo":         rules["argo"],
		"cert-manager": rules["cert-manager"],
	}
	first, err := Search(Input{Routes: routes, State: state, Judge: newFake(rules)})
	if err != nil {
		t.Fatal(err)
	}
	again, err := Search(Input{Routes: routes, State: state, Judge: newFake(rules)})
	if err != nil {
		t.Fatal(err)
	}
	other, err := Search(Input{Routes: shuffledRoutes, State: state, Judge: newFake(shuffledRules)})
	if err != nil {
		t.Fatal(err)
	}
	if len(first.Steps) == 0 {
		t.Fatal("no steps")
	}
	if !reflect.DeepEqual(first, again) {
		t.Fatalf("two runs differ:\n%s\n%s", formatResult(first), formatResult(again))
	}
	if !reflect.DeepEqual(first, other) {
		t.Fatalf("the input order changes the result:\n%s\n%s", formatResult(first), formatResult(other))
	}
}

func formatResult(res Result) string {
	var out []string
	for _, s := range res.Steps {
		out = append(out, fmt.Sprintf("%s:%d@%d %v %v", s.Component, s.Hop, s.Slot, claimsOf(s), s.After))
	}
	return fmt.Sprintf("feasible=%v default=%v limit=%v positions=%d conflicts=%s limits=%v everywhere=%v steps=%s",
		res.Feasible, res.Default, res.LimitReached, res.Positions, formatConflicts(res.Conflicts), res.ModelLimits, res.BlockedEverywhere, strings.Join(out, " | "))
}

func TestSearchEmpty(t *testing.T) {
	res, err := Search(Input{Judge: newFake(nil)})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Feasible || res.Default || res.Partial || res.LimitReached || len(res.Steps) != 0 || res.Positions != 0 {
		t.Fatalf("empty input gave %+v", res)
	}
	if res.Conflicts != nil || res.ModelLimits != nil || res.BlockedEverywhere != nil {
		t.Fatalf("empty input gave %+v", res)
	}
	// Unplaced is always present, an empty slice and not nil.
	if res.Unplaced == nil || len(res.Unplaced) != 0 {
		t.Fatalf("empty input gave Unplaced %v, want an empty slice", res.Unplaced)
	}
	if res.HasOpen {
		t.Fatalf("empty input gave HasOpen true: %+v", res)
	}
}

func TestSearchJudgeError(t *testing.T) {
	routes, state, rules := twoApplications()
	boom := errors.New("judge down")
	judge := newFake(rules)
	judge.fail = boom
	res, err := Search(Input{Routes: routes, State: state, Judge: judge})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the judge's error", err)
	}
	if !reflect.DeepEqual(res, Result{}) {
		t.Fatalf("a judge error still gave %+v", res)
	}
}

func TestSearchInvalidInput(t *testing.T) {
	kube := kubeTwo()
	rook := app("rook", hop(exact("1.19.11"), exact("1.20.7")))
	cases := []struct {
		name string
		in   Input
		want error
	}{
		{"no judge", Input{}, ErrNoJudge},
		{"negative limit", Input{Judge: newFake(nil), Limit: -1}, ErrLimit},
		{"two routes for one component", Input{Judge: newFake(nil), Routes: []Route{rook, rook}}, ErrDuplicateRoute},
		{"two Kubernetes routes", Input{Judge: newFake(nil), Routes: []Route{kube, {Component: "openshift", Kubernetes: true, Hops: kube.Hops}}}, ErrTwoKubernetes},
		{"a route without hops", Input{Judge: newFake(nil), Routes: []Route{{Component: "rook"}}}, ErrNoHops},
		{"a route without a component", Input{Judge: newFake(nil), Routes: []Route{{Hops: rook.Hops}}}, ErrNameless},
		{"hops that do not chain", Input{Judge: newFake(nil), Routes: []Route{app("rook",
			hop(exact("1.18.11"), line("1.19")), hop(exact("1.19.5"), exact("1.20.7")))}}, ErrBrokenRoute},
		{"the state names another start version", Input{
			Judge:  newFake(nil),
			Routes: []Route{rook},
			State:  State{"kubernetes": "1.29.15", "rook": "1.18.11"},
		}, ErrStateMismatch},
		{"a rule listed twice", Input{
			Judge:  newFake(map[string][]Rule{"rook": {forbid("rook.twice", "rook", "1.19.11", "1.20.7", true), forbid("rook.twice", "rook", "1.19.11", "1.20.7", true)}}),
			Routes: []Route{rook},
		}, ErrRuleListedTwice},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, err := Search(tc.in)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if !reflect.DeepEqual(res, Result{}) {
				t.Fatalf("an invalid input still gave %+v", res)
			}
		})
	}
}

// majorKube is a Kubernetes route over a whole major line: the end of its
// first hop has no engine version.
func majorKube() Route {
	return Route{
		Component:  "kubernetes",
		Kubernetes: true,
		Hops: []upgradepath.Hop{
			hop(exact("1.28.0"), line("2")),
			hop(line("2"), exact("3.0.0")),
		},
	}
}

func TestSearchUnplacedRoute(t *testing.T) {
	t.Run("the Kubernetes route: named, and the result is never feasible", func(t *testing.T) {
		routes := []Route{
			majorKube(),
			app("argo", hop(exact("1.0.0"), exact("2.0.0"))),
			app("cert-manager", hop(exact("1.17.4"), exact("1.18.6"))),
		}
		state := State{"kubernetes": "1.28.0", "argo": "1.0.0", "cert-manager": "1.17.4"}
		rules := map[string][]Rule{"argo": {
			depOn("argo.needs-cert-manager", "argo", "1.0.0", "2.0.0", "proposed", "cert-manager", "gte", "1.18.0"),
		}}
		judge := newFake(rules)
		res, err := Search(Input{Routes: routes, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantPartial(t, res, []UnplacedRoute{{Component: "kubernetes", Hop: 0}})
		if got := order(res.Steps); got != "cert-manager:0@0 argo:0@0" {
			t.Fatalf("order = %q", got)
		}
		argo := stepOf(t, res.Steps, "argo", 0)
		wantClaim(t, argo, "argo.needs-cert-manager", StatusPass)
		wantStrings(t, "argo StateBefore", statePairs(argo.StateBefore), []string{"argo=1.0.0", "cert-manager=1.18.6", "kubernetes=1.28.0"})
		noCallFor(t, judge, "kubernetes")
	})
	t.Run("an application, at its second hop", func(t *testing.T) {
		rook := app("rook", hop(exact("1.18.11"), exact("1.19.5")), hop(exact("1.19.5"), line("3")))
		state := State{"kubernetes": "1.29.15", "rook": "1.18.11"}
		judge := newFake(nil)
		res, err := Search(Input{Routes: []Route{rook, kubeTwo()}, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantPartial(t, res, []UnplacedRoute{{Component: "rook", Hop: 1}})
		if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1" {
			t.Fatalf("order = %q", got)
		}
		noCallFor(t, judge, "rook")
	})
	t.Run("every route", func(t *testing.T) {
		rook := app("rook", hop(exact("1.18.11"), line("2")))
		res, err := Search(Input{Routes: []Route{rook}, State: State{"rook": "1.18.11"}, Judge: newFake(nil)})
		if err != nil {
			t.Fatal(err)
		}
		wantPartial(t, res, []UnplacedRoute{{Component: "rook", Hop: 0}})
		if len(res.Steps) != 0 || res.Positions != 0 || res.Default {
			t.Fatalf("no ordered route gave %+v", res)
		}
	})
}

// wantPartial is a result over some of the routes only: never feasible,
// never the default order, with exactly these routes left to the caller.
func wantPartial(t *testing.T, res Result, want []UnplacedRoute) {
	t.Helper()
	if res.Feasible || !res.Partial || res.Default {
		t.Fatalf("Feasible = %v, Partial = %v, Default = %v; want false, true, false", res.Feasible, res.Partial, res.Default)
	}
	if !reflect.DeepEqual(res.Unplaced, want) {
		t.Fatalf("Unplaced = %v, want %v", res.Unplaced, want)
	}
}

func TestSearchHidesNoClaim(t *testing.T) {
	// cilium.crd-versions reads a fact; etcd.direct applies to one release
	// inside the first hop of its route. The judge says BLOCKED of both.
	// Neither ever orders, and neither claim is hidden.
	ciliumRule := Rule{ID: "cilium.crd-versions", Operator: "forbid_predicate_value", Transition: anchor("cilium", "1.16.0", "1.17.0"), Facts: []string{"custom_resource_versions"}}
	etcdRule := forbid("etcd.direct-3-5-3-to-3-6-2", "etcd", "3.5.3", "3.6.2", false)
	forced := map[string]string{"cilium.crd-versions": StatusBlocked, "etcd.direct-3-5-3-to-3-6-2": StatusBlocked}
	routes := []Route{
		kubeTwo(),
		app("cilium", hop(exact("1.16.0"), exact("1.17.0"))),
		app("etcd", hop(exact("3.5.3"), line("3.6")), hop(line("3.6"), exact("3.7.1"))),
	}
	state := State{"kubernetes": "1.29.15", "cilium": "1.16.0", "etcd": "3.5.3"}
	rules := map[string][]Rule{"cilium": {ciliumRule}, "etcd": {etcdRule}}
	observed := func(res Result) []string {
		var out []string
		for _, s := range res.Steps {
			for _, c := range s.Observed {
				out = append(out, fmt.Sprintf("%s:%d %s=%s", s.Component, s.Hop, c.RuleID, c.Status))
			}
		}
		return out
	}
	wantObservedList := []string{"cilium:0 cilium.crd-versions=BLOCKED", "etcd:0 etcd.direct-3-5-3-to-3-6-2=BLOCKED"}
	check := func(t *testing.T, res Result) {
		t.Helper()
		wantStrings(t, "Observed", observed(res), wantObservedList)
		if !res.HasOpen {
			t.Fatal("HasOpen is false beside BLOCKED observed claims")
		}
		cilium := stepOf(t, res.Steps, "cilium", 0)
		wantUnevaluated(t, cilium.Unevaluated, []UnevaluatedRule{{ID: "cilium.crd-versions", Facts: []string{"custom_resource_versions"}}})
		wantStrings(t, "cilium Claims", claimsOf(cilium), nil)
		etcd0 := stepOf(t, res.Steps, "etcd", 0)
		wantStrings(t, "etcd:0 Undecided", etcd0.Undecided, []string{"etcd.direct-3-5-3-to-3-6-2"})
		wantStrings(t, "etcd:0 Claims", claimsOf(etcd0), nil)
		wantStrings(t, "etcd:1 Claims", claimsOf(stepOf(t, res.Steps, "etcd", 1)), nil)
		for _, s := range res.Steps {
			for _, c := range s.Claims {
				if c.RuleID == ciliumRule.ID || c.RuleID == etcdRule.ID {
					t.Fatalf("%s:%d quotes %s as an ordering claim", s.Component, s.Hop, c.RuleID)
				}
			}
			bounds := append(append([]string(nil), s.After...), s.Before...)
			for _, name := range bounds {
				if name == ciliumRule.ID || name == etcdRule.ID {
					t.Fatalf("%s:%d names %s in After or Before", s.Component, s.Hop, name)
				}
			}
		}
	}
	t.Run("on a feasible path", func(t *testing.T) {
		judge := newFake(rules)
		judge.force = forced
		res, err := Search(Input{Routes: routes, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantFeasible(t, res, judge)
		if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1 cilium:0@2 etcd:0@2 etcd:1@2" {
			t.Fatalf("order = %q", got)
		}
		check(t, res)
	})
	t.Run("on the default order, beside a conflict", func(t *testing.T) {
		veleroRule := forbid("velero.forbidden-target", "velero", "1.16.2", "1.17.2", true)
		all := append(append([]Route(nil), routes...), app("velero", hop(exact("1.16.2"), exact("1.17.2"))))
		full := State{"kubernetes": "1.29.15", "cilium": "1.16.0", "etcd": "3.5.3", "velero": "1.16.2"}
		allRules := map[string][]Rule{"cilium": {ciliumRule}, "etcd": {etcdRule}, "velero": {veleroRule}}
		judge := newFake(allRules)
		judge.force = forced
		res, err := Search(Input{Routes: all, State: full, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantDefault(t, res)
		if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1 cilium:0@2 etcd:0@2 etcd:1@2 velero:0@2" {
			t.Fatalf("default order = %q", got)
		}
		check(t, res)
		velero := stepOf(t, res.Steps, "velero", 0)
		wantClaim(t, velero, "velero.forbidden-target", StatusBlocked)
		if len(res.Conflicts) != 1 || res.Conflicts[0].Component != "velero" {
			t.Fatalf("Conflicts = %s, want velero alone", formatConflicts(res.Conflicts))
		}
		wantStrings(t, "BlockedEverywhere", res.BlockedEverywhere, []string{"velero.forbidden-target"})
	})
}

func TestSearchHasOpen(t *testing.T) {
	t.Run("every claim PASS: nothing open", func(t *testing.T) {
		routes := []Route{kubeTwo(), app("rook", hop(exact("1.19.11"), exact("1.20.7")))}
		state := State{"kubernetes": "1.29.15", "rook": "1.19.11"}
		rules := map[string][]Rule{"rook": {
			dep("rook.minimum-kubernetes", "rook", "1.19.11", "1.20.7", "proposed", "gte", "1.31.0"),
		}}
		judge := newFake(rules)
		res, err := Search(Input{Routes: routes, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantFeasible(t, res, judge)
		if res.HasOpen {
			t.Fatal("HasOpen is true although every claim is PASS")
		}
	})
	t.Run("a feasible path that carries an observed UNKNOWN claim", func(t *testing.T) {
		routes := []Route{kubeTwo(), app("cilium", hop(exact("1.16.0"), exact("1.17.0")))}
		state := State{"kubernetes": "1.29.15", "cilium": "1.16.0"}
		rules := map[string][]Rule{"cilium": {
			{ID: "cilium.crd-versions", Operator: "forbid_predicate_value", Transition: anchor("cilium", "1.16.0", "1.17.0"), Facts: []string{"custom_resource_versions"}},
		}}
		judge := newFake(rules)
		res, err := Search(Input{Routes: routes, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		// Feasible says only that an order exists; the open claim stays.
		wantFeasible(t, res, judge)
		wantObserved(t, stepOf(t, res.Steps, "cilium", 0), "cilium.crd-versions", StatusUnknown)
		if !res.HasOpen {
			t.Fatal("HasOpen is false beside an UNKNOWN observed claim")
		}
	})
	t.Run("a feasible path that carries an undecided rule", func(t *testing.T) {
		routes := []Route{kubeTwo(), app("velero", hop(exact("1.16.2"), exact("1.17.2")))}
		state := State{"kubernetes": "1.29.15", "velero": "1.16.2"}
		rules := map[string][]Rule{"velero": {
			depOn("velero.needs-minio", "velero", "1.16.2", "1.17.2", "proposed", "minio", "gte", "1.10.0"),
		}}
		judge := newFake(rules)
		res, err := Search(Input{Routes: routes, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantFeasible(t, res, judge)
		wantStrings(t, "velero Undecided", stepOf(t, res.Steps, "velero", 0).Undecided, []string{"velero.needs-minio"})
		if !res.HasOpen {
			t.Fatal("HasOpen is false beside an undecided rule")
		}
	})
	t.Run("the default order with a BLOCKED claim", func(t *testing.T) {
		routes := []Route{kubeTwo(), app("velero", hop(exact("1.16.2"), exact("1.17.2")))}
		state := State{"kubernetes": "1.29.15", "velero": "1.16.2"}
		rules := map[string][]Rule{"velero": {
			forbid("velero.forbidden-target", "velero", "1.16.2", "1.17.2", true),
		}}
		res, err := Search(Input{Routes: routes, State: state, Judge: newFake(rules)})
		if err != nil {
			t.Fatal(err)
		}
		wantDefault(t, res)
		if !res.HasOpen {
			t.Fatal("HasOpen is false beside a BLOCKED claim of the default order")
		}
	})
}

func TestSearchObservesUnaskedClaims(t *testing.T) {
	t.Run("a rule the judge names without listing it", func(t *testing.T) {
		routes := []Route{kubeTwo(), app("cilium", hop(exact("1.16.0"), exact("1.17.0")))}
		state := State{"kubernetes": "1.29.15", "cilium": "1.16.0"}
		rules := map[string][]Rule{"cilium": {
			dep("cilium.minimum-kubernetes", "cilium", "1.16.0", "1.17.0", "proposed", "gte", "1.30.0"),
		}}
		judge := newFake(rules)
		judge.extra = map[string][]Claim{"cilium": {{RuleID: "cilium.unlisted", Status: StatusBlocked}}}
		res, err := Search(Input{Routes: routes, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantFeasible(t, res, judge)
		step := stepOf(t, res.Steps, "cilium", 0)
		wantStrings(t, "cilium Claims", claimsOf(step), []string{"cilium.minimum-kubernetes=PASS"})
		wantObserved(t, step, "cilium.unlisted", StatusBlocked)
		if !res.HasOpen {
			t.Fatal("HasOpen is false beside a BLOCKED observed claim")
		}
	})
	t.Run("a rule of another hop, uncovered by this transition", func(t *testing.T) {
		rook := app("rook", hop(exact("1.18.11"), exact("1.19.5")), hop(exact("1.19.5"), exact("1.20.7")))
		state := State{"kubernetes": "1.29.15", "rook": "1.18.11"}
		rules := map[string][]Rule{"rook": {
			dep("rook.needs-1-30", "rook", "1.18.11", "1.19.5", "proposed", "gte", "1.30.0"),
			dep("rook.needs-1-31", "rook", "1.19.5", "1.20.7", "proposed", "gte", "1.31.0"),
		}}
		judge := newFake(rules)
		res, err := Search(Input{Routes: []Route{rook, kubeTwo()}, State: state, Judge: judge})
		if err != nil {
			t.Fatal(err)
		}
		wantFeasible(t, res, judge)
		if got := order(res.Steps); got != "kubernetes:0@0 kubernetes:1@1 rook:0@2 rook:1@2" {
			t.Fatalf("order = %q", got)
		}
		first := stepOf(t, res.Steps, "rook", 0)
		wantStrings(t, "rook:0 Claims", claimsOf(first), []string{"rook.needs-1-30=PASS"})
		wantStrings(t, "rook:0 Undecided", first.Undecided, nil)
		wantObserved(t, first, "rook.needs-1-31", StatusUnknown)
		second := stepOf(t, res.Steps, "rook", 1)
		wantStrings(t, "rook:1 Claims", claimsOf(second), []string{"rook.needs-1-31=PASS"})
		wantObserved(t, second, "rook.needs-1-30", StatusUnknown)
		if !res.HasOpen {
			t.Fatal("HasOpen is false beside observed UNKNOWN claims")
		}
	})
}

func TestNormalizeClaimsKeepsWorst(t *testing.T) {
	got := normalizeClaims([]Claim{
		{RuleID: "b.second", Status: StatusPass, ReasonCode: "first"},
		{RuleID: "a.rule", Status: StatusNotice},
		{RuleID: "a.rule", Status: StatusUnsupported},
		{RuleID: "a.rule", Status: StatusUnknown},
		{RuleID: "a.rule", Status: StatusPass},
		{RuleID: "a.rule", Status: StatusBlocked, ReasonCode: "worst"},
		{RuleID: "b.second", Status: StatusUnknown, ReasonCode: "worse"},
		{RuleID: "c.same", Status: StatusUnknown, ReasonCode: "kept"},
		{RuleID: "c.same", Status: StatusUnknown, ReasonCode: "dropped"},
		{RuleID: "d.new", Status: StatusPass},
		{RuleID: "d.new", Status: "SOMETHING_NEW"},
		{RuleID: "", Status: StatusBlocked},
	})
	want := []Claim{
		{RuleID: "a.rule", Status: StatusBlocked, ReasonCode: "worst"},
		{RuleID: "b.second", Status: StatusUnknown, ReasonCode: "worse"},
		{RuleID: "c.same", Status: StatusUnknown, ReasonCode: "kept"},
		{RuleID: "d.new", Status: "SOMETHING_NEW"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("normalizeClaims = %v, want %v", got, want)
	}
}

func TestSearchEvaluatesEachStateOnce(t *testing.T) {
	routes, state, rules := twoApplications()
	judge := newFake(rules)
	if _, err := Search(Input{Routes: routes, State: state, Judge: judge}); err != nil {
		t.Fatal(err)
	}
	if len(judge.calls) == 0 {
		t.Fatal("the judge was never called")
	}
	// slotTwo is the set of outcomes of the argo transition in slot 2, one
	// entry per outcome; a state evaluated twice is reported above.
	slotTwo := map[string]string{}
	for key, n := range judge.calls {
		if n != 1 {
			t.Errorf("evaluated %d times: %q", n, key)
		}
		if strings.HasPrefix(key, "argo 1.0.0 2.0.0 ") && strings.Contains(key, "kubernetes=1.31.1") {
			slotTwo[judge.results[key]] = ""
		}
	}
	// The same route in the same slot, two states, two outcomes: the memo
	// key holds the whole state.
	want := map[string]string{
		"argo.needs-cert-manager=BLOCKED": "",
		"argo.needs-cert-manager=PASS":    "",
	}
	if !reflect.DeepEqual(slotTwo, want) {
		t.Fatalf("the argo transition in slot 2 gave %v, want %v", slotTwo, want)
	}
}
