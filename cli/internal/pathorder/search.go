// SPDX-License-Identifier: AGPL-3.0-only

package pathorder

import (
	"sort"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
)

// hopInfo is one hop with the versions the engine reads.
type hopInfo struct{ from, to string }

// routeInfo is a route with the rules of its project classified.
type routeInfo struct {
	index   int
	route   Route
	hops    []hopInfo
	from    string
	to      string
	rules   []Rule
	idIndex map[string]int
	bundle  []bool

	// hopRules[j] are the rules that cover hop j.
	hopRules [][]int
	// routeRules are the bundle rules that match the end-to-end pair and
	// that no hop covers; the engine reads them from the pair.
	routeRules []int
	// firstRules and lastRules are the route rules that bind where the
	// first, respectively the last hop runs when hops move one by one.
	firstRules []int
	lastRules  []int
	// via[j] are the intermediate rules whose line hop j reaches.
	via map[int][]int
	// satisfied are the forbidden targets a route with several hops
	// satisfies by never taking the direct transition.
	satisfied   []int
	undecided   map[int][]int
	unevaluated map[int][]int
	// pairOnly are the rules that match the end-to-end pair, that no hop
	// covers and that Search does not evaluate for the order; they are
	// observed from the pair on the last hop.
	pairOnly []int
	// silent are the rules the route satisfies by its shape, those in via
	// and in satisfied: the engine is not asked for them on their own, and
	// a claim of theirs that comes with another answer is not quoted.
	silent map[int]struct{}
	// evaluated holds every rule that orders: a hop rule or a route rule.
	evaluated map[int]struct{}
	// ruleHops are the hops a rule covers.
	ruleHops map[int][]int
}

func (r *routeInfo) last() int { return len(r.hops) - 1 }

func (r *routeInfo) hopTransition(j int) Transition {
	return Transition{Component: r.route.Component, From: r.hops[j].from, To: r.hops[j].to}
}

func (r *routeInfo) pairTransition() Transition {
	return Transition{Component: r.route.Component, From: r.from, To: r.to}
}

// ruleIDs are the sorted ids of the rules at idxs.
func (r *routeInfo) ruleIDs(idxs []int) []string {
	if len(idxs) == 0 {
		return nil
	}
	set := make(map[string]struct{}, len(idxs))
	for _, i := range idxs {
		set[r.rules[i].ID] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for id := range set {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// unevaluatedRules are the rules at idxs, sorted by id, with their facts.
func (r *routeInfo) unevaluatedRules(idxs []int) []UnevaluatedRule {
	if len(idxs) == 0 {
		return nil
	}
	set := make(map[string]Rule, len(idxs))
	for _, i := range idxs {
		set[r.rules[i].ID] = r.rules[i]
	}
	ids := make([]string, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]UnevaluatedRule, 0, len(ids))
	for _, id := range ids {
		out = append(out, UnevaluatedRule{ID: id, Facts: append([]string(nil), set[id].Facts...)})
	}
	return out
}

// stopAt returns the hop that ends on the line of intermediate, or -1.
func (r *routeInfo) stopAt(intermediate string) int {
	line := lineOf(intermediate)
	if line == "" {
		return -1
	}
	for j, h := range r.route.Hops {
		end := h.To.Line
		if end == "" {
			end = lineOf(h.To.Version)
		}
		if end == line {
			return j
		}
	}
	return -1
}

// ruleRef names a rule of a route.
type ruleRef struct{ route, rule int }

// slotAgg sums the claims of one rule over one slot: its presence means a
// claim was seen there, blocked is true while every one of them is BLOCKED.
type slotAgg struct {
	blocked bool
}

type memoKey struct {
	project, from, to, state string
}

type memoEntry struct{ claims []Claim }

// session is one search: the ordered routes, the routes left to the caller,
// the memo of claims and the statistics the infeasible cases report.
type session struct {
	judge    Judge
	limit    int
	base     State
	routes   []*routeInfo
	unplaced []UnplacedRoute
	kube     int
	apps     []*routeInfo
	slots    int
	memo     map[memoKey]*memoEntry
	stats    map[ruleRef]map[int]*slotAgg
	recorded map[ruleRef]map[string]struct{}
	ever     map[ruleRef]bool
	total    int
}

// move takes the next Kubernetes hop (app -1) or the next hop of a route.
type move struct{ app, hop int }

// moveAt is a move with the position it was taken from.
type moveAt struct {
	m    move
	k    int
	prog []uint8
}

// refusal is a move that was refused: the slot, the hop, the state and the
// claims that refused it.
type refusal struct {
	slot   int
	hop    int
	state  State
	claims []Claim
}

// run is one depth-first search over the positions.
type run struct {
	split     []bool
	dead      map[string]struct{}
	expanded  int
	limitHit  bool
	feasible  bool
	completed []bool
	kubeDone  bool
	stack     []moveAt
	refusals  map[int][]refusal
}

func newSession(in Input, limit int) (*session, error) {
	s := &session{
		judge:    in.Judge,
		limit:    limit,
		base:     cloneState(in.State),
		kube:     -1,
		unplaced: []UnplacedRoute{},
		memo:     map[memoKey]*memoEntry{},
		stats:    map[ruleRef]map[int]*slotAgg{},
		recorded: map[ruleRef]map[string]struct{}{},
		ever:     map[ruleRef]bool{},
	}
	seen := make(map[string]struct{}, len(in.Routes))
	kubes := 0
	ordered := append([]Route(nil), in.Routes...)
	for _, r := range ordered {
		switch {
		case r.Component == "":
			return nil, ErrNameless
		case len(r.Hops) == 0:
			return nil, wrapNames(ErrNoHops, r.Component)
		}
		if _, dup := seen[r.Component]; dup {
			return nil, wrapNames(ErrDuplicateRoute, r.Component)
		}
		seen[r.Component] = struct{}{}
		if r.Kubernetes {
			kubes++
			if kubes > 1 {
				return nil, ErrTwoKubernetes
			}
		}
	}
	sort.SliceStable(ordered, func(i, j int) bool { return ordered[i].Component < ordered[j].Component })
	for _, r := range ordered {
		info, left, err := s.addRoute(r)
		if err != nil {
			return nil, err
		}
		if left != nil {
			s.unplaced = append(s.unplaced, *left)
			continue
		}
		s.routes = append(s.routes, info)
	}
	for i, info := range s.routes {
		info.index = i
		if info.route.Kubernetes {
			s.kube = i
		} else {
			s.apps = append(s.apps, info)
		}
	}
	s.slots = 1
	if s.kube >= 0 {
		s.slots = len(s.routes[s.kube].hops) + 1
	}
	for _, info := range s.routes {
		info.classify()
	}
	return s, nil
}

// addRoute reads one route. It returns the route and no left-out value when
// it is ordered, and a left-out value naming the first hop that has no
// engine version (a whole major line as an end) when it is not: that route
// is left to the caller and never vanishes from the result.
func (s *session) addRoute(r Route) (*routeInfo, *UnplacedRoute, error) {
	if len(r.Hops) > 255 {
		return nil, nil, wrapNames(ErrTooManyHops, r.Component)
	}
	info := &routeInfo{
		route:       r,
		via:         map[int][]int{},
		silent:      map[int]struct{}{},
		undecided:   map[int][]int{},
		unevaluated: map[int][]int{},
		evaluated:   map[int]struct{}{},
		ruleHops:    map[int][]int{},
	}
	for i, h := range r.Hops {
		from, okFrom := h.From.EngineVersion()
		to, okTo := h.To.EngineVersion()
		if !okFrom || !okTo {
			return nil, &UnplacedRoute{Component: r.Component, Hop: i}, nil
		}
		if i > 0 && info.hops[i-1].to != from {
			return nil, nil, wrapNames(ErrBrokenRoute, r.Component)
		}
		info.hops = append(info.hops, hopInfo{from: from, to: to})
	}
	info.from, info.to = info.hops[0].from, info.hops[len(info.hops)-1].to
	if v, ok := s.base[r.Component]; ok && v != info.from {
		return nil, nil, wrapNames(ErrStateMismatch, r.Component+" is "+v+" in the state and starts at "+info.from)
	}
	info.rules = s.judge.Rules(r.Component)
	info.idIndex = make(map[string]int, len(info.rules))
	info.bundle = make([]bool, len(info.rules))
	for i, rule := range info.rules {
		if _, dup := info.idIndex[rule.ID]; dup {
			return nil, nil, wrapNames(ErrRuleListedTwice, rule.ID+" of "+r.Component)
		}
		info.idIndex[rule.ID] = i
		info.bundle[i] = len(rule.Facts) == 0 && isOrderingOperator(rule.Operator)
	}
	info.hopRules = make([][]int, len(info.hops))
	return info, nil, nil
}

// classify sorts the rules of the route into the rules that decide its hops
// and its place, and the rules that are only reported.
func (r *routeInfo) classify() {
	last := r.last()
	for i, rule := range r.rules {
		var covered, overlapped []int
		for j := range r.route.Hops {
			if r.route.Hops[j].CoveredBy(rule.Transition) {
				covered = append(covered, j)
			}
			if r.route.Hops[j].Overlaps(rule.Transition) {
				overlapped = append(overlapped, j)
			}
		}
		matches := rule.Transition.Match(r.from, r.to) != constraintengine.MatchNone
		if !r.bundle[i] {
			switch {
			case len(overlapped) > 0:
				for _, j := range overlapped {
					r.unevaluated[j] = append(r.unevaluated[j], i)
				}
			case matches:
				r.pairOnly = append(r.pairOnly, i)
			}
			continue
		}
		switch {
		case len(covered) > 0:
			for _, j := range covered {
				r.hopRules[j] = append(r.hopRules[j], i)
				r.ruleHops[i] = append(r.ruleHops[i], j)
			}
			r.evaluated[i] = struct{}{}
		case !matches:
			// The rule applies to some releases of a hop only.
			for _, j := range overlapped {
				r.undecided[j] = append(r.undecided[j], i)
			}
		case rule.Operator == OperatorRequireIntermediateVersion:
			if h := r.stopAt(rule.Intermediate); h >= 0 {
				r.via[h] = append(r.via[h], i)
				r.silent[i] = struct{}{}
			} else if r.route.Kubernetes {
				r.pairOnly = append(r.pairOnly, i)
			} else {
				r.routeRules = append(r.routeRules, i)
				r.lastRules = append(r.lastRules, i)
				r.evaluated[i] = struct{}{}
			}
		case rule.Operator == OperatorForbidTargetVersion:
			// A pinned rule forbids one transition, the direct upgrade from
			// that release. A route with several hops never takes it and
			// satisfies it; a route with one hop is that transition, so for
			// it the rule is a hop rule of that hop.
			//
			// An anchor rule that does not pin its from blocks the last hop
			// of a route with several hops wherever that hop runs, but the
			// Judge reads it for the pair only: asked about the last hop's
			// own transition it is UNKNOWN and the hop would be admissible.
			// It is read from the pair where the last hop runs, like an
			// intermediate the route does not stop on. A rule with a range
			// stays a hop rule of the last hop: the range is declared for
			// every transition inside it, the last hop's own one included,
			// so the Judge reads it for that hop.
			if rule.PinnedFrom && len(r.hops) > 1 {
				r.satisfied = append(r.satisfied, i)
				r.silent[i] = struct{}{}
			} else if len(r.hops) > 1 && !r.route.Kubernetes && rule.Transition.Range == nil {
				r.routeRules = append(r.routeRules, i)
				r.lastRules = append(r.lastRules, i)
				r.evaluated[i] = struct{}{}
			} else {
				r.hopRules[last] = append(r.hopRules[last], i)
				r.ruleHops[i] = append(r.ruleHops[i], last)
				r.evaluated[i] = struct{}{}
			}
		case r.route.Kubernetes:
			// A rule over the whole Kubernetes upgrade is read by the scan,
			// not at one slot.
			r.pairOnly = append(r.pairOnly, i)
		default:
			// A dependency over the whole pair: it binds where the route
			// starts on the current side and where it ends on the proposed
			// side; an unknown side binds at both.
			r.routeRules = append(r.routeRules, i)
			r.evaluated[i] = struct{}{}
			side := ""
			if rule.Dependency != nil {
				side = rule.Dependency.Side
			}
			switch side {
			case "current":
				r.firstRules = append(r.firstRules, i)
			case "proposed":
				r.lastRules = append(r.lastRules, i)
			default:
				r.firstRules = append(r.firstRules, i)
				r.lastRules = append(r.lastRules, i)
			}
		}
	}
}

// search runs the whole-route search and, when no path exists, the
// diagnostic searches. Every route left to the caller is named in the
// result, and a partial result is never a feasible path.
func (s *session) search() (Result, error) {
	res := Result{Unplaced: s.unplaced}
	res.Partial = len(s.unplaced) > 0
	if len(s.routes) == 0 {
		res.Feasible = !res.Partial
		return res, nil
	}
	whole, err := s.run(nil)
	if err != nil {
		return Result{}, err
	}
	res.LimitReached = whole.limitHit
	if whole.feasible {
		steps, err := s.buildSteps(whole.stack)
		if err != nil {
			return Result{}, err
		}
		res.Steps, res.Feasible, res.Positions = steps, !res.Partial, s.total
		res.HasOpen = hasOpen(steps)
		return res, nil
	}
	res.Default = true
	if !whole.limitHit {
		if err := s.diagnose(&res); err != nil {
			return Result{}, err
		}
	}
	steps, err := s.buildSteps(s.defaultPath())
	if err != nil {
		return Result{}, err
	}
	res.Steps = steps
	res.HasOpen = hasOpen(steps)
	res.BlockedEverywhere = s.blockedEverywhere()
	for i := range res.ModelLimits {
		res.ModelLimits[i].RuleIDs = s.rulesBlockedSomewhere(res.ModelLimits[i].Component)
	}
	res.Positions = s.total
	return res, nil
}

// hasOpen reports whether any step carries something that is not closed: a
// claim that is neither PASS nor NOTICE, a rule that is undecided or not
// evaluated, or an observed claim. Every status other than PASS and NOTICE
// counts, so a status this package does not know is never read as closed.
func hasOpen(steps []Step) bool {
	for _, st := range steps {
		if len(st.Undecided) > 0 || len(st.Unevaluated) > 0 {
			return true
		}
		for _, c := range st.Claims {
			if c.Status != StatusPass && c.Status != StatusNotice {
				return true
			}
		}
		for _, c := range st.Observed {
			if c.Status != StatusPass {
				return true
			}
		}
	}
	return false
}

// run is one depth-first search. With split nil every route moves as a
// whole; otherwise a route with split set moves one hop at a time.
func (s *session) run(split []bool) (*run, error) {
	rn := &run{
		split:     split,
		dead:      map[string]struct{}{},
		completed: make([]bool, len(s.apps)),
		refusals:  map[int][]refusal{},
	}
	ok, err := s.dfs(rn, 0, make([]uint8, len(s.apps)))
	if err != nil {
		return nil, err
	}
	rn.feasible = ok
	return rn, nil
}

// diagnose tells a conflict from a limit of the model. It runs the search
// once more with every hop of a multi-hop route as its own move: a route
// that completes nowhere is a conflict. When that search finds a path, the
// routes that must stay split for a path to exist are the limits of the
// model; they are found by dropping routes from the split set, in name
// order, while a path still exists.
func (s *session) diagnose(res *Result) error {
	all := make([]bool, len(s.apps))
	for i, a := range s.apps {
		all[i] = len(a.hops) > 1
	}
	splitRun, err := s.run(all)
	if err != nil {
		return err
	}
	if splitRun.limitHit {
		res.LimitReached = true
		return nil
	}
	if !splitRun.feasible {
		res.Conflicts = s.conflicts(splitRun)
		return nil
	}
	split, path := all, splitRun.stack
	for i := range s.apps {
		if !split[i] {
			continue
		}
		trial := append([]bool(nil), split...)
		trial[i] = false
		rn, err := s.run(trial)
		if err != nil {
			return err
		}
		if rn.limitHit {
			res.LimitReached = true
			break
		}
		if rn.feasible {
			split, path = trial, rn.stack
		}
	}
	res.ModelLimits = s.modelLimits(split, path)
	return nil
}

// goal reports whether every hop is taken.
func (s *session) goal(k int, prog []uint8) bool {
	if s.kube >= 0 && k != len(s.routes[s.kube].hops) {
		return false
	}
	for i, a := range s.apps {
		if int(prog[i]) != len(a.hops) {
			return false
		}
	}
	return true
}

// posKey is the canonical key of a position.
func posKey(k int, prog []uint8) string {
	b := make([]byte, 1+len(prog))
	b[0] = byte(k)
	copy(b[1:], prog)
	return string(b)
}

func cloneProg(prog []uint8) []uint8 {
	return append([]uint8(nil), prog...)
}

// moves are the moves of a position, in priority order: the Kubernetes hop,
// then the routes by component name.
func (s *session) moves(k int, prog []uint8) []move {
	moves := make([]move, 0, len(s.apps)+1)
	if s.kube >= 0 && k < len(s.routes[s.kube].hops) {
		moves = append(moves, move{-1, k})
	}
	for i, a := range s.apps {
		if int(prog[i]) < len(a.hops) {
			moves = append(moves, move{i, int(prog[i])})
		}
	}
	return moves
}

// apply takes a move from a position and returns the next position.
func (s *session) apply(split []bool, m move, k int, prog []uint8) (int, []uint8) {
	if m.app < 0 {
		return k + 1, prog
	}
	next := cloneProg(prog)
	if split != nil && split[m.app] {
		next[m.app]++
	} else {
		next[m.app] = uint8(len(s.apps[m.app].hops))
	}
	return k, next
}

// kubeVersion is the version of Kubernetes after k hops.
func (s *session) kubeVersion(k int) string {
	hops := s.routes[s.kube].hops
	if k == 0 {
		return hops[0].from
	}
	return hops[k-1].to
}

// versionAt is the version of the route's component after p of its hops.
func (r *routeInfo) versionAt(p int) string {
	if p >= len(r.hops) {
		return r.hops[len(r.hops)-1].to
	}
	return r.hops[p].from
}

// stateAt is the bundle state of a position.
func (s *session) stateAt(k int, prog []uint8) State {
	st := make(State, len(s.base)+len(s.routes))
	for c, v := range s.base {
		st[c] = v
	}
	if s.kube >= 0 {
		st[s.routes[s.kube].route.Component] = s.kubeVersion(k)
	}
	for i, a := range s.apps {
		st[a.route.Component] = a.versionAt(int(prog[i]))
	}
	return st
}

// dfs is the depth-first search. A position from which no completion exists
// is remembered in rn.dead and never expanded again; when the limit is
// reached it unwinds without remembering anything.
func (s *session) dfs(rn *run, k int, prog []uint8) (bool, error) {
	if s.goal(k, prog) {
		return true, nil
	}
	key := posKey(k, prog)
	if _, dead := rn.dead[key]; dead {
		return false, nil
	}
	if rn.expanded >= s.limit {
		rn.limitHit = true
		return false, nil
	}
	rn.expanded++
	s.total++
	if s.kube >= 0 && k == len(s.routes[s.kube].hops) {
		rn.kubeDone = true
	}
	for i, a := range s.apps {
		if int(prog[i]) == len(a.hops) {
			rn.completed[i] = true
		}
	}
	st := s.stateAt(k, prog)
	skey := stateKey(st)
	for _, m := range s.moves(k, prog) {
		blocked, err := s.blocked(rn.split, m, st, skey, k)
		if err != nil {
			return false, err
		}
		if len(blocked) > 0 {
			s.refuse(rn, m, k, st, blocked)
			continue
		}
		k2, prog2 := s.apply(rn.split, m, k, prog)
		rn.stack = append(rn.stack, moveAt{m: m, k: k, prog: cloneProg(prog)})
		ok, err := s.dfs(rn, k2, prog2)
		if err != nil {
			return false, err
		}
		if ok {
			return true, nil
		}
		rn.stack = rn.stack[:len(rn.stack)-1]
		if rn.limitHit {
			return false, nil
		}
	}
	rn.dead[key] = struct{}{}
	return false, nil
}

// refuse remembers a refused move under its route (-1 for Kubernetes).
func (s *session) refuse(rn *run, m move, k int, st State, blocked []Claim) {
	hop := -1
	if m.app < 0 || (rn.split != nil && rn.split[m.app]) {
		hop = m.hop
	}
	rn.refusals[m.app] = append(rn.refusals[m.app], refusal{slot: k, hop: hop, state: st, claims: blocked})
}

// blocked returns the BLOCKED claims that refuse a move at a state, or nil
// when the move is admissible. A Kubernetes hop reads its hop rules only. A
// route moving as a whole reads the hop rules of every hop and its route
// rules at the one state. A route moving hop by hop reads the hop rules of
// that hop; a current-side dependency binds where the first hop runs, a
// proposed-side one, an intermediate the route does not stop on and a
// forbidden target that does not pin its from where the last hop runs.
func (s *session) blocked(split []bool, m move, st State, skey string, k int) ([]Claim, error) {
	if m.app < 0 {
		r := s.routes[s.kube]
		return s.blockedRules(r, r.hopTransition(m.hop), r.hopRules[m.hop], st, skey, k)
	}
	r := s.apps[m.app]
	var out []Claim
	add := func(t Transition, idxs []int) error {
		c, err := s.blockedRules(r, t, idxs, st, skey, k)
		if err != nil {
			return err
		}
		out = append(out, c...)
		return nil
	}
	if split != nil && split[m.app] {
		if err := add(r.hopTransition(m.hop), r.hopRules[m.hop]); err != nil {
			return nil, err
		}
		if m.hop == 0 {
			if err := add(r.pairTransition(), r.firstRules); err != nil {
				return nil, err
			}
		}
		if m.hop == r.last() {
			if err := add(r.pairTransition(), r.lastRules); err != nil {
				return nil, err
			}
		}
	} else {
		for j := range r.hops {
			if err := add(r.hopTransition(j), r.hopRules[j]); err != nil {
				return nil, err
			}
		}
		if err := add(r.pairTransition(), r.routeRules); err != nil {
			return nil, err
		}
	}
	sortClaims(out)
	return out, nil
}

// blockedRules returns the BLOCKED claims among the rules idxs of r for the
// transition t at the state.
func (s *session) blockedRules(r *routeInfo, t Transition, idxs []int, st State, skey string, slot int) ([]Claim, error) {
	claims, _, err := s.evalRules(r, t, idxs, st, skey, slot)
	if err != nil {
		return nil, err
	}
	var out []Claim
	for _, c := range claims {
		if c.Status == StatusBlocked {
			out = append(out, c)
		}
	}
	return out, nil
}

// evalRules returns the claims of the rules idxs of r for the transition t
// at the state, sorted by rule id, and the rules among them the Judge
// returned no claim for.
func (s *session) evalRules(r *routeInfo, t Transition, idxs []int, st State, skey string, slot int) ([]Claim, []int, error) {
	if len(idxs) == 0 {
		return nil, nil, nil
	}
	all, err := s.judgeClaims(r, t, st, skey)
	if err != nil {
		return nil, nil, err
	}
	want := make(map[int]struct{}, len(idxs))
	for _, i := range idxs {
		want[i] = struct{}{}
	}
	var out []Claim
	found := make(map[int]bool, len(idxs))
	for _, c := range all {
		i, ok := r.idIndex[c.RuleID]
		if !ok {
			continue
		}
		if _, w := want[i]; !w {
			continue
		}
		out = append(out, c)
		found[i] = true
		s.record(r, i, c.Status, slot, skey)
	}
	var missing []int
	for _, i := range idxs {
		if !found[i] {
			missing = append(missing, i)
		}
	}
	return out, missing, nil
}

// judgeClaims are the claims of the project for the transition at the
// state, evaluated once per project, transition and whole state.
func (s *session) judgeClaims(r *routeInfo, t Transition, st State, skey string) ([]Claim, error) {
	key := memoKey{project: r.route.Component, from: t.From, to: t.To, state: skey}
	if e, ok := s.memo[key]; ok {
		return e.claims, nil
	}
	got, err := s.judge.Evaluate(r.route.Component, t, cloneState(st))
	if err != nil {
		return nil, err
	}
	claims := normalizeClaims(got)
	s.memo[key] = &memoEntry{claims: claims}
	return claims, nil
}

// record sums the claims of one ordering rule over the slot. A rule counts
// only for a transition it applies to, and each state counts once.
func (s *session) record(r *routeInfo, rule int, status string, slot int, skey string) {
	if _, ordering := r.evaluated[rule]; !ordering {
		return
	}
	ref := ruleRef{route: r.index, rule: rule}
	states, ok := s.recorded[ref]
	if !ok {
		states = map[string]struct{}{}
		s.recorded[ref] = states
	}
	if _, dup := states[skey]; dup {
		return
	}
	states[skey] = struct{}{}
	slots, ok := s.stats[ref]
	if !ok {
		slots = map[int]*slotAgg{}
		s.stats[ref] = slots
	}
	agg, ok := slots[slot]
	if !ok {
		agg = &slotAgg{blocked: true}
		slots[slot] = agg
	}
	agg.blocked = agg.blocked && status == StatusBlocked
	if status == StatusBlocked {
		s.ever[ref] = true
	}
}

// defaultPath is the default order: the Kubernetes hops, then the routes
// by name, every route in the last slot.
func (s *session) defaultPath() []moveAt {
	var path []moveAt
	prog := make([]uint8, len(s.apps))
	k := 0
	if s.kube >= 0 {
		for h := range s.routes[s.kube].hops {
			path = append(path, moveAt{m: move{-1, h}, k: h, prog: cloneProg(prog)})
		}
		k = len(s.routes[s.kube].hops)
	}
	for i := range s.apps {
		path = append(path, moveAt{m: move{i, 0}, k: k, prog: cloneProg(prog)})
		prog[i] = uint8(len(s.apps[i].hops))
	}
	return path
}

// buildSteps evaluates a path of whole-route moves: one Step per hop, with
// the claims at its slot's state and, for a route, the rules BLOCKED in
// every earlier and in every later slot along the path.
func (s *session) buildSteps(path []moveAt) ([]Step, error) {
	slotStates := make([][]State, s.slots)
	seen := make([]map[string]struct{}, s.slots)
	add := func(k int, st State) {
		key := stateKey(st)
		if seen[k] == nil {
			seen[k] = map[string]struct{}{}
		}
		if _, dup := seen[k][key]; dup {
			return
		}
		seen[k][key] = struct{}{}
		slotStates[k] = append(slotStates[k], st)
	}
	k, prog := 0, make([]uint8, len(s.apps))
	add(k, s.stateAt(k, prog))
	for _, mv := range path {
		add(mv.k, s.stateAt(mv.k, mv.prog))
		k, prog = s.apply(nil, mv.m, mv.k, mv.prog)
	}
	add(k, s.stateAt(k, prog))

	var steps []Step
	for _, mv := range path {
		st := s.stateAt(mv.k, mv.prog)
		skey := stateKey(st)
		if mv.m.app < 0 {
			step, err := s.hopStep(s.routes[s.kube], mv.m.hop, mv.k, st, skey)
			if err != nil {
				return nil, err
			}
			steps = append(steps, step)
			continue
		}
		r := s.apps[mv.m.app]
		after, before, err := s.bounds(r, mv.k, slotStates)
		if err != nil {
			return nil, err
		}
		for j := mv.m.hop; j < len(r.hops); j++ {
			step, err := s.hopStep(r, j, mv.k, st, skey)
			if err != nil {
				return nil, err
			}
			step.After, step.Before = after, before
			steps = append(steps, step)
		}
	}
	return steps, nil
}

// hopStep is one hop of a route in a slot, with its claims and its reports.
func (s *session) hopStep(r *routeInfo, j, slot int, st State, skey string) (Step, error) {
	claims, missing, err := s.evalRules(r, r.hopTransition(j), r.hopRules[j], st, skey, slot)
	if err != nil {
		return Step{}, err
	}
	undecided := append([]int(nil), r.undecided[j]...)
	for _, c := range claims {
		if isUndecided(c.Status) {
			undecided = append(undecided, r.idIndex[c.RuleID])
		}
	}
	undecided = append(undecided, missing...)
	unevaluated := append([]int(nil), r.unevaluated[j]...)
	// Ask also for the rules that do not order this hop, so that nothing the
	// Judge says of them is dropped.
	unordered := append(append([]int(nil), unevaluated...), r.undecided[j]...)
	if _, _, err := s.evalRules(r, r.hopTransition(j), unordered, st, skey, slot); err != nil {
		return Step{}, err
	}
	step := Step{
		Component:   r.route.Component,
		Hop:         j,
		From:        r.hops[j].from,
		To:          r.hops[j].to,
		Slot:        slot,
		StateBefore: withVersion(st, r.route.Component, r.hops[j].from),
		StateAfter:  withVersion(st, r.route.Component, r.hops[j].to),
		Via:         r.ruleIDs(r.via[j]),
	}
	if j == r.last() {
		step.Satisfied = r.ruleIDs(r.satisfied)
		unevaluated = append(unevaluated, r.pairOnly...)
		if len(r.routeRules) > 0 {
			routeClaims, routeMissing, err := s.evalRules(r, r.pairTransition(), r.routeRules, st, skey, slot)
			if err != nil {
				return Step{}, err
			}
			for _, c := range routeClaims {
				if isUndecided(c.Status) {
					undecided = append(undecided, r.idIndex[c.RuleID])
				}
			}
			undecided = append(undecided, routeMissing...)
			claims = append(claims, routeClaims...)
		}
		if len(r.pairOnly) > 0 {
			if _, _, err := s.evalRules(r, r.pairTransition(), r.pairOnly, st, skey, slot); err != nil {
				return Step{}, err
			}
		}
	}
	sortClaims(claims)
	step.Claims = claims
	step.Observed = s.observed(r, j, skey, claims)
	step.Undecided = r.ruleIDs(undecided)
	step.Unevaluated = r.unevaluatedRules(unevaluated)
	return step, nil
}

// observed are the claims the Judge gave for the hop's transition and, on
// the last hop, for the route's pair, other than the ordering claims and the
// claims of the rules the route satisfies by its shape (Via, Satisfied). A
// PASS is not repeated: it would read as a pass of a hop the rule does not
// cover, and it hides nothing. Nothing else is dropped, so that no BLOCKED
// or UNKNOWN claim is ever hidden; nothing in the result ever orders.
func (s *session) observed(r *routeInfo, j int, skey string, ordering []Claim) []Claim {
	quoted := make(map[string]struct{}, len(ordering))
	for _, c := range ordering {
		quoted[c.RuleID] = struct{}{}
	}
	seen := map[string]struct{}{}
	var out []Claim
	add := func(t Transition) {
		e, ok := s.memo[memoKey{project: r.route.Component, from: t.From, to: t.To, state: skey}]
		if !ok {
			return
		}
		for _, c := range e.claims {
			if c.Status == StatusPass {
				continue
			}
			if _, q := quoted[c.RuleID]; q {
				continue
			}
			if i, listed := r.idIndex[c.RuleID]; listed {
				if _, shape := r.silent[i]; shape {
					continue
				}
			}
			if _, dup := seen[c.RuleID]; dup {
				continue
			}
			seen[c.RuleID] = struct{}{}
			out = append(out, c)
		}
	}
	add(r.hopTransition(j))
	if j == r.last() {
		add(r.pairTransition())
	}
	sortClaims(out)
	return out
}

// bounds are the rules of r BLOCKED in every earlier (after) and in every
// later slot (before) than slot, over the states the path goes through.
func (s *session) bounds(r *routeInfo, slot int, slotStates [][]State) ([]string, []string, error) {
	var after, before []string
	var err error
	if slot > 0 {
		after, err = s.allBlocked(r, 0, slotStates[:slot])
		if err != nil {
			return nil, nil, err
		}
	}
	if slot+1 < s.slots {
		before, err = s.allBlocked(r, slot+1, slotStates[slot+1:])
		if err != nil {
			return nil, nil, err
		}
	}
	return after, before, nil
}

// allBlocked are the rules of r that are BLOCKED at every state of every
// slot listed. firstSlot is the slot of slots[0]. Each state is read with
// the route's own component at the version the route starts from, as the
// engine would read a transition the route has not taken yet.
func (s *session) allBlocked(r *routeInfo, firstSlot int, slots [][]State) ([]string, error) {
	candidates := map[int]struct{}{}
	for _, idxs := range r.hopRules {
		for _, i := range idxs {
			candidates[i] = struct{}{}
		}
	}
	for _, i := range r.routeRules {
		candidates[i] = struct{}{}
	}
	for offset, states := range slots {
		if len(states) == 0 || len(candidates) == 0 {
			return nil, nil
		}
		for _, st := range states {
			claims, err := s.wholeClaims(r, withVersion(st, r.route.Component, r.from), firstSlot+offset)
			if err != nil {
				return nil, err
			}
			status := make(map[int]string, len(claims))
			for _, c := range claims {
				if i, ok := r.idIndex[c.RuleID]; ok {
					status[i] = c.Status
				}
			}
			for i := range candidates {
				if status[i] != StatusBlocked {
					delete(candidates, i)
				}
			}
		}
	}
	var idxs []int
	for i := range candidates {
		idxs = append(idxs, i)
	}
	return r.ruleIDs(idxs), nil
}

// wholeClaims are the claims of every rule of r that a whole-route move
// reads, at the state.
func (s *session) wholeClaims(r *routeInfo, st State, slot int) ([]Claim, error) {
	skey := stateKey(st)
	var out []Claim
	for j := range r.hops {
		claims, _, err := s.evalRules(r, r.hopTransition(j), r.hopRules[j], st, skey, slot)
		if err != nil {
			return nil, err
		}
		out = append(out, claims...)
	}
	if len(r.routeRules) > 0 {
		claims, _, err := s.evalRules(r, r.pairTransition(), r.routeRules, st, skey, slot)
		if err != nil {
			return nil, err
		}
		out = append(out, claims...)
	}
	return out, nil
}

// conflicts are the routes that completed nowhere in a complete search,
// each with every state in which its move was refused.
func (s *session) conflicts(rn *run) []Conflict {
	var out []Conflict
	if s.kube >= 0 && !rn.kubeDone {
		out = append(out, conflict(s.routes[s.kube], rn.refusals[-1]))
	}
	for i, a := range s.apps {
		if !rn.completed[i] {
			out = append(out, conflict(a, rn.refusals[i]))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Component < out[j].Component })
	return out
}

// conflict is one route that no order places.
func conflict(r *routeInfo, refs []refusal) Conflict {
	sort.SliceStable(refs, func(i, j int) bool {
		if refs[i].slot != refs[j].slot {
			return refs[i].slot < refs[j].slot
		}
		if refs[i].hop != refs[j].hop {
			return refs[i].hop < refs[j].hop
		}
		return stateKey(refs[i].state) < stateKey(refs[j].state)
	})
	c := Conflict{Component: r.route.Component}
	seen := map[string]struct{}{}
	for _, rf := range refs {
		c.Tried = append(c.Tried, TriedState{Slot: rf.slot, Hop: rf.hop, State: rf.state, Claims: rf.claims})
		for _, cl := range rf.claims {
			if _, dup := seen[cl.RuleID]; dup {
				continue
			}
			seen[cl.RuleID] = struct{}{}
			c.RuleIDs = append(c.RuleIDs, cl.RuleID)
		}
	}
	sort.Strings(c.RuleIDs)
	return c
}

// modelLimits are the routes of a split set that a path needs split, with
// the slot each of their hops takes on that path.
func (s *session) modelLimits(split []bool, path []moveAt) []ModelLimit {
	var out []ModelLimit
	for i, a := range s.apps {
		if !split[i] {
			continue
		}
		ml := ModelLimit{Component: a.route.Component}
		for _, mv := range path {
			if mv.m.app == i {
				ml.HopSlots = append(ml.HopSlots, mv.k)
			}
		}
		out = append(out, ml)
	}
	return out
}

// rulesBlockedSomewhere are the sorted ids of the rules of the component
// that are BLOCKED in at least one state.
func (s *session) rulesBlockedSomewhere(component string) []string {
	var r *routeInfo
	for _, info := range s.routes {
		if info.route.Component == component {
			r = info
			break
		}
	}
	if r == nil {
		return nil
	}
	var out []string
	for ref, blocked := range s.ever {
		if ref.route == r.index && blocked {
			out = append(out, r.rules[ref.rule].ID)
		}
	}
	sort.Strings(out)
	return out
}

// blockedEverywhere are the ordering rules that are BLOCKED at every state
// seen of every slot: for a route, each slot of the timeline; for a hop of
// the Kubernetes route, the one slot it can run in. Observed claims of rules
// that do not order are not counted here; they stay on their steps.
func (s *session) blockedEverywhere() []string {
	seen := map[string]struct{}{}
	for ref, slots := range s.stats {
		r := s.routes[ref.route]
		if _, ordering := r.evaluated[ref.rule]; !ordering {
			continue
		}
		if r.route.Kubernetes {
			someBlocked := false
			for _, j := range r.ruleHops[ref.rule] {
				if agg, ok := slots[j]; ok && agg.blocked {
					someBlocked = true
				}
			}
			if !someBlocked {
				continue
			}
		} else {
			every := true
			for k := 0; k < s.slots; k++ {
				agg, ok := slots[k]
				if !ok || !agg.blocked {
					every = false
					break
				}
			}
			if !every {
				continue
			}
		}
		seen[r.rules[ref.rule].ID] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for id := range seen {
		out = append(out, id)
	}
	sort.Strings(out)
	if len(out) == 0 {
		return nil
	}
	return out
}
