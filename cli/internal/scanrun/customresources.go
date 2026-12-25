// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// customResourceRun evaluates the upgrade of a project that has a
// custom-resource version set: the rules over that set alone, on one direct
// hop. The component is never covered: scan checks nothing else about it.
// A removed version is a finding. A current line review of the target line
// for the custom-resource version family (lineattest
// FamilyCustomResourceVersions) that read both releases of the hop, a
// complete set and every listed rule decided make the family decided on the
// hop (a family result, PASS or BLOCKED within the family's scope); it
// never makes the hop or the component covered.
type customResourceRun struct {
	knowledge    Knowledge
	now          time.Time
	report       *scanreport.Report
	workspace    intake.Workspace
	slug         string
	component    string
	fact         string
	declarations declarations
	policy       cncfcheck.TrustPolicy
	// askedFrom and askedTo are the versions of the whole upgrade, as the call
	// gave them.
	askedFrom, askedTo string

	// rules are the project's rules whose every fact is the set.
	rules    []cncfcheck.ScanRule
	byID     map[string]cncfcheck.ScanRule
	findings map[string]int
	passes   map[string]bool
	excluded map[string]bool
	// rootGaps are the component-level gaps, by key.
	rootGaps map[scanreport.GapKey]scanreport.Gap
	// decided is true when some hop had a reviewed rule or line review that
	// applied to it; blocked holds the sources a blocking rule matched;
	// unknownVersion is true when the component has no from version.
	ran     bool
	decided bool
	// rulesUnread is true when the knowledge holds rules of the project that
	// this build could not read.
	rulesUnread bool
	// hops is, per planned hop in order, what the hop decided; whole is
	// what the whole-upgrade evaluation decided, which stands for every hop.
	hops           []*hopCover
	whole          *hopCover
	blocked        map[intake.Source]bool
	unknownVersion bool
	// plan is the route the hops belong to. It tells whether the route stops
	// on the line a rule's intermediate version names.
	plan upgradepath.Plan
}

// newCustomResourceRun returns the run of a targeted slug that has a
// custom-resource version set, or false.
func newCustomResourceRun(knowledge Knowledge, now time.Time, report *scanreport.Report, workspace intake.Workspace, slug, component string, declared declarations, policy cncfcheck.TrustPolicy) (*customResourceRun, bool) {
	fact, ok := cncfprepare.CustomResourceVersionsFact(slug)
	if !ok {
		// A community project the knowledge holds data for is checked the
		// same way; run.go admits no other community project here.
		p, community := cncfprepare.CommunityCustomResourceProject(slug)
		if !community {
			return nil, false
		}
		if _, known := knowledge.Component(slug); !known {
			return nil, false
		}
		fact = p.FactID()
	}
	return &customResourceRun{knowledge: knowledge, now: now, report: report, workspace: workspace, slug: slug, component: component, fact: fact, declarations: declared, policy: policy}, true
}

func (r *customResourceRun) evaluate(from, to string) error {
	r.byID = map[string]cncfcheck.ScanRule{}
	for _, rule := range r.knowledge.Rules(r.slug) {
		if _, dup := r.byID[rule.Scope.ID]; dup {
			return ErrIntegrity
		}
		r.byID[rule.Scope.ID] = rule
		if len(rule.Facts) > 0 && allEqual(rule.Facts, r.fact) {
			r.rules = append(r.rules, rule)
		}
	}
	r.findings, r.passes, r.excluded = map[string]int{}, map[string]bool{}, map[string]bool{}
	r.rootGaps = map[scanreport.GapKey]scanreport.Gap{}
	r.blocked = map[intake.Source]bool{}
	r.hops, r.whole = nil, nil
	r.ran = true
	r.askedFrom, r.askedTo = from, to
	r.componentGaps()
	r.unresolvedSetGap(cncfprepare.KubernetesApplySetReason(r.workspace))

	path := scanreport.Path{Component: r.slug, From: from, To: to}
	defer func() {
		if from != "" && to != "" {
			r.refuseAskedStep(&path, from, to)
		}
		r.report.Paths = append(r.report.Paths, path)
		if len(r.excluded) > 0 {
			if r.report.TrustPolicy == nil {
				r.report.TrustPolicy = &scanreport.TrustPolicy{RequiredBasis: r.policy.Bases()}
			}
			r.report.TrustPolicy.ExcludedRules += len(r.excluded)
		}
	}()
	if from == "" {
		r.unknownVersion = true
		path.Gap = scanreport.ReasonVersionNotDetected
		r.gap(nil, scanreport.GapVersionNotDetected, r.slug)
		return nil
	}
	status := r.knowledge.PathPolicyFor(r.component, r.now)
	if status.RecordNotCurrent() {
		path.Gap = scanreport.ReasonPathPolicyNotCurrent
		r.gap(nil, scanreport.GapPathPolicyNotCurrent, r.slug, status.Freshness)
		return nil
	}
	if status.Policy() != nil && !r.policy.Admits(status.Record.Evidence.Basis) {
		// A current policy whose evidence basis the trust policy leaves out
		// is not used, and no direct hop stands in for it.
		path.Gap = scanreport.ReasonNoReviewedPathPolicy
		r.gap(nil, scanreport.GapPathPolicyTrustPolicy, r.slug, constraintengine.EffectiveBasis(status.Record.Evidence.Basis))
		return nil
	}
	policy := status.Policy()
	plan := upgradepath.PlanPath(r.component, from, to, policy)
	// A jump through several minor lines is decomposed into the stepwise path
	// (one hop per minor line) when no reviewed policy says that upstream
	// allows skipping, or the reviewed policy is sequential_minor.
	jumpPlan, jumping := r.jumpPlan(plan, policy, from, to)
	if jumping {
		plan = jumpPlan
	}
	if plan.Gap != upgradepath.GapNone {
		outcome := reasonOutcomes[string(plan.Gap)]
		if outcome.gap == "" {
			outcome.gap = scanreport.GapPathNotPlannable
		}
		path.Gap = outcome.gap.Reason()
		r.gap(nil, outcome.gap, r.slug, from, to)
		return nil
	}
	// Without a policy the plan is the one direct hop.
	if plan.Component != r.component || len(plan.Hops) == 0 || (policy == nil && !jumping && len(plan.Hops) != 1) {
		return ErrIntegrity
	}
	if policy != nil {
		path.Policy = policy.Policy
	}
	r.plan = plan
	var decisions []hopDecision
	for _, planned := range plan.Hops {
		hop, decision, err := r.hop(planned, nil)
		if err != nil {
			return err
		}
		path.Hops = append(path.Hops, hop)
		decisions = append(decisions, decision)
	}
	if len(plan.Hops) > 1 {
		// A rule that spans the whole upgrade matches no single hop; it is
		// judged on the end-to-end pair, once.
		if _, _, err := r.hop(upgradepath.Hop{From: upgradepath.Endpoint{Version: from}, To: upgradepath.Endpoint{Version: to}}, wholeUpgradeRules(plan)); err != nil {
			return err
		}
	}
	if jumping {
		r.composeJump(&path, plan, decisions)
	}
	markUncheckedPath(&path, r.component)
	return nil
}

// withheldGap is the gap of a pass withheld with the sentence action.
func withheldGap(action string) scanreport.GapKey {
	if constraintengine.PassLimitText(action) {
		return scanreport.GapUpgradeNotConfirmed
	}
	return scanreport.GapUpgradeOrderLimit
}

// markUncheckedPath marks the family and jump results of a path: they rest on
// custom-resource versions alone, so where neither a reviewed path policy nor
// an upstream order limit checks the step they say that the upgrade path was
// not checked. A policy of minor steps says nothing about a change of major
// line, so it does not cover a jump over one.
func markUncheckedPath(path *scanreport.Path, component string) {
	if path.Policy == "" {
		for i := range path.Hops {
			hop := &path.Hops[i]
			if constraintengine.UpgradeOrderChecked(component, hop.From.String(), hop.To.String()) {
				continue
			}
			for j := range hop.Families {
				hop.Families[j].Scope = scanreport.MarkPathNotChecked(hop.Families[j].Scope)
			}
		}
	}
	if path.Jump == nil || (path.Policy != "" && !crossesMajor(path.From, path.To)) {
		return
	}
	for i := range path.Jump.Hops {
		hop := &path.Jump.Hops[i]
		hop.OrderChecked = constraintengine.UpgradeOrderChecked(component, hop.From, hop.To)
	}
	if !constraintengine.UpgradeOrderChecked(component, path.From, path.To) {
		path.Jump.Scope = scanreport.MarkPathNotChecked(path.Jump.Scope)
	}
}

// wholeUpgradeRules (also used by the chart run) selects the rules the
// end-to-end evaluation judges: those that match the whole pair and that no
// evaluated planned hop covers (a hop that covers a rule judges it; a hop that
// only overlaps it, or a major-line hop that is not evaluated, leaves it to
// the whole upgrade), except a require_intermediate_version rule whose
// intermediate line the plan visits.
func wholeUpgradeRules(plan upgradepath.Plan) func(cncfcheck.ScanRule) bool {
	from, to := plan.Hops[0].From.Version, plan.Hops[len(plan.Hops)-1].To.Version
	return func(rule cncfcheck.ScanRule) bool {
		if rule.Scope.Transition.Match(from, to) == constraintengine.MatchNone || visitsIntermediate(plan, rule) {
			return false
		}
		for _, hop := range plan.Hops {
			_, fromOK := hop.From.EngineVersion()
			_, toOK := hop.To.EngineVersion()
			if fromOK && toOK && hop.CoveredBy(rule.Scope.Transition) {
				return false
			}
		}
		return true
	}
}

// componentGaps are the gaps that hold whatever the rules say: the
// component is only partly evaluated, the scope declaration, the documents
// that were not read and the objects no project owns.
func (r *customResourceRun) componentGaps() {
	r.rootGap(scanreport.GapCustomResourcesOnly, r.slug)
	if !r.declarations.scopeComplete {
		r.rootGap(scanreport.GapDeclarationScope, r.slug)
	}
	counts := omissionCounts(r.workspace.Omissions)
	for _, key := range []scanreport.GapKey{scanreport.GapDocumentsTemplated, scanreport.GapDocumentsLists, scanreport.GapDocumentsFiles, scanreport.GapDocumentsShape} {
		if counts[key] > 0 {
			r.rootGap(key, omissionArgs(key, counts[key], r.workspace.Omissions)...)
		}
	}
	if len(r.workspace.Documents) == 0 && len(r.workspace.Omissions) == 0 {
		r.rootGap(scanreport.GapDocumentsEmpty)
	}
}

// hop evaluates one planned hop. With only set it evaluates the whole
// upgrade instead: hop is the end-to-end pair, only the rules only selects
// are judged, and the caller drops the returned hop (findings, passes and
// gaps carry the whole-upgrade reference).
func (r *customResourceRun) hop(hop upgradepath.Hop, only func(cncfcheck.ScanRule) bool) (scanreport.Hop, hopDecision, error) {
	var decision hopDecision
	ref := scanreport.HopRef{Index: hop.Index, From: hop.From.String(), To: hop.To.String(), WholeUpgrade: only != nil}
	result := scanreport.Hop{
		Index: hop.Index,
		From:  scanreport.Endpoint{Version: hop.From.Version, Line: hop.From.Line},
		To:    scanreport.Endpoint{Version: hop.To.Version, Line: hop.To.Line},
	}
	// Every planned hop is recorded before any early return, so a hop that is
	// not evaluated is never skipped by the coverage of an object.
	cover := &hopCover{label: "hop " + strconv.Itoa(hop.Index) + " " + ref.From + " -> " + ref.To, kinds: map[string]bool{}}
	if only != nil {
		cover.label = "whole upgrade " + ref.From + " -> " + ref.To
		if r.whole == nil {
			r.whole = &hopCover{label: cover.label, kinds: map[string]bool{}}
		}
		cover = r.whole
	} else {
		r.hops = append(r.hops, cover)
	}
	fromVersion, fromOK := hop.From.EngineVersion()
	toVersion, toOK := hop.To.EngineVersion()
	if !fromOK || !toOK {
		// A whole major line (sequential_major) has no engine version: the
		// hop is not evaluated.
		if hop.From.MajorLine() || hop.To.MajorLine() {
			result.Status = scanreport.HopNoData
			result.Reasons = []string{r.gap(&ref, scanreport.GapIntermediateMajor)}
			return result, decision, nil
		}
		return scanreport.Hop{}, hopDecision{}, ErrIntegrity
	}
	prepared, err := cncfprepare.PrepareCustomResourceVersions(r.workspace, r.slug, fromVersion, toVersion, r.declarations.scopeComplete)
	if err != nil {
		return scanreport.Hop{}, hopDecision{}, ErrIntegrity
	}
	sum := sha256.Sum256(prepared.Prepared.CanonicalInputJSON)
	if prepared.Prepared.InputDigest != "sha256:"+hex.EncodeToString(sum[:]) || prepared.Fact != r.fact {
		return scanreport.Hop{}, hopDecision{}, ErrIntegrity
	}
	result.InputDigest = prepared.Prepared.InputDigest
	decision.setDigest = objectSetDigest(r.fact, prepared, r.declarations.scopeComplete, r.workspace)
	if len(prepared.Unattributed) > 0 {
		r.rootGap(scanreport.GapDocumentsCustomGroup, len(prepared.Unattributed))
	}
	evaluation, err := r.knowledge.Evaluate(r.policy, r.slug, []string{r.fact}, prepared.Prepared.CanonicalInputJSON, r.now)
	if errors.Is(err, ErrRefused) {
		result.Status = scanreport.HopNoData
		result.Reasons = []string{r.rootGaps[scanreport.GapCustomResourcesOnly].Reason}
		return result, decision, nil
	}
	if err != nil {
		return scanreport.Hop{}, hopDecision{}, ErrIntegrity
	}
	result.EngineContractDigest = evaluation.EngineContractDigest
	if r.report.Provenance.EngineContractDigest == "" {
		r.report.Provenance.EngineContractDigest = evaluation.EngineContractDigest
	}
	claims := map[string]constraintengine.Claim{}
	for _, claim := range evaluation.Claims {
		rule, known := r.byID[claim.RuleID]
		if _, dup := claims[claim.RuleID]; dup || !known || !customResourceClaimValid(rule, claim, r.policy) {
			return scanreport.Hop{}, hopDecision{}, ErrIntegrity
		}
		claims[claim.RuleID] = claim
	}

	cover.evaluated = true
	blocked, applicable := false, 0
	overlapping := map[string]bool{}
	// overSet holds every rule over the set: the only rules scan judges for
	// this component.
	overSet := make(map[string]bool, len(r.rules))
	for _, rule := range r.rules {
		overSet[rule.Scope.ID] = true
	}
	// No pass is listed for a step upstream does not allow.
	refusal, refused := refusedStep(r.component, fromVersion, toVersion)
	// applicableIDs are the verdict rules that overlap the hop; decided
	// those that the hop's claim decided (PASS or BLOCKED) while covering
	// the whole hop under the trust policy; blocks those that blocked.
	applicableIDs, decided, blocks := map[string]bool{}, map[string]bool{}, map[string]bool{}
	// named holds the sentences of withheld passes already given as a gap.
	named := map[string]bool{}
	for _, rule := range r.rules {
		if rule.Scope.Component != r.component || !hop.Overlaps(rule.Scope.Transition) {
			continue
		}
		overlapping[rule.Scope.ID] = true
		if only != nil && !only(rule) {
			continue
		}
		if rule.Notice || rule.Basis == constraintengine.BasisLead {
			// Verdict-neutral rules never decide a custom-resource hop.
			claim, found := claims[rule.Scope.ID]
			decision.neutral = append(decision.neutral, neutralRule{id: rule.Scope.ID, text: title(rule.Description), noticed: rule.Notice && found && claim.Status == constraintengine.StatusNotice})
			continue
		}
		applicable++
		applicableIDs[rule.Scope.ID] = true
		switch {
		case !hop.CoveredBy(rule.Scope.Transition):
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapIntermediateLine, rule.Scope.ID))
			continue
		case !r.policy.Admits(rule.Basis):
			r.excluded[rule.Scope.ID] = true
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapRuleTrustPolicy, rule.Scope.ID, rule.Basis))
			continue
		}
		claim, found := claims[rule.Scope.ID]
		if !found {
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapRuleNeedsOtherEvidence, rule.Scope.ID, r.slug))
			continue
		}
		if claim.Status == "BLOCKED" || claim.Status == "PASS" {
			decided[rule.Scope.ID] = true
			blocks[rule.Scope.ID] = claim.Status == "BLOCKED"
			cover.decided = true
			for _, member := range rule.SetMembers {
				if kind, ok := memberKind(member); ok {
					cover.kinds[kind] = true
				}
			}
		}
		switch claim.Status {
		case "BLOCKED":
			blocked = true
			r.finding(rule, claim, prepared, ref)
		case "PASS":
			key := rule.Scope.ID + "\x00" + ref.From + "\x00" + ref.To
			if !refused && !r.passes[key] {
				r.passes[key] = true
				r.report.Passes = append(r.report.Passes, scanreport.Pass{RuleID: rule.Scope.ID, Component: r.slug, Hop: ref})
			}
		case "UNKNOWN":
			if !constraintengine.OrderLimitWithheld(claim) {
				result.Reasons = append(result.Reasons, r.unknown(rule, claim, prepared, ref)...)
				break
			}
			// The rule would pass: the limit or open matter is what is said.
			if !named[claim.NextAction] {
				named[claim.NextAction] = true
				action := claim.NextAction
				// A limit of this hop is worded as the asked step, as below.
				if why, broken := constraintengine.UpgradeOrderLimit(r.component, fromVersion, toVersion); broken && why == action {
					action = r.askedStepLimit(why, fromVersion, toVersion)
				}
				result.Reasons = append(result.Reasons, r.gap(&ref, withheldGap(claim.NextAction), action))
			}
		case constraintengine.StatusNoKnownIssue:
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapRuleNoKnownIssue, rule.Scope.ID, rule.Basis))
		default:
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapRuleStatusNotUnderstood, rule.Scope.ID, quote(claim.Status)))
		}
	}
	// Every decided claim of a rule over the set must belong to a rule that
	// overlaps the hop: a decided claim matched the engine input, which lies
	// inside the hop.
	for id, claim := range claims {
		if claim.Status != "PASS" && claim.Status != "BLOCKED" {
			continue
		}
		if overSet[id] {
			if !overlapping[id] {
				return scanreport.Hop{}, hopDecision{}, ErrIntegrity
			}
			continue
		}
		// The engine also returns the claims of the project's rules that read
		// no fact of the set. Scan judges a custom-resource project only for
		// that set, so a PASS of such a rule is no pass of the scan. A route
		// that stops on the line an intermediate rule names satisfies that
		// rule, so its BLOCKED claim says nothing. A route that does not stop
		// there names the rule in a gap: a blocker is never dropped. Any other
		// decided claim of a rule outside the set is not one this run can
		// place.
		rule := r.byID[id]
		if claim.Status != "BLOCKED" || rule.Intermediate == "" {
			return scanreport.Hop{}, hopDecision{}, ErrIntegrity
		}
		if !visitsIntermediate(r.plan, rule) {
			line, _ := lineattest.LineOf(rule.Intermediate)
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapIntermediateNotVisited, rule.Scope.ID, line, r.slug))
		}
	}
	// The family is decided on a hop between two exact versions only: an
	// intermediate line end stands for releases the review did not read, and
	// the whole upgrade is not a hop of the path.
	// A line review reads definitions, not the order of versions: a step an
	// upstream limit does not allow is not decided by it.
	// The step is named with its limit, also when no rule matches it.
	why, outOfOrder := constraintengine.UpgradeOrderLimit(r.component, fromVersion, toVersion)
	if only == nil && outOfOrder && !named[why] {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapUpgradeOrderLimit, r.askedStepLimit(why, fromVersion, toVersion)))
	}
	// So is a step of a project that list does not hold.
	if only == nil && refused && !outOfOrder {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapUpgradeOrderLimit, refusal.action()))
	}
	// Nor does it read what an open matter is about.
	open, unconfirmed := constraintengine.UpgradePassLimit(r.component, fromVersion, toVersion)
	if only == nil && unconfirmed && !named[open] {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapUpgradeNotConfirmed, open))
	}
	// refused covers every step the order limit list refuses.
	if only == nil && hop.From.Exact() && hop.To.Exact() && !refused && !unconfirmed {
		// A patch step (result.PatchStep) is its own answer: no family result,
		// so nothing below marks the hop or an object as decided.
		if family := r.lineReview(hop, ref, fromVersion, toVersion, prepared, applicableIDs, decided, blocks, &result); family != nil {
			if blocked {
				// Every rule here reads only the set: a hop that blocks is
				// never a pass of the family.
				family.Status = scanreport.FamilyBlocked
			}
			result.Families = []scanreport.FamilyResult{*family}
			cover.decided, cover.all = true, true
		}
	}
	if applicable > 0 || len(result.Families) > 0 {
		r.decided = true
	}
	// Nothing covers this hop: the component is only partly evaluated.
	result.Reasons = append(result.Reasons, r.rootGaps[scanreport.GapCustomResourcesOnly].Reason)
	switch {
	case blocked:
		result.Status = scanreport.HopBlocked
	case applicable == 0 && len(result.Families) == 0:
		result.Status = scanreport.HopNoData
	default:
		result.Status = scanreport.HopPartial
	}
	result.Reasons = uniqueStrings(result.Reasons)
	for id, blocks := range blocks {
		if blocks {
			decision.blocks = append(decision.blocks, id)
		}
	}
	sort.Strings(decision.blocks)
	if len(result.Families) == 1 {
		family := result.Families[0]
		decision.family = &family
	}
	return result, decision, nil
}

// hopDecision is what a jump reads of one evaluated hop: the rules that
// blocked it, the family result of its line review (nil when the review did
// not decide it) and the digest of the object set it was evaluated on.
type hopDecision struct {
	blocks    []string
	family    *scanreport.FamilyResult
	setDigest string
	// neutral are the notice and lead rules that overlap the hop. They decide
	// no hop, so a hop that has one is never a pass of a jump.
	neutral []neutralRule
}

// neutralRule is a notice or lead rule that overlaps a hop: noticed means the
// engine gave it a NOTICE claim for the hop.
type neutralRule struct {
	id, text string
	noticed  bool
}

// objectSetDigest is the digest of the object set a hop was evaluated on:
// the project's set fact, its sorted members, whether the set is complete and
// why not, the canonical content of every object that carries a member, and
// the digests of the CustomResourceDefinition artifacts in the input (the
// install profile the review is joined to). It does not depend on the versions
// of the hop. Objects of the same names with other content are another set.
func objectSetDigest(fact string, prepared cncfprepare.CustomResourceScan, scopeComplete bool, workspace intake.Workspace) string {
	members := make([]string, 0, len(prepared.Members))
	for member := range prepared.Members {
		members = append(members, member)
	}
	sort.Strings(members)
	h := sha256.New()
	write := func(part string) {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	for _, part := range []string{"prufyx/object-set/v2", fact, string(prepared.Prepared.Reason), fmt.Sprint(scopeComplete), fmt.Sprint(len(prepared.Unattributed))} {
		write(part)
	}
	content := map[intake.Source]string{}
	artifacts := []string{}
	for _, document := range workspace.Documents {
		raw, err := json.Marshal(document.Value)
		if err != nil {
			raw = []byte("unreadable")
		}
		sum := sha256.Sum256(append([]byte(document.APIVersion+"\x00"+document.Kind+"\x00"+document.Namespace+"\x00"+document.Name+"\x00"), raw...))
		content[document.Source] = hex.EncodeToString(sum[:])
		if document.Kind == "CustomResourceDefinition" {
			artifacts = append(artifacts, document.Source.Digest)
		}
	}
	for _, member := range members {
		write("member " + member)
		digests := []string{}
		for _, source := range prepared.Members[member] {
			digests = append(digests, content[source])
		}
		sort.Strings(digests)
		for _, digest := range digests {
			write(digest)
		}
	}
	sort.Strings(artifacts)
	for _, artifact := range artifacts {
		write("crd " + artifact)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// lineReview decides the custom-resource version family on the hop from
// the line review of its target line, or returns nil. Without a review of
// the target line it says nothing: the component's gap already states that
// scan checks custom-resource versions only. A review that exists but
// cannot decide the hop is a named gap. The family is decided only when
// all of these hold:
//
//   - the hop enters its target line from the previous minor line of the
//     same major (the family's hop shape);
//   - the review is current and its basis is one the trust policy admits;
//   - the review read both exact releases of the hop (a release published
//     after the review is never covered by it);
//   - the manifests' custom-resource set of the project is complete;
//   - every rule the review lists overlaps the hop, covers it and decided
//     it (PASS or BLOCKED), and every rule of the family on the target
//     line that overlaps the hop is listed;
//   - every verdict rule that overlaps the hop decided it, listed or not, on
//     any line (as the Kubernetes path's decidedAll). The engine keeps every
//     rule's range within one minor line around its anchor, so today such a
//     rule lies on the target line and the checks above already see it; this
//     one keeps a family PASS from ever standing next to an undecided rule.
//
// The result is BLOCKED when a listed rule blocked, PASS otherwise. A hop
// that stays within the line never has a family result (see patchStep).
func (r *customResourceRun) lineReview(hop upgradepath.Hop, ref scanreport.HopRef, fromVersion, toVersion string, prepared cncfprepare.CustomResourceScan, applicable, decided, blocks map[string]bool, result *scanreport.Hop) *scanreport.FamilyResult {
	fromLine, okFrom := lineattest.LineOf(fromVersion)
	toLine, okTo := lineattest.LineOf(toVersion)
	if !okFrom || !okTo {
		return nil
	}
	family, ok := lineattest.LookupFamily(lineattest.FamilyCustomResourceVersions)
	if !ok || !family.Admits(r.component) {
		return nil
	}
	statuses := r.knowledge.AttestationsFor(r.component, toLine, family.ID, r.now)
	if len(statuses) != 1 {
		return nil
	}
	status := statuses[0]
	a := status.Attestation
	result.Attestation = &scanreport.Attestation{Line: a.Line, Family: a.FactFamily, Basis: constraintengine.EffectiveBasis(a.Evidence.Basis), Freshness: status.Freshness, ValidUntil: a.Evidence.ValidUntil}
	switch {
	case a.Line != toLine || a.FactFamily != family.ID || a.Component != r.component:
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceLineNotCurrent, r.slug, toLine, "another scope"))
		return nil
	case fromLine == toLine:
		// A patch upgrade within the reviewed line: there is no minor
		// upgrade to scan separately.
		r.patchStep(hop, ref, status, fromVersion, toVersion, prepared, result)
		return nil
	case !isPreviousLine(r.component, fromLine, toLine) || !a.HopFrom(fromLine):
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceLineHopShape, r.slug, fromVersion, toVersion))
		return nil
	case !status.Current():
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceLineNotCurrent, r.slug, toLine, status.Freshness))
		return nil
	case !r.policy.Admits(a.Evidence.Basis):
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceLineTrust, r.slug, toLine, constraintengine.EffectiveBasis(a.Evidence.Basis)))
		return nil
	case !a.CoversReleases(fromVersion, toVersion):
		missing := toVersion
		if a.Releases != nil && !releaseNamed(a.Releases.From, fromVersion) {
			missing = fromVersion
		}
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceLineRelease, r.slug, toLine, missing))
		return nil
	case prepared.Prepared.Reason != cncfprepare.ReasonCustomResourcesComplete:
		// The set is not complete: its own gaps name why.
		return nil
	}
	if a.InstallProfiles != nil && !matchesInstallProfile(a, toVersion, r.slug, r.workspace, prepared.Members) {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceInstallProfile, r.slug, toVersion))
		return nil
	}
	reviewed := true
	listed := map[string]bool{}
	anyBlocked := false
	for _, id := range a.RuleIDs {
		listed[id] = true
		if rule, known := r.byID[id]; known && (rule.Notice || rule.Basis == constraintengine.BasisLead) {
			continue
		}
		switch {
		case !applicable[id]:
			reviewed = false
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineListedRule, r.slug, toLine, id))
		case !decided[id]:
			// Its own gap says why.
			reviewed = false
		case blocks[id]:
			anyBlocked = true
		}
	}
	ids := make([]string, 0, len(r.byID))
	for id := range r.byID {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rule := r.byID[id]
		if listed[id] || rule.Notice || rule.Basis == constraintengine.BasisLead || rule.Scope.Component != r.component || rule.Scope.Line != toLine ||
			!slices.Contains(rule.Scope.Families, family.ID) || !hop.Overlaps(rule.Scope.Transition) {
			continue
		}
		reviewed = false
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineUnlistedRule, r.slug, toLine, id))
	}
	if !allDecided(applicable, decided) {
		// Each undecided rule's own gap says why.
		reviewed = false
	}
	if !reviewed {
		return nil
	}
	out := &scanreport.FamilyResult{Family: family.ID, Line: toLine, Status: scanreport.FamilyPass, Basis: constraintengine.EffectiveBasis(a.Evidence.Basis), Scope: family.Scope()}
	if anyBlocked {
		out.Status = scanreport.FamilyBlocked
	}
	return out
}

// allDecided reports whether every applicable verdict rule decided the hop.
func allDecided(applicable, decided map[string]bool) bool {
	for id, ok := range applicable {
		if ok && !decided[id] {
			return false
		}
	}
	return true
}

func releaseNamed(list []lineattest.Release, version string) bool {
	for _, r := range list {
		if r.Version == version {
			return true
		}
	}
	return false
}

// unknown explains an UNKNOWN claim: by the preparation's reason when the
// set is missing or partial, otherwise by the engine's reason.
func (r *customResourceRun) unknown(rule cncfcheck.ScanRule, claim constraintengine.Claim, prepared cncfprepare.CustomResourceScan, ref scanreport.HopRef) []string {
	if factReasons[claim.ReasonCode] {
		var reasons []string
		switch prepared.Prepared.Reason {
		case cncfprepare.ReasonCustomResourcesScopeIncomplete:
			reasons = append(reasons, r.rootGap(scanreport.GapDeclarationScope, r.slug))
		case cncfprepare.ReasonCustomResourcesUnattributed:
			reasons = append(reasons, r.rootGap(scanreport.GapDocumentsCustomGroup, len(prepared.Unattributed)))
		case cncfprepare.ReasonCustomResourcesPaginated:
			reasons = append(reasons, r.rootGap(scanreport.GapDocumentsPaginated))
		case cncfprepare.ReasonCustomResourcesRendering:
			if gap, found := r.rootGaps[scanreport.GapDocumentsTemplated]; found {
				reasons = append(reasons, gap.Reason)
			}
		case cncfprepare.ReasonCustomResourcesUnresolved:
			for _, key := range []scanreport.GapKey{scanreport.GapDocumentsLists, scanreport.GapDocumentsFiles, scanreport.GapDocumentsShape, scanreport.GapDocumentsEmpty} {
				if gap, found := r.rootGaps[key]; found {
					reasons = append(reasons, gap.Reason)
				}
			}
			if len(reasons) == 0 {
				reasons = append(reasons, r.rootGap(scanreport.GapDocumentsUnresolved))
			}
		}
		if len(reasons) > 0 {
			return reasons
		}
		return []string{r.gap(&ref, scanreport.GapRuleNotDecided, rule.Scope.ID, prepared.Prepared.Reason)}
	}
	outcome, known := reasonOutcomes[claim.ReasonCode]
	switch {
	case known && outcome.decided:
		return nil
	case known && outcome.gap == scanreport.GapEvidenceExpired:
		return []string{r.gap(&ref, scanreport.GapEvidenceExpired, rule.Scope.ID, claim.EvidenceFreshness)}
	}
	return []string{r.gap(&ref, scanreport.GapRuleNotDecided, rule.Scope.ID, claim.ReasonCode)}
}

// finding records a BLOCKED claim once, located at the documents that
// carry the forbidden versions.
func (r *customResourceRun) finding(rule cncfcheck.ScanRule, claim constraintengine.Claim, prepared cncfprepare.CustomResourceScan, ref scanreport.HopRef) {
	for _, member := range claim.MatchedMembers {
		for _, source := range prepared.Members[member] {
			r.blocked[source] = true
		}
	}
	if _, found := r.findings[rule.Scope.ID]; found {
		return
	}
	finding := scanreport.Finding{
		RuleID: rule.Scope.ID, Component: r.slug, Hop: ref, Title: title(rule.Description), Fix: rule.NextAction, Match: "anchor",
		Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...),
		RuleDigest: claim.RuleDigest, Locations: []scanreport.Location{},
	}
	if claim.SubjectMatch != nil {
		finding.Match = claim.SubjectMatch.Mode
	}
	markCrossing(&finding, rule, claim, false)
	if claim.EvidenceExtractor != nil {
		finding.Extractor = claim.EvidenceExtractor.ID + "@" + claim.EvidenceExtractor.Version
	}
	seen := map[intake.Source]bool{}
	for _, member := range claim.MatchedMembers {
		for _, source := range prepared.Members[member] {
			if seen[source] {
				continue
			}
			seen[source] = true
			location := scanreport.Location{File: source.Display, Document: source.Document, Item: source.Item, Line: source.Line}
			for _, document := range r.workspace.Documents {
				if document.Source == source {
					location.Kind, location.Namespace, location.Name = document.Kind, document.Namespace, document.Name
					break
				}
			}
			finding.Locations = append(finding.Locations, location)
		}
	}
	r.findings[rule.Scope.ID] = len(r.report.Findings)
	r.report.Findings = append(r.report.Findings, finding)
}

// limitSentencePrefix is what every sentence of an upgrade order limit starts
// with (constraintengine.OrderLimitText asks for it).
const limitSentencePrefix = "upgrade order limit: "

// askedStepLimit words the limit a planned hop breaks. A hop of the route
// ends at a version the call did not name, so the sentence of the hop pair
// would speak of that version. When the step the call asked for breaks a limit
// too, the sentence is the one of that step, with its versions as given. When
// it does not, or the sentence does not fit, the sentence of the hop stays: a
// limit is never dropped.
func (r *customResourceRun) askedStepLimit(hopWhy, hopFrom, hopTo string) string {
	if r.askedFrom == "" || r.askedTo == "" || (r.askedFrom == hopFrom && r.askedTo == hopTo) {
		return hopWhy
	}
	why, broken := constraintengine.UpgradeOrderLimit(r.component, r.askedFrom, r.askedTo)
	if !broken || !constraintengine.OrderLimitText(why) {
		return hopWhy
	}
	named := limitSentencePrefix + r.askedFrom + " to " + r.askedTo + ": " + strings.TrimPrefix(why, limitSentencePrefix)
	if len(named) > scanreport.MaxText {
		return why
	}
	return named
}

func (r *customResourceRun) gap(hop *scanreport.HopRef, key scanreport.GapKey, args ...any) string {
	gap := scanreport.NewGap(r.slug, hop, key, args...)
	r.report.Gaps = append(r.report.Gaps, gap)
	return gap.Reason
}

// unresolvedSetGap names an apply set the preparation could not resolve as
// a gap whatever the rules decide, as the Kubernetes run does: a document
// that was read but could not be placed is never an omission.
func (r *customResourceRun) unresolvedSetGap(reason cncfprepare.Reason) {
	if reason != cncfprepare.ReasonKubernetesUnresolved && reason != cncfprepare.ReasonKubernetesTemplated {
		return
	}
	for _, key := range documentGaps {
		if _, found := r.rootGaps[key]; found {
			return
		}
	}
	r.rootGap(scanreport.GapDocumentsUnresolved)
}

// rootGap adds a component-level gap once and returns its reason.
func (r *customResourceRun) rootGap(key scanreport.GapKey, args ...any) string {
	if gap, found := r.rootGaps[key]; found {
		return gap.Reason
	}
	gap := scanreport.NewGap(r.slug, nil, key, args...)
	r.rootGaps[key] = gap
	r.report.Gaps = append(r.report.Gaps, gap)
	return gap.Reason
}

// customResourceClaimValid holds a claim to its rule: neutral rules never
// pass or block and only they give NOTICE; NO_KNOWN_ISSUE comes only from
// consensus or lead evidence; a rule the trust policy leaves out has no
// claim; UNSUPPORTED comes only from a support-range rule.
func customResourceClaimValid(rule cncfcheck.ScanRule, claim constraintengine.Claim, policy cncfcheck.TrustPolicy) bool {
	neutral := rule.Notice || rule.Basis == constraintengine.BasisLead
	switch {
	case claim.IsNotice() != rule.Notice, claim.IsLead() != (rule.Basis == constraintengine.BasisLead):
		return false
	case neutral && (claim.Status == "PASS" || claim.Status == "BLOCKED"):
		return false
	case !neutral && claim.Status == constraintengine.StatusNotice:
		return false
	case claim.Status == constraintengine.StatusNoKnownIssue && rule.Basis != constraintengine.BasisConsensus && rule.Basis != constraintengine.BasisLead:
		return false
	case !policy.Admits(rule.Basis):
		return false
	case claim.Status == constraintengine.StatusUnsupported:
		return false
	}
	return true
}

func allEqual(values []string, want string) bool {
	for _, v := range values {
		if v != want {
			return false
		}
	}
	return true
}

func uniqueStrings(values []string) []string {
	seen := map[string]bool{}
	out := values[:0]
	for _, v := range values {
		if !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

// isPreviousLine reports whether fromLine is the line a hop into toLine comes
// from, by the component's own line scheme (lineattest.PreviousLine).
func isPreviousLine(component, fromLine, toLine string) bool {
	return lineattest.LineHop(component, fromLine, toLine)
}

// hopCover is what one evaluated hop decided: the group/Kind pairs its
// decided rules name, or every kind when a line review decided the family.
type hopCover struct {
	label string
	// evaluated is true once the hop's engine evaluation ran and its claims
	// were accepted.
	evaluated bool
	decided   bool
	all       bool
	kinds     map[string]bool
}

// memberKind is "group/Kind" of a set member "group/version/Kind".
func memberKind(member string) (string, bool) {
	parts := strings.Split(member, "/")
	if len(parts) != 3 {
		return "", false
	}
	return parts[0] + "/" + parts[2], true
}

// coverage says whether every evaluated hop decided the group/Kind: it
// returns "" when so, else the typed reason and the hop to name.
func (r *customResourceRun) coverage(kind string) (reason, hop string) {
	if len(r.hops) == 0 {
		return scanreport.CRPairNotCovered, ""
	}
	covered, anyDecided, allEvaluated := 0, r.whole != nil && r.whole.decided, true
	var missing string
	for _, h := range r.hops {
		anyDecided = anyDecided || h.decided
		allEvaluated = allEvaluated && h.evaluated
		if h.evaluated && (h.all || h.kinds[kind] || r.whole != nil && (r.whole.all || r.whole.kinds[kind])) {
			covered++
		} else if missing == "" {
			missing = h.label
		}
	}
	switch {
	case covered == len(r.hops):
		return "", ""
	case covered == 0 && anyDecided && allEvaluated:
		return scanreport.CRKindNotCoveredByRules, missing
	default:
		return scanreport.CRPairNotCovered, missing
	}
}
