// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/customresources"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/k8sremovals"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

const (
	kubernetesSlug = "kubernetes"
	familyID       = lineattest.FamilyKubernetesRemovedServedGVK
)

// kubernetesRun evaluates the planned upgrade of Kubernetes for the removed
// served API versions of the manifests.
type kubernetesRun struct {
	knowledge Knowledge
	now       time.Time
	report    *scanreport.Report
	workspace intake.Workspace
	// apply is workspace with the partly read documents added: what the
	// removed-API check reads. partly holds the dropped documents it reads in
	// full. Nothing else is evaluated from a dropped document.
	apply        intake.Workspace
	partly       map[intake.Source]bool
	component    string
	declarations declarations
	policy       cncfcheck.TrustPolicy
	// redact hides file paths in the gaps that name one.
	redact bool

	rules    []cncfcheck.ScanRule
	byID     map[string]cncfcheck.ScanRule
	findings map[string]int // rule id -> index in report.Findings
	passes   map[string]bool
	// rootGaps are the component-level gaps (declarations, documents)
	// that keep a claim from being decided, keyed by their message.
	rootGaps map[scanreport.GapKey]scanreport.Gap
	// excluded and excludedLeads are the rules that apply to the upgrade
	// but that the trust policy left out.
	excluded, excludedLeads map[string]bool
	// blocked are the objects a BLOCKED finding names: a reviewed rule
	// decided them.
	blocked map[intake.Source]bool
	// patched are the objects at versions the target does not serve that are
	// patches or that a patch touches: they decide no rule.
	patched map[intake.Source]bool
	// stepReasons are, per entered line, why its step did not decide an object.
	stepReasons map[string][]stepReason
	// hopDigests are, per hop index, the digest of the object content and
	// install profile the hop was evaluated on.
	hopDigests map[int]string
	// hopNeutral are, per hop index, the notice and lead rules that overlap
	// the hop, and wholeNeutral those of the whole upgrade: they decide no
	// hop, so a hop that has one is never a pass of a jump.
	hopNeutral   map[int][]neutralRule
	wholeNeutral []neutralRule
	// kubeletAhead is true when a declared kubelet is newer than the control
	// plane that runs now; no rule over the declaration can then pass.
	kubeletAhead bool
	// kubeletCompared is true once a declared kubelet was compared with the
	// version-skew policy for some hop: only then does the report say so.
	kubeletCompared bool
	// kubeletRaise is the first kubelet upgrade the current path needs.
	kubeletRaise kubeletRaise
	// inputObjects counts the objects of the input with positive evidence of
	// a check: named by the usable served list of the target, or matched by a
	// removal.
	inputObjects int
}

func (r *kubernetesRun) evaluate(from, to string) (err error) {
	r.rules = r.knowledge.Rules(kubernetesSlug)
	r.byID = make(map[string]cncfcheck.ScanRule, len(r.rules))
	for _, rule := range r.rules {
		if _, dup := r.byID[rule.Scope.ID]; dup {
			return ErrIntegrity
		}
		r.byID[rule.Scope.ID] = rule
	}
	r.findings, r.passes = map[string]int{}, map[string]bool{}
	r.excluded, r.excludedLeads = map[string]bool{}, map[string]bool{}
	r.blocked = map[intake.Source]bool{}
	r.stepReasons = map[string][]stepReason{}
	r.hopDigests = map[int]string{}
	r.hopNeutral, r.wholeNeutral = map[int][]neutralRule{}, nil
	r.addPartlyRead()
	r.rootGaps = r.componentGaps()
	r.kubeletAheadGap(from)
	r.patchedGap(to)
	// Map order must not reach the report: the jump takes the first gap's
	// action and the open reasons in this order. Declarations come first in
	// their declared order, then the rest by key.
	ordered := r.declarationGaps()
	var rest []scanreport.GapKey
	for key := range r.rootGaps {
		if !slices.Contains(ordered, key) {
			rest = append(rest, key)
		}
	}
	slices.Sort(rest)
	for _, key := range append(ordered, rest...) {
		if gap, found := r.rootGaps[key]; found {
			r.report.Gaps = append(r.report.Gaps, gap)
		}
	}
	r.unresolvedSetGap(cncfprepare.KubernetesApplySetReason(r.apply))

	path := scanreport.Path{Component: kubernetesSlug, From: from, To: to}
	// entered are the release lines the planned upgrade enters; it stays
	// empty when no upgrade can be planned.
	entered := map[string]bool{}
	jumpable := false
	// steps are the minor lines a span over several of them has to go
	// through; empty for one step.
	var steps []string
	defer func() {
		path.ServedList = r.apiVersionGaps(to, entered)
		if removedErr := r.removedThingGaps(from, to, r.redact); removedErr != nil {
			err = removedErr
		}
		if gap, found := r.rootGaps[scanreport.GapNoKubernetesObjects]; found {
			r.nothingEvaluated(&path, gap.Reason)
		}
		if jumpable {
			r.composeJump(&path)
		}
		// After the jump: it answers for the steps one at a time, and this
		// gap says only that the span is not one of them. A span with a
		// blocker is BLOCKED already and stays as it is.
		if len(steps) > 0 && !r.hasFinding() {
			r.gap(nil, scanreport.GapSpanNotOneStep, spanSteps(steps))
		}
		r.report.Paths = append(r.report.Paths, path)
		if len(r.excluded)+len(r.excludedLeads) > 0 {
			r.report.TrustPolicy = &scanreport.TrustPolicy{RequiredBasis: r.policy.Bases(), ExcludedRules: len(r.excluded), ExcludedLeadRules: len(r.excludedLeads)}
		}
	}()
	if from == "" {
		path.Gap = scanreport.ReasonVersionNotDetected
		r.gap(nil, scanreport.GapVersionNotDetected, kubernetesSlug)
		return nil
	}
	status := r.knowledge.PathPolicyFor(r.component, r.now)
	if status.RecordNotCurrent() {
		path.Gap = scanreport.ReasonPathPolicyNotCurrent
		r.gap(nil, scanreport.GapPathPolicyNotCurrent, kubernetesSlug, status.Freshness)
		return nil
	}
	if status.Policy() != nil && !r.policy.Admits(status.Record.Evidence.Basis) {
		// A current policy whose evidence basis the trust policy leaves out
		// is not used, and no direct hop stands in for it.
		path.Gap = scanreport.ReasonNoReviewedPathPolicy
		r.gap(nil, scanreport.GapPathPolicyTrustPolicy, kubernetesSlug, constraintengine.EffectiveBasis(status.Record.Evidence.Basis))
		return nil
	}
	policy := status.Policy()
	plan := upgradepath.PlanPath(r.component, from, to, policy)
	if plan.Gap != upgradepath.GapNone {
		outcome := reasonOutcomes[string(plan.Gap)]
		if outcome.gap == "" {
			outcome.gap = scanreport.GapPathNotPlannable
		}
		path.Gap = outcome.gap.Reason()
		r.gap(nil, outcome.gap, kubernetesSlug, from, to)
		return nil
	}
	if plan.Component != r.component || len(plan.Hops) == 0 {
		return ErrIntegrity
	}
	if policy != nil {
		path.Policy = policy.Policy
	}
	unplanned := policy == nil && skipsLines(from, to)
	if unplanned {
		r.gap(nil, scanreport.GapNoReviewedPathPolicy, kubernetesSlug, from, to)
	}
	for _, line := range enteredLines(from, to) {
		entered[line] = true
	}
	if lines := enteredLines(from, to); !unplanned && len(plan.Hops) > 1 && len(lines) > 1 {
		steps = lines
	}
	r.kubeletRaise = r.firstKubeletRaise(plan.Hops)
	for _, hop := range plan.Hops {
		evaluated, err := r.hop(hop, unplanned)
		if err != nil {
			return err
		}
		path.Hops = append(path.Hops, evaluated)
	}
	if len(plan.Hops) > 1 {
		if err := r.wholeUpgrade(from, to, plan); err != nil {
			return err
		}
		jumpable = !unplanned && len(path.Hops) == len(plan.Hops)
	}
	return nil
}

// addPartlyRead builds the apply set of the removed-API check: the documents
// read, and the literal apiVersion and kind of the dropped ones. The omissions
// stay. The other checks read documents of every kind at any depth
// (removedUses), so no dropped document may be taken as checked: it keeps its
// gap, and it never shows that something is absent. It can show a removed API.
func (r *kubernetesRun) addPartlyRead() {
	objects, whole := cncfprepare.PartlyRead(r.workspace)
	r.partly = whole
	r.apply = r.workspace
	r.apply.Documents = append(slices.Clone(r.workspace.Documents), objects...)
}

// markPartlyRead marks, in the report, the dropped documents the removed-API
// check read.
func (r *kubernetesRun) markPartlyRead() {
	for source := range r.partly {
		for i := range r.report.Omitted {
			omitted := &r.report.Omitted[i]
			if omitted.File == source.Display && omitted.Document == source.Document && omitted.Item == source.Item {
				omitted.PartlyRead = true
			}
		}
	}
}

// hasFinding reports whether a Kubernetes rule blocks the upgrade.
func (r *kubernetesRun) hasFinding() bool {
	return slices.ContainsFunc(r.report.Findings, func(finding scanreport.Finding) bool { return finding.Component == kubernetesSlug })
}

// maxNamedSteps is how many minor lines a span names one by one.
const maxNamedSteps = 10

// spanSteps words the minor lines of a span.
func spanSteps(lines []string) string {
	if len(lines) > maxNamedSteps {
		return "every minor version from " + lines[0] + " to " + lines[len(lines)-1]
	}
	return strings.Join(lines, ", ")
}

// nothingEvaluated takes back what an upgrade over no Kubernetes object
// appears to show: no hop reads COVERED and no Kubernetes rule is listed as
// passed, those of the whole upgrade included. A BLOCKED hop stays.
func (r *kubernetesRun) nothingEvaluated(path *scanreport.Path, reason string) {
	for i := range path.Hops {
		hop := &path.Hops[i]
		if hop.Status == scanreport.HopBlocked {
			continue
		}
		hop.Status = scanreport.HopPartial
		hop.Reasons = uniqueStrings(append(hop.Reasons, reason))
	}
	r.report.Passes = slices.DeleteFunc(r.report.Passes, func(pass scanreport.Pass) bool {
		return pass.Component == kubernetesSlug
	})
}

// componentGaps are the gaps that hold for every hop: declarations, the
// documents that were not evaluated, and alpha API versions.
func (r *kubernetesRun) componentGaps() map[scanreport.GapKey]scanreport.Gap {
	gaps := map[scanreport.GapKey]scanreport.Gap{}
	add := func(key scanreport.GapKey, args ...any) {
		gaps[key] = scanreport.NewGap(kubernetesSlug, nil, key, args...)
	}
	for _, key := range r.declarationGaps() {
		if key == scanreport.GapDistributionNotCovered {
			add(key, kubernetesSlug, r.declarations.distribution)
		} else {
			add(key, kubernetesSlug)
		}
	}
	for key, n := range omissionCounts(r.apply.Omissions) {
		add(key, omissionArgs(key, n, r.apply.Omissions)...)
	}
	if len(r.workspace.Documents) == 0 && len(r.workspace.Omissions) == 0 {
		add(scanreport.GapDocumentsEmpty)
	}
	r.unrenderedGap(gaps)
	alpha, items := 0, false
	for _, document := range r.apply.Documents {
		if alphaKubernetesAPI(document.APIVersion) {
			alpha++
		}
		// An object that is not a List but holds an items array is not
		// flattened, so the objects in it are never read.
		if _, isList := document.Value["items"].([]any); isList {
			items = true
		}
	}
	if items {
		add(scanreport.GapDocumentsUnresolved)
	}
	if alpha > 0 {
		add(scanreport.GapAlphaAPINotCovered, alpha)
	}
	return gaps
}

// kubeletAheadGap records that the highest declared kubelet is newer than
// from, the control plane that runs now. The published skew rules compare the
// kubelet with the target of a step only, so this holds for every path,
// distribution and step, with or without a rule, and nothing passes over it.
func (r *kubernetesRun) kubeletAheadGap(from string) {
	declared := r.declarations.kubelet.Maximum
	if declared == "" {
		declared = r.declarations.kubelet.Minimum
	}
	highest, highestOK := versionParts(declared)
	current, currentOK := versionParts(from)
	// Without a readable current version no path is planned (a gap of its own).
	r.kubeletAhead = highestOK && currentOK && cncfprepare.KubeletNewerThanCurrent(highest, current)
	if r.kubeletAhead {
		r.rootGaps[scanreport.GapDeclarationKubeletAhead] = scanreport.NewGap(kubernetesSlug, nil, scanreport.GapDeclarationKubeletAhead, declared, from)
	}
}

// declarationGaps lists the declaration gaps: every precondition of a pass
// that the operator did not declare.
func (r *kubernetesRun) declarationGaps() []scanreport.GapKey {
	var keys []scanreport.GapKey
	if !r.declarations.scopeComplete {
		keys = append(keys, scanreport.GapDeclarationScope)
	}
	if !r.declarations.applyRequired {
		keys = append(keys, scanreport.GapDeclarationApply)
	}
	switch {
	case !r.declarations.distributionSet:
		keys = append(keys, scanreport.GapDeclarationDistribution)
	case r.declarations.distribution != "official_upstream":
		keys = append(keys, scanreport.GapDistributionNotCovered)
	}
	return keys
}

// enteredLines are the minor lines an upgrade from one exact version to
// another enters, in order: every line above the line of from up to the line
// of to, within one major version. A downgrade, a patch upgrade or a major
// change enters none.
func enteredLines(from, to string) []string {
	fromMajor, fromMinor, ok1 := majorMinor(from)
	toMajor, toMinor, ok2 := majorMinor(to)
	if !ok1 || !ok2 || fromMajor != toMajor {
		return nil
	}
	var lines []string
	for minor := fromMinor + 1; minor <= toMinor; minor++ {
		lines = append(lines, strconv.FormatUint(fromMajor, 10)+"."+strconv.FormatUint(minor, 10))
	}
	return lines
}

// apiVersionGaps checks every manifest against the target line: an object
// at a version removed on a line at or below the target is not served unless
// a reviewed rule decided it (a BLOCKED finding names it), and an object of
// a Kubernetes API group must be at a version the review of the target line
// lists as served. An object removed on a line the upgrade enters is named
// apart from one removed before it, because there a rule could have decided.
// It returns the served list the check relied on, nil when none was
// consulted.
func (r *kubernetesRun) apiVersionGaps(to string, entered map[string]bool) *scanreport.ServedList {
	targetLine, ok := lineattest.LineOf(to)
	if !ok {
		return nil
	}
	// The backstop uses every reviewed removal, also the ones before 1.22
	// that scan has no rule for: any object at an API version the target
	// does not serve is a gap, whether or not a rule could decide it.
	removed := k8sremovals.AdmissionRemovedVersions()
	status := r.knowledge.ServedAPIs(r.component, targetLine, r.now)
	usable := status.Found && status.Freshness == lineattest.FreshnessCurrent && status.List.Line == targetLine &&
		status.List.Component == r.component && r.policy.Admits(status.List.Basis)
	notServed, notServedEntered, notListed, builtIn := 0, 0, 0, 0
	// kubernetesObjects counts the objects of the Kubernetes API groups,
	// alpha versions included (builtIn leaves those out of the served check).
	kubernetesObjects := 0
	// The groups the target's served list names, if one was found: a
	// reviewed reserved group (customresources.ReservedGroups) that a
	// served list names is checked against it after all.
	servedGroups := servedGroupSet(status)
	undecidedLines := map[string]bool{}
	scanRuleLines := map[string]bool{}
	for _, removal := range cncfprepare.KubernetesRemovedVersions() {
		scanRuleLines[removal.Line] = true
	}
	r.markPartlyRead()
	for index, document := range r.apply.Documents {
		group, version, found := strings.Cut(document.APIVersion, "/")
		if !found {
			group, version = "", document.APIVersion
		}
		matched := false
		for _, removal := range removed {
			if !removalApplies(removal, group, version, document.Kind, targetLine) {
				continue
			}
			matched = true
			switch {
			case r.patched[document.Source]:
				// Named by the gap of patched objects.
			case r.blocked[document.Source]:
			case entered[removal.Line]:
				notServedEntered++
				undecidedLines[removal.Line] = true
			default:
				notServed++
			}
			break
		}
		// Positive evidence only: a removal matched the object, or the served
		// list of the target names it. The shape of a group name shows nothing,
		// and without a usable list an object cannot be checked. An object
		// holding unread items is not counted, nor is a partly read document.
		if _, holder := document.Value["items"].([]any); index < len(r.workspace.Documents) && !holder && (matched || usable && status.List.APIs[document.APIVersion+" "+document.Kind]) {
			r.inputObjects++
		}
		// A partly read document gets the removed-API check only.
		if index >= len(r.workspace.Documents) || !builtInGroup(group, servedGroups) {
			continue
		}
		kubernetesObjects++
		if alphaVersionRE.MatchString(version) {
			continue
		}
		builtIn++
		if usable && !status.List.APIs[document.APIVersion+" "+document.Kind] {
			notListed++
		}
	}
	if notServed > 0 {
		r.rootGap(scanreport.GapAPIVersionNotServed, notServed, targetLine)
	}
	if notServedEntered > 0 {
		r.rootGap(scanreport.GapAPIVersionNotServedCrossed, notServedEntered, targetLine)
		// Why the step that enters each of those lines decided nothing.
		lines := make([]string, 0, len(undecidedLines))
		for line := range undecidedLines {
			lines = append(lines, line)
		}
		sort.Slice(lines, func(i, j int) bool { return lineattest.LineLess(lines[i], lines[j]) })
		for _, line := range lines {
			reasons, stepped := r.stepReasons[line]
			if !stepped {
				// The hop that enters the line reports its own gaps, unless
				// scan has no removal rule for the line at all.
				if !scanRuleLines[line] {
					r.gap(nil, scanreport.GapLineNoScanRules, line)
				}
				continue
			}
			specific := false
			for _, reason := range reasons {
				specific = specific || !reason.fallback
			}
			for _, reason := range reasons {
				if reason.fallback && specific {
					continue
				}
				if reason.excludedRule != "" {
					r.excluded[reason.excludedRule] = true
				}
				r.gap(nil, reason.key, reason.args...)
			}
		}
	}
	// A pass over zero evaluated objects is a pass over nothing. An input
	// with no document, or with omitted documents, already has its own gap,
	// and an omitted document may well hold a Kubernetes object.
	if kubernetesObjects == 0 && len(r.workspace.Documents) > 0 && len(r.apply.Omissions) == 0 {
		r.rootGap(scanreport.GapNoKubernetesObjects)
	}
	if builtIn == 0 {
		return nil
	}
	switch {
	case !status.Found:
		r.rootGap(scanreport.GapAPIVersionNoServedList, builtIn, targetLine)
	case status.List.Line != targetLine || status.List.Component != r.component:
		r.rootGap(scanreport.GapServedListMismatch, targetLine)
	case status.Freshness != lineattest.FreshnessCurrent:
		r.rootGap(scanreport.GapServedListNotCurrent, targetLine, status.Freshness)
	case !r.policy.Admits(status.List.Basis):
		r.rootGap(scanreport.GapServedListTrustPolicy, targetLine, constraintengine.EffectiveBasis(status.List.Basis))
	case notListed > 0 && status.List.Partial:
		r.rootGap(scanreport.GapNotListedPartial, notListed, targetLine)
	case notListed > 0:
		r.rootGap(scanreport.GapAPIVersionNotListed, notListed, targetLine)
	}
	if !usable {
		return nil
	}
	return &scanreport.ServedList{
		Line: status.List.Line, Basis: constraintengine.EffectiveBasis(status.List.Basis), Freshness: status.Freshness,
		ValidUntil: status.List.ValidUntil, Partial: status.List.Partial, Digest: servedListDigest(status.List.APIs),
	}
}

// removalApplies reports whether a reviewed removal covers an object at the
// group, version and kind on a target line at or above the removal's line.
func removalApplies(removal k8sremovals.RemovedVersion, group, version, kind, targetLine string) bool {
	return removal.Group == group && removal.Version == version && containsString(removal.Kinds, kind) &&
		!lineattest.LineLess(targetLine, removal.Line)
}

// unevaluatedKinds names the kinds of the supplied documents that the
// Kubernetes check never reads: objects of a group that is neither a reserved
// Kubernetes group nor named by the target's served list. It returns the
// "apiVersion Kind" labels, sorted, with the document count of each.
func (r *kubernetesRun) unevaluatedKinds(to string) (labels []string, counts map[string]int) {
	servedGroups := map[string]bool{}
	if line, ok := lineattest.LineOf(to); ok {
		servedGroups = servedGroupSet(r.knowledge.ServedAPIs(r.component, line, r.now))
	}
	counts = map[string]int{}
	for _, document := range r.workspace.Documents {
		group, _, found := strings.Cut(document.APIVersion, "/")
		if !found {
			group = ""
		}
		if builtInGroup(group, servedGroups) {
			continue
		}
		label := document.APIVersion + " " + document.Kind
		if counts[label] == 0 {
			labels = append(labels, label)
		}
		counts[label]++
	}
	sort.Strings(labels)
	return labels, counts
}

// servedGroupSet is the groups a found served list names.
func servedGroupSet(status ServedStatus) map[string]bool {
	groups := map[string]bool{}
	if status.Found {
		for api := range status.List.APIs {
			apiVersion, _, _ := strings.Cut(api, " ")
			groups[customresources.GroupOf(apiVersion)] = true
		}
	}
	return groups
}

// servedListDigest is "sha256:" over the list's sorted pairs, one per line.
func servedListDigest(apis map[string]bool) string {
	pairs := make([]string, 0, len(apis))
	for pair := range apis {
		pairs = append(pairs, pair)
	}
	sort.Strings(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, "\n") + "\n"))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

// kubernetesGroupRE matches the API groups Kubernetes itself serves: the core
// group, every group without a dot (a custom resource group must contain
// one) and every *.k8s.io group. Their objects must be on the served list of
// the target, and their alpha versions are outside every removed-API review.
var kubernetesGroupRE = regexp.MustCompile(`^([a-z0-9-]*|[a-z0-9.-]+\.k8s\.io)$`)

// builtInGroup reports whether scan's served-API check covers objects of a
// group: a Kubernetes group, except a group of the reviewed reserved-group
// ownership list (customresources.ReservedGroups), which one project's
// CustomResourceDefinitions define and kube-apiserver does not serve. Its
// objects are custom resources of that project. If the target's served
// list names such a group all the same, the overlap is not resolved either
// way: its objects are checked against the served list too (fail closed).
func builtInGroup(group string, servedGroups map[string]bool) bool {
	if !kubernetesGroupRE.MatchString(group) {
		return false
	}
	return customresources.KubernetesGroup(group) || servedGroups[group]
}

var alphaVersionRE = regexp.MustCompile(`^v[0-9]+alpha[0-9]*$`)

func alphaKubernetesAPI(apiVersion string) bool {
	group, version, found := strings.Cut(apiVersion, "/")
	if !found {
		group, version = "", apiVersion
	}
	return alphaVersionRE.MatchString(version) && builtInGroup(group, nil)
}

// skipsLines reports whether a direct upgrade from one version to the other
// crosses more than one minor line.
func skipsLines(from, to string) bool {
	fromMajor, fromMinor, ok1 := majorMinor(from)
	toMajor, toMinor, ok2 := majorMinor(to)
	return !ok1 || !ok2 || fromMajor != toMajor || toMinor > fromMinor+1
}

func majorMinor(version string) (uint64, uint64, bool) {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return 0, 0, false
	}
	major, err1 := strconv.ParseUint(parts[0], 10, 64)
	minor, err2 := strconv.ParseUint(parts[1], 10, 64)
	return major, minor, err1 == nil && err2 == nil
}

// gap adds one gap and returns its reason.
func (r *kubernetesRun) gap(hop *scanreport.HopRef, key scanreport.GapKey, args ...any) string {
	gap := scanreport.NewGap(kubernetesSlug, hop, key, args...)
	r.report.Gaps = append(r.report.Gaps, gap)
	return gap.Reason
}

// evaluation is what the engine said for one transition.
type evaluation struct {
	scan     cncfprepare.KubernetesScan
	contract string
	claims   map[string]constraintengine.Claim
	// refused is true when the knowledge cannot evaluate the input: it
	// has no fact for a removal the preparation derives.
	refused bool
}

// readsAnyRemoval reports whether some rule of the knowledge reads one of
// the removal facts the preparation derives for the transition. It is true
// when the transition crosses no line with removals.
func (r *kubernetesRun) readsAnyRemoval(from, to string) bool {
	facts := cncfprepare.KubernetesRemovedAPIFacts(from, to)
	if len(facts) == 0 {
		return true
	}
	for _, rule := range r.rules {
		for _, fact := range rule.Facts {
			if containsFact(facts, fact) {
				return true
			}
		}
	}
	return false
}

func containsFact(facts []string, fact string) bool {
	for _, candidate := range facts {
		if candidate == fact {
			return true
		}
	}
	return false
}

// evaluateTransition prepares the engine input for one concrete transition
// exactly as the single-file route does and evaluates it.
func (r *kubernetesRun) evaluateTransition(from, to string) (evaluation, error) {
	scan, err := cncfprepare.PrepareKubernetesScan(r.apply, from, to, r.declarations.distribution, r.declarations.applyRequired, r.declarations.scopeComplete, r.declarations.kubelet)
	if err != nil {
		return evaluation{}, ErrIntegrity
	}
	sum := sha256.Sum256(scan.Prepared.CanonicalInputJSON)
	if scan.Prepared.InputDigest != "sha256:"+hex.EncodeToString(sum[:]) {
		return evaluation{}, ErrIntegrity
	}
	if !r.readsAnyRemoval(from, to) {
		// The knowledge knows the line's removal facts but publishes no
		// rule over any of them: as when it lacks the facts, no review of
		// the line can stand for a decision.
		return evaluation{scan: scan, refused: true}, nil
	}
	facts := cncfprepare.KubernetesRemovedAPIAllFacts()
	if r.declarations.kubelet.Minimum != "" {
		// Declared kubelet versions make the skew rules readable; without
		// them the rules stay unselected and the hop names the missing
		// declaration.
		facts = append(facts, cncfprepare.KubernetesKubeletSkewFact)
	}
	result, err := r.knowledge.Evaluate(r.policy, kubernetesSlug, facts, scan.Prepared.CanonicalInputJSON, r.now)
	if errors.Is(err, ErrRefused) {
		// The knowledge has no fact for a removal the preparation knows
		// about on this line: no reviewed rule can decide it.
		return evaluation{scan: scan, refused: true}, nil
	}
	if err != nil {
		return evaluation{}, ErrIntegrity
	}
	if r.report.Provenance.EngineContractDigest == "" {
		r.report.Provenance.EngineContractDigest = result.EngineContractDigest
	}
	claims := make(map[string]constraintengine.Claim, len(result.Claims))
	for _, claim := range result.Claims {
		if _, dup := claims[claim.RuleID]; dup {
			return evaluation{}, ErrIntegrity
		}
		rule, known := r.byID[claim.RuleID]
		if !known {
			return evaluation{}, ErrIntegrity
		}
		// A notice comes only from a notice rule and is never a verdict;
		// a verdict rule never returns NOTICE.
		// A notice or a lead is never a verdict; NOTICE comes only from
		// them; NO_KNOWN_ISSUE only from consensus or lead evidence; a rule
		// the trust policy leaves out has no claim.
		notice, lead := claim.IsNotice(), claim.IsLead()
		neutral := rule.Notice || rule.Basis == constraintengine.BasisLead
		switch {
		case notice != rule.Notice:
			return evaluation{}, ErrIntegrity
		case lead != (rule.Basis == constraintengine.BasisLead):
			return evaluation{}, ErrIntegrity
		case neutral && (claim.Status == "PASS" || claim.Status == "BLOCKED"):
			return evaluation{}, ErrIntegrity
		case !neutral && claim.Status == constraintengine.StatusNotice:
			return evaluation{}, ErrIntegrity
		case claim.Status == constraintengine.StatusNoKnownIssue && rule.Basis != constraintengine.BasisConsensus && rule.Basis != constraintengine.BasisLead:
			return evaluation{}, ErrIntegrity
		case !r.policy.Admits(rule.Basis):
			return evaluation{}, ErrIntegrity
		case (claim.Status == constraintengine.StatusUnsupported) && rule.Severity != constraintengine.SeverityUnsupported:
			return evaluation{}, ErrIntegrity
		case rule.Severity != "" && (neutral || claim.Status == "BLOCKED"):
			return evaluation{}, ErrIntegrity
		case claim.CrossingMatch != nil && claim.Status == "BLOCKED" && r.declarations.distribution != "official_upstream":
			// The engine input carries plain versions with no distribution,
			// which a crossing reads as upstream. Only a declared upstream
			// build makes that true; any other declaration prepares no fact
			// a crossing could block on, so a crossing BLOCK here is a fault.
			return evaluation{}, ErrIntegrity
		}
		claims[claim.RuleID] = claim
	}
	return evaluation{scan: scan, claims: claims, contract: result.EngineContractDigest}, nil
}

// declarationFacts are the facts that only a caller declaration can supply:
// no manifest or knowledge can make them true.
var declarationFacts = map[string]bool{cncfprepare.KubernetesKubeletSkewFact: true}

// declarationOnly reports whether every fact the rule reads is a
// declaration-only fact.
func declarationOnly(rule cncfcheck.ScanRule) bool {
	if len(rule.Facts) == 0 {
		return false
	}
	for _, fact := range rule.Facts {
		if !declarationFacts[fact] {
			return false
		}
	}
	return true
}

// declaredEvidence is the label a result of a declaration-only rule carries.
func declaredEvidence(rule cncfcheck.ScanRule) string {
	if declarationOnly(rule) {
		return scanreport.DeclaredEvidenceKubelet
	}
	return ""
}

// judgement is the result of one applicable rule.
type judgement struct {
	decided, blocked bool
	reasons          []string
	// facts are the facts a PASS or BLOCKED claim judged.
	facts []string
}

// judge decides one rule that covers the transition from its claim, or whose
// removal crossing does (viaCrossing, BLOCKED only). A rule
// without a claim needs evidence the scan does not collect. Only PASS,
// BLOCKED and an UNKNOWN that the engine reports for a rule that does not
// apply are decided; every other result is a gap.
func (r *kubernetesRun) judge(rule cncfcheck.ScanRule, eval evaluation, ref scanreport.HopRef, viaCrossing bool) judgement {
	claim, found := eval.claims[rule.Scope.ID]
	if !found {
		if r.declarations.kubelet.Minimum == "" && declarationOnly(rule) {
			return judgement{reasons: []string{r.gap(&ref, scanreport.GapDeclarationKubelet, rule.Scope.ID)}}
		}
		return judgement{reasons: []string{r.gap(&ref, scanreport.GapRuleNeedsOtherEvidence, rule.Scope.ID, kubernetesSlug)}}
	}
	switch claim.Status {
	case "BLOCKED":
		if r.onlyPatched(claim, eval.scan) {
			return judgement{reasons: []string{scanreport.ReasonAPIVersionNotServed}}
		}
		r.finding(rule, claim, eval, ref, viaCrossing)
		return judgement{decided: true, blocked: true, facts: claimFacts(claim)}
	case "PASS":
		if r.kubeletAhead && declarationOnly(rule) {
			// The rule saw the target only: its pass is not a pass of the
			// declaration.
			return judgement{reasons: []string{scanreport.ReasonDeclarationMismatch}}
		}
		key := rule.Scope.ID + "\x00" + ref.From + "\x00" + ref.To + "\x00" + strconv.FormatBool(ref.WholeUpgrade)
		if !r.passes[key] {
			r.passes[key] = true
			r.report.Passes = append(r.report.Passes, scanreport.Pass{RuleID: rule.Scope.ID, Component: kubernetesSlug, Hop: ref, DeclaredEvidence: declaredEvidence(rule)})
		}
		return judgement{decided: true, facts: claimFacts(claim)}
	case constraintengine.StatusUnsupported:
		r.unsupported(rule, claim, ref)
		return judgement{reasons: []string{r.gap(&ref, scanreport.GapUnsupportedCombination, rule.Scope.ID, claim.ReasonCode)}}
	case constraintengine.StatusNoKnownIssue:
		return judgement{reasons: []string{r.gap(&ref, scanreport.GapRuleNoKnownIssue, rule.Scope.ID, rule.Basis)}}
	case "UNKNOWN":
	default:
		return judgement{reasons: []string{r.gap(&ref, scanreport.GapRuleStatusNotUnderstood, rule.Scope.ID, quote(claim.Status))}}
	}
	if claim.ReasonCode == "RULE_FACT_UNAVAILABLE" && declarationOnly(rule) && r.declarations.distribution == "official_upstream" && r.kubeletAtEdge(ref.To) {
		// The fact is left open on purpose; the hop's own gap says why.
		return judgement{reasons: []string{scanreport.ReasonDeclarationMismatch}}
	}
	if claim.ReasonCode == "RULE_FACT_UNAVAILABLE" && declarationOnly(rule) && r.declarations.kubelet.Minimum != "" && r.declarations.distributionSet {
		// The declared versions exist but the fact could not be built from
		// them: the manifests' preparation reason says nothing about it.
		return judgement{reasons: []string{r.kubeletMismatchGap(rule.Scope.ID, ref)}}
	}
	if factReasons[claim.ReasonCode] {
		return judgement{reasons: r.preparationGaps(eval.scan.Prepared, rule.Scope.ID, claim.ReasonCode, ref)}
	}
	outcome, known := reasonOutcomes[claim.ReasonCode]
	switch {
	case known && outcome.decided:
		return judgement{decided: true}
	case known && outcome.gap == scanreport.GapEvidenceExpired:
		return judgement{reasons: []string{r.gap(&ref, scanreport.GapEvidenceExpired, rule.Scope.ID, claim.EvidenceFreshness)}}
	}
	return judgement{reasons: []string{r.gap(&ref, scanreport.GapRuleNotDecided, rule.Scope.ID, claim.ReasonCode)}}
}

// kubeletAtEdge reports whether the lowest declared kubelet is three minor
// versions behind to and the declaration can otherwise be compared with it.
func (r *kubernetesRun) kubeletAtEdge(to string) bool {
	lowest, lowestOK := versionParts(r.declarations.kubelet.Minimum)
	highest := lowest
	if maximum := r.declarations.kubelet.Maximum; maximum != "" {
		highest, _ = versionParts(maximum)
	}
	target, targetOK := versionParts(to)
	return lowestOK && targetOK && highest[0] == target[0] && cncfprepare.KubeletAtUpgradeEdge(lowest, target)
}

// kubeletMismatchGap names why a declared kubelet version could not be
// compared: a distribution other than official_upstream, else the versions
// themselves (another major version than the hop target).
func (r *kubernetesRun) kubeletMismatchGap(ruleID string, ref scanreport.HopRef) string {
	declared := r.declarations.kubelet.Minimum
	if r.declarations.kubelet.Maximum != "" {
		declared += " to " + r.declarations.kubelet.Maximum
	}
	if r.declarations.distribution != "official_upstream" {
		return r.gap(&ref, scanreport.GapDeclarationKubeletBuild, declared, r.declarations.distribution, ruleID)
	}
	return r.gap(&ref, scanreport.GapDeclarationKubeletMajor, declared, ref.To, ruleID)
}

// preparationGaps explains a claim whose fact the preparation left
// unsupported, by the preparation's reason. Component-level causes are
// already gaps of their own; the hop records their reasons.
func (r *kubernetesRun) preparationGaps(prepared cncfprepare.Prepared, ruleID, claimReason string, ref scanreport.HopRef) []string {
	outcome, known := reasonOutcomes[prepared.Reason]
	switch {
	case known && outcome.declarations:
		var reasons []string
		for _, key := range r.declarationGaps() {
			reasons = append(reasons, key.Reason())
		}
		if len(reasons) > 0 {
			return reasons
		}
	case known && outcome.decided && prepared.Reason == cncfprepare.ReasonKubernetesRemovedGVKPresent:
		// A present removed version is reported while another fact of the
		// same set stays unsupported: a document uses a version the reviews
		// do not name.
		return []string{r.rootGap(scanreport.GapAPIVersionNotReviewed)}
	case known && outcome.gap == scanreport.GapDocumentsUnresolved && (len(r.apply.Omissions) > 0 || len(r.workspace.Documents) == 0):
		// The omitted documents (or the empty input) are the cause; they
		// are component-level gaps already.
		var reasons []string
		for _, omission := range r.apply.Omissions {
			if documentGap, found := reasonOutcomes[string(omission.Reason)]; found {
				reasons = append(reasons, documentGap.gap.Reason())
			}
		}
		if len(r.workspace.Documents) == 0 && len(r.workspace.Omissions) == 0 {
			reasons = append(reasons, r.rootGap(scanreport.GapDocumentsEmpty))
		}
		if len(reasons) > 0 {
			return reasons
		}
	case known && !outcome.decided && outcome.gap != "":
		if gap, found := r.rootGaps[outcome.gap]; found {
			return []string{gap.Reason}
		}
		switch outcome.gap {
		case scanreport.GapDocumentsTemplated:
			return []string{r.rootGap(outcome.gap, omissionArgs(outcome.gap, len(r.apply.Omissions), r.apply.Omissions)...)}
		case scanreport.GapDocumentsUnresolved, scanreport.GapDocumentsPaginated, scanreport.GapAPIVersionNotReviewed:
			return []string{r.rootGap(outcome.gap)}
		case scanreport.GapDeclarationScope:
			return []string{r.rootGap(outcome.gap, kubernetesSlug)}
		}
	}
	return []string{r.gap(&ref, scanreport.GapRuleNotDecided, ruleID, claimReason)}
}

// documentGaps are the component-level gaps that name documents the apply
// set could not read or place.
var documentGaps = []scanreport.GapKey{
	scanreport.GapDocumentsTemplated, scanreport.GapDocumentsLists, scanreport.GapDocumentsFiles,
	scanreport.GapDocumentsShape, scanreport.GapDocumentsUnresolved, scanreport.GapDocumentsEmpty,
}

// unresolvedSetGap makes an apply set that cannot be read as a whole a gap
// whatever the declarations and the rules decide: the documents that were
// read can show a removed version present, never that nothing else is
// there. Omitted documents are gaps already; a document that was read but
// cannot be placed (an invalid apiVersion or kind, a list with invalid
// metadata) is named here.
func (r *kubernetesRun) unresolvedSetGap(reason cncfprepare.Reason) {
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
func (r *kubernetesRun) rootGap(key scanreport.GapKey, args ...any) string {
	if gap, found := r.rootGaps[key]; found {
		return gap.Reason
	}
	gap := scanreport.NewGap(kubernetesSlug, nil, key, args...)
	r.rootGaps[key] = gap
	r.report.Gaps = append(r.report.Gaps, gap)
	return gap.Reason
}

// hop evaluates one planned hop.
func (r *kubernetesRun) hop(hop upgradepath.Hop, unplanned bool) (scanreport.Hop, error) {
	ref := scanreport.HopRef{Index: hop.Index, From: hop.From.String(), To: hop.To.String()}
	result := scanreport.Hop{
		Index: hop.Index,
		From:  scanreport.Endpoint{Version: hop.From.Version, Line: hop.From.Line},
		To:    scanreport.Endpoint{Version: hop.To.Version, Line: hop.To.Line},
	}
	fromVersion, fromOK := hop.From.EngineVersion()
	toVersion, toOK := hop.To.EngineVersion()
	if !fromOK || !toOK {
		result.Status = scanreport.HopNoData
		result.Reasons = []string{r.gap(&ref, scanreport.GapIntermediateMajor)}
		return result, nil
	}
	eval, err := r.evaluateTransition(fromVersion, toVersion)
	if err != nil {
		return scanreport.Hop{}, err
	}
	result.InputDigest, result.EngineContractDigest = eval.scan.Prepared.InputDigest, eval.contract
	r.hopDigests[hop.Index] = r.objectSetDigest(eval.scan.Prepared.SourceDigest)
	if eval.refused {
		_, toLine, _ := hopLines(hop)
		result.Status = scanreport.HopNoData
		result.Reasons = []string{r.gap(&ref, scanreport.GapLineNoRules, kubernetesSlug, toLine)}
		blocked, err := r.enteredLineBlockers(hop, ref)
		if err != nil {
			return scanreport.Hop{}, err
		}
		if blocked {
			result.Status = scanreport.HopBlocked
		}
		policy := r.kubeletPolicy(hop, ref, nil)
		result.Reasons = append(result.Reasons, policy.reasons...)
		if policy.blocked {
			result.Status = scanreport.HopBlocked
		}
		return result, nil
	}

	// Every claim that decided something must belong to a rule that
	// overlaps the hop: a decided claim matched the engine input, which
	// lies inside the hop.
	// One-way notice rules never take part in the verdict: they are kept
	// out of the applicable set and only reported as notices.
	overlapping := map[string]bool{}
	var applicable []cncfcheck.ScanRule
	for _, rule := range r.rules {
		if rule.Scope.Component != r.component || !hop.Overlaps(rule.Scope.Transition) {
			continue
		}
		overlapping[rule.Scope.ID] = true
		if r.neutral(rule, eval, ref, hop.CoveredBy(rule.Scope.Transition)) {
			r.hopNeutral[hop.Index] = append(r.hopNeutral[hop.Index], r.neutralOf(rule, eval, hop.CoveredBy(rule.Scope.Transition)))
			continue
		}
		applicable = append(applicable, rule)
	}
	for id, claim := range eval.claims {
		if (claim.Status == "PASS" || claim.Status == "BLOCKED" || claim.Status == constraintengine.StatusNotice) && !overlapping[id] {
			return scanreport.Hop{}, ErrIntegrity
		}
	}

	decidedAll, blocked := true, false
	decidedRules := map[string]bool{}
	verdictFacts := map[string]bool{}
	for _, rule := range applicable {
		viaCrossing := false
		if !hop.CoveredBy(rule.Scope.Transition) {
			// A removal crossing covers the whole hop even when no reviewed
			// range does: its BLOCKED claim holds for every release the hop
			// stands for (a crossing only blocks, never passes), so the
			// blocker is kept. Anything else it said at the engine input is
			// downgraded, as for any rule that covers only part of the hop.
			claim, found := eval.claims[rule.Scope.ID]
			if !found || claim.Status != "BLOCKED" || !hop.CrossingCovers(rule.Scope.Transition) {
				// The rule applies to some releases of the hop and not to
				// others; whatever it said at the engine input is downgraded.
				decidedAll = false
				result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapIntermediateLine, rule.Scope.ID))
				continue
			}
			viaCrossing = true
		}
		if !r.policy.Admits(rule.Basis) {
			// The trust policy left the rule out: it was not evaluated.
			r.excluded[rule.Scope.ID] = true
			decidedAll = false
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapRuleTrustPolicy, rule.Scope.ID, rule.Basis))
			continue
		}
		judged := r.judge(rule, eval, ref, viaCrossing)
		for _, fact := range judged.facts {
			verdictFacts[fact] = true
		}
		result.Reasons = append(result.Reasons, judged.reasons...)
		if judged.blocked {
			blocked = true
		}
		if judged.decided {
			decidedRules[rule.Scope.ID] = true
		} else {
			decidedAll = false
		}
	}

	// A hop that skips release lines prepares no removal fact of the lines
	// it skips; the step of the hop that enters each of them is evaluated
	// on its own, and a reviewed rule that blocks it blocks the hop.
	enteredBlocked, err := r.enteredLineBlockers(hop, ref)
	if err != nil {
		return scanreport.Hop{}, err
	}
	blocked = blocked || enteredBlocked

	attested, attestationCurrent := r.attestation(hop, ref, unplanned, applicable, decidedRules, &result)
	if attested {
		// A fact the preparation found true must have been judged by a PASS
		// or BLOCKED claim on this hop; otherwise no review can cover it.
		for fact := range eval.scan.Sources {
			if !verdictFacts[fact] {
				_, toLine, _ := hopLines(hop)
				attested = false
				result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineUndecidedFact, kubernetesSlug, toLine))
				break
			}
		}
	}

	// A hop with a pre-release end is never COVERED: no reviewed rule covers
	// a pre-release, and a hop with no entered line and no blocker would
	// otherwise look decidable. It stays BLOCKED when a blocker was found
	// and is undecided otherwise.
	preRelease := preReleaseEnd(hop)
	if preRelease != "" && !blocked {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapVersionPreRelease, preRelease))
	}
	skew := r.kubeletPolicy(hop, ref, applicable)
	blocked = blocked || skew.blocked
	decidedAll = decidedAll && !skew.undecided
	result.Reasons = append(result.Reasons, skew.reasons...)
	switch {
	case blocked:
		result.Status = scanreport.HopBlocked
	case decidedAll && attested && preRelease == "":
		result.Status = scanreport.HopCovered
		result.Reasons = nil
	case len(applicable) == 0 && !attestationCurrent:
		result.Status = scanreport.HopNoData
	default:
		result.Status = scanreport.HopPartial
	}
	return result, nil
}

// enteredLineBlockers evaluates, for a hop that skips release lines, the
// step of the hop that enters each skipped or target line with known
// removals: from the hop's own start (or the whole line before) to the whole
// entered line (or the hop's own end). Every upgrade over the hop takes such
// a step, because Kubernetes upgrades one minor line at a time, so a
// reviewed rule that covers the whole step (its range, or its removal
// crossing) and blocks it blocks the hop; the finding names the step. It
// only blocks: anything else such a step says is not used, since it decides
// one step and not the hop, which keeps its own gaps. A hop that enters at
// most one line has nothing to add: its own evaluation prepared the facts.
func (r *kubernetesRun) enteredLineBlockers(hop upgradepath.Hop, ref scanreport.HopRef) (bool, error) {
	fromLine, toLine, ok := hopLines(hop)
	if !ok || previousLine(toLine) == fromLine || !lineattest.LineLess(fromLine, toLine) {
		return false, nil
	}
	removalLines := map[string]bool{}
	for _, removal := range cncfprepare.KubernetesRemovedVersions() {
		removalLines[removal.Line] = true
	}
	blocked := false
	for _, line := range enteredLines(fromLine+".0", toLine+".0") {
		if !removalLines[line] {
			continue
		}
		step := upgradepath.Hop{Index: hop.Index, From: upgradepath.Endpoint{Line: previousLine(line)}, To: upgradepath.Endpoint{Line: line}}
		if step.From.Line == fromLine {
			step.From = hop.From
		}
		if line == toLine {
			step.To = hop.To
		}
		fromVersion, fromOK := step.From.EngineVersion()
		toVersion, toOK := step.To.EngineVersion()
		if !fromOK || !toOK {
			continue
		}
		eval, err := r.evaluateTransition(fromVersion, toVersion)
		if err != nil {
			return false, err
		}
		stepFrom, stepTo := step.From.String(), step.To.String()
		r.stepReasons[line] = nil
		undecided := func(why string) {
			r.stepReasons[line] = append(r.stepReasons[line], stepReason{key: scanreport.GapStepNotDecided, args: []any{line, stepFrom, stepTo, why}})
		}
		if eval.refused {
			undecided("the knowledge has no rule that reads the removal facts of this line")
			continue
		}
		r.stepReasons[line] = append(r.stepReasons[line], stepReason{fallback: true, key: scanreport.GapStepNotDecided,
			args: []any{line, stepFrom, stepTo, "no reviewed rule decided the removed API versions in the manifests"}})
		for _, rule := range r.rules {
			if rule.Scope.Component != r.component || !step.Overlaps(rule.Scope.Transition) {
				continue
			}
			if rule.Notice || rule.Basis == constraintengine.BasisLead {
				continue
			}
			if !r.policy.Admits(rule.Basis) {
				// The engine omits the claims of a rule the trust policy
				// left out, so the exclusion is read from the policy.
				r.stepReasons[line] = append(r.stepReasons[line], stepReason{key: scanreport.GapRuleTrustPolicy, args: []any{rule.Scope.ID, constraintengine.EffectiveBasis(rule.Basis)}, excludedRule: rule.Scope.ID})
				continue
			}
			claim, found := eval.claims[rule.Scope.ID]
			if !found {
				continue
			}
			if claim.Status != "BLOCKED" {
				if claim.Status != "PASS" && claim.Status != constraintengine.StatusNotice {
					undecided("rule " + rule.Scope.ID + " could not be decided")
				}
				continue
			}
			if r.onlyPatched(claim, eval.scan) {
				continue
			}
			viaCrossing := false
			if !step.CoveredBy(rule.Scope.Transition) {
				if !step.CrossingCovers(rule.Scope.Transition) {
					undecided("rule " + rule.Scope.ID + " covers only part of the step")
					continue
				}
				viaCrossing = true
			}
			if finding := r.finding(rule, claim, eval, ref, viaCrossing); finding != nil {
				finding.CrossedLine = &scanreport.CrossedLine{Line: line, From: stepFrom, To: stepTo, InputDigest: eval.scan.Prepared.InputDigest, EngineContractDigest: eval.contract}
				finding.Fix = crossedLineFix(finding.Fix, *finding.CrossedLine)
			}
			blocked = true
		}
	}
	return blocked, nil
}

// stepReason is why the step that enters a line did not decide an object: a
// gap, emitted only when an object of that line stays undecided.
type stepReason struct {
	key          scanreport.GapKey
	args         []any
	excludedRule string
	// fallback is said only when no other reason is.
	fallback bool
}

// crossedLineFix appends the step disclosure to a rule's fix.
func crossedLineFix(fix string, step scanreport.CrossedLine) string {
	disclosure := "decided on the step " + step.From + " -> " + step.To + ", which an in-place upgrade takes to enter Kubernetes " + step.Line
	if strings.HasSuffix(fix, ".") {
		return fix + " " + strings.ToUpper(disclosure[:1]) + disclosure[1:] + "."
	}
	return fix + "; " + disclosure
}

// attestation checks the line review the hop needs: the hop must enter one
// release line from the line before it, the line's review must be current,
// every rule it lists must have decided this hop, and every family rule of
// the line that overlaps the hop must be listed. It returns whether the hop
// is attested and whether a current review exists.
func (r *kubernetesRun) attestation(hop upgradepath.Hop, ref scanreport.HopRef, unplanned bool, applicable []cncfcheck.ScanRule, decidedRules map[string]bool, result *scanreport.Hop) (bool, bool) {
	fromLine, toLine, ok := hopLines(hop)
	if !ok {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapIntermediateMajor))
		return false, false
	}
	if fromLine == toLine {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineSameLine, kubernetesSlug, toLine))
		return false, false
	}
	if previousLine(toLine) != fromLine {
		if unplanned {
			result.Reasons = append(result.Reasons, scanreport.ReasonNoReviewedPathPolicy)
		} else {
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineHopShape, kubernetesSlug, ref.From, ref.To))
		}
		return false, false
	}
	statuses := r.knowledge.AttestationsFor(r.component, toLine, familyID, r.now)
	if len(statuses) != 1 {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineNotAttested, kubernetesSlug, toLine))
		return false, false
	}
	status := statuses[0]
	result.Attestation = &scanreport.Attestation{
		Line: status.Attestation.Line, Family: status.Attestation.FactFamily, Basis: status.Attestation.Evidence.Basis,
		Freshness: status.Freshness, ValidUntil: status.Attestation.Evidence.ValidUntil,
	}
	if !status.Current() || status.Attestation.Line != toLine || status.Attestation.FactFamily != familyID || status.Attestation.Component != r.component {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineNotCurrent, kubernetesSlug, toLine, status.Freshness))
		return false, false
	}
	if !r.policy.Admits(status.Attestation.Evidence.Basis) {
		// The trust policy also selects the evidence a review rests on.
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineTrustPolicy, kubernetesSlug, toLine, constraintengine.EffectiveBasis(status.Attestation.Evidence.Basis)))
		return false, false
	}
	attested := true
	listed := map[string]bool{}
	applicableIDs := map[string]bool{}
	for _, rule := range applicable {
		applicableIDs[rule.Scope.ID] = true
	}
	for _, id := range status.Attestation.RuleIDs {
		listed[id] = true
		if rule, known := r.byID[id]; known && (rule.Notice || rule.Basis == constraintengine.BasisLead) {
			// A one-way notice or a lead never supports a review.
			continue
		}
		if !applicableIDs[id] {
			attested = false
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineListedRule, kubernetesSlug, toLine, id))
		} else if !decidedRules[id] {
			attested = false
		}
	}
	for _, rule := range applicable {
		if rule.Scope.Line == toLine && containsFamily(rule.Scope.Families) && !listed[rule.Scope.ID] {
			attested = false
			result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapLineUnlistedRule, kubernetesSlug, toLine, rule.Scope.ID))
		}
	}
	return attested, true
}

// claimFacts are the facts a claim names as required.
func claimFacts(claim constraintengine.Claim) []string {
	facts := make([]string, 0, len(claim.RequiredFacts))
	for _, fact := range claim.RequiredFacts {
		facts = append(facts, fact.FactID)
	}
	return facts
}

func containsFamily(families []string) bool {
	for _, family := range families {
		if family == familyID {
			return true
		}
	}
	return false
}

// preReleaseEnd returns the pre-release version at either end of the hop, or
// "" when both ends are releases or lines.
func preReleaseEnd(hop upgradepath.Hop) string {
	for _, end := range []upgradepath.Endpoint{hop.From, hop.To} {
		if constraintengine.PreRelease(end.Version) {
			return end.Version
		}
	}
	return ""
}

// hopLines returns the minor lines of the hop's ends.
func hopLines(hop upgradepath.Hop) (string, string, bool) {
	line := func(end upgradepath.Endpoint) (string, bool) {
		if end.MinorLine() {
			return end.Line, true
		}
		if end.Exact() {
			return lineattest.LineOf(end.Version)
		}
		return "", false
	}
	from, ok1 := line(hop.From)
	to, ok2 := line(hop.To)
	return from, to, ok1 && ok2
}

// previousLine is M.(m-1) for M.m, empty for M.0.
func previousLine(line string) string {
	major, minor, ok := majorMinor(line + ".0")
	if !ok || minor == 0 {
		return ""
	}
	return strconv.FormatUint(major, 10) + "." + strconv.FormatUint(minor-1, 10)
}

// wholeUpgrade evaluates the end-to-end transition for rules that span
// several lines and so match no single hop. A rule that matches it is judged
// like a rule of a hop; a blocker there is never lost.
//
// A rule that matches it only by removal crossing is not judged again when a
// planned hop already examined its crossing (the hop overlapped the rule and
// both ends are evaluable): the hop that enters the removal line is where the
// removed-API facts are prepared, so the whole-upgrade input would only read
// them as unavailable and add a gap the hop already decided or reported. A
// crossing that no planned hop examines (for example under a major-line plan)
// is judged here, and a BLOCKED claim is always judged.
func (r *kubernetesRun) wholeUpgrade(from, to string, plan upgradepath.Plan) error {
	eval, err := r.evaluateTransition(from, to)
	if err != nil {
		return err
	}
	ref := scanreport.HopRef{From: from, To: to, WholeUpgrade: true}
	if eval.refused {
		r.gap(&ref, scanreport.GapLineNoRules, kubernetesSlug, to)
		return nil
	}
	for id, claim := range eval.claims {
		rule := r.byID[id]
		if (claim.Status == "PASS" || claim.Status == "BLOCKED" || claim.Status == constraintengine.StatusNotice) && rule.Scope.Transition.Match(from, to) == constraintengine.MatchNone {
			return ErrIntegrity
		}
	}
	for _, rule := range r.rules {
		mode := rule.Scope.Transition.Match(from, to)
		if rule.Scope.Component != r.component || mode == constraintengine.MatchNone {
			continue
		}
		if visitsIntermediate(plan, rule) {
			continue
		}
		if mode == constraintengine.MatchCrossing && eval.claims[rule.Scope.ID].Status != "BLOCKED" && examinedByAHop(plan, rule) {
			continue
		}
		if r.neutral(rule, eval, ref, true) {
			r.wholeNeutral = append(r.wholeNeutral, r.neutralOf(rule, eval, true))
			continue
		}
		if !r.policy.Admits(rule.Basis) {
			r.excluded[rule.Scope.ID] = true
			r.gap(&ref, scanreport.GapRuleTrustPolicy, rule.Scope.ID, rule.Basis)
			continue
		}
		r.judge(rule, eval, ref, false)
	}
	return nil
}

// visitsIntermediate reports whether the plan visits the minor line of a
// require_intermediate_version rule's intermediate as an interior stop: the
// end of some hop other than the last. The plan's own first and last ends do
// not count, since a plan does not pass through its start or target line. The
// engine blocks the end-to-end pair because its input names no intermediate; a
// plan that stops on that line has satisfied the rule's requirement, and its
// hops decide the rest. A plan that does not stop there (a direct hop) keeps
// the rule's BLOCKED.
func visitsIntermediate(plan upgradepath.Plan, rule cncfcheck.ScanRule) bool {
	if rule.Intermediate == "" || len(plan.Hops) < 2 {
		return false
	}
	want, ok := lineattest.LineOf(rule.Intermediate)
	if !ok {
		return false
	}
	for _, hop := range plan.Hops[:len(plan.Hops)-1] {
		if _, stop, ok := hopLines(hop); ok && stop == want {
			return true
		}
	}
	return false
}

// examinedByAHop reports whether some planned hop with evaluable ends
// overlaps the rule's subject, so the hop-level evaluation already examined
// it.
func examinedByAHop(plan upgradepath.Plan, rule cncfcheck.ScanRule) bool {
	for _, hop := range plan.Hops {
		_, fromOK := hop.From.EngineVersion()
		_, toOK := hop.To.EngineVersion()
		if fromOK && toOK && hop.Overlaps(rule.Scope.Transition) {
			return true
		}
	}
	return false
}

// finding records a BLOCKED claim: once per rule, at the first hop where it
// blocks, with the later hops in AlsoAt.
func (r *kubernetesRun) finding(rule cncfcheck.ScanRule, claim constraintengine.Claim, eval evaluation, ref scanreport.HopRef, viaCrossing bool) *scanreport.Finding {
	for _, fact := range claim.RequiredFacts {
		for _, source := range eval.scan.Sources[fact.FactID] {
			r.blocked[source] = true
		}
	}
	if index, found := r.findings[rule.Scope.ID]; found {
		finding := &r.report.Findings[index]
		if finding.Hop != ref {
			for _, also := range finding.AlsoAt {
				if also == ref {
					return nil
				}
			}
			finding.AlsoAt = append(finding.AlsoAt, ref)
		}
		return nil
	}
	finding := scanreport.Finding{
		RuleID: rule.Scope.ID, Component: kubernetesSlug, Hop: ref, Title: title(rule.Description), Fix: rule.NextAction, Match: "anchor",
		Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...),
		RuleDigest: claim.RuleDigest, Locations: []scanreport.Location{}, DeclaredEvidence: declaredEvidence(rule),
	}
	if claim.SubjectMatch != nil {
		finding.Match = claim.SubjectMatch.Mode
	}
	if declarationOnly(rule) && r.declarations.kubelet.Minimum != "" {
		// A separate line with the exact versions, computed by scan; the
		// rule's own title and fix are never changed.
		line, ok := endpointLine(upgradepath.Endpoint{Version: ref.To})
		if !ok {
			line, ok = endpointLine(upgradepath.Endpoint{Line: ref.To})
		}
		if ok && minKubelet(line) != "" {
			finding.Computed = skewComputed(line, ref.To, r.declarations.kubelet.Minimum, r.declarations.kubelet.Maximum)
		}
	}
	markCrossing(&finding, rule, claim, viaCrossing)
	if claim.EvidenceExtractor != nil {
		finding.Extractor = claim.EvidenceExtractor.ID + "@" + claim.EvidenceExtractor.Version
	}
	seen := map[intake.Source]bool{}
	for _, fact := range claim.RequiredFacts {
		for _, source := range eval.scan.Sources[fact.FactID] {
			if seen[source] || r.patched[source] {
				continue
			}
			seen[source] = true
			finding.Locations = append(finding.Locations, r.location(source))
		}
	}
	r.findings[rule.Scope.ID] = len(r.report.Findings)
	r.report.Findings = append(r.report.Findings, finding)
	return &r.report.Findings[len(r.report.Findings)-1]
}

func (r *kubernetesRun) location(source intake.Source) scanreport.Location {
	location := scanreport.Location{File: source.Display, Document: source.Document, Item: source.Item, Line: source.Line}
	for _, document := range r.apply.Documents {
		if document.Source == source {
			location.Kind, location.Namespace, location.Name = document.Kind, document.Namespace, document.Name
			break
		}
	}
	return location
}

// RuleTitle is the title scan shows for a rule with this description; the
// check human report reuses it so both commands name a problem alike.
func RuleTitle(description string) string { return title(description) }

// title is the first sentence of a rule description, bounded.
func title(description string) string {
	text := description
	if index := strings.Index(text, ". "); index >= 0 {
		text = text[:index]
	}
	text = strings.TrimSuffix(text, ".")
	if len(text) > scanreport.MaxText {
		text = scanreport.Text("%s", text)
	}
	return text
}

// noticeExclusions are the reasons a notice rule does not apply: its
// absence says nothing, so they give no entry. A set notice that has
// nothing to say gives none either.
var noticeExclusions = map[string]bool{
	"RULE_TRANSITION_NOT_REVIEWED":                 true,
	"RULE_SUBJECT_COMPONENT_MISSING":               true,
	"RULE_APPLICABILITY_NOT_MATCHED":               true,
	constraintengine.ReasonSubjectChartNotDeclared: true,
	constraintengine.ReasonNoticeNotApplicable:     true,
}

// notice records a one-way notice rule that applies to ref. It never adds a
// gap, a finding, a pass or a hop reason. A set notice is not a one-way
// change, so the scan lists nothing for it.
func (r *kubernetesRun) notice(rule cncfcheck.ScanRule, eval evaluation, ref scanreport.HopRef, covers bool) {
	if rule.SetNotice {
		return
	}
	entry := scanreport.Notice{RuleID: rule.Scope.ID, Component: kubernetesSlug, Hop: ref, Text: rule.NextAction, Basis: "reviewed", Citations: []constraintengine.SourceEvidence{}}
	claim, found := eval.claims[rule.Scope.ID]
	if found {
		entry.Basis = constraintengine.EffectiveBasis(claim.EvidenceBasis)
		entry.Citations = append(entry.Citations, claim.Sources...)
	}
	switch {
	case !covers:
		entry.Reason = scanreport.ReasonIntermediateLineNotCovered
	case !found:
		return
	case claim.Status == constraintengine.StatusNotice:
		entry.Established = true
	case noticeExclusions[claim.ReasonCode]:
		return
	default:
		entry.Reason = claim.ReasonCode
	}
	for index := range r.report.Notices {
		existing := &r.report.Notices[index]
		if existing.RuleID == entry.RuleID && existing.Established == entry.Established && existing.Reason == entry.Reason {
			if existing.Hop != ref {
				for _, also := range existing.AlsoAt {
					if also == ref {
						return
					}
				}
				existing.AlsoAt = append(existing.AlsoAt, ref)
			}
			return
		}
	}
	r.report.Notices = append(r.report.Notices, entry)
}

// neutral handles a verdict-neutral rule (a one-way notice or a lead) that
// applies to ref and reports whether the rule was one. Neutral rules never
// add a gap, a finding, a pass or a hop reason.
func (r *kubernetesRun) neutral(rule cncfcheck.ScanRule, eval evaluation, ref scanreport.HopRef, covers bool) bool {
	switch {
	case rule.Notice:
		if r.policy.Admits(rule.Basis) {
			r.notice(rule, eval, ref, covers)
		}
		return true
	case rule.Basis == constraintengine.BasisLead:
		if !r.policy.Admits(rule.Basis) {
			r.excludedLeads[rule.Scope.ID] = true
			return true
		}
		r.lead(rule, eval, ref, covers)
		return true
	}
	return false
}

// lead lists a lead rule that would block on ref. A lead that finds
// nothing, or that cannot be evaluated, says nothing and is not listed.
func (r *kubernetesRun) lead(rule cncfcheck.ScanRule, eval evaluation, ref scanreport.HopRef, covers bool) {
	claim, found := eval.claims[rule.Scope.ID]
	if !covers || !found || claim.Status != constraintengine.StatusNotice {
		return
	}
	for index := range r.report.Leads {
		existing := &r.report.Leads[index]
		if existing.RuleID == rule.Scope.ID {
			if existing.Hop != ref {
				for _, also := range existing.AlsoAt {
					if also == ref {
						return
					}
				}
				existing.AlsoAt = append(existing.AlsoAt, ref)
			}
			return
		}
	}
	r.report.Leads = append(r.report.Leads, scanreport.Lead{RuleID: rule.Scope.ID, Component: kubernetesSlug, Hop: ref, Text: rule.NextAction, Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...)})
}

// unsupported lists a support-range rule that finds the combination outside
// its documented range on ref.
func (r *kubernetesRun) unsupported(rule cncfcheck.ScanRule, claim constraintengine.Claim, ref scanreport.HopRef) {
	for index := range r.report.Unsupported {
		existing := &r.report.Unsupported[index]
		if existing.RuleID == rule.Scope.ID {
			if existing.Hop != ref {
				for _, also := range existing.AlsoAt {
					if also == ref {
						return
					}
				}
				existing.AlsoAt = append(existing.AlsoAt, ref)
			}
			return
		}
	}
	r.report.Unsupported = append(r.report.Unsupported, scanreport.Unsupported{RuleID: rule.Scope.ID, Component: kubernetesSlug, Hop: ref, Reason: claim.ReasonCode, Fix: rule.NextAction,
		Basis: constraintengine.EffectiveBasis(claim.EvidenceBasis), Citations: append([]constraintengine.SourceEvidence{}, claim.Sources...)})
}

// markCrossing makes a finding a crossing finding when the claim matched by
// removal crossing, or when only the crossing covers the whole hop
// (viaCrossing): its match is "crossing", it carries the disclosure and the
// next action names the crossing. Otherwise it leaves the finding alone.
func markCrossing(finding *scanreport.Finding, rule cncfcheck.ScanRule, claim constraintengine.Claim, viaCrossing bool) {
	switch {
	case claim.CrossingMatch != nil:
		match := *claim.CrossingMatch
		finding.Match, finding.Crossing, finding.Fix = claim.CrossingMatch.Mode, &match, claim.NextAction
	case viaCrossing:
		finding.Match, finding.Crossing = "crossing", constraintengine.NewCrossingMatch(rule.Scope.Transition)
		finding.Fix = constraintengine.CrossingNextAction(rule.NextAction, rule.Scope.Transition)
	}
}
