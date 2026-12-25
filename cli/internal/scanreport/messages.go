// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// This file is the only place that holds English text for scan headlines,
// gap details and actions, human labels, standing omissions, notes and usage
// errors. Rule titles and fixes come from rule data. Every string, after its
// arguments are filled in, is at most MaxText bytes.

// MaxText bounds every rendered catalog string.
const MaxText = 256

// Gap reasons: the closed vocabulary. Adding one requires catalog text (a
// key below) and a test.
const (
	ReasonLineNotAttested            = "LINE_NOT_ATTESTED"
	ReasonIntermediateLineNotCovered = "INTERMEDIATE_LINE_NOT_COVERED_BY_RANGE"
	ReasonNoReviewedPathPolicy       = "NO_REVIEWED_PATH_POLICY"
	ReasonPathPolicyNotCurrent       = "PATH_POLICY_NOT_CURRENT"
	ReasonPathNotPlannable           = "PATH_NOT_PLANNABLE"
	ReasonComponentNotCovered        = "COMPONENT_NOT_COVERED"
	ReasonMajorHopNotCovered         = "MAJOR_HOP_NOT_COVERED"
	ReasonLinesNotListed             = "LINES_NOT_LISTED"
	ReasonVersionNotDetected         = "VERSION_NOT_DETECTED"
	ReasonVersionConflict            = "VERSION_CONFLICT"
	ReasonDeclarationMissing         = "DECLARATION_MISSING"
	ReasonDeclarationMismatch        = "DECLARATION_MISMATCH"
	ReasonDistributionNotCovered     = "DISTRIBUTION_NOT_COVERED"
	ReasonDocumentsTemplated         = "DOCUMENTS_TEMPLATED"
	ReasonDocumentsNotEvaluated      = "DOCUMENTS_NOT_EVALUATED"
	ReasonEvidenceExpired            = "EVIDENCE_EXPIRED"
	ReasonDowngradeNotReviewed       = "DOWNGRADE_NOT_REVIEWED"
	ReasonUnsupportedCombination     = "UNSUPPORTED_COMBINATION"
	ReasonAPIVersionNotServed        = "API_VERSION_NOT_SERVED"
	ReasonAPIVersionNotReviewed      = "API_VERSION_NOT_REVIEWED"
	ReasonAlphaAPINotCovered         = "ALPHA_API_NOT_COVERED"
	ReasonRuleNotDecided             = "RULE_NOT_DECIDED"
	ReasonProjectNotInKnowledge      = "PROJECT_NOT_IN_KNOWLEDGE"
	ReasonVersionSchemeUnsupported   = "VERSION_SCHEME_UNSUPPORTED"
	// ReasonRemovedInTarget: the manifests use something other than an API
	// version that the target release removed. Like an unserved API version it
	// keeps its exit code under every --fail-on value.
	ReasonRemovedInTarget = "REMOVED_IN_TARGET"
	// ReasonSpanNotOneStep: the upgrade goes over several minor versions, so
	// it is not one upgrade step.
	ReasonSpanNotOneStep = "NOT_ONE_STEP"
)

// RemovedFlagRulePrefix starts the rule id of a finding of a removed option
// that its component was seen to refuse.
const RemovedFlagRulePrefix = "kubernetes.removed-flag."

// RemovedFlagText words such a finding: its title, its fix and the line that
// says what was seen.
func RemovedFlagText(component, option, release, accepted, refused, date, message, source string) (title, fix, seen string) {
	return fmt.Sprintf(labelRemovedFlagTitle, component, release, option),
		fmt.Sprintf(labelRemovedFlagFix, option, component, release, source),
		fmt.Sprintf(labelRemovedFlagSeen, date, component, accepted, refused, message)
}

// RemovedGateRulePrefix starts the rule id of a finding of a removed feature
// gate that its component was seen not to start with.
const RemovedGateRulePrefix = "kubernetes.removed-feature-gate."

// IsSeenRefusalRule reports whether the rule id is that of a finding of a
// removed option or feature gate that was seen refused.
func IsSeenRefusalRule(id string) bool {
	return strings.HasPrefix(id, RemovedFlagRulePrefix) || strings.HasPrefix(id, RemovedGateRulePrefix)
}

// RemovedGateText words a finding of a removed feature gate: its title, its
// fix and the line that says what was seen.
func RemovedGateText(component, gate, release, accepted, refused, date, message, source string) (title, fix, seen string) {
	return fmt.Sprintf(labelRemovedGateTitle, component, release, gate),
		fmt.Sprintf(labelRemovedGateFix, gate, component, release, source),
		fmt.Sprintf(labelRemovedGateSeen, date, component, accepted, refused, message)
}

// RemovedDistributionSeenText is the line that says what was seen when the
// component was run as part of a distribution.
func RemovedDistributionSeenText(distribution, component, accepted, refused, date, message string, gate bool) string {
	format := labelRemovedDistributionFlagSeen
	if gate {
		format = labelRemovedDistributionGateSeen
	}
	return fmt.Sprintf(format, date, distribution, component, accepted, refused, message)
}

// RemovedSettingFix is the fix of such a finding when the option or gate is
// written in a configuration file and not on the command line.
func RemovedSettingFix(component, name, release, source string, gate bool) string {
	format := labelRemovedSettingFix
	if gate {
		format = labelRemovedSettingGateFix
	}
	return fmt.Sprintf(format, name, component, release, source)
}

// RemovedKubeadmKubeletFix is that fix for a kubelet setting of kubeadm
// extraArgs: a node that already joined keeps it in a file of its own.
func RemovedKubeadmKubeletFix(name, release, source string, gate bool) string {
	format := labelRemovedKubeadmKubeletFix
	if gate {
		format = labelRemovedKubeadmKubeletGateFix
	}
	return fmt.Sprintf(format, name, release, source)
}

// evidenceFooter is the closing line about the evidence of the findings.
func evidenceFooter(report Report) string {
	for _, finding := range report.Findings {
		if IsSeenRefusalRule(finding.RuleID) {
			return labelEvidenceWithRemoved
		}
	}
	return labelEvidence
}

// GapKey selects one gap message: a reason, or a reason and a variant.
type GapKey string

// Gap message keys. The reason of a key is the part before the first "/".
const (
	GapLineNotAttested         GapKey = ReasonLineNotAttested
	GapLineNotCurrent          GapKey = ReasonLineNotAttested + "/not-current"
	GapLineHopShape            GapKey = ReasonLineNotAttested + "/hop-shape"
	GapLineSameLine            GapKey = ReasonLineNotAttested + "/same-line"
	GapLineListedRule          GapKey = ReasonLineNotAttested + "/listed-rule"
	GapLineUnlistedRule        GapKey = ReasonLineNotAttested + "/unlisted-rule"
	GapLineNoRules             GapKey = ReasonLineNotAttested + "/no-rules"
	GapIntermediateLine        GapKey = ReasonIntermediateLineNotCovered
	GapIntermediateMajor       GapKey = ReasonIntermediateLineNotCovered + "/major-line"
	GapNoReviewedPathPolicy    GapKey = ReasonNoReviewedPathPolicy
	GapPathPolicyNotCurrent    GapKey = ReasonPathPolicyNotCurrent
	GapPathNotPlannable        GapKey = ReasonPathNotPlannable
	GapComponentNotCovered     GapKey = ReasonComponentNotCovered
	GapVersionNotDetected      GapKey = ReasonVersionNotDetected
	GapVersionScheme           GapKey = ReasonVersionSchemeUnsupported
	GapProjectRulesDeferred    GapKey = ReasonProjectNotInKnowledge + "/rules-deferred"
	GapVersionConflict         GapKey = ReasonVersionConflict
	GapDeclarationScope        GapKey = ReasonDeclarationMissing + "/scope"
	GapDeclarationApply        GapKey = ReasonDeclarationMissing + "/apply"
	GapDeclarationDistribution GapKey = ReasonDeclarationMissing + "/distribution"
	GapDeclarationKubelet      GapKey = ReasonDeclarationMissing + "/kubelet-version"
	GapDeclarationKubeletMajor GapKey = ReasonDeclarationMismatch + "/kubelet-version"
	GapDeclarationKubeletBuild GapKey = ReasonDeclarationMismatch + "/kubelet-distribution"
	GapDeclarationKubeletAhead GapKey = ReasonDeclarationMismatch + "/kubelet-newer-than-current"
	GapDeclarationKubeletOld   GapKey = ReasonDeclarationMismatch + "/kubelet-too-old"
	GapDeclarationKubeletEdge  GapKey = ReasonDeclarationMismatch + "/kubelet-three-minors-behind"
	GapDeclarationKubeletStep  GapKey = ReasonDeclarationMissing + "/kubelet-version-of-step"
	GapDistributionNotCovered  GapKey = ReasonDistributionNotCovered
	GapDocumentsTemplated      GapKey = ReasonDocumentsTemplated
	GapDocumentsLists          GapKey = ReasonDocumentsNotEvaluated + "/lists"
	GapDocumentsFiles          GapKey = ReasonDocumentsNotEvaluated + "/files"
	GapDocumentsShape          GapKey = ReasonDocumentsNotEvaluated + "/shape"
	GapDocumentsUnresolved     GapKey = ReasonDocumentsNotEvaluated + "/unresolved"
	GapDocumentsEmpty          GapKey = ReasonDocumentsNotEvaluated + "/empty"
	GapDocumentsPaginated      GapKey = ReasonDocumentsNotEvaluated + "/paginated"
	// GapDocumentsOtherConfig: a scan configuration document among the
	// inputs is not the one the scan reads, so its settings are not applied.
	GapDocumentsOtherConfig GapKey = ReasonDocumentsNotEvaluated + "/other-config"
	// GapNoKubernetesObjects: a Kubernetes upgrade whose input holds no
	// object of the Kubernetes API groups, so nothing was evaluated for it.
	GapNoKubernetesObjects  GapKey = ReasonDocumentsNotEvaluated + "/no-kubernetes-objects"
	GapEvidenceExpired      GapKey = ReasonEvidenceExpired
	GapDowngradeNotReviewed GapKey = ReasonDowngradeNotReviewed
	GapAPIVersionNotServed  GapKey = ReasonAPIVersionNotServed
	// GapAPIVersionNotServedCrossed: the removal is on a release line the
	// upgrade enters, and no reviewed rule decided the object.
	GapAPIVersionNotServedCrossed GapKey = ReasonAPIVersionNotServed + "/crossed-undecided"
	GapSpanNotOneStep             GapKey = ReasonSpanNotOneStep
	// The removed things of the manifests, one gap for each.
	GapRemovedThing        GapKey = ReasonRemovedInTarget
	GapRemovedDockerSocket GapKey = ReasonRemovedInTarget + "/docker-socket"
	// GapRemovedThingHeld: seen to be refused, and not blocked here.
	GapRemovedThingHeld GapKey = ReasonRemovedInTarget + "/held"
	// GapRedirectedDriver: the in-tree driver is gone and a CSI driver the
	// scan cannot see has to serve the object.
	GapRedirectedDriver GapKey = ReasonRuleNotDecided + "/redirected-driver"
	// GapFeatureGates: a component sets feature gates, which are not judged.
	GapFeatureGates GapKey = ReasonRuleNotDecided + "/feature-gates"
	// GapConfigUnread: a ConfigMap holds a component configuration as text
	// that could not be read.
	GapConfigUnread GapKey = ReasonRuleNotDecided + "/config-unread"
	// GapKubeadmSettingUnread: a kubeadm configuration sets a field that no
	// rule reads. The field is named; nothing under it is.
	GapKubeadmSettingUnread GapKey = ReasonRuleNotDecided + "/kubeadm-setting-unread"
	// GapVersionPreRelease: an end of the hop is a pre-release, which no
	// reviewed rule covers; the hop is never passed.
	GapVersionPreRelease GapKey = ReasonLineNotAttested + "/pre-release"
	// GapStepNotDecided: the step that enters a line did not decide an object.
	GapStepNotDecided GapKey = ReasonRuleNotDecided + "/entered-line"
	// GapLineNoScanRules: a line the upgrade enters removed API versions that
	// scan has no removal rules for.
	GapLineNoScanRules         GapKey = ReasonRuleNotDecided + "/no-line-rules"
	GapAPIVersionNotListed     GapKey = ReasonAPIVersionNotReviewed + "/not-listed"
	GapNotListedPartial        GapKey = ReasonAPIVersionNotReviewed + "/not-listed-partial"
	GapAPIVersionNoServedList  GapKey = ReasonAPIVersionNotReviewed + "/no-served-list"
	GapLineUndecidedFact       GapKey = ReasonLineNotAttested + "/undecided-fact"
	GapAPIVersionNotReviewed   GapKey = ReasonAPIVersionNotReviewed
	GapAlphaAPINotCovered      GapKey = ReasonAlphaAPINotCovered
	GapRuleNotDecided          GapKey = ReasonRuleNotDecided
	GapRuleNeedsOtherEvidence  GapKey = ReasonRuleNotDecided + "/other-evidence"
	GapUnsupportedCombination  GapKey = ReasonUnsupportedCombination
	GapLineTrustPolicy         GapKey = ReasonLineNotAttested + "/trust-policy"
	GapPathPolicyTrustPolicy   GapKey = ReasonNoReviewedPathPolicy + "/trust-policy"
	GapServedListTrustPolicy   GapKey = ReasonAPIVersionNotReviewed + "/trust-policy"
	GapServedListNotCurrent    GapKey = ReasonAPIVersionNotReviewed + "/served-list-not-current"
	GapServedListMismatch      GapKey = ReasonAPIVersionNotReviewed + "/served-list-mismatch"
	GapRuleNoKnownIssue        GapKey = ReasonRuleNotDecided + "/no-known-issue"
	GapRuleTrustPolicy         GapKey = ReasonRuleNotDecided + "/trust-policy"
	GapRuleStatusNotUnderstood GapKey = ReasonRuleNotDecided + "/status"
	GapProjectNotInKnowledge   GapKey = ReasonProjectNotInKnowledge
	// GapUpgradeOrderLimit: the step breaks an upstream upgrade order limit;
	// the second argument is the engine's sentence naming it and its source.
	GapUpgradeOrderLimit GapKey = ReasonRuleNotDecided + "/order-limit"
	// GapUpgradeNotConfirmed: the step has an open matter no rule or line
	// review reads; the argument is the engine's sentence naming it and its
	// source.
	GapUpgradeNotConfirmed GapKey = ReasonRuleNotDecided + "/not-confirmed"
	// GapCustomResourcesOnly: a project whose custom-resource versions
	// scan checks, and nothing else.
	GapCustomResourcesOnly GapKey = ReasonComponentNotCovered + "/custom-resources-only"
	// GapDocumentsCustomGroup: objects of custom-resource groups no
	// reviewed project owns.
	GapDocumentsCustomGroup GapKey = ReasonDocumentsNotEvaluated + "/custom-resource-group"
	// Line reviews of custom-resource versions that exist for the target
	// line but cannot decide the hop.
	GapCustomResourceLineNotCurrent GapKey = ReasonLineNotAttested + "/custom-resources-not-current"
	GapCustomResourceLineHopShape   GapKey = ReasonLineNotAttested + "/custom-resources-hop-shape"
	GapCustomResourceLineSameLine   GapKey = ReasonLineNotAttested + "/custom-resources-same-line"
	GapCustomResourceLineRelease    GapKey = ReasonLineNotAttested + "/custom-resources-release"
	GapCustomResourceLineTrust      GapKey = ReasonLineNotAttested + "/custom-resources-trust-policy"
	GapCustomResourceInstallProfile GapKey = ReasonLineNotAttested + "/custom-resources-install-profile"
	// GapCustomResourcePatchRemoved: a patch step whose manifests use a
	// version a rule of the line's review removes.
	GapCustomResourcePatchRemoved GapKey = ReasonLineNotAttested + "/custom-resources-patch-removed-version"
	// Hops of a jump through several minor lines that no review decides.
	GapCustomResourceJumpNoReview GapKey = ReasonLineNotAttested + "/custom-resources-jump-no-review"
	GapCustomResourceJumpRelease  GapKey = ReasonLineNotAttested + "/custom-resources-jump-release"
	GapCustomResourceJumpOpen     GapKey = ReasonLineNotAttested + "/custom-resources-jump-undecided"
	// Hops of a jump through several minor lines of a change-list component.
	GapChangeListJumpNoRecord GapKey = ReasonComponentNotCovered + "/change-list-jump-no-record"
	GapChangeListJumpRecord   GapKey = ReasonComponentNotCovered + "/change-list-jump-record"
	// GapChartValuesOnly: a declared chart hop, checked only against the
	// rules about the chart's values and Kubernetes version.
	GapChartValuesOnly GapKey = ReasonComponentNotCovered + "/chart-values-only"
	// GapMajorHopNotCovered: the hop of a jump that changes the major line is
	// decided by no rule scoped to that transition.
	GapMajorHopNotCovered GapKey = ReasonMajorHopNotCovered
	// GapLinesNotListed: the client holds no list of the release lines between
	// the last reviewed line of a major and the first line of the next.
	GapLinesNotListed GapKey = ReasonLinesNotListed
	// GapHelmValuesNotComplete: the supplied values are not declared to be
	// every values source of the release.
	GapHelmValuesNotComplete GapKey = ReasonDeclarationMissing + "/helm-values-complete"
	// GapHelmValuesNull: the merged values hold a null, which removes a
	// chart default.
	GapHelmValuesNull GapKey = ReasonDocumentsNotEvaluated + "/helm-values-null"
	// GapHelmValuesUniverse: the rules name more values keys than a set
	// may hold.
	GapHelmValuesUniverse GapKey = ReasonRuleNotDecided + "/helm-values-universe"
	// GapHelmValuesUniverseUnresolved: a rule reads the values-path set
	// other than as a set of keys.
	GapHelmValuesUniverseUnresolved GapKey = ReasonRuleNotDecided + "/helm-values-universe-unresolved"
	// GapChartKubernetesVersion: a chart rule needs the Kubernetes version,
	// which was not declared.
	GapChartKubernetesVersion GapKey = ReasonRuleNotDecided + "/chart-kubernetes-version"
	// GapPinnedNowStale: --now pins the evaluation time before the end date
	// of knowledge rules that have expired at the real time.
	GapPinnedNowStale GapKey = ReasonEvidenceExpired + "/pinned-now"
	// GapIntermediateNotVisited: a rule without facts outside the custom-resource
	// set requires an intermediate version, and the planned route does not
	// stop on its line. Scan does not judge that rule for the component; it
	// names it, so that a blocker is never dropped.
	GapIntermediateNotVisited GapKey = ReasonComponentNotCovered + "/intermediate-not-visited"
	// GapNoScanKnowledge: Prufyx lists the name, and scan holds no knowledge
	// about it, so nothing about the upgrade was checked.
	GapNoScanKnowledge GapKey = ReasonComponentNotCovered + "/no-scan-knowledge"
	// GapNoScanKnowledgeProjectCheck is the same for a project that has a
	// separate `check project` route; the route is named as separate.
	GapNoScanKnowledgeProjectCheck GapKey = ReasonComponentNotCovered + "/no-scan-knowledge-project-check"
	// GapProjectChecksOnly: scan ran the project checks of a component it has
	// no other knowledge for. It stands beside every result of those checks.
	GapProjectChecksOnly GapKey = ReasonComponentNotCovered + "/project-checks-only"
	// GapProjectCheckOpen: project checks that scan did not decide, or that
	// found nothing to block, with the command that decides them.
	GapProjectCheckOpen GapKey = ReasonComponentNotCovered + "/project-check-open"
	// GapProjectCheckNoCurrent: a project check exists for the target, and the
	// current version is not declared.
	GapProjectCheckNoCurrent GapKey = ReasonComponentNotCovered + "/project-check-no-current"
	// GapProjectFieldNotRead: the configuration a project check read holds a
	// field that no reviewed check reads.
	GapProjectFieldNotRead GapKey = ReasonComponentNotCovered + "/project-field-not-read"
)

// Reason is the gap reason of the key.
func (k GapKey) Reason() string {
	reason, _, _ := strings.Cut(string(k), "/")
	return reason
}

// RequestCoverageURL is where a user asks for coverage that does not exist
// yet.
const RequestCoverageURL = "https://github.com/prufyx/prufyx/issues/new?template=project-knowledge.yml"

type gapMessage struct {
	detail, action string
	// args is the number of arguments both templates take (by index).
	args int
}

// gapMessages holds detail and action per key. Arguments are referenced by
// explicit index so detail and action can use them in any order.
var gapMessages = map[GapKey]gapMessage{
	GapLineNotAttested: {"no review confirms that the removed-API rules for %[1]s %[2]s name every API that line removes",
		"check the %[1]s %[2]s release notes for other removed APIs by hand, or request a line review", 2},
	GapLineNotCurrent: {"the review of %[1]s %[2]s for removed APIs is not current (%[3]s)",
		"use knowledge with a current review, or check the %[1]s %[2]s release notes by hand", 3},
	GapLineHopShape: {"the hop %[2]s -> %[3]s does not enter one release line from the line before it, so line reviews do not apply",
		"plan the upgrade one minor line at a time and scan each hop", 3},
	GapLineSameLine: {"upgrades within %[1]s %[2]s are not reviewed for removed APIs",
		"check the patch release notes by hand", 2},
	GapLineListedRule: {"the review of %[1]s %[2]s lists rule %[3]s, which does not decide this hop",
		"check the %[1]s %[2]s release notes by hand, and report the inconsistent review", 3},
	GapLineUnlistedRule: {"rule %[3]s applies to %[1]s %[2]s but the review of that line does not list it",
		"check the %[1]s %[2]s release notes by hand, and report the inconsistent review", 3},
	GapLineNoRules: {"%[1]s removes API versions on the way to %[2]s that no reviewed rule covers yet",
		"check the %[1]s release notes for removed APIs by hand up to %[2]s", 2},
	GapVersionPreRelease: {"Kubernetes %[1]s is a pre-release; no reviewed rule covers a pre-release, so nothing is passed",
		"scan again against the GA release once it is out, or check the release notes by hand", 1},
	GapIntermediateLine: {"rule %[1]s applies to only some releases of this hop's release lines",
		"scan the hop with exact versions, or request a rule that covers whole lines: " + RequestCoverageURL, 1},
	GapIntermediateMajor: {"a whole major release line cannot be evaluated",
		"scan each minor upgrade with exact versions", 0},
	GapNoReviewedPathPolicy: {"no reviewed upgrade-path policy for %[1]s, and %[2]s -> %[3]s skips release lines",
		"upgrade one minor line at a time and scan each hop", 3},
	GapPathPolicyNotCurrent: {"the upgrade-path policy for %[1]s is not current (%[2]s)",
		"use knowledge with a current policy; until then upgrade one minor line at a time and scan each hop", 2},
	GapPathNotPlannable: {"no upgrade path can be planned for %[1]s from %[2]s to %[3]s",
		"check the versions, or scan each upgrade step separately", 3},
	GapComponentNotCovered: {"%[1]s is not evaluated by scan yet",
		"verify its upgrade notes by hand; prufyx catalog cncf --project %[1]s lists the checks that exist for it", 1},
	GapIntermediateNotVisited: {"rule %[1]s needs a stop on line %[2]s that the planned route does not make",
		"plan the upgrade through %[2]s.x first, or check by hand what that rule describes for %[3]s", 3},
	// The second argument is the span of the upgrade, worded by the caller
	// (" from X to Y"), or empty.
	GapNoScanKnowledge: {"scan has no knowledge about %[1]s yet, so nothing about this upgrade%[2]s was checked",
		"read its release notes by hand", 2},
	GapNoScanKnowledgeProjectCheck: {"scan has no knowledge about %[1]s yet, so nothing about this upgrade%[2]s was checked",
		"read its release notes by hand; a separate check exists, not for this upgrade: prufyx check project --project %[1]s --help", 2},
	GapProjectChecksOnly: {"scan ran only the project checks of %[1]s on this upgrade%[2]s; nothing else about it was checked",
		"read the %[1]s release notes by hand", 2},
	GapProjectCheckOpen: {"rule %[1]s: %[2]s",
		"run, declaring only what is true: %[3]s", 3},
	GapProjectCheckNoCurrent: {"a %[1]s check exists for upgrades to %[2]s and was not run, because the current version is not declared",
		"declare it with --from %[1]s=VERSION or under current: in prufyx.yaml", 2},
	GapProjectFieldNotRead: {"%[1]s sets %[2]s, which no reviewed check reads, so its effect on this upgrade is not known",
		"read the %[1]s release notes about %[2]s by hand", 2},
	GapProjectNotInKnowledge: {"the selected knowledge database has no knowledge for %[1]s, so nothing about it was checked",
		"update the knowledge database to a revision that covers %[1]s, or verify its upgrade notes by hand", 1},
	GapProjectRulesDeferred: {"rules of %[1]s in the knowledge database need facts this prufyx does not know; supported findings remain scoped and incomplete",
		"upgrade prufyx, then scan again; the other projects are checked normally", 1},
	GapVersionNotDetected: {"the current %[1]s version is not declared and was not detected in the manifests",
		"declare it with --from %[1]s=VERSION or under current: in prufyx.yaml", 1},
	GapVersionScheme: {"%[1]s version %[2]s is not in X.Y.Z form (for example an edge or date-based release); it is not compared yet",
		"name the stable X.Y.Z of %[1]s if you run one, or check it by hand", 2},
	GapVersionConflict: {"the manifests give conflicting or unusable version signals for %[1]s, so no version was detected",
		"declare the version with --from %[1]s=VERSION or under current: in prufyx.yaml", 1},
	GapDeclarationScope: {"the %[1]s manifests are not declared to be the complete set you apply",
		"if they are, add resourceScopeComplete: true to prufyx.yaml or pass --resource-scope-complete", 1},
	GapDeclarationApply: {"it is not declared that these manifests are applied to the target %[1]s API",
		"if they are, add targetApplyRequired: true to prufyx.yaml or pass --target-api-apply-required", 1},
	GapDeclarationDistribution: {"the %[1]s distribution is not declared",
		"for upstream builds, add distribution: official_upstream to prufyx.yaml or pass --distribution official_upstream", 1},
	GapDeclarationKubelet: {"rule %[1]s applies to this hop but the lowest kubelet version is not declared",
		"add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true", 1},
	GapDeclarationKubeletMajor: {"kubelet %[1]s is not comparable with target %[2]s (other major); %[3]s cannot decide",
		"declare kubelet versions on the target's major version, or check the kubelet skew by hand", 3},
	GapDeclarationKubeletBuild: {"kubelet %[1]s not compared on %[2]s (only official_upstream); %[3]s cannot decide",
		"check the kubelet skew of your distribution by hand", 3},
	GapDeclarationKubeletAhead: {"declared kubelet %[1]s is newer than the current Kubernetes %[2]s; a kubelet must never be newer",
		"declare what runs now; if a node really runs %[1]s, it is already outside the supported skew: check it by hand before the upgrade", 2},
	GapDeclarationKubeletOld: {"declared kubelet %[1]s is too old for Kubernetes %[2]s; the distribution is not declared as official_upstream",
		"check the kubelet skew of your distribution by hand", 2},
	GapDeclarationKubeletEdge: {"declared kubelet %[1]s is three minors behind Kubernetes %[2]s; the version-skew policy says two things here",
		"%[3]s: policy \"up to three minor versions older\"; before an apiserver upgrade \"within 2 minor versions of the new API server version\"", 3},
	GapDeclarationKubeletStep: {"the kubelet version skew of this step is not checked: the lowest kubelet version is not declared",
		"add --kubelet-version-min X.Y.Z (and --kubelet-version-max for a mixed fleet) or minimumKubeletVersion in prufyx.yaml; declare only what is true", 0},
	GapDistributionNotCovered: {"the %[1]s distribution is %[2]s; only official_upstream is evaluated",
		"check your distribution's release notes by hand", 2},
	// The second argument names the field of the first one, never a value.
	GapDocumentsTemplated: {"%[1]d document(s) may hold unrendered templates or unresolved variables; first: %[2]s",
		"render them (for example with helm template, after any variable substitution) and scan the output; if they are already rendered, check those documents by hand", 2},
	GapDocumentsLists: {"%[1]d document(s) are nested lists or lists that cannot be resolved",
		"flatten the lists, or pass each object as its own document", 1},
	GapDocumentsFiles: {"%[1]d file(s) or directories were not read (symlink, special file, hidden directory, or other name than .yaml, .yml, .json)",
		"pass them by name, or render the manifests to .yaml files; symlinks are never followed", 1},
	GapDocumentsShape: {"%[1]d document(s) are not Kubernetes objects, so the manifests cannot be read as one apply set",
		"remove them from the inputs, or pass only rendered manifests", 1},
	GapDocumentsUnresolved: {"the manifests cannot be read as one apply set (an apiVersion or kind is not valid, or an object that is not a List holds items)",
		"pass only valid rendered Kubernetes objects", 0},
	GapDocumentsEmpty: {"no Kubernetes manifests were read",
		"pass the rendered manifests to scan", 0},
	GapDocumentsPaginated: {"a list in the inputs is paginated, so the manifests are incomplete",
		"fetch the complete list and scan it", 0},
	GapDocumentsOtherConfig: {"a ScanConfig in the input is not this scan's configuration, so its settings were not applied: %[1]s",
		"remove it from the inputs, or make it a valid configuration file and pass it with --config", 1},
	GapNoKubernetesObjects: {"no Kubernetes object was evaluated, so nothing was checked for the Kubernetes upgrade",
		"no object of the Kubernetes API groups in the input; add the manifests of your workloads", 0},
	GapEvidenceExpired: {"the review of rule %[1]s is not current (%[2]s)",
		"use a Prufyx release with current knowledge, or check this change by hand", 2},
	GapDowngradeNotReviewed: {"downgrades are not evaluated (%[1]s %[2]s -> %[3]s)",
		"Prufyx checks upgrades only; see %[1]s docs on downgrades (the Kubernetes control plane has none), or swap --from and --to", 3},
	GapAPIVersionNotReviewed: {"a manifest uses an API version of a reviewed kind that the reviewed removals do not name",
		"check that API version against the release notes by hand", 0},
	GapAPIVersionNotServed: {"%[1]d manifest(s) use API versions that Kubernetes %[2]s does not serve (removed at or before that release)",
		"migrate them to a served API version before upgrading, then scan again", 2},
	// The argument is the list of minor versions to go through. The headline
	// quotes this detail.
	GapSpanNotOneStep: {"not one step, go through %[1]s",
		"upgrade one minor version at a time; each step is judged on its own", 1},
	// Arguments: what was found and the release that removed it; the object
	// (kind, field, file and line); the upstream source.
	GapRemovedThing:        {"%[1]s: %[2]s", "change it before upgrading; source: %[3]s", 3},
	GapRemovedDockerSocket: {"%[1]s: %[2]s", "use the CRI, or check that the nodes still provide that socket; source: %[3]s", 3},
	GapRedirectedDriver:    {"%[1]s: %[2]s", "check that the replacing CSI driver is installed on the target; source: %[3]s", 3},
	// The third argument is why it does not block, the fourth the source.
	GapRemovedThingHeld: {"%[1]s: %[2]s", "not blocked, %[3]s; check by hand; source: %[4]s", 4},
	// Arguments: the object, the upstream source.
	GapFeatureGates: {"feature gates of a Kubernetes component, which releases remove: %[1]s",
		"check each gate for every release crossed: %[2]s", 2},
	GapConfigUnread: {"component configuration that could not be read: %[1]s",
		"check it by hand for removed fields and feature gates", 1},
	// Arguments: where the field is, the program it configures.
	GapKubeadmSettingUnread: {"kubeadm setting that no rule reads: %[1]s",
		"check these settings against the %[2]s release notes for your target", 2},
	GapStepNotDecided: {"step %[2]s -> %[3]s (enters %[1]s) decided nothing: %[4]s",
		"check the Kubernetes %[1]s release notes for the removed APIs by hand, or scan with knowledge that reviews this line", 4},
	GapLineNoScanRules: {"Kubernetes %[1]s removed API versions that scan has no removal rules for",
		"check the Kubernetes %[1]s release notes for removed APIs by hand", 1},
	GapAPIVersionNotServedCrossed: {"%[1]d manifest(s) use API versions Kubernetes %[2]s does not serve, removed on a line this upgrade enters",
		"no reviewed rule decided them; migrate them to a served API version before upgrading, and the gaps for the step that enters the line say why", 2},
	GapAPIVersionNotListed: {"%[1]d manifest(s) use API versions that the review of Kubernetes %[2]s does not list as served",
		"check those API versions against the Kubernetes %[2]s API reference by hand", 2},
	GapNotListedPartial: {"%[1]d manifest(s) use API versions not in the Kubernetes %[2]s served list, stable (GA) versions only",
		"check those API versions against the Kubernetes %[2]s API reference by hand", 2},
	GapAPIVersionNoServedList: {"no reviewed list of the API versions Kubernetes %[2]s serves; %[1]d manifest(s) cannot be checked",
		"check them against the API reference of that Kubernetes release by hand, or request coverage: " + RequestCoverageURL, 2},
	GapLineUndecidedFact: {"a manifest uses an API version removed on the way to %[1]s %[2]s that no reviewed rule decides",
		"check the %[1]s %[2]s release notes for removed APIs by hand", 2},
	GapAlphaAPINotCovered: {"%[1]d manifest(s) use alpha API versions of Kubernetes API groups, which removed-API reviews do not cover",
		"check alpha APIs against the release notes of every line by hand", 1},
	GapRuleNotDecided: {"rule %[1]s could not be decided (%[2]s)",
		"check by hand what that rule describes", 2},
	GapRuleNeedsOtherEvidence: {"rule %[1]s applies to this hop but needs evidence that scan does not collect",
		"check by hand what that rule describes for %[2]s", 2},
	GapUnsupportedCombination: {"rule %[1]s finds the planned combination outside a documented support range (%[2]s)",
		"see UNSUPPORTED COMBINATIONS for the rule's next action; the answer cannot pass while it stands", 2},
	GapLineTrustPolicy: {"the review of %[1]s %[2]s rests on basis %[3]s, left out by --require-basis",
		"add %[3]s to --require-basis, or check the %[1]s %[2]s release notes by hand", 3},
	GapPathPolicyTrustPolicy: {"the upgrade-path policy for %[1]s rests on evidence basis %[2]s, which --require-basis leaves out",
		"add %[2]s to --require-basis if you accept it, or upgrade one minor line at a time and scan each hop", 2},
	GapServedListTrustPolicy: {"the served list of Kubernetes %[1]s rests on basis %[2]s, left out by --require-basis",
		"add %[2]s to --require-basis, or check API versions against the Kubernetes %[1]s API reference", 2},
	GapServedListNotCurrent: {"the served list of Kubernetes %[1]s is not current (%[2]s)",
		"use a current list, or check API versions against the Kubernetes %[1]s API reference", 2},
	GapServedListMismatch: {"the served list found for Kubernetes %[1]s names another line or component",
		"check API versions against the Kubernetes %[1]s API reference, and report the knowledge", 1},
	GapRuleNoKnownIssue: {"rule %[1]s found no known issue, but its evidence (%[2]s) can block and never pass",
		"check this change by hand, or wait for reviewed or mechanical evidence", 2},
	GapRuleTrustPolicy: {"rule %[1]s applies but its evidence basis (%[2]s) is left out by --require-basis",
		"add %[2]s to --require-basis if you accept that evidence, or check this change by hand", 2},
	// The sentence alone: it fits MaxText with its source, a prefix would not.
	GapUpgradeOrderLimit: {"%[1]s",
		"take the steps the project supports, or check by hand against the cited source", 1},
	GapUpgradeNotConfirmed: {"%[1]s",
		"do what the line above says before upgrading, or check this step by hand against the cited source", 1},
	GapRuleStatusNotUnderstood: {"rule %[1]s returned a result this version of scan does not understand (%[2]s)",
		"use a newer Prufyx release, or check by hand", 2},
	GapCustomResourcesOnly: {"scan checks %[1]s only for custom-resource versions its target release no longer serves; nothing else about it is evaluated yet",
		"verify the rest of the %[1]s upgrade notes by hand", 1},
	GapDocumentsCustomGroup: {"%[1]d manifest(s) use custom-resource groups that no reviewed project owns, so no custom-resource set is complete",
		"check those custom resources by hand; they are never assigned to a project by guess", 1},
	GapCustomResourceLineNotCurrent: {"the custom-resource review of %[1]s %[2]s is not current (%[3]s)",
		"use current knowledge, or check the %[1]s %[2]s CRDs by hand", 3},
	GapCustomResourceLineHopShape: {"%[1]s %[2]s -> %[3]s is not a next-minor upgrade; CRD line reviews do not apply",
		"scan each minor upgrade of %[1]s separately", 3},
	GapCustomResourceLineSameLine: {"%[1]s %[2]s -> %[3]s stays within one minor line; no patch-step answer is given",
		"diff the CRDs of %[1]s %[2]s and %[3]s by hand", 3},
	GapCustomResourcePatchRemoved: {"%[1]s %[2]s no longer serves %[3]s, which your manifests use; no patch-step answer",
		"move those objects to a served version, then diff the %[1]s %[2]s CRDs by hand", 3},
	GapCustomResourceLineRelease: {"the custom-resource review of %[1]s %[2]s did not read release %[3]s",
		"use knowledge reviewed after %[1]s %[3]s, or check its CRDs by hand", 3},
	GapCustomResourceLineTrust: {"the custom-resource review of %[1]s %[2]s rests on basis %[3]s (see --require-basis)",
		"add %[3]s to --require-basis, or check the %[1]s %[2]s CRDs by hand", 3},
	GapCustomResourceInstallProfile: {"target CRDs or consumed versions do not match one reviewed profile of %[1]s %[2]s",
		"import the complete target CRD source artifacts for this release and profile, then verify every consumed version is served; otherwise compare the target CRDs by hand", 2},
	GapCustomResourceJumpNoReview: {"no review of the custom-resource versions of line %[1]s exists, so the hop into it is not decided",
		"request coverage of line %[1]s, or check its CRDs by hand", 1},
	GapCustomResourceJumpRelease: {"no release of line %[1]s is read by both its own review and the review of the next line, so the hop through it is not decided",
		"use knowledge whose reviews of line %[1]s and the next line read a common release, or scan each minor upgrade by hand", 1},
	GapCustomResourceJumpOpen: {"the hop into %[1]s is not decided by its review (the set is incomplete or a listed rule did not decide)",
		"see the other gaps of this hop, or check the CRDs of %[1]s by hand", 1},
	GapMajorHopNotCovered: {"major upgrade: no reviewed rule for %[1]s -> %[2]s",
		"read the upstream upgrade guide for the major change %[1]s -> %[2]s, or request coverage", 2},
	GapLinesNotListed: {"release lines after %[1]s and before %[2]s.0 are not known to this client; each needs its own review",
		"request a review of each release line after %[1]s and before %[2]s.0", 2},
	GapChangeListJumpNoRecord: {"no change-list record of line %[1]s of %[2]s exists, so the hop into it lists nothing",
		"read the %[2]s release notes of line %[1]s by hand", 2},
	GapChangeListJumpRecord: {"%[3]s line %[1]s change-list record unusable (%[2]s); the hop into it is not decided",
		"use knowledge with a valid current change-list record of line %[1]s, or read the %[3]s release notes by hand", 3},
	GapChartValuesOnly: {"%[1]s chart %[2]s: only its values and Kubernetes-version rules are checked, not the rest of the upgrade",
		"verify the rest of the chart's upgrade notes and the %[1]s release notes by hand", 2},
	GapHelmValuesNotComplete: {"%[1]s chart %[2]s: the supplied values are not declared complete, so no required key is confirmed",
		"pass --helm-values-complete when the listed files and --helm-set assignments are all the release reads", 2},
	GapHelmValuesNull: {"%[1]s chart %[2]s: values set %[3]s to null; the keys set are not known completely",
		"remove the null from the supplied values, or check the chart's required values by hand", 3},
	GapHelmValuesUniverse: {"%[1]s chart %[2]s: its rules name %[3]d values keys, more than a set holds",
		"check the chart's values rules by hand", 3},
	GapHelmValuesUniverseUnresolved: {"%[1]s chart %[2]s: a rule reads the values-path set other than as a set of keys",
		"check the chart's values rules by hand, and report the rule", 2},
	GapPinnedNowStale: {"--now %[1]s hides that %[3]d knowledge rules have expired since (today: %[2]s)",
		"drop --now to evaluate at the real time, or use newer knowledge (build from newer source, or `prufyx db import` a signed package you trust)", 3},
	GapChartKubernetesVersion: {"rule %[1]s needs the Kubernetes version the chart is installed on",
		"give the cluster's target version with --to kubernetes=X.Y.Z and scan again", 1},
}

// GapReasons lists the closed vocabulary in order.
func GapReasons() []string {
	return []string{
		ReasonAlphaAPINotCovered, ReasonAPIVersionNotReviewed, ReasonAPIVersionNotServed, ReasonUnsupportedCombination, ReasonComponentNotCovered, ReasonDeclarationMismatch, ReasonDeclarationMissing,
		ReasonDistributionNotCovered, ReasonDocumentsNotEvaluated, ReasonDocumentsTemplated, ReasonDowngradeNotReviewed,
		ReasonEvidenceExpired, ReasonIntermediateLineNotCovered, ReasonLinesNotListed, ReasonLineNotAttested, ReasonMajorHopNotCovered, ReasonNoReviewedPathPolicy, ReasonSpanNotOneStep,
		ReasonPathNotPlannable, ReasonPathPolicyNotCurrent, ReasonProjectNotInKnowledge, ReasonRemovedInTarget, ReasonRuleNotDecided, ReasonVersionConflict, ReasonVersionNotDetected, ReasonVersionSchemeUnsupported,
	}
}

// GapKeys lists every gap message key in order.
func GapKeys() []GapKey {
	keys := make([]GapKey, 0, len(gapMessages))
	for key := range gapMessages {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

// GapArgs is the number of arguments a key takes, or -1 for an unknown key.
func GapArgs(key GapKey) int {
	message, ok := gapMessages[key]
	if !ok {
		return -1
	}
	return message.args
}

// NewGap renders a gap from the catalog. A key that is not in the catalog
// renders as an undecided rule, so a programming error never hides a gap.
func NewGap(component string, hop *HopRef, key GapKey, args ...any) Gap {
	message, ok := gapMessages[key]
	if !ok || len(args) != message.args {
		message, key, args = gapMessages[GapRuleNotDecided], GapRuleNotDecided, []any{"unknown", string(key)}
	}
	var ref *HopRef
	if hop != nil {
		copied := *hop
		ref = &copied
	}
	return Gap{Component: component, Hop: ref, Reason: key.Reason(), Detail: bound(fill(message.detail, args)), Action: bound(fill(message.action, args))}
}

// fill replaces every %[n]s and %[n]d in template with argument n (1-based).
// Unlike fmt, a template may leave arguments unused.
func fill(template string, args []any) string {
	var out strings.Builder
	for index := 0; index < len(template); index++ {
		if template[index] == '%' && index+4 < len(template) && template[index+1] == '[' && template[index+3] == ']' && (template[index+4] == 's' || template[index+4] == 'd') {
			if n := int(template[index+2] - '0'); n >= 1 && n <= len(args) {
				out.WriteString(fmt.Sprint(args[n-1]))
				index += 4
				continue
			}
		}
		out.WriteByte(template[index])
	}
	return out.String()
}

// bound cuts a rendered string to MaxText bytes on a character boundary.
func bound(text string) string {
	if len(text) <= MaxText {
		return text
	}
	cut := MaxText
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut]
}

// Headlines, the clear-answer contract. An undecided answer always opens
// with the word of its verdict, UNKNOWN, so that a pasted headline cannot be
// read as a pass.
const (
	headlineBlockedOne         = "BLOCKED: 1 problem must be fixed before this upgrade"
	headlineBlockedMany        = "BLOCKED: %d problems must be fixed before this upgrade"
	headlineBlockedGapsOne     = "BLOCKED: 1 problem must be fixed; 1 area was not checked"
	headlineBlockedGapsMany    = "BLOCKED: 1 problem must be fixed; %d areas were not checked"
	headlineBlockedManyGapsOne = "BLOCKED: %d problems must be fixed; 1 area was not checked"
	headlineBlockedManyGaps    = "BLOCKED: %d problems must be fixed; %d areas were not checked"
	headlineUnknownOne         = "UNKNOWN: no blocker in the checks that ran; 1 area was not checked (see NOT CHECKED)"
	headlineUnknownMany        = "UNKNOWN: no blocker in the checks that ran; %d areas were not checked (see NOT CHECKED)"
	headlineUnknownNone        = "UNKNOWN: no blocker in the checks that ran; some areas were not checked"
	// When no hop was checked, or no component has rules, nothing ran: the
	// headline does not claim a blocker-free "checks that ran".
	headlineNothingRanOne  = "UNKNOWN: nothing could be evaluated; 1 area was not checked (see NOT CHECKED)"
	headlineNothingRanMany = "UNKNOWN: nothing could be evaluated; %d areas were not checked (see NOT CHECKED)"
	headlineNothingRanNone = "UNKNOWN: nothing could be evaluated; some areas were not checked"
	// An undecided report that names a manifest the target does not serve
	// never leads with "no blockers": the object fails on the target
	// whatever else was checked.
	// The count is of the other gaps: the unserved manifest was checked.
	headlineNotServedNone = "UNKNOWN: manifests use API versions the target does not serve; migrate them before upgrading"
	headlineNotServedOne  = "UNKNOWN: manifests use API versions the target does not serve; migrate them before upgrading (1 other area was not checked)"
	headlineNotServedMany = "UNKNOWN: manifests use API versions the target does not serve; migrate them before upgrading (%d other areas were not checked)"
	headlineRemovedNone   = "UNKNOWN: manifests use things the target release removed; fix them before upgrading"
	headlineRemovedOne    = "UNKNOWN: manifests use things the target release removed; fix them before upgrading (1 other area was not checked)"
	headlineRemovedMany   = "UNKNOWN: manifests use things the target release removed; fix them before upgrading (%d other areas were not checked)"
	headlinePass          = "PASS FOR THE DECLARED SCOPE (Kubernetes API versions in the supplied manifests only; not a whole-upgrade pass)"
)

// somethingRan is true when at least one hop was checked against a component
// that has rules, or a hop family produced a PASS or a BLOCKED result (a line
// review of a component that has no rules). Without that, "the checks that
// ran" would be empty.
func somethingRan(report Report) bool {
	// A component whose input held nothing to evaluate ran no check.
	empty := 0
	for _, gap := range report.Gaps {
		if gap.Action == gapMessages[GapNoKubernetesObjects].action {
			empty++
		}
	}
	if report.Summary.Hops > 0 && report.Summary.ComponentsWithRules > empty {
		return true
	}
	for _, path := range report.Paths {
		for _, hop := range path.Hops {
			for _, f := range hop.Families {
				if f.Status == FamilyPass || f.Status == FamilyBlocked {
					return true
				}
			}
		}
	}
	return false
}

// spanHeadline is the first line of an undecided upgrade over several minor
// versions: the steps to take, then what else the reader must not miss. It is
// empty for any other report.
func spanHeadline(report Report) string {
	steps, notServed, removed, others := "", false, false, 0
	for _, gap := range report.Gaps {
		switch gap.Reason {
		case ReasonSpanNotOneStep:
			steps = gap.Detail
		case ReasonAPIVersionNotServed:
			notServed = true
		case ReasonRemovedInTarget:
			removed = true
		default:
			others++
		}
	}
	if steps == "" {
		return ""
	}
	text := "UNKNOWN: " + steps
	if stepsJudged(report) {
		text += "; each step is judged below"
	}
	if notServed {
		text += "; manifests use API versions the target does not serve"
	}
	if removed {
		text += "; manifests use things the target removed"
	}
	switch {
	case others == 1:
		text += "; 1 other area was not checked"
	case others > 1:
		text += fmt.Sprintf("; %d other areas were not checked", others)
	}
	return bound(text)
}

// stepsJudged reports whether every Kubernetes hop was decided.
func stepsJudged(report Report) bool {
	for _, path := range report.Paths {
		if path.Component != "kubernetes" {
			continue
		}
		for _, hop := range path.Hops {
			if hop.Status != HopCovered && hop.Status != HopBlocked {
				return false
			}
		}
	}
	return true
}

func headline(report Report) string {
	switch report.Verdict {
	case VerdictBlocked:
		problems, gaps := len(report.Findings), len(report.Gaps)
		switch {
		case gaps == 0 && problems == 1:
			return headlineBlockedOne
		case gaps == 0:
			return fmt.Sprintf(headlineBlockedMany, problems)
		case problems == 1 && gaps == 1:
			return headlineBlockedGapsOne
		case problems == 1:
			return fmt.Sprintf(headlineBlockedGapsMany, gaps)
		case gaps == 1:
			return fmt.Sprintf(headlineBlockedManyGapsOne, problems)
		}
		return fmt.Sprintf(headlineBlockedManyGaps, problems, gaps)
	case VerdictPass:
		return headlinePass
	}
	if first := spanHeadline(report); first != "" {
		return first
	}
	notServed := 0
	for _, gap := range report.Gaps {
		if gap.Reason == ReasonAPIVersionNotServed {
			notServed++
		}
	}
	if notServed > 0 {
		switch others := len(report.Gaps) - notServed; others {
		case 0:
			return headlineNotServedNone
		case 1:
			return headlineNotServedOne
		default:
			return fmt.Sprintf(headlineNotServedMany, others)
		}
	}
	removed := 0
	for _, gap := range report.Gaps {
		if gap.Reason == ReasonRemovedInTarget {
			removed++
		}
	}
	if removed > 0 {
		switch others := len(report.Gaps) - removed; others {
		case 0:
			return headlineRemovedNone
		case 1:
			return headlineRemovedOne
		default:
			return fmt.Sprintf(headlineRemovedMany, others)
		}
	}
	if !somethingRan(report) {
		switch len(report.Gaps) {
		case 0:
			return headlineNothingRanNone
		case 1:
			return headlineNothingRanOne
		}
		return fmt.Sprintf(headlineNothingRanMany, len(report.Gaps))
	}
	switch len(report.Gaps) {
	case 0:
		return headlineUnknownNone
	case 1:
		return headlineUnknownOne
	}
	return fmt.Sprintf(headlineUnknownMany, len(report.Gaps))
}

// Standing omissions.
const (
	// OmissionNodeSkew is stated on every Kubernetes path.
	OmissionNodeSkew = "node and kubelet version skew not evaluated"
	// OmissionNodeSkewDeclared replaces OmissionNodeSkew when kubelet
	// versions are declared.
	OmissionNodeSkewDeclared = "kubelet version skew evaluated from declared versions only, nodes not observed"
	// DeclaredEvidenceKubelet labels a result that rests on declared
	// kubelet versions.
	DeclaredEvidenceKubelet = "declared kubelet versions, not observed"
	// NoteKubeletHops is stated whenever kubelet versions are declared.
	NoteKubeletHops           = "the declared kubelet versions were applied unchanged to every hop; upgrading nodes between hops is not modelled"
	NoteKubeletMaxNotDeclared = "kubelet maximum not declared: taken as the minimum"
	NoteKubeletUnused         = "note: declared kubelet versions were not used: no Kubernetes upgrade was evaluated"
	// OmissionKubernetesScope says what the Kubernetes evaluation reads.
	OmissionKubernetesScope = "Kubernetes: only API versions in the supplied manifests are evaluated; live cluster objects, CRDs, stored versions, admission and component configuration are not"
)

// maxOmittedKinds is how many custom-resource kinds an omission names before
// it counts the rest.
const maxOmittedKinds = 5

// OmissionCustomResources says which supplied documents the Kubernetes check
// did not read: custom resources and other kinds outside the Kubernetes API
// groups. labels are sorted "apiVersion Kind" strings; counts holds the
// documents of each.
func OmissionCustomResources(labels []string, counts map[string]int) string {
	documents := 0
	named := make([]string, 0, maxOmittedKinds)
	for i, label := range labels {
		documents += counts[label]
		if i < maxOmittedKinds {
			named = append(named, fmt.Sprintf("%s (%d)", label, counts[label]))
		}
	}
	list := strings.Join(named, ", ")
	if len(labels) > maxOmittedKinds {
		list += fmt.Sprintf(", and %d more kinds", len(labels)-maxOmittedKinds)
	}
	noun := "documents"
	if documents == 1 {
		noun = "document"
	}
	return fmt.Sprintf("Kubernetes: %d %s of custom resources or kinds outside the Kubernetes API groups not evaluated: %s", documents, noun, list)
}

// PermissionNote is the notice for files other users can read.
func PermissionNote(files int) string {
	if files == 1 {
		return "note: 1 input file is readable by other users; use --input-permissions strict to refuse them"
	}
	return fmt.Sprintf("note: %d input files are readable by other users; use --input-permissions strict to refuse them", files)
}

// Human labels.
const (
	labelPath                = "%s %s -> %s: %s"
	labelDetectedCurrent     = " (current version detected from the manifests; see notes)"
	labelChartPath           = "%s chart %s %s -> %s: %s"
	labelChartHop            = "chart %s %s -> %s"
	labelKeys                = "keys: %s"
	labelHelmValues          = "helm values for %s chart %s: %d file(s), %d assignment(s), digest %s"
	labelHops                = "%d hops"
	labelHopOne              = "1 hop"
	labelPolicy              = "%s (path policy %s)"
	labelNoPolicy            = "%s (no reviewed path policy)"
	labelNoPath              = "no path (%s)"
	labelWholeUpgrade        = "whole upgrade"
	labelMore                = "... and %d more"
	labelFix                 = "fix: %s"
	labelEvidenceReviewed    = "evidence: reviewed"
	labelEvidenceMech        = "evidence: mechanical (%s)"
	labelSource              = "source: %s lines %d-%d; revision %s; digest %s"
	labelSharedSources       = "Sources cited by several findings:"
	labelNotChecked          = "NOT CHECKED (%d)"
	labelDroppedDocuments    = "DOCUMENTS NOT READ IN FULL (%d)"
	labelPartlyRead          = "partly read: removed-API check only; render it (for example with helm template) and scan the output"
	labelDroppedUnrendered   = "not read (%s): render it (for example with helm template) and scan the output"
	labelDroppedOther        = "not read (%s)"
	labelMDObjectHeader      = "Object"
	labelOnlyBlocked         = "Hidden by --only-blocked: %d not-checked gap(s), %d other item(s) (notices, unsupported, leads). Run without the flag or use --format json to see them."
	labelPassed              = "PASSED (%d)"
	labelAllowlistSkipped    = " %d non-manifest files skipped (allowlisted)."
	labelChecked             = "Read %s over %s; %s."
	labelComponentsRulesOne  = "%d of 1 component has rules"
	labelComponentsRulesMany = "%d of %d components have rules"
	labelPartiallyEvaluated  = " (partially evaluated)"
	labelNothingEvaluated    = " (nothing evaluated)"
	labelPassCount           = " %d checks passed (--show-passes)."
	labelPassCountOne        = " 1 check passed (--show-passes)."
	labelNotEvaluated        = "Scope limits: %s."
	labelEvidence            = "Evidence: every finding cites pinned upstream source (--verbose). No network used."
	// A finding of a removed option or feature gate cites no pinned lines: it
	// quotes the refusal and links an upstream page.
	labelEvidenceWithRemoved = "Evidence: a finding of a removed option or feature gate quotes the component's own refusal and links an upstream page; every other finding cites pinned upstream source (--verbose). No network used."
	labelEvidenceRefusal     = "evidence: empirical (the refusal quoted above was reproduced; no pinned upstream lines)"
	// Arguments: component, release, option.
	labelRemovedFlagTitle = "%s of Kubernetes %s refuses the option --%s"
	// Arguments: option, component, release, upstream source.
	labelRemovedFlagFix = "remove --%s from the %s command line before upgrading to Kubernetes %s; upstream: %s"
	// Arguments: date, component, accepting release, refusing release, the
	// message word for word.
	labelRemovedFlagSeen = "seen %s: %s %s accepted the option, %s refused it: %s"
	// Arguments: component, release, gate.
	labelRemovedGateTitle = "%s of Kubernetes %s does not start with the feature gate %s"
	// Arguments: gate, component, release, upstream source.
	labelRemovedGateFix = "remove %s from --feature-gates of %s before upgrading to Kubernetes %s; upstream: %s"
	// Arguments: date, component, accepting release, refusing release, the
	// message word for word.
	labelRemovedGateSeen = "seen %s: %s %s took the gate, %s did not start: %s"
	// Arguments: date, distribution, component, accepting release, refusing
	// release, the message word for word.
	labelRemovedDistributionFlagSeen = "seen %s on %s: %s %s accepted the option, %s refused it: %s"
	labelRemovedDistributionGateSeen = "seen %s on %s: %s %s took the gate, %s did not start: %s"
	// Arguments: option or gate, component, release, upstream source.
	labelRemovedSettingFix     = "remove the option %s from the %s settings in this file before upgrading to Kubernetes %s; upstream: %s"
	labelRemovedSettingGateFix = "remove the feature gate %s from the %s settings in this file before upgrading to Kubernetes %s; upstream: %s"
	// Short, so that the longest option name and source still fit MaxText.

	labelRemovedKubeadmKubeletFix     = "remove %s here and from /var/lib/kubelet/kubeadm-flags.env on each node before Kubernetes %s; upstream: %s"
	labelRemovedKubeadmKubeletGateFix = "remove gate %s here and from /var/lib/kubelet/kubeadm-flags.env on each node before Kubernetes %s; upstream: %s"

	labelBlockerChecksEvaluated = " (partially evaluated: the checks that found a problem in %s)"

	labelKubeletVersions        = "kubelet versions: declared min %s%s via %s; declared by you, not observed"
	labelProvenance             = "evaluated at %s; input %s; knowledge %s %s %s"
	labelKnowledgeStore         = "knowledge database %s; layout %s; target %s; trust receipt %s"
	labelKnowledgeProject       = "knowledge for %s: target %s revision %s digest %s"
	labelKnowledgeProjectAbsent = "knowledge for %s: absent from the selected index"
	labelKnowledgeCompat        = "knowledge database: feed of a later release, %d project(s) unknown to this prufyx kept unread"
	labelHopStatus              = "  hop %d %s -> %s: %s"
	labelDocuments              = "%d documents"
	labelDocumentOne            = "1 document"
	labelNoName                 = "(no name)"
	labelNotices                = "ONE-WAY CHANGES (%d)"
	labelNoticeRule             = "cannot be rolled back: %s"
	labelNoticeBefore           = "before you upgrade: %s"
	labelNoticeUnresolved       = "one-way notice not established: %s (%s)"
	labelNoticeNext             = "next action: %s"
	labelLeads                  = "UNVERIFIED LEADS (%d)"
	labelUnsupported            = "UNSUPPORTED COMBINATIONS (%d)"
	labelUnsupportedRule        = "outside a documented support range: %s (%s)"
	labelLeadRule               = "unverified lead (does not block): %s"
	labelLeadCheck              = "worth checking: %s"
	labelTrustExcluded          = "trust policy: evidence basis %s only; %d rule(s) that apply were left out, so the result cannot pass"
	labelTrustLeads             = "trust policy: %d unverified lead(s) not shown; add lead to --require-basis to list them"
	labelConsensus              = "%d finding(s) rely on model consensus"
	labelGapLine                = "%s - %s"
	labelFamilyPass             = "  %s %s -> %s: PASS within %s only (line %s attested complete, %s evidence): no manifest uses a version that %s %s stops serving"
	labelFamilyBlocked          = "  %s %s -> %s: BLOCKED within %s (line %s attested complete, %s evidence): see the problems above"
	labelFamilyScope            = "    scope: %s; nothing else about %s is checked"
	// labelPatchStep is the whole statement of a patch step; it is never cut.
	labelPatchStep = "%[1]s application version %[2]s to %[3]s (patch step inside %[4]s): " +
		"every custom-resource version (group/version/Kind) that the project's own CustomResourceDefinitions serve at %[2]s, " +
		"in the install paths Prufyx reviewed in its repository, is also served there at %[3]s. " +
		"Your manifests were not judged by this line. " +
		"Not checked: schemas, conversion, stored versions (a version that is listed but not served may be gone), " +
		"defaults, flags, behaviour, images, charts, other projects' CustomResourceDefinitions or anything else about the project."
)

// PatchStepStatement is the statement of a patch step inside line.
func PatchStepStatement(project, from, to, line string) string {
	return fmt.Sprintf(labelPatchStep, sanitizeArgs([]any{project, from, to, line})...)
}

// SARIF and Markdown labels.
const (
	labelResultMessage         = "%s \u2014 fix: %s"
	labelNoticeMessage         = "This is a one-way change that cannot be rolled back. Before you upgrade: %s"
	labelNoticeNotEstab        = "A one-way change was not established (%s). Next action: %s"
	labelLeadMessage           = "Unverified lead; it does not block. Worth checking: %s"
	labelUnsupportedMsg        = "Outside a documented support range: %s. Fix: %s"
	labelSarifGapRule          = "Area not checked: %s"
	labelSarifGapHelp          = "Prufyx could not decide this area (%s), so the scan is UNKNOWN for it. It is not a blocker and not a pass. The result message says what to do."
	labelSarifGapHelpNotServed = "A manifest uses an API version the target does not serve (%s). Migrate it to a served API version before you upgrade. The Prufyx GitHub Action fails the step on this."
	labelSarifGapHelpRemoved   = "A manifest uses something the target release removed (%s). Fix it before you upgrade. The Prufyx GitHub Action fails the step on this."
	labelSarifTruncated        = "SARIF output is limited to %d results; %d more are in the JSON report"
	labelMDProblems            = "PROBLEMS TO FIX (%d)"
	labelMDScoped              = "SCOPED RESULTS (%d)"
	labelMDPatchSteps          = "PATCH STEPS (%d)"
	labelMDPath                = "%s %s -> %s"
	labelMDHopHeader           = "Hop"
	labelMDProblemHeader       = "Problem"
	labelMDWhereHeader         = "Where"
	labelMDFixHeader           = "Fix"
	labelMDAreaHeader          = "Area"
	labelMDDetailHeader        = "What"
	labelMDActionHeader        = "Next step"
	labelMDRuleHeader          = "Rule"
	labelMDRulesHeader         = "Rules"
	labelMDSourceHeader        = "Source"
	labelMDLinesHeader         = "Lines"
	labelMDRevisionHeader      = "Revision"
	labelMDStatusHeader        = "Status"
	labelMDSources             = "SOURCES"
	labelMDHops                = "HOPS"
	labelMDDetails             = "Evidence and provenance"
	labelMDEvaluatedAt         = "evaluated at: %s"
	labelMDInput               = "input: %s"
	labelMDConfig              = "config: %s"
	labelMDKnowledge           = "knowledge: %s %s %s"
	labelMDEngine              = "engine contract: %s"
	labelMDBuild               = "build: %s"
	labelMDNoNetwork           = "network used: no"
	labelMDNetwork             = "network used: yes"
	labelMDMore                = "... and %d more"
)

// NoteCommunityCatalog is the note a report carries for each component of
// the community catalog (a project outside the embedded CNCF landscape
// catalog) it checks: the catalog is stated in every output format.
const NoteCommunityCatalog = "note: %s is in the community catalog (not in the embedded CNCF landscape catalog; no CNCF status asserted)"

// NoteProjectCheckPack names the rules a project check of a scan evaluated:
// they are compiled into the binary, whatever knowledge the scan reads.
const NoteProjectCheckPack = "note: the project checks of %s use the rules compiled into this binary (%s)"

// NoteVersionDetected is the note a report carries for each current version
// scan read from the manifests instead of a declaration: the signal that
// produced it, so the version can be checked by hand.
const NoteVersionDetected = "note: current %s version %s was detected from the %s (%d label set(s) in the manifests); declare --from %s=VERSION to override it"

// NoteVersionAmbiguous is the note a report carries when the manifests give
// different or unusable version signals for one project.
const NoteVersionAmbiguous = "note: the manifests give conflicting version signals for %s (usable versions: %s; unusable signals: %d); no version was detected"

// NoteVersionImageDisagrees is the note a report carries when a label in the
// manifests names one version of a project and the container image of the
// same pod template names another. Neither is taken: the current version is
// unknown until the user declares it.
const NoteVersionImageDisagrees = "note: the %[1]s says %[2]s is the current %[3]s version, but its container image says %[4]s; the current version is unknown until you declare it with --from %[3]s=VERSION"

// NoteVersionUnconfirmed is the note a report carries when a label names a
// version of a project but the container images of the same workload neither
// confirm nor contradict it (no container, a digest only, an image no table
// row names, a tag that is not a version). The label is not used.
const NoteVersionUnconfirmed = "note: the %[1]s says %[2]s is the current %[3]s version, but the container images of the same workload do not confirm it; declare it with --from %[3]s=VERSION"

// NoteVersionDetectedAt says where a detected version was read: the first
// workload that confirmed it (see WorkloadText). The count of workloads stands
// before the workload, and a long workload name is shortened there.
const NoteVersionDetectedAt = "note: the %[1]s version was read from %[2]s"

// NoteVersionOtherInstallations bounds what a detected version speaks of.
// Installations scan recognises (an image of the project in any workload)
// are compared and give a conflict; one it does not recognise is not.
const NoteVersionOtherInstallations = "note: this answer speaks of the %[1]s installation that version was read from; another installation of %[1]s that scan does not recognise in the input is not compared"

// NoteVersionOtherImage is the note a report carries when another workload
// of the manifests runs an image of the project at a version other than the
// one a label gave and an image confirmed.
const NoteVersionOtherImage = "note: the current %[1]s version is unknown, declare it with --from %[1]s=VERSION: the manifests give %[2]s, but another workload runs version %[4]s of the image %[3]s"

// NoteVersionOtherImageUnreadable is the note a report carries when another
// workload runs an image of the project whose version cannot be read.
const NoteVersionOtherImageUnreadable = "note: the current %[1]s version is unknown, declare it with --from %[1]s=VERSION: the manifests give %[2]s, but another workload runs an image with no readable version (digest, latest or no tag): %[3]s"

// NotePreRelease is the note a report carries for a pre-release Kubernetes
// version it was given, in every output format.
const NotePreRelease = "Kubernetes %s is a pre-release; findings are provisional until the GA release"

// UsageCommunityComponent refuses a project of the community catalog
// (outside the embedded CNCF landscape catalog): its custom-resource version
// set is registered, but scan reads no knowledge about it yet.
const UsageCommunityComponent = "%s is in the community catalog (not in the embedded CNCF landscape catalog; no CNCF status asserted): scan does not check community projects yet; see docs/custom-resources.md"

// Usage and input errors. The command prints them after "prufyx: ".
const (
	UsageInputNotAccepted = "INPUT NOT ACCEPTED: %s"
	UsageIntegrity        = "KNOWLEDGE INTEGRITY FAILURE"
	UsageUnknownFlag      = "unknown flag %s; use prufyx scan --help"
	UsageFlagValue        = "flag %s needs a value; use prufyx scan --help"
	UsageBadValue         = "invalid value for %s; use prufyx scan --help"
	UsageRepeated         = "%s given more than once"
	UsageComponentVersion = "%s takes COMPONENT=VERSION, for example kubernetes=1.30.4"
	UsageVersion          = "version %s of %s is not X.Y.Z (kubernetes also takes X.Y.0-alpha.N, X.Y.0-beta.N or X.Y.0-rc.N)"
	UsageUnknownComponent = "unknown component %s; closest: %s"
	// UsageUnknownComponentNoMatch is the same refusal when no known
	// component is near the name.
	UsageUnknownComponentNoMatch = "unknown component %s; list the known projects with `prufyx catalog cncf`"
	UsageConflict                = "%s is given two different versions for %s"
	UsageNewestCovered           = "no current reviewed release line of %s: --to %s=newest-covered cannot be resolved; give a version"
	UsageNewestCoveredNoPolicy   = "no reviewed upgrade path policy for %s: give an exact version with --to %s=X.Y.Z"
	UsageNewestCoveredTwice      = "--to %s is given both as newest-covered and as a version"
	UsageNoTarget                = "at least one target is required: --to COMPONENT=VERSION or target: in prufyx.yaml"
	UsageKnowledgeDBNow          = "--now cannot be used with --knowledge-db: a knowledge database is verified and evaluated at the current time"
	UsageKnowledgeEmbeddedDB     = "--knowledge=embedded cannot be used with --knowledge-db"
	UsageKnowledgeDBFailed       = "KNOWLEDGE INTEGRITY FAILURE: the knowledge database could not be verified (%s); nothing was evaluated and the embedded knowledge was not used"
	UsageKnowledgeDBTooNew       = "KNOWLEDGE TOO NEW FOR THIS PRUFYX: the knowledge database is validly signed but this prufyx cannot read it (%s); upgrade prufyx or drop --knowledge-db; nothing was evaluated"
	UsageNow                     = "--now must be canonical UTC with whole seconds, for example 2026-10-04T00:00:00Z"
	UsageKubeletVersions         = "kubelet versions are not accepted: --kubelet-version-min and --kubelet-version-max (or minimumKubeletVersion and maximumKubeletVersion in prufyx.yaml) take x.y.z only, a maximum needs a minimum and is not below it"
	UsageStdinTwice              = "standard input (-) can be read only once"
	UsageConfig                  = "configuration file: %s"
	UsageConfigNotAccepted       = "configuration file is not accepted"
	UsagePermissions             = "an input file's permissions are refused by --input-permissions %s; run chmod go-rwx on it, or use --input-permissions refuse-writable"
	UsagePermissionsWrite        = "an input file is writable by other users; run chmod go-w on it"
	UsageInputUnreadable         = "an input path cannot be read"
	UsageInputLimit              = "the inputs exceed a size limit (8 MiB per file, 256 MiB in all, 16384 files, 65536 documents, 6000000 YAML nodes); split the input into several runs, for example one per namespace or per chart group, or a large file into several files in a directory"
	UsageInputWindows            = "file and directory input is not supported on Windows; pipe the manifest on standard input (use -)"
	UsageInputDecode             = "an input file is not valid YAML or JSON within the supported subset"
	UsageInputRefused            = "an input file is refused: %s"
	UsageNoDocuments             = "no documents read from %s: pass rendered manifests (YAML or JSON)"
	UsageInputDetail             = "%s (%s)"
	UsageConfigInputs            = "inputs in prufyx.yaml are relative to its directory and must stay inside it"
	UsageUnsupportedVersion      = "%s %s is not a version scan can plan"
	UsageRequireBasis            = "--require-basis takes a comma-separated list of reviewed, mechanical, empirical, consensus, lead"
	UsageChartFlag               = "--chart takes PROJECT=NAME or PROJECT=NAME@SOURCE, for example keda=keda"
	UsageChartKubernetes         = "kubernetes cannot be declared as a chart hop"
	UsageChartNoTarget           = "%s is declared as a chart hop but has no target chart version; give --to %s=X.Y.Z"
	UsageChartUnknown            = "no current reviewed chart source ties %s to chart %s; charts with one: %s"
	UsageChartUnknownNone        = "no current reviewed chart source ties %s to chart %s, and %s has none (see docs/chart-identity.md)"
	UsageChartUnusable           = "the reviewed chart source of %s chart %s is withdrawn or expired; scan cannot declare that chart"
	UsageChartAmbiguous          = "%s chart %s has several reviewed chart sources; name one as %s=%s@SOURCE"
	UsageChartSource             = "%s is not a reviewed source of %s chart %s"
	UsageHelmNoChart             = "--helm-values, --helm-set and --helm-values-complete need exactly one chart declaration (--chart or declarations.helm)"
	UsageHelmSet                 = "--helm-set assignment %d is not accepted: KEY=VALUE with a dotted KEY (escapes \\. \\= \\, \\\\), no list syntax, and a VALUE without an unescaped comma or a leading {"
	UsageHelmValuesFile          = "Helm values file %s: %s"
	UsageHelmValuesPaths         = "helm values in prufyx.yaml are relative to its directory and must stay inside it"
	UsageHelmValuesNotMapping    = "outside the strict YAML subset (one document, text keys, no anchors, aliases, merge keys, custom tags, duplicate keys or keys such as on: that YAML 1.1 reads as a boolean or null), or its top level is not a mapping"
	UsageHelmSetPath             = "--helm-set assignment %d: its key passes through a value that is not a mapping, which Helm refuses"
)

// Knowledge database failure reasons, shown in UsageKnowledgeDBFailed.
const (
	KnowledgeDBPinMismatch   = "its trust root is not the root pinned in this build"
	KnowledgeDBNotPrivate    = "the database directory must be private to its owner (mode 0700) and not a symbolic link"
	KnowledgeDBNotAStore     = "the directory is not a knowledge database (no profile or selection file); run prufyx db update or db import first"
	KnowledgeDBMissing       = "no knowledge database directory at that path"
	KnowledgeDBNoSelection   = "no verified revision is selected; run prufyx db update or db import first"
	KnowledgeDBLayout        = "the database layout does not match its profile marker"
	KnowledgeDBRollback      = "rollback or clock rollback rejected"
	KnowledgeDBExpired       = "trust metadata expired"
	KnowledgeDBTrustAdvanced = "trust state advanced beyond the selection; run prufyx db update again"
	KnowledgeDBRecovery      = "an interrupted import needs recovery"
	KnowledgeDBInvalid       = "the database path or contents are not accepted"
	KnowledgeDBIntegrity     = "integrity check failed"
	KnowledgeDBTooNew        = "a newer prufyx is needed for this knowledge"
)

// Usage is the help text of the scan command.
const Usage = `Usage: prufyx scan [PATH ...] [-] --to COMPONENT=VERSION [--from COMPONENT=VERSION ...] [flags]

Checks rendered manifests against an upgrade: the planned hops, every blocker
with where it is and how to fix it, and every area that was not checked.

  PATH                      files or directories of rendered manifests; - reads standard input.
                            Default: inputs in prufyx.yaml, else the current directory.
  --to C=V                  target version of component C (repeatable; at least one)
  --from C=V                current version of component C (repeatable; never read from manifests)
  --config FILE             prufyx.yaml to read; default: prufyx.yaml next to the first PATH
  --project-image C=REPOSITORY  an image repository you run as component C, such as a mirror
                            (repeatable; no tag or digest). It only adds: no rule passes on it alone
  --distribution D         official_upstream, custom_build, or a provider: eks, gke, aks, k3s (Kubernetes; a provider is not
                            evaluated as upstream, its announced support dates are shown as advice)
  --resource-scope-complete[=true|false]   the inputs are every manifest you apply
  --target-api-apply-required[=true|false] the inputs are applied to the target API
  --kubelet-version-min X.Y.Z  the lowest kubelet version of any node as it runs now (declared, not observed);
                               a kubelet on a newer minor than the --from Kubernetes version never passes
  --kubelet-version-max X.Y.Z  the highest kubelet version, for a mixed fleet (needs the minimum)
  --chart P=NAME[@SOURCE]   P's --from/--to versions are versions of Helm chart NAME, resolved
                            through the reviewed chart-source table; checks only the chart's
                            values and Kubernetes-version rules (Kubernetes needs --to kubernetes=)
  --helm-values FILE        a values file supplied for the chart (repeatable; later files win)
  --helm-set KEY=VALUE      a --set assignment applied after the files (repeatable; dotted KEY,
                            no lists or commas; VALUE null removes the key)
  --helm-values-complete[=true|false]   the files and assignments are every values source of
                            the release; without it no required key is confirmed
  --format human|json|sarif|markdown|csv   output format (default human); sarif is SARIF 2.1.0 for
                            code scanning, markdown is for pull request comments and tickets,
                            csv is one row per finding location and gap for spreadsheets
  --show-passes             list passed checks (human, markdown)
  --only-blocked            list only BLOCKED findings and unserved-API gaps (human, markdown) and
                            count what is hidden; json and sarif stay complete
  --fail-on blocked|unknown|none   which verdicts give a failing exit code (default unknown:
                            10 blocked, 11 unknown); blocked exits 0 for unknown, but not when
                            nothing of the input was checked or a template document was not
                            read in full; none always exits 0; usage (2) and integrity (3)
                            errors and unserved API versions are never suppressed
  --verbose                 show hop status and cited sources (human, markdown)
  --redact                  print digests instead of file paths, names, namespaces and the
                            image repositories in version notes
                            (plain digests: short names can be recovered by guessing)
  --input-permissions strict|refuse-writable   default refuse-writable
  --max-memory-profile default|small   small lowers the input limits (32 MiB in all, 2048 files, 8192
                            documents, 500000 nodes) so a machine with little memory refuses
                            instead of running out of memory; it cannot raise them
  --require-basis LIST      evidence bases to evaluate (default reviewed,mechanical,empirical,consensus);
                            a rule left out that applies keeps the answer from passing
  --knowledge-db DIR        read the knowledge from this verified local knowledge database
                            (prufyx db update or db import) instead of the embedded knowledge;
                            any verification failure exits 3, never falls back to embedded knowledge
  --knowledge auto|embedded without --knowledge-db and --now, auto (default) uses the verified database that
                            prufyx db update installed in the default store location, else the embedded
                            knowledge; a default store that is present but invalid or expired is refused
                            (exit 3); embedded forces the embedded knowledge
  --now RFC3339             evaluation instant, for exact replay (default: now, UTC;
                            not with --knowledge-db, which always evaluates at the current time)

Exit status: 0 PASS FOR THE DECLARED SCOPE, 10 BLOCKED, 11 not every area checked,
2 input not accepted, 3 knowledge integrity failure.`

// Text renders a usage or input message from this catalog, bounded.
func Text(format string, args ...any) string {
	return bound(fmt.Sprintf(format, sanitizeArgs(args)...))
}
