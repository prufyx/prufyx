// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/intake"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// outcome is what one reason means for a Kubernetes scan: a decided result
// that is not a gap, a gap message, or the declaration gaps (which depend on
// what was declared).
type outcome struct {
	decided      bool
	gap          scanreport.GapKey
	declarations bool
}

var decided = outcome{decided: true}

func gapOutcome(key scanreport.GapKey) outcome { return outcome{gap: key} }

// reasonOutcomes maps every reason a Kubernetes scan can meet to its outcome:
// intake omission reasons, the rendered apply-set preparation reasons, the
// planner gaps and every reason the engine gives an UNKNOWN claim. A reason
// that is not here is never decided: it becomes an undecided rule.
var reasonOutcomes = map[string]outcome{
	// Intake omissions (a configuration document is dropped by the scan
	// before the preparation and is not an intake reason).
	string(intake.ReasonTemplated):              gapOutcome(scanreport.GapDocumentsTemplated),
	string(intake.ReasonUnparseable):            gapOutcome(scanreport.GapDocumentsTemplated),
	string(intake.ReasonNestedList):             gapOutcome(scanreport.GapDocumentsLists),
	string(intake.ReasonListShape):              gapOutcome(scanreport.GapDocumentsLists),
	string(intake.ReasonSymlinkNotFollowed):     gapOutcome(scanreport.GapDocumentsFiles),
	string(intake.ReasonNotRegularFile):         gapOutcome(scanreport.GapDocumentsFiles),
	string(intake.ReasonHiddenDirectorySkipped): gapOutcome(scanreport.GapDocumentsFiles),
	string(intake.ReasonNotManifestName):        gapOutcome(scanreport.GapDocumentsFiles),
	string(intake.ReasonNotKubernetesShaped):    gapOutcome(scanreport.GapDocumentsShape),

	// Rendered apply-set preparation.
	cncfprepare.ReasonKubernetesRemovedGVKPresent:    decided,
	cncfprepare.ReasonKubernetesRemovedGVKAbsent:     decided,
	cncfprepare.ReasonKubernetesRemovedWitness:       decided,
	cncfprepare.ReasonKubernetesSelectedSetClear:     decided,
	cncfprepare.ReasonKubernetesGVKVersionUnreviewed: gapOutcome(scanreport.GapAPIVersionNotReviewed),
	cncfprepare.ReasonKubernetesUnreviewed:           gapOutcome(scanreport.GapAPIVersionNotReviewed),
	cncfprepare.ReasonKubernetesScopeIncomplete:      gapOutcome(scanreport.GapDeclarationScope),
	cncfprepare.ReasonKubernetesPagination:           gapOutcome(scanreport.GapDocumentsPaginated),
	cncfprepare.ReasonKubernetesUnresolved:           gapOutcome(scanreport.GapDocumentsUnresolved),
	cncfprepare.ReasonKubernetesTemplated:            gapOutcome(scanreport.GapDocumentsTemplated),
	cncfprepare.ReasonKubernetesTargetGuard:          {declarations: true},

	// Planner.
	string(upgradepath.GapDowngradeNotReviewed): gapOutcome(scanreport.GapDowngradeNotReviewed),
	string(upgradepath.GapPathNotPlannable):     gapOutcome(scanreport.GapPathNotPlannable),

	// Engine reasons of an UNKNOWN claim.
	"RULE_EVIDENCE_WITHDRAWN":                             gapOutcome(scanreport.GapEvidenceExpired),
	"RULE_EVIDENCE_CLOCK_BEFORE_REVIEW":                   gapOutcome(scanreport.GapEvidenceExpired),
	"RULE_EVIDENCE_STALE":                                 gapOutcome(scanreport.GapEvidenceExpired),
	"RULE_SUBJECT_COMPONENT_MISSING":                      gapOutcome(scanreport.GapRuleNotDecided),
	"RULE_TRANSITION_NOT_REVIEWED":                        gapOutcome(scanreport.GapRuleNotDecided),
	"RULE_APPLICABILITY_FACT_UNAVAILABLE":                 {}, // the preparation reason explains it
	"RULE_APPLICABILITY_NOT_MATCHED":                      decided,
	"RULE_FACT_UNAVAILABLE":                               {}, // the preparation reason explains it
	"RULE_SET_FACT_INCOMPLETE":                            {}, // the preparation reason explains it
	"RULE_DEPENDENCY_COMPONENT_MISSING":                   gapOutcome(scanreport.GapRuleNotDecided),
	constraintengine.ReasonDependencyVersionNotComparable: gapOutcome(scanreport.GapRuleNotDecided),
	"RULE_OPERATOR_UNSUPPORTED":                           gapOutcome(scanreport.GapRuleNotDecided),

	// A removal crossing never passes: a fact that does not block leaves
	// the hop undecided.
	constraintengine.ReasonCrossingPassNotReviewed: gapOutcome(scanreport.GapRuleNotDecided),

	// A hop that crosses a cited removal the rule does not cover (beyond the
	// horizon, or a distribution it does not list) is not reviewed.
	constraintengine.ReasonCrossingNotReviewed: gapOutcome(scanreport.GapRuleNotDecided),

	// A ranged rule whose range pins a release boundary the hop crosses
	// outside the range is likewise not reviewed, never excluded.
	constraintengine.ReasonReleaseBoundaryNotReviewed: gapOutcome(scanreport.GapRuleNotDecided),

	// A boundary question answered by an exact sibling is still not a
	// decision of this rule; the scan stays conservative and lists it as
	// not decided (the covering claim carries the verdict).
	constraintengine.ReasonBoundaryCoveredByExact: gapOutcome(scanreport.GapRuleNotDecided),

	// A chart rule excluded from an input that does not declare its chart is
	// not applicable; an application rule (or a dependency) on a component
	// declared as a chart is not decided.
	constraintengine.ReasonSubjectChartNotDeclared: decided,
	constraintengine.ReasonAppVersionNotDeclared:   gapOutcome(scanreport.GapRuleNotDecided),

	// A consensus rule that finds nothing never passes.
	constraintengine.ReasonConsensusNoKnownIssue: gapOutcome(scanreport.GapRuleNoKnownIssue),
}

// decidedClaimReasons are the reasons rules give their PASS and BLOCKED
// claims: decided claims, not gaps. They are never looked up for an UNKNOWN
// claim.
var decidedClaimReasons = map[string]bool{
	"REVIEWED_SOURCE_CONSTRAINT":    true,
	"KUBERNETES_SERVED_API_REMOVED": true,
}

// factReasons are engine reasons whose cause is the prepared input: the
// preparation reason names the gap.
var factReasons = map[string]bool{
	"RULE_APPLICABILITY_FACT_UNAVAILABLE": true,
	"RULE_FACT_UNAVAILABLE":               true,
	"RULE_SET_FACT_INCOMPLETE":            true,
}

// otherRouteReasons are Kubernetes preparation reasons of the component
// configuration route, which reads kubelet and control-plane configuration,
// not manifests. Scan never runs that route, so it never meets them.
var otherRouteReasons = map[string]bool{
	cncfprepare.ReasonKubernetesComponentSettingPresent:      true,
	cncfprepare.ReasonKubernetesComponentSettingAbsent:       true,
	cncfprepare.ReasonKubernetesComponentEvidenceIncomplete:  true,
	cncfprepare.ReasonKubernetesComponentNoReviewedRule:      true,
	cncfprepare.ReasonKubernetesComponentDistribution:        true,
	cncfprepare.ReasonKubernetesComponentSettingSetsComplete: true,
	cncfprepare.ReasonKubernetesComponentSkewOnly:            true,

	// Reasons of a Kubernetes window document. Scan reads no window
	// document; those claims are never a scan result.
	constraintengine.ReasonKubernetesWindowRow:    true,
	constraintengine.ReasonKWithinWindow:          true,
	constraintengine.ReasonKBelowMin:              true,
	constraintengine.ReasonKBelowTestedRange:      true,
	constraintengine.ReasonKAboveMax:              true,
	constraintengine.ReasonKLineNotStated:         true,
	constraintengine.ReasonKPatchNotStated:        true,
	constraintengine.ReasonKMaxNotStated:          true,
	constraintengine.ReasonKMinNotStated:          true,
	constraintengine.ReasonKNoCommonOrder:         true,
	constraintengine.ReasonKOrderEvidenceUnusable: true,
	constraintengine.ReasonKRowNotSelected:        true,
}

// noticeReasons are the reasons of verdict-neutral claims (one-way notices,
// set notices and leads): neither decided claims nor gaps.
var noticeReasons = map[string]bool{
	constraintengine.ReasonOneWayTransition:    true,
	constraintengine.ReasonNoticeNotApplicable: true,
	constraintengine.ReasonLeadNotVerified:     true,
	constraintengine.ReasonLeadNoKnownIssue:    true,
}
