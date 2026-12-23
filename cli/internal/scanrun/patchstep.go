// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/lineattest"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// From version 2.17.0 the custom-resource extractor attests a line only when no
// later release of it stops serving a version seen earlier without a rule.
// Another major version of the extractor is not assumed to keep that.
const (
	patchStepExtractorPrefix = "crd.version-removal."
	patchStepExtractorMajor  = 2
	patchStepExtractorMinor  = 17
)

// patchStep answers a patch upgrade inside one release line from the record of
// that line: result.PatchStep says that every version served at the earlier
// release is served at the later one. It judges no manifest, decides no family
// and covers nothing. Without every condition the hop keeps the same-line gap.
func (r *customResourceRun) patchStep(hop upgradepath.Hop, ref scanreport.HopRef, status lineattest.Status, fromVersion, toVersion string, prepared cncfprepare.CustomResourceScan, result *scanreport.Hop) {
	a := status.Attestation
	sameLine := func() {
		result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourceLineSameLine, r.slug, fromVersion, toVersion))
	}
	// A rule this build could not read may overlap the pair.
	if r.rulesUnread || !status.Current() || !r.policy.Admits(a.Evidence.Basis) || !patchStepEvidence(a.Evidence) ||
		a.InstallProfiles != nil || a.Releases == nil || !releaseNamed(a.Releases.To, fromVersion) || !releaseNamed(a.Releases.To, toVersion) ||
		!constraintengine.VersionLess(fromVersion, toVersion) || prepared.Prepared.Reason != cncfprepare.ReasonCustomResourcesComplete {
		sameLine()
		return
	}
	removed := false
	for _, id := range a.RuleIDs {
		rule, known := r.byID[id]
		if !known || rule.SetFact != r.fact || len(rule.SetMembers) == 0 {
			// What the rule removes is not known.
			sameLine()
			return
		}
		for _, member := range rule.SetMembers {
			if len(prepared.Members[member]) > 0 {
				removed = true
				result.Reasons = append(result.Reasons, r.gap(&ref, scanreport.GapCustomResourcePatchRemoved, r.slug, a.Line, member))
			}
		}
	}
	if removed {
		return
	}
	// Every rule of the project: also notices, leads, rules over other facts
	// and rules the trust policy leaves out.
	for _, rule := range r.byID {
		if hop.Overlaps(rule.Scope.Transition) {
			sameLine()
			return
		}
	}
	result.PatchStep = &scanreport.PatchStep{Family: a.FactFamily, Line: a.Line, Basis: constraintengine.EffectiveBasis(a.Evidence.Basis),
		Statement: scanreport.PatchStepStatement(r.slug, fromVersion, toVersion, a.Line)}
}

// patchStepEvidence reports that the record was derived mechanically by a
// custom-resource extractor at or above the floor. A version that cannot be
// read refuses.
func patchStepEvidence(e lineattest.Evidence) bool {
	if e.Basis != constraintengine.BasisMechanical || e.Extractor == nil {
		return false
	}
	if name, ok := strings.CutPrefix(e.Extractor.ID, patchStepExtractorPrefix); !ok || name == "" {
		return false
	}
	parts := strings.Split(e.Extractor.Version, ".")
	if len(parts) != 3 {
		return false
	}
	var numbers [3]uint64
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 32)
		if err != nil || strconv.FormatUint(n, 10) != part {
			return false
		}
		numbers[i] = n
	}
	return numbers[0] == patchStepExtractorMajor && numbers[1] >= patchStepExtractorMinor
}
