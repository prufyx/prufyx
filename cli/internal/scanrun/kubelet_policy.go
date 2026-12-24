// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
	"github.com/prufyx/prufyx/cli/internal/upgradepath"
)

// The published kubelet skew rules exist for some target lines only. The
// version-skew policy holds for every upgrade step, so scan applies it to every
// hop itself, from the same pinned page the published rules cite.
const (
	kubeletPolicyPrefix   = "kubernetes.kubelet-version-skew.policy."
	kubeletPolicyRevision = "2f160d9ce5f5808e98eac26a1bc05e4894b0c269"
	kubeletPolicyURL      = "https://github.com/kubernetes/website/blob/" + kubeletPolicyRevision + "/content/en/releases/version-skew-policy.md"
	kubeletPolicyContent  = "sha256:ab10c2fdfefd106fa5eb0d3d21c059bc7d3747696dd0ae458cafc24000eca594"
)

func kubeletPolicySources() []constraintengine.SourceEvidence {
	return []constraintengine.SourceEvidence{{
		ID: "kubernetes-website-version-skew-policy", URL: kubeletPolicyURL, Revision: kubeletPolicyRevision,
		ContentDigest: kubeletPolicyContent, StartLine: 53, EndLine: 56,
	}}
}

// kubeletPolicyOutcome is what the policy says about one hop.
type kubeletPolicyOutcome struct {
	blocked, undecided bool
	reasons            []string
}

// kubeletPolicy applies the age limit of the version-skew policy to one hop.
// applicable are the published rules scan judged on the hop. Without a
// declaration the hop is undecided; a kubelet older than the limit blocks it; at
// three minors behind, where the policy says two things, it is undecided. It
// only ever takes a pass away.
func (r *kubernetesRun) kubeletPolicy(hop upgradepath.Hop, ref scanreport.HopRef, applicable []cncfcheck.ScanRule) kubeletPolicyOutcome {
	declared := r.declarations.kubelet.Minimum
	if declared == "" {
		if slices.ContainsFunc(applicable, declarationOnly) {
			// The rule's own gap asks for the declaration.
			return kubeletPolicyOutcome{}
		}
		return kubeletPolicyOutcome{undecided: true, reasons: []string{r.gap(&ref, scanreport.GapDeclarationKubeletStep)}}
	}
	lowest, lowestOK := versionParts(declared)
	line, lineOK := endpointLine(upgradepath.Endpoint{Version: hop.To.Version, Line: hop.To.Line})
	target, targetOK := versionParts(line)
	if !lowestOK || !lineOK || !targetOK {
		return kubeletPolicyOutcome{}
	}
	official := r.declarations.distributionSet && r.declarations.distribution == "official_upstream"
	r.kubeletCompared = r.kubeletCompared || official
	switch {
	case cncfprepare.KubeletTooOld(lowest, target):
		for _, finding := range r.report.Findings {
			if _, published := r.byID[finding.RuleID]; published && r.skewRule(finding.RuleID) && finding.Component == kubernetesSlug && (finding.Hop == ref || slices.Contains(finding.AlsoAt, ref)) {
				return kubeletPolicyOutcome{}
			}
		}
		if !official {
			return kubeletPolicyOutcome{undecided: true, reasons: []string{r.gap(&ref, scanreport.GapDeclarationKubeletOld, declared, ref.To)}}
		}
		r.kubeletFinding(ref, line)
		return kubeletPolicyOutcome{blocked: true}
	case cncfprepare.KubeletAtUpgradeEdge(lowest, target):
		advice := r.kubeletRaise.text
		if advice == "" {
			advice = "upgrade kubelets first, or decide by hand"
		}
		return kubeletPolicyOutcome{undecided: true, reasons: []string{r.gap(&ref, scanreport.GapDeclarationKubeletEdge, declared, ref.To, advice)}}
	}
	return kubeletPolicyOutcome{}
}

// kubeletFinding records the block of one hop by the version-skew policy.
func (r *kubernetesRun) kubeletFinding(ref scanreport.HopRef, line string) {
	// The advised versions satisfy both statements of the policy.
	oldest := upgradeKubelet(line)
	fix := "Upgrade one Kubernetes minor version at a time and upgrade the kubelets on the way, never newer than the control plane."
	current, currentOK := versionParts(ref.From)
	allowed, allowedOK := versionParts(oldest)
	if currentOK && allowedOK && current[0] == allowed[0] && allowed[1] <= current[1] {
		fix = "Before this step (" + ref.From + " -> " + ref.To + "), upgrade kubelets to a version between " + oldest + " and " + ref.From + ", then scan again with the versions the nodes run."
	}
	if first := r.kubeletRaise; first.text != "" && first.index != ref.Index {
		fix = "First " + first.text + ". " + fix
	}
	id := kubeletPolicyPrefix + strings.ReplaceAll(line, ".", "-")
	sum := sha256.Sum256([]byte("prufyx/kubelet-skew-policy/v1\x00" + kubeletPolicyContent + "\x00" + id))
	r.report.Findings = append(r.report.Findings, scanreport.Finding{
		RuleID: id, Component: kubernetesSlug, Hop: ref,
		Title: "A declared kubelet is older than the version-skew policy allows for this step", Fix: fix,
		Match: "range", Locations: []scanreport.Location{}, DeclaredEvidence: scanreport.DeclaredEvidenceKubelet,
		Computed: skewComputed(line, ref.To, r.declarations.kubelet.Minimum, r.declarations.kubelet.Maximum),
		Basis:    constraintengine.BasisReviewed, Citations: kubeletPolicySources(),
		RuleDigest: "sha256:" + hex.EncodeToString(sum[:]),
	})
}

// upgradeKubelet is the oldest kubelet that both statements of the policy allow
// before a control plane upgrade to the line "1.N": two minors behind it.
func upgradeKubelet(line string) string {
	major, minor, found := strings.Cut(line, ".")
	if !found {
		return ""
	}
	n, err := strconv.ParseUint(minor, 10, 64)
	if err != nil || n < 2 {
		return ""
	}
	return major + "." + strconv.FormatUint(n-2, 10) + ".0"
}

// kubeletRaise is the first step of a path at which the declared kubelets have
// to be raised, and the sentence that says so.
type kubeletRaise struct {
	index int
	text  string
}

// firstKubeletRaise names that step and the oldest version that satisfies both
// statements of the policy there. It is empty when the version would be newer
// than the control plane that runs before the step, which happens only on a
// step that skips minor lines.
func (r *kubernetesRun) firstKubeletRaise(hops []upgradepath.Hop) kubeletRaise {
	lowest, lowestOK := versionParts(r.declarations.kubelet.Minimum)
	for _, hop := range hops {
		line, lineOK := endpointLine(upgradepath.Endpoint{Version: hop.To.Version, Line: hop.To.Line})
		target, targetOK := versionParts(line)
		if !lowestOK || !lineOK || !targetOK {
			break
		}
		if !cncfprepare.KubeletTooOld(lowest, target) && !cncfprepare.KubeletAtUpgradeEdge(lowest, target) {
			continue
		}
		oldest, to := upgradeKubelet(line), hop.To.String()
		current, currentOK := endpointLine(upgradepath.Endpoint{Version: hop.From.Version, Line: hop.From.Line})
		allowed, allowedOK := versionParts(oldest)
		running, runningOK := versionParts(current)
		if !allowedOK || !currentOK || !runningOK || allowed[0] != running[0] || allowed[1] > running[1] {
			break
		}
		return kubeletRaise{index: hop.Index, text: "raise the kubelets to " + oldest + " or newer (never newer than the control plane) before the step to " + to}
	}
	return kubeletRaise{}
}
