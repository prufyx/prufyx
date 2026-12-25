// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/prufyx/prufyx/cli/internal/cncfcheck"
	"github.com/prufyx/prufyx/cli/internal/cncfprepare"
	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// cncfKubernetesComponentConfig reads one caller-written selection document
// and the local files it names, reduces them to the component-configuration
// facts for the crossed minor line, and evaluates exactly the published rules
// that consume those facts. Paths, argument values and raw documents never
// reach the canonical input or the report.
func (r runtime) cncfKubernetesComponentConfig(path, pin, from, to, distribution, nowText, storeRoot, revision, bundle, receipt, replayPath, format string) int {
	if distribution != "" && distribution != "official_upstream" && distribution != "custom_build" {
		return r.usage("invalid Kubernetes distribution; use --help")
	}
	if storeRoot != "" || revision != "" || bundle != "" || receipt != "" || replayPath != "" {
		return r.usage("Kubernetes component configuration checks use embedded knowledge with --now; external knowledge selection and replay are not available for this mode")
	}
	if nowText == "" {
		return r.usage("Kubernetes component configuration checks require canonical --now")
	}
	now, err := parseUTC(nowText)
	if err != nil || now.Nanosecond() != 0 || now.Format(time.RFC3339) != nowText {
		return r.usage("CNCF check time must be explicit canonical UTC with whole seconds")
	}
	raw, err := readCNCFPrivate(path, 1<<20)
	if err != nil {
		return r.fail(withPermissionHint("KUBERNETES_COMPONENT_SELECTION_INPUT_INVALID", err), ExitUsage)
	}
	if pin != "" && pin != digestCommunityBytes(raw) {
		return r.fail("KUBERNETES_COMPONENT_SELECTION_INTEGRITY_FAILURE", ExitIntegrity)
	}
	selection, err := cncfprepare.ParseKubernetesComponentSelection(raw)
	if err != nil {
		return r.fail("KUBERNETES_COMPONENT_SELECTION_INPUT_INVALID", ExitUsage)
	}
	contents := make([][]byte, len(selection.Sources))
	for index, source := range selection.Sources {
		content, readErr := readCNCFPrivate(source.Path, cncfprepare.MaxKubernetesComponentSourceBytes)
		if readErr != nil {
			return r.fail(withPermissionHint(fmt.Sprintf("KUBERNETES_COMPONENT_SOURCE_INPUT_INVALID: source %d", index+1), readErr), ExitUsage)
		}
		if source.Digest != "" && source.Digest != digestCommunityBytes(content) {
			return r.fail(fmt.Sprintf("KUBERNETES_COMPONENT_SOURCE_INTEGRITY_FAILURE: source %d", index+1), ExitIntegrity)
		}
		contents[index] = content
	}
	prepared, err := cncfprepare.PrepareKubernetesComponentConfig(selection, contents, from, to, distribution, cncfcheck.RegisteredFact)
	if err != nil || prepared.SourceDigest != cncfprepare.KubernetesComponentSourceDigest(raw, contents) || prepared.InputDigest != digestCommunityBytes(prepared.CanonicalInputJSON) || !json.Valid(prepared.CanonicalInputJSON) {
		return r.fail("KUBERNETES_COMPONENT_SELECTION_INPUT_INVALID", ExitUsage)
	}
	if _, err := cncfcheck.Catalog(false, "kubernetes"); err != nil {
		return r.cncfError("CNCF project selection failed", err)
	}
	report, err := r.cncfChecker().CheckFacts("kubernetes", cncfprepare.KubernetesComponentConfigAllFacts(), prepared.CanonicalInputJSON, now)
	if err != nil {
		return r.cncfError("CNCF source-constraint check failed", err)
	}
	encoded, err := cncfcheck.MarshalReport(report)
	if err != nil {
		return r.fail("CNCF report integrity failure", ExitIntegrity)
	}
	// A kubelet newer than the control plane that runs now is never a pass,
	// whatever the rules of the crossed line decided.
	exit := cncfcheck.ClaimExit(report)
	declared, ahead := selection.KubeletAheadOf(from)
	if ahead && exit == ExitOK {
		exit = ExitUnknown
	}
	aheadNote := ""
	if ahead {
		gap := scanreport.NewGap("kubernetes", nil, scanreport.GapDeclarationKubeletAhead, declared, from)
		aheadNote = gap.Detail + "\nnext action: " + gap.Action + "\n"
	}
	// A kubelet older than the policy allows blocks the step, whether or not a
	// published rule reads it; three minors behind is never a pass.
	lowest, tooOld, edge := selection.KubeletAgeFor(to)
	switch {
	case tooOld:
		if distribution == "official_upstream" && exit != ExitIntegrity {
			exit = ExitBlocked
		} else if exit == ExitOK {
			exit = ExitUnknown
		}
		aheadNote += "declared kubelet " + lowest + " is too old for Kubernetes " + to + ": outside the supported version skew\nnext action: upgrade the kubelets that are outside the Kubernetes version skew policy before the control plane\n"
	case edge:
		if exit == ExitOK {
			exit = ExitUnknown
		}
		gap := scanreport.NewGap("kubernetes", nil, scanreport.GapDeclarationKubeletEdge, lowest, to, "raise the kubelets to at most two minor versions behind "+to+" (never newer than the control plane) before the step to "+to)
		aheadNote += gap.Detail + "\nnext action: " + gap.Action + "\n"
	}
	// Nothing declared is never a pass: the step's kubelet skew was not
	// compared, with or without a published rule.
	if selection.MinimumKubeletVersion == "" && exit == ExitOK {
		exit = ExitUnknown
		aheadNote += "the kubelet version skew of this step is not checked: the lowest kubelet version is not declared\nnext action: add minimumKubeletVersion to the declarations of the component config selection; declare only what is true\n"
	}
	unreadNote, exit := kubeadmUnreadNote(prepared.UnreadSettings, exit)
	aheadNote += unreadNote
	if format == "json" {
		// The report schema has no place for the sentence, so it goes to
		// standard error beside the report.
		if _, err := fmt.Fprintln(r.stdout, string(encoded)); err != nil {
			return ExitIntegrity
		}
		if _, err := io.WriteString(r.stderr, aheadNote); err != nil {
			return ExitIntegrity
		}
		return exit
	}
	if done, err := writeTrustPolicyOutcome(r.stdout, report.Check.Claims, report.TrustPolicy); err != nil {
		return ExitIntegrity
	} else if done {
		if _, err := io.WriteString(r.stdout, aheadNote); err != nil {
			return ExitIntegrity
		}
		return exit
	}
	if _, err := fmt.Fprintf(r.stdout, "Kubernetes component configuration review\ntransition: %s -> %s\nselected sources: %d\npreparation: %s (%s)\nprepared input digest: %s\naggregate: UNKNOWN\nevaluated at: %s\nknowledge: embedded revision %s\nknowledge pack digest: %s\nnetwork used: false\npaths, argument values and raw documents retained: false\nscope: removed component settings named by reviewed rules only (removed-flag, plugin and feature-gate checks are not enabled for kubernetes components in this release); component startup, runtime behavior, and whole-upgrade compatibility remain unverified\n", from, to, len(selection.Sources), prepared.State, prepared.Reason, prepared.InputDigest, report.Check.EvaluatedAt, report.KnowledgeRevision, report.KnowledgePackDigest); err != nil {
		return ExitIntegrity
	}
	if err := writeKubernetesComponentResult(r.stdout, report.Check.Claims, report.NextAction); err != nil {
		return ExitIntegrity
	}
	if _, err := io.WriteString(r.stdout, aheadNote); err != nil {
		return ExitIntegrity
	}
	return exit
}

// kubeadmUnreadNote names each kubeadm field that is set and that no rule
// reads. With one, the check never exits 0; every other exit stays as it is.
func kubeadmUnreadNote(unread []cncfprepare.KubeadmUnreadSetting, exit int) (string, int) {
	note := ""
	for _, setting := range unread {
		gap := scanreport.NewGap("kubernetes", nil, scanreport.GapKubeadmSettingUnread, "ClusterConfiguration "+setting.Field, setting.Component)
		note += gap.Detail + "\nnext action: " + gap.Action + "\n"
	}
	if len(unread) > 0 && exit == ExitOK {
		exit = ExitUnknown
	}
	return note, exit
}

// writeKubernetesComponentResult prints the "no reviewed rule" line when no
// verdict claim exists (one-way notices do not count), then every claim.
func writeKubernetesComponentResult(out io.Writer, claims []constraintengine.Claim, nextAction string) error {
	if verdictClaims(claims) == 0 {
		if _, err := fmt.Fprintf(out, "scoped result: UNKNOWN (no reviewed rule for this input and transition)\nnext action: %s\n", nextAction); err != nil {
			return err
		}
	}
	return writeKubernetesComponentClaims(out, claims)
}

// writeKubernetesComponentClaims prints each claim, its evidence basis, and
// its pinned sources, in the order every human writer uses.
func writeKubernetesComponentClaims(out io.Writer, claims []constraintengine.Claim) error {
	for _, claim := range claims {
		printed, err := writeClaimHeadline(out, claim)
		if err != nil {
			return err
		}
		if !printed {
			continue
		}
		if line, ok := claim.MatchedMembersLine(); ok {
			if _, err := fmt.Fprintln(out, line); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintln(out, claim.EvidenceBasisLine()); err != nil {
			return err
		}
		for _, source := range claim.Sources {
			if _, err := fmt.Fprintf(out, "pinned source: %s lines %d-%d; revision %s; digest %s\n", source.URL, source.StartLine, source.EndLine, source.Revision, source.ContentDigest); err != nil {
				return err
			}
		}
	}
	return nil
}
