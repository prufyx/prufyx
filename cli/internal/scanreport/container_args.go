// SPDX-License-Identifier: AGPL-3.0-only

package scanreport

// Gaps of the container argument reader: a component whose removed flags are
// read from the command and args of its container in the supplied manifests.
const (
	// GapContainerArgsOnly: only those flags are checked, nothing else.
	GapContainerArgsOnly GapKey = ReasonComponentNotCovered + "/container-args-only"
	// GapContainerArgs: a rule over the flags could not be decided.
	GapContainerArgs GapKey = ReasonRuleNotDecided + "/container-args"
	// GapContainerArgsCurrent: a rule reads the args the component runs now,
	// and scan takes no render of the current installation.
	GapContainerArgsCurrent GapKey = ReasonRuleNotDecided + "/container-args-current"
	// GapContainerArgsSubcommand: a workload runs a subcommand the reader of
	// the flags does not read.
	GapContainerArgsSubcommand GapKey = ReasonRuleNotDecided + "/container-args-subcommand"
	// GapContainerArgsFrom: the reader has not reviewed the --from version.
	GapContainerArgsFrom GapKey = ReasonRuleNotDecided + "/container-args-from"
	// GapContainerArgsNone: no workload was recognised as the component.
	GapContainerArgsNone GapKey = ReasonRuleNotDecided + "/container-args-none"
	// GapContainerArgsUnrecognised: containers of no known project, which the
	// answer about the component does not cover.
	GapContainerArgsUnrecognised GapKey = ReasonComponentNotCovered + "/container-args-unrecognised"
)

// DeclaredEvidenceProjectImage labels a result that rests on the user tying an
// image to the component: scan did not recognise the image itself.
const DeclaredEvidenceProjectImage = "rests on your --project-image declaration, not on a recognised image"


func init() {
	gapMessages[GapContainerArgsOnly] = gapMessage{"only removed flags, read in %[3]s, for the workloads recognised as %[1]s: %[2]s",
		"verify the rest of the %[1]s upgrade notes by hand; other workloads are not covered", 3}
	gapMessages[GapContainerArgsNone] = gapMessage{"rule %[1]s not decided: no supplied workload is recognised as %[2]s",
		"give its rendered workloads, or tie their image with --project-image %[2]s=REPOSITORY", 2}
	gapMessages[GapContainerArgsUnrecognised] = gapMessage{"%[1]d container(s) not recognised: %[2]s",
		"if one of them is it, tie its image with --project-image %[3]s=REPOSITORY and scan again", 3}
	gapMessages[GapContainerArgs] = gapMessage{"rule %[1]s not decided: %[2]s",
		"give each %[3]s workload its target image and literal args (a mirror: --project-image), or check by hand", 3}
	gapMessages[GapContainerArgsCurrent] = gapMessage{"rule %[1]s reads the current args; scan has no current-side render input",
		"check the args %[2]s runs now for the flag the rule names, by hand", 2}
	gapMessages[GapContainerArgsSubcommand] = gapMessage{"rule %[1]s not decided: a %[2]s subcommand other than receive or store is not read",
		"check the args of your other %[2]s subcommands for the flag by hand", 2}
	gapMessages[GapContainerArgsFrom] = gapMessage{"rule %[1]s not decided: scan has not reviewed this --from version for the rule",
		"check your %[2]s args for the flag by hand, or read the release notes", 2}
}
