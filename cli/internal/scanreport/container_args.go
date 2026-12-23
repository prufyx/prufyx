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
)

func init() {
	gapMessages[GapContainerArgsOnly] = gapMessage{"%[1]s: only removed flags in its container command and args are checked, not the rest of the upgrade",
		"verify the rest of the %[1]s upgrade notes by hand", 1}
	gapMessages[GapContainerArgs] = gapMessage{"rule %[1]s not decided: %[2]s",
		"give every rendered %[3]s workload with the target image and literal args, or check the flag by hand", 3}
	gapMessages[GapContainerArgsCurrent] = gapMessage{"rule %[1]s reads the current args; scan has no current-side render input",
		"check the args %[2]s runs now for the flag the rule names, by hand", 2}
	gapMessages[GapContainerArgsSubcommand] = gapMessage{"rule %[1]s not decided: a %[2]s subcommand other than receive or store is not read",
		"check the args of your other %[2]s subcommands for the flag by hand", 2}
	gapMessages[GapContainerArgsFrom] = gapMessage{"rule %[1]s not decided: scan has not reviewed this --from version for the rule",
		"check your %[2]s args for the flag by hand, or read the release notes", 2}
}
