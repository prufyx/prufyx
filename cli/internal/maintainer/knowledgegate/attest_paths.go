// SPDX-License-Identifier: AGPL-3.0-only

package knowledgegate

import (
	"fmt"
	"path"

	"github.com/prufyx/prufyx/cli/internal/extract/crdversions"
)

// Attesting targets. A target file that attests decides which release lines
// the extractor may attest, and those lines arrive later by re-derivation,
// with no approval of their own. The re-derivation reads the sources the same
// way the first derivation did, so it cannot find a definition the target or
// the scan leaves out. The decision is made here, on the target file: a change
// that adds or changes a target that attests is a gate change. It needs the
// gate-paths approval, unless an onboarding batch of this change was admitted
// (the batch lists the project and binds the file's bytes). A bot approval of
// such a change is refused unless the run switches it on.

// MaxBotAttestTargets bounds the attesting targets one bot approval admits.
// The cap of core changes (MaxBotCoreChangesInWindow) bounds the approvals.
const MaxBotAttestTargets = 5

// botAttestSwitch is the value of the run's switch that admits bot approvals
// of attesting targets. Every other value leaves them refused.
const botAttestSwitch = "on"

func botAttestOn(value string) bool { return value == botAttestSwitch }

// attestingTarget reports whether rel is a target file that attests in head,
// read with the loader the extractor itself uses. A target that cannot be read
// or does not load counts. A removed one does not: nothing is attested by it.
func (l Layout) attestingTarget(head Tree, rel string) bool {
	dir := l.Onboarding.TargetsDir
	if dir == "" {
		// A layout that names no directory does not switch the rule off.
		dir = defaultOnboardingLayout().TargetsDir
	}
	if path.Dir(rel) != dir {
		return false
	}
	name := path.Base(rel)
	if ok, _ := path.Match("target-*.json", name); !ok {
		return false
	}
	raw, err := head.ReadOptional(rel, MaxFileBytes)
	if err != nil {
		return true
	}
	if raw == nil {
		return false
	}
	target, err := crdversions.LoadTarget(name, raw)
	return err != nil || target.Attest
}

// gateChange reports whether the change of rel needs the gate-paths approval.
func (l Layout) gateChange(head Tree, rel string) bool {
	return l.gatePath(rel) || l.attestingTarget(head, rel)
}

// gateChanges lists the changed files that need the gate-paths approval.
// onboarded states that an onboarding batch of this change was admitted: it
// decided the targets it lists, and it refuses a change of any other.
func gateChanges(layout Layout, head Tree, changed []string, onboarded bool) []string {
	var out []string
	for _, p := range changed {
		if layout.gatePath(p) || !onboarded && layout.attestingTarget(head, p) {
			out = append(out, p)
		}
	}
	return out
}

// botAttestControl holds a bot approval of attesting targets to its switch and
// its cap, beside every control of a core change.
func botAttestControl(layout Layout, head Tree, changed []string, on bool) error {
	n := 0
	for _, p := range changed {
		if layout.attestingTarget(head, p) {
			n++
		}
	}
	switch {
	case n == 0:
		return nil
	case !on:
		return fmt.Errorf("a bot approval of an attesting target is switched off: it needs the repository variable KNOWLEDGE_BOT_ATTEST set to %q", botAttestSwitch)
	case n > MaxBotAttestTargets:
		return fmt.Errorf("a bot approval admits at most %d attesting targets, this change has %d", MaxBotAttestTargets, n)
	}
	return nil
}
