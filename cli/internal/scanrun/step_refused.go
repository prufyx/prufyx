// SPDX-License-Identifier: AGPL-3.0-only

package scanrun

import (
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/constraintengine"
	"github.com/prufyx/prufyx/cli/internal/scanreport"
)

// The stepwise path of a jump can be decided hop by hop while upstream does not
// allow the upgrade in one step. Such a step never carries a pass word: scan
// says so first, with the way through and where upstream states it. The limits
// of constraintengine.UpgradeOrderLimit are asked first; the ones below are of
// projects that list does not hold. Both only tighten an answer.

const (
	longhornComponent        = "pkg:github/longhorn/longhorn"
	veleroComponent          = "pkg:github/velero-io/velero"
	crossplaneComponent      = "pkg:github/crossplane/crossplane"
	externalSecretsComponent = "pkg:github/external-secrets/external-secrets"

	externalSecretsTo3 = "https://github.com/external-secrets/external-secrets/blob/bc543332d900/docs/guides/migration-3.0.md#L72"

	longhornOneMinor     = "https://github.com/longhorn/website/blob/8883028578bd/content/docs/1.13.1/deploy/upgrade/_index.md#L14"
	veleroUpgradePages   = "https://github.com/vmware-tanzu/velero/blob/2257ad89c910/site/content/docs/"
	crossplaneOneMinor   = "https://github.com/crossplane/docs/blob/9084f675ed2c/content/v2.5/guides/upgrade-crossplane.md#L12"
	crossplaneV2From120  = "https://github.com/crossplane/docs/blob/9084f675ed2c/content/v2.5/guides/upgrade-to-crossplane-v2.md#L16"
	crossplaneV2OneMinor = "https://github.com/crossplane/docs/blob/9084f675ed2c/content/v2.5/guides/upgrade-to-crossplane-v2.md#L22"
)

// stepRefusal says why the asked step is not allowed in one go.
type stepRefusal struct {
	// sentence is what the user reads.
	sentence string
	// source is where upstream states it; empty when sentence names it.
	source string
}

// action is the sentence of the limit gap, within the length of a gap text.
func (s stepRefusal) action() string {
	text := limitSentencePrefix + s.sentence
	if s.source != "" {
		text = limitSentencePrefix + strings.TrimSuffix(s.sentence, ".") + "; source: " + s.source
	}
	if len(text) <= scanreport.MaxText {
		return text
	}
	if s.source == "" {
		return limitSentencePrefix + "the asked step is not allowed in one go; read the upgrade notes"
	}
	return limitSentencePrefix + "the asked step is not allowed in one go; see " + s.source
}

// veleroPageMinors are the 1.x minor lines whose upgrade page is pinned; each
// page asks for the minor before it.
var veleroPageMinors = map[int]bool{17: true, 18: true, 19: true}

// veleroPage is the pinned upgrade page of 1.minor.
func veleroPage(minor int) string {
	line := "1." + strconv.Itoa(minor)
	return veleroUpgradePages + "v" + line + "/upgrade-to-" + line + ".md#L8"
}

// unconfirmedStep is the refusal of a step that no pinned page confirms: no way
// through is named.
func unconfirmedStep(name, from, to, source string) stepRefusal {
	return stepRefusal{sentence: "The direct step from " + from + " to " + to + " could not be confirmed against the upgrade limit of " + name + "; read its upgrade notes.", source: source}
}

// refusedStep reports whether upstream does not allow component to go from
// from to to in one step.
func refusedStep(component, from, to string) (stepRefusal, bool) {
	if why, broken := constraintengine.UpgradeOrderLimit(component, from, to); broken {
		return stepRefusal{sentence: strings.TrimPrefix(why, limitSentencePrefix)}, true
	}
	var name, source string
	switch component {
	case longhornComponent:
		name, source = "Longhorn", longhornOneMinor
	case veleroComponent:
		// The page depends on the target.
		name = "Velero"
	case crossplaneComponent:
		name, source = "Crossplane", crossplaneOneMinor
	case externalSecretsComponent:
		name, source = "External Secrets Operator", externalSecretsTo3
	default:
		return stepRefusal{}, false
	}
	f, okFrom := releaseNumbers(from)
	t, okTo := releaseNumbers(to)
	if !okFrom || !okTo {
		// A version that cannot be compared is never taken as allowed.
		return stepRefusal{sentence: "This step could not be compared with the upgrade limit of " + name + "; read its upgrade notes.", source: source}, true
	}
	if component == externalSecretsComponent {
		return externalSecretsStep(name, from, to, f, t)
	}
	// Across majors only Crossplane 1 to 2 has a pinned way.
	if f[0] != t[0] && !(component == crossplaneComponent && t[0] == 2 && f[0] <= 1) {
		return unconfirmedStep(name, from, to, ""), true
	}
	var through []string
	switch component {
	case longhornComponent:
		// One minor at a time, from 1.5 on.
		if t[0] > 1 || t[0] == 1 && t[1] >= 5 {
			through = minorLines(f[0], f[1]+1, t[1])
		}
	case veleroComponent:
		// One minor at a time. A way is named only when the target and every
		// line on the way have a pinned page.
		if t[1]-f[1] >= 2 {
			// The 1.17 page asks for 1.16; no pinned page speaks of a line
			// below that.
			if t[0] != 1 || !veleroPageMinors[t[1]] || f[1]+1 < 16 {
				return unconfirmedStep(name, from, to, ""), true
			}
			through, source = minorLines(1, f[1]+1, t[1]), veleroPage(t[1])
		}
	case crossplaneComponent:
		switch {
		case f[0] == t[0]:
			through = minorLines(f[0], f[1]+1, t[1])
		case f[0] == 0:
			return stepRefusal{sentence: "The direct step from " + from + " to " + to + " is not allowed by Crossplane; only 1.20 goes into 2.", source: crossplaneV2From120}, true
		case f[0] == 1:
			// 1.20 is the last 1.x and the only way into 2.
			through = append(minorLines(1, f[1]+1, 21), minorLines(2, 0, t[1])...)
			if f[1] < 20 {
				source = crossplaneV2From120
			} else {
				source = crossplaneV2OneMinor
			}
		}
	}
	if len(through) == 0 {
		return stepRefusal{}, false
	}
	way := through[0]
	switch {
	case len(through) == 2:
		way = through[0] + " and then " + through[1]
	case len(through) > 2:
		way = "every minor from " + through[0] + " to " + through[len(through)-1]
	}
	return stepRefusal{sentence: "The direct step from " + from + " to " + to + " is not allowed by " + name + "; go through " + way + " first.", source: source}, true
}

// externalSecretsStep holds the one limit upstream states for External Secrets
// Operator: a release older than 0.16.0 must upgrade to 2.x before 3.0. Upgrading
// one minor at a time is only recommended there, so it refuses nothing.
func externalSecretsStep(name, from, to string, f, t [3]int) (stepRefusal, bool) {
	below016 := f[0] == 0 && f[1] < 16
	switch {
	case !below016 || t[0] < 3:
		return stepRefusal{}, false
	case t[0] > 3:
		// The pinned page speaks of 3.0 only.
		return unconfirmedStep(name, from, to, ""), true
	}
	return stepRefusal{sentence: "The direct step from " + from + " to " + to + " is not allowed by " + name + "; a release older than 0.16.0 must upgrade to 2.x first.", source: externalSecretsTo3}, true
}

// minorLines are the lines major.first up to, not including, major.end. A very
// long list is cut short, but always ends with its real last line.
func minorLines(major, first, end int) []string {
	var out []string
	for minor := first; minor < end; minor++ {
		if len(out) == 99 && minor < end-1 {
			minor = end - 1
		}
		out = append(out, strconv.Itoa(major)+"."+strconv.Itoa(minor))
	}
	return out
}

// releaseNumbers reads X.Y.Z, with an optional leading v and suffix.
func releaseNumbers(version string) ([3]int, bool) {
	var out [3]int
	version = strings.TrimPrefix(version, "v")
	if cut := strings.IndexAny(version, "-+"); cut >= 0 {
		version = version[:cut]
	}
	parts := strings.Split(version, ".")
	if len(parts) != 3 {
		return out, false
	}
	for i, part := range parts {
		number, err := strconv.Atoi(part)
		if err != nil || number < 0 {
			return out, false
		}
		out[i] = number
	}
	return out, true
}

// refuseAskedStep marks the path of an asked step upstream does not allow in
// one go, and names the limit unless a hop of the path already did.
func (r *customResourceRun) refuseAskedStep(path *scanreport.Path, from, to string) {
	refusal, refused := refusedStep(r.component, from, to)
	if !refused {
		return
	}
	if path.Jump != nil {
		path.Jump.Refuse(refusal.sentence)
	}
	for _, gap := range r.report.Gaps {
		if gap.Component == r.slug && strings.HasPrefix(gap.Detail, limitSentencePrefix) {
			return
		}
	}
	r.gap(nil, scanreport.GapUpgradeOrderLimit, refusal.action())
}
