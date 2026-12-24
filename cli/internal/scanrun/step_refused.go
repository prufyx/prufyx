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
	longhornComponent   = "pkg:github/longhorn/longhorn"
	veleroComponent     = "pkg:github/velero-io/velero"
	crossplaneComponent = "pkg:github/crossplane/crossplane"

	longhornOneMinor     = "https://github.com/longhorn/website/blob/8883028578bd/content/docs/1.13.1/deploy/upgrade/_index.md#L14"
	velero119From118     = "https://github.com/vmware-tanzu/velero/blob/2257ad89c910/site/content/docs/v1.19/upgrade-to-1.19.md#L8"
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

// action is the sentence of the limit gap.
func (s stepRefusal) action() string {
	if s.source == "" {
		return limitSentencePrefix + s.sentence
	}
	return limitSentencePrefix + strings.TrimSuffix(s.sentence, ".") + "; source: " + s.source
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
		name, source = "Velero", velero119From118
	case crossplaneComponent:
		name, source = "Crossplane", crossplaneOneMinor
	default:
		return stepRefusal{}, false
	}
	f, okFrom := releaseNumbers(from)
	t, okTo := releaseNumbers(to)
	if !okFrom || !okTo {
		// A version that cannot be compared is never taken as allowed.
		return stepRefusal{sentence: "This step could not be compared with the upgrade limit of " + name + "; read its upgrade notes.", source: source}, true
	}
	var through []string
	switch component {
	case longhornComponent:
		// One minor at a time, from 1.5 on.
		if f[0] == t[0] && (t[0] > 1 || t[0] == 1 && t[1] >= 5) {
			through = minorLines(f[0], f[1]+1, t[1])
		}
	case veleroComponent:
		// 1.19 and later start from 1.18.
		if (t[0] > 1 || t[0] == 1 && t[1] >= 19) && (f[0] < 1 || f[0] == 1 && f[1] < 18) {
			through = []string{"1.18"}
		}
	case crossplaneComponent:
		switch {
		case f[0] == t[0]:
			through = minorLines(f[0], f[1]+1, t[1])
		case f[0] == 1 && t[0] == 2:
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

// minorLines are the lines major.first up to, not including, major.end.
func minorLines(major, first, end int) []string {
	var out []string
	for minor := first; minor < end && len(out) < 100; minor++ {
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
	text := refusal.action()
	if len(text) > scanreport.MaxText {
		text = limitSentencePrefix + "the asked step is not allowed in one go; see " + refusal.source
	}
	r.gap(nil, scanreport.GapUpgradeOrderLimit, text)
}
