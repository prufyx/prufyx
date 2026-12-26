// SPDX-License-Identifier: AGPL-3.0-only

package constraintengine

import (
	"strconv"
	"strings"
)

// A rule and a line review read what they were written for. Where an upgrade
// is known to fail on something none of them reads, or depends on state no
// check looks at, a step that reaches it is never PASS: the claim becomes
// UNKNOWN and says what is open. Nothing else changes, so an entry can only
// tighten a report. A version this file cannot interpret counts as reaching it.

const passLimitPrefix = "upgrade not confirmed: "

// passLimit is one open matter of a component. A step reaches it when it goes
// from below the release `at` to that release or a later one.
type passLimit struct {
	component string
	at        [3]int
	open      string
	source    string
}

const (
	volcanoOpen   = "with kubectl apply over an older install, Job volcano-admission-init can fail (immutable); delete the finished Job first"
	volcanoSource = "https://github.com/volcano-sh/volcano/blob/"
)

var passLimits = []passLimit{
	// The Job keeps its name. The annotations that delete it are read by Helm,
	// not by kubectl, and no release before 1.16.0 lets it expire, so the Job of
	// an older install is still there. From 1.7.0, and in 1.2.0 and 1.5.0, its
	// image is tagged with the release, so the next release changes its pod
	// template. In the manifests of the other .0 releases the image is `latest`,
	// which does not show that the template is unchanged. 1.16.0 gives the Job a
	// time to live, which removes only a Job that 1.16 itself made.
	{"pkg:github/volcano-sh/volcano", [3]int{1, 0, 0}, volcanoOpen, volcanoSource + "v1.0.0/installer/volcano-development.yaml#L253"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 1, 0}, volcanoOpen, volcanoSource + "v1.1.0/installer/volcano-development.yaml#L275"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 2, 0}, volcanoOpen, volcanoSource + "v1.2.0/installer/volcano-development.yaml#L275"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 3, 0}, volcanoOpen, volcanoSource + "v1.3.0/installer/volcano-development.yaml#L126"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 4, 0}, volcanoOpen, volcanoSource + "v1.4.0/installer/volcano-development.yaml#L166"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 5, 0}, volcanoOpen, volcanoSource + "v1.5.0/installer/volcano-development.yaml#L166"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 6, 0}, volcanoOpen, volcanoSource + "v1.6.0/installer/volcano-development.yaml#L167"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 7, 0}, volcanoOpen, volcanoSource + "v1.7.0/installer/volcano-development.yaml#L168"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 8, 0}, volcanoOpen, volcanoSource + "v1.8.0/installer/volcano-development.yaml#L173"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 9, 0}, volcanoOpen, volcanoSource + "v1.9.0/installer/volcano-development.yaml#L173"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 10, 0}, volcanoOpen, volcanoSource + "c601aed1f0bb/installer/volcano-development.yaml#L215"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 11, 0}, volcanoOpen, volcanoSource + "f1141171980b/installer/volcano-development.yaml#L215"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 12, 0}, volcanoOpen, volcanoSource + "d24c04ca1a28/installer/volcano-development.yaml#L229"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 13, 0}, volcanoOpen, volcanoSource + "943b8c23d402/installer/volcano-development.yaml#L231"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 14, 0}, volcanoOpen, volcanoSource + "55da8dc0c54b/installer/volcano-development.yaml#L231"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 15, 0}, volcanoOpen, volcanoSource + "d2dd7024f4af/installer/volcano-development.yaml#L231"},
	{"pkg:github/volcano-sh/volcano", [3]int{1, 16, 0}, volcanoOpen, volcanoSource + "v1.16.0/installer/volcano-development.yaml#L234"},
	// Upstream's upgrade steps delete the Job before every upgrade. Its pod
	// template is the same in the bundles of 0.17.0 to 0.18.1, and in those of
	// 0.19.0 to 0.20.0, so of these steps only the one into 0.19 changes it.
	{"pkg:github/kubemod/kubemod", [3]int{0, 19, 0},
		"applying the release bundle over an older install can fail on Job kubemod-crt-job (immutable); delete it first",
		"https://github.com/kubemod/kubemod/blob/97d0b9847e09/README.md#L67"},
	// 2.18.0 turns the deprecated `type` setting of these two scalers into an
	// error, and no check reads the triggers of a ScaledObject.
	{"pkg:github/kedacore/keda", [3]int{2, 18, 0},
		"2.18.0 refuses the type setting of cpu and memory scaler triggers, which are not checked; use metricType",
		"https://github.com/kedacore/keda/blob/559e73850876/pkg/scalers/cpu_memory_scaler.go#L24"},
	// 1.0.0 drops a stored version from the definitions. An API server refuses
	// that while status.storedVersions still lists it, and no check reads it.
	{"pkg:github/strimzi/strimzi-kafka-operator", [3]int{1, 0, 0},
		"status.storedVersions is not checked; 1.0.0 removes v1beta2, so convert stored objects first",
		"https://github.com/strimzi/strimzi-kafka-operator/blob/4836c7dd74ce/CHANGELOG.md#L7"},
}

// releaseCharts names, per component, the one chart whose every published 2.x
// version carries an application of the same minor line, so a chart pair is
// read as a release pair. Only a matter at a minor release may rest on it.
// Source: https://github.com/kedacore/charts/blob/386805ed9b26/docs/index.yaml
var releaseCharts = map[string]ChartRef{
	"pkg:github/kedacore/keda": {Source: "https://kedacore.github.io/charts", Name: "keda"},
}

// releaseChart reports whether both sides declare the component's release chart.
func releaseChart(component string, current, proposed *ChartRef) bool {
	want, listed := releaseCharts[component]
	return listed && current != nil && proposed != nil && *current == want && *proposed == want
}

// UpgradePassLimit reports whether the pair of component versions reaches an
// open matter of the component, and if so says which one and where upstream
// shows it. Several reached matters are reported one at a time, the latest
// release first: it is the one the target's own manifests are about.
func UpgradePassLimit(component, from, to string) (string, bool) {
	source, sourceSuffix, sourceOK := looseVersion(from)
	target, _, targetOK := looseVersion(to)
	found := -1
	for index, limit := range passLimits {
		if limit.component != component {
			continue
		}
		if sourceOK && targetOK {
			// A pre-release of the release itself is still below it.
			below := versionOrder(source, limit.at) < 0 || source == limit.at && strings.HasPrefix(sourceSuffix, "-")
			if !below || versionOrder(target, limit.at) < 0 {
				continue
			}
		}
		if found < 0 || versionOrder(limit.at, passLimits[found].at) > 0 {
			found = index
		}
	}
	if found < 0 {
		return "", false
	}
	return passLimits[found].sentence(), true
}

func (l passLimit) sentence() string {
	return boundedAction(passLimitPrefix+l.open+"; source: "+l.source,
		passLimitPrefix+"this step has an open matter in release "+strconv.Itoa(l.at[0])+"."+strconv.Itoa(l.at[1])+"; read its upgrade notes")
}

// PassLimitText reports whether a next action is the sentence of an open
// matter.
func PassLimitText(action string) bool { return strings.HasPrefix(action, passLimitPrefix) }

// withholdUnconfirmed turns the PASS of a claim whose component pair reaches
// an open matter into UNKNOWN. Every other status is left as it is.
func withholdUnconfirmed(input inputDocument, component string, claim Claim) Claim {
	if claim.Status != "PASS" {
		return claim
	}
	current, currentFound := findComponent(input, "current", component)
	proposed, proposedFound := findComponent(input, "proposed", component)
	if !currentFound || !proposedFound {
		return claim
	}
	var why string
	var open bool
	if (current.Chart != nil || proposed.Chart != nil) && !releaseChart(component, current.Chart, proposed.Chart) {
		// A chart version is not the release the matter is about.
		why, open = UpgradePassLimit(component, "", "")
	} else {
		why, open = UpgradePassLimit(component, current.Version, proposed.Version)
	}
	if !open {
		return claim
	}
	claim.Status, claim.ReasonCode, claim.NextAction = "UNKNOWN", orderLimitReason, why
	claim.SubjectMatch, claim.CrossingMatch = nil, nil
	return claim
}
