// SPDX-License-Identifier: AGPL-3.0-only

package valuechecks

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"

	"github.com/prufyx/prufyx/cli/internal/k8sversion"
)

// Only lower bounds are read: ">=X.Y" or ">=X.Y.Z", with or without "-0".

var (
	lowerBound = regexp.MustCompile(`^>=v?([0-9]{1,4})\.([0-9]{1,4})(?:\.([0-9]{1,4}))?(?:-0)?$`)
	afterOp    = regexp.MustCompile(`>=\s+`)
	separators = regexp.MustCompile(`[\s,]+`)
	minorOnly  = regexp.MustCompile(`^v?1\.([0-9]{1,4})$`)
)

type release struct{ major, minor, patch int }

func compareRelease(a, b release) int {
	return cmp.Or(cmp.Compare(a.major, b.major), cmp.Compare(a.minor, b.minor), cmp.Compare(a.patch, b.patch))
}

func number(text string) int {
	n, _ := strconv.Atoi(text) // digits, or empty for zero
	return n
}

// floorOf is the lowest version that all the bounds admit.
func floorOf(constraint string) (release, bool) {
	var floor release
	text := strings.TrimSpace(afterOp.ReplaceAllString(constraint, ">="))
	if len(text) > 200 {
		return floor, false
	}
	for _, word := range separators.Split(text, -1) {
		m := lowerBound.FindStringSubmatch(word)
		if m == nil {
			return floor, false
		}
		if bound := (release{number(m[1]), number(m[2]), number(m[3])}); compareRelease(bound, floor) > 0 {
			floor = bound
		}
	}
	return floor, true
}

// below says whether the user's version is under the floor; a reason when that
// cannot be said.
func below(version string, floor release) (bool, Reason) {
	if version == "" {
		return false, VersionNotGiven
	}
	if m := minorOnly.FindStringSubmatch(version); m != nil {
		minor := release{major: 1, minor: number(m[1])}
		if c := compareRelease(minor, release{major: floor.major, minor: floor.minor}); c != 0 {
			return c < 0, ""
		}
		if floor.patch == 0 {
			return false, ""
		}
		return false, VersionPatchNotGiven
	}
	parsed, err := k8sversion.Parse(version, "")
	switch {
	// Helm compares the whole string, so a suffix makes it a pre-release.
	case strings.Contains(version, "-"),
		err == nil && (parsed.Upstream.PreRelease() ||
			parsed.Distribution == k8sversion.EKS || parsed.Distribution == k8sversion.GKE):
		return false, VersionPreRelease
	case err != nil:
		return false, VersionNotUnderstood
	}
	up := parsed.Upstream
	return compareRelease(release{up.Major, up.Minor, up.Patch}, floor) < 0, ""
}

func kubeVersion(res *Result, old, proposed *pkg, version string) {
	const rule, path = RuleKubeVersion, "kubeVersion"
	switch {
	case !proposed.readable:
		res.gap(rule, ChartUnreadable, path, sideNew)
		return
	// Whether a dependency's own requirement is enforced was not confirmed.
	case proposed.subchartKube:
		res.gap(rule, SubchartKubeVersion, path, sideNew)
	case proposed.missingDependency:
		res.gap(rule, DependencyNotRead, path, sideNew)
	}
	if proposed.kube == "" {
		res.gap(rule, NoKubeVersion, path, sideNew)
		return
	}
	floor, ok := floorOf(proposed.kube)
	if !ok {
		res.gap(rule, ConstraintNotUnderstood, path, sideNew)
		return
	}
	excluded, reason := below(version, floor)
	switch {
	case reason != "":
		res.gap(rule, reason, path, "")
	case excluded:
		res.Findings = append(res.Findings, Finding{
			Rule: rule, Path: path,
			Old: Position{Present: old.kube != "", File: "Chart.yaml", Line: old.kubeLine},
			New: Position{Present: true, File: "Chart.yaml", Line: proposed.kubeLine},
		})
	case !proposed.subchartKube && !proposed.missingDependency:
		res.compared(rule, path)
	}
}
