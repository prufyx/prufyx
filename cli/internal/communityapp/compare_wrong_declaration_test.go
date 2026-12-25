// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// A --project-image that is wrong only ever adds to the answer: no finding
// goes, no exit code gets lighter, and nothing counts as checked because of it.

const (
	helperRepository = "registry.example.com/tools/helper"
	onTheWord        = "asked only on the strength of your --project-image declaration, so it is not counted as checked"
)

func helperTie(component string) []string {
	return []string{"--project-image", component + "=" + helperRepository}
}

// beside puts a helper into the pod of a workload, in the given list.
func beside(workload, list, image string) string {
	entry := "      - name: helper\n        image: " + image + "\n"
	if list == "containers" {
		return workload + entry
	}
	return strings.Replace(workload, "      containers:\n", "      initContainers:\n"+entry+"      containers:\n", 1)
}

func TestCompareWrongDeclarationRemovesNothing(t *testing.T) {
	switchCompare(t)
	real := func(version string) string { return receive("receive", upstream(version), thanosRemovedFlag) }
	helper := func(version string) string {
		if version == "0.41.0" {
			return helperRepository + ":v1.36.0"
		}
		return helperRepository + ":v1.37.0"
	}
	shapes := map[string]func(string) string{
		"second container": func(v string) string { return beside(real(v), "containers", helper(v)) },
		"init container":   func(v string) string { return beside(real(v), "initContainers", helper(v)) },
		"second workload":  func(v string) string { return real(v) + "---\n" + receive("tool", helper(v)) },
	}
	for name, shape := range shapes {
		old, next := shape("0.41.0"), shape("0.42.4")
		for _, component := range []string{"thanos", "prometheus", "cortex"} {
			for _, extra := range [][]string{nil, helperTie(component), append(helperTie(component), "--fail-on", "blocked")} {
				code, stdout, stderr := compareRun(t, stepArgs(t, old, next, extra...)...)
				if code != ExitBlocked {
					t.Errorf("%s as %s %v: %d %q\n%s", name, component, extra, code, stderr, stdout)
				}
				wantText(t, name+" as "+component, stdout, "removed flags written in this object: "+thanosRemovedFlag)
			}
		}
	}
}

func TestCompareRefusesAnotherProgramsRepository(t *testing.T) {
	switchCompare(t)
	old, next := receive("receive", upstream("0.41.0"), thanosRemovedFlag), receive("receive", upstream("0.42.4"), thanosRemovedFlag)
	for name, one := range map[string]struct{ value, owner string }{
		"thanos as prometheus":  {"prometheus=quay.io/thanos/thanos", "thanos"},
		"short name":            {"prometheus=thanosio/thanos", "thanos"},
		"prometheus as thanos":  {"thanos=quay.io/prometheus/prometheus", "prometheus"},
		"cortex as thanos":      {"thanos=quay.io/cortexproject/cortex", "cortex"},
		"a project of no rules": {"thanos=quay.io/argoproj/argocd", "argo-cd"},
	} {
		for _, extra := range [][]string{nil, {"--redact"}, {"--fail-on", "blocked"}} {
			code, stdout, stderr := compareRun(t, stepArgs(t, old, next, append([]string{"--project-image", one.value}, extra...)...)...)
			component, repository, _ := strings.Cut(one.value, "=")
			if code != ExitUsage || stdout != "" || strings.Contains(stderr, repository) {
				t.Errorf("%s %v: %d %q\n%s", name, extra, code, stderr, stdout)
			}
			wantText(t, name, stderr, "the repository given for "+component+" is one that "+one.owner+" publishes")
		}
	}
	// Its own repository stays accepted.
	if code, stdout, stderr := compareRun(t, stepArgs(t, old, next, "--project-image", "thanos=quay.io/thanos/thanos")...); code != ExitBlocked {
		t.Errorf("own: %d %q\n%s", code, stderr, stdout)
	}
}

func TestCompareDeclarationAloneIsNeverCounted(t *testing.T) {
	switchCompare(t)
	web := func(version string) string {
		return receive("web", helperRepository+":v"+version, "--listen-address=:80")
	}
	clean := func(version string) string { return receive("web", upstream(version)) }
	for name, sides := range map[string][2]string{
		"another program": {web("0.41.0"), web("0.42.4")},
		"only the new":    {clean("0.41.0"), web("0.42.4")},
		"own mirror":      {receive("receive", own("0.41.0")), receive("receive", own("0.42.4"))},
	} {
		component := helperTie("thanos")
		if name == "own mirror" {
			component = tie
		}
		args := stepArgs(t, sides[0], sides[1], component...)
		code, report, stdout := compareForm(t, args...)
		if code != ExitUnknown || !strings.Contains(report.ChecksDone, "applications 0 of 1") || report.state(t, "application") == "done" {
			t.Errorf("%s: %d %q\n%s", name, code, report.ChecksDone, stdout)
		}
		wantText(t, name, stdout, onTheWord, ownDeclaration)
	}

	// A finding on the strength of the declaration is still given, and still
	// does not make a count.
	old, next := receive("receive", own("0.41.0"), thanosRemovedFlag), receive("receive", own("0.42.4"), thanosRemovedFlag)
	code, report, stdout := compareForm(t, stepArgs(t, old, next, tie...)...)
	if code != ExitBlocked || !strings.Contains(report.ChecksDone, "applications 0 of 1") {
		t.Errorf("mirror: %d %q\n%s", code, report.ChecksDone, stdout)
	}
	// What is read without the declaration is counted as without it.
	old, next = receive("receive", upstream("0.41.0"), thanosRemovedFlag), receive("receive", upstream("0.42.4"), thanosRemovedFlag)
	code, report, stdout = compareForm(t, stepArgs(t, old, next, tie...)...)
	if code != ExitBlocked || !strings.Contains(report.ChecksDone, "applications 1 of 1") {
		t.Errorf("upstream: %d %q\n%s", code, report.ChecksDone, stdout)
	}
	wantNoText(t, "upstream", stdout, onTheWord, ownDeclaration)
}

func TestCompareDeclarationThatLeadsNowhereIsSaid(t *testing.T) {
	switchCompare(t)
	old, next := receive("receive", upstream("0.41.0")), receive("receive", upstream("0.42.4"))
	const unused = "no container of a built-in workload on either side has an image of that repository"
	_, stdout, _ := compareRun(t, stepArgs(t, old, next, helperTie("thanos")...)...)
	wantText(t, "unused", stdout, "--project-image thanos="+helperRepository+": "+unused)
	_, stdout, _ = compareRun(t, stepArgs(t, old, next, append(helperTie("thanos"), "--redact")...)...)
	wantText(t, "unused, redacted", stdout, unused)
	wantNoText(t, "unused, redacted", stdout, "example.com")
	_, stdout, _ = compareRun(t, stepArgs(t, old, next, "--project-image", "thanos=quay.io/thanos/thanos")...)
	wantNoText(t, "used", stdout, unused)

	// A digest names no version, with or without the flags.
	pinned := func(letter string) string {
		return receive("receive", ownRepository+"@sha256:"+strings.Repeat(letter, 64))
	}
	for _, extra := range [][]string{nil, {"--from", "thanos=0.41.0", "--to", "thanos=0.42.4"}} {
		code, text, _, stdout := ownRun(t, pinned("a"), pinned("b"), append(extra, tie...)...)
		if code != ExitUnknown {
			t.Errorf("digest: %d\n%s", code, stdout)
		}
		wantText(t, "digest", text, "pinned by digest with no tag")
		wantNoText(t, "digest", text, "add --from", "not the target version")
	}
}
