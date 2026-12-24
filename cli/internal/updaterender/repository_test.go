// SPDX-License-Identifier: AGPL-3.0-only

package updaterender

import (
	"testing"

	"gopkg.in/yaml.v3"
)

// An Argo CD source is this repository only when it names the address given, in
// one of the forms git writes it, at this branch.
func TestRepositoryAddress(t *testing.T) {
	const own = "https://git.example.com/group/sub/project"
	source := func(url, revision string) *yaml.Node {
		var node yaml.Node
		if err := yaml.Unmarshal([]byte("{repoURL: \""+url+"\", targetRevision: \""+revision+"\"}"), &node); err != nil {
			t.Fatal(err)
		}
		return node.Content[0]
	}
	p := &planner{o: Options{RepositoryURL: own, BaseBranch: "main"}}
	for _, url := range []string{own, own + ".git", own + "/", "git@git.example.com:group/sub/project.git", "ssh://git@git.example.com/group/sub/project"} {
		if !p.thisRepository(source(url, "main")) {
			t.Errorf("%s is refused", url)
		}
	}
	for _, url := range []string{
		"", "https://git.example.com/group/sub", "https://git.example.com/group/sub/project-two", "https://git.example.com/group/sub/project/x",
		"https://other.example.com/group/sub/project", "http://git.example.com/group/sub/project", "git@other.example.com:group/sub/project",
		"https://github.com/group/sub/project", "https://git.example.com.evil.example/group/sub/project",
	} {
		if p.thisRepository(source(url, "main")) {
			t.Errorf("%q is taken for this repository", url)
		}
	}
	if p.thisRepository(source(own, "release-1")) {
		t.Error("another branch is taken")
	}
	// Without an address nothing is this repository.
	empty := &planner{o: Options{BaseBranch: "main"}}
	for _, url := range []string{"", own, "https://github.com/", "git@github.com:"} {
		if empty.thisRepository(source(url, "")) {
			t.Errorf("no address given, yet %q is taken", url)
		}
	}
}

func TestEveryReasonHasANextStep(t *testing.T) {
	for _, reason := range []string{
		reasonNoVersion, reasonSteps, reasonMore, reasonNotAStep, reasonBase, reasonYAML, reasonVersion, reasonChartName,
		reasonRelease, reasonNamespace, reasonHTTPS, reasonPrivate, reasonRepository, reasonCluster, reasonSubstitute,
		reasonPost, reasonChartFiles, reasonValuesFile, reasonParameters, reasonSourceKind, reasonOff, reasonImport,
		reasonGlobal, reasonDigest, reasonList, reasonTag, reasonImage, reasonTarget, reasonCurrent, reasonDistro,
		reasonConfig, reasonBuilt, reasonKustomize, reasonNotBuilt, reasonOCI, reasonShared, reasonTemplate, reasonGenerator, reasonHelmfile,
		reasonOCIDependency, reasonPinnedTag,
	} {
		if NextStep(reason) == "" || NextStep(reason) == NextStep("not a reason") {
			t.Errorf("%q has no next step of its own", reason)
		}
	}
	if NextStep("not a reason") == "" {
		t.Error("no next step for a reason of the diff reader")
	}
}
