// SPDX-License-Identifier: AGPL-3.0-only

package communityapp

import (
	"strings"
	"testing"
)

// The step for a tag that can move says where to look: the renders name no
// value of a chart.
func TestCompareMovingTagStepSaysWhereToLook(t *testing.T) {
	switchCompare(t)
	const unknown = "these files do not say"
	image := moving("busybox:stable")
	_, stdout, _ := opening(t, compareDeployment+image, webImage("2.0.0")+image)
	if !strings.Contains(stdout, unknown) || !strings.Contains(stdout, "for the name of this image") || strings.Contains(stdout, "values.yaml") {
		t.Errorf("no Helm:\n%s", stdout)
	}
	source := "---\n# Source: demo/templates/helper.yaml\n" + strings.TrimPrefix(image, "---\n")
	_, stdout, _ = opening(t, compareDeployment+source, webImage("2.0.0")+source)
	if !strings.Contains(stdout, unknown+" by which value: search the chart's values.yaml and your values files for the name of this image") {
		t.Errorf("Helm:\n%s", stdout)
	}
	// Plain files are what is written: there is nothing else to search.
	_, stdout, _ = compareRun(t, "--old", renderFile(t, "old.yaml", compareDeployment+image), "--new", renderFile(t, "new.yaml", webImage("2.0.0")+image),
		"--plain-files", "--to", "kubernetes=1.34.0")
	if !strings.Contains(stdout, "write the image with a full version") || strings.Contains(stdout, unknown) {
		t.Errorf("plain:\n%s", stdout)
	}
}

// Who applies a chart with Argo CD or Flux is not told of helm upgrade first.
func TestCompareDefinitionStepNamesHelmAfterGitOps(t *testing.T) {
	switchCompare(t)
	old := compareDeployment + compareCRD("crds", compareOldVersion) + compareWidgets
	for name, tc := range map[string]struct{ next, helm string }{
		"changed": {compareDeployment + compareCRD("crds", "") + compareWidgets, "helm upgrade does not install or update it"},
		"gone":    {compareDeployment + compareWidgets, "helm upgrade leaves it in the cluster as it is"},
	} {
		_, stdout, _ := compareRun(t, stepArgs(t, old, tc.next)...)
		tool, helm := strings.Index(stdout, "GitOps tool"), strings.Index(stdout, tc.helm)
		if tool < 0 || helm < 0 || helm < tool {
			t.Errorf("%s:\n%s", name, stdout)
		}
	}
}

// "Applications that were not checked" is written only where there were some.
func TestCompareNoUncheckedApplicationWhereNoneWas(t *testing.T) {
	switchCompare(t)
	const said = "the applications that were not checked"
	for _, format := range []string{"human", "markdown"} {
		_, stdout, _ := compareRun(t, stepArgs(t, compareDeployment, compareDeployment+"# new\n", "--renders-include-crds", "--format", format)...)
		if strings.Contains(stdout, said) || !strings.Contains(stdout, "No application was checked") ||
			!strings.Contains(stdout, "\nNot covered: the programs themselves, as no image or option of a container changes.\n") ||
			!strings.Contains(stdout, "\nNot done: the application rules, which had nothing to ask.\n") {
			t.Errorf("none to check:\n%s", stdout)
		}
		// One was there to check, or none could be seen at all: it stays said.
		configMap := object3("ConfigMap", "c", "  namespace: shop\ndata: {k: v}\n")
		for name, sides := range map[string][2]string{
			"one open":     {compareDeployment, webImage("2.0.0")},
			"no container": {configMap, configMap + "# new\n"},
		} {
			_, stdout, _ = compareRun(t, stepArgs(t, sides[0], sides[1], "--renders-include-crds", "--format", format)...)
			if !strings.Contains(stdout, "Not covered: "+said) {
				t.Errorf("%s:\n%s", name, stdout)
			}
		}
	}
}

// A new or a gone object, or entry, has one text: no two are to be compared.
func TestCompareStepForOneText(t *testing.T) {
	switchCompare(t)
	role := func(name string) string { return object3("ClusterRole", name, "rules: []\n") }
	configMap := func(data string) string { return object3("ConfigMap", "c", "  namespace: shop\ndata: "+data+"\n") }
	next := func(stdout, what string) string {
		_, after, _ := strings.Cut(stdout, "\n- "+what+"\n")
		line, _, _ := strings.Cut(after, "\n")
		return line
	}
	_, stdout, _ := opening(t, compareDeployment+role("old-role")+configMap("{k: a}"), webImage("2.0.0")+role("zz-role")+configMap("{k: b}"))
	for what, want := range map[string]string{
		"new ClusterRole zz-role":           "  next: written by the new render only: read its text and the program's release notes",
		"gone ClusterRole old-role":         "  next: written by the old render only: check in the program's release notes that nothing still needs it",
		"other changes in ConfigMap shop/c": "  next: compare the old and the new text of each, and read the program's release notes",
		"entries of ConfigMap shop/c: k":    "  next: compare the old and the new text of each entry, and read the program's release notes about it",
	} {
		if got := next(stdout, what); got != want {
			t.Errorf("%s: %q\n%s", what, got, stdout)
		}
	}
	_, stdout, _ = opening(t, compareDeployment+configMap("{k: a, gone: x}"), webImage("2.0.0")+configMap("{k: b}"))
	if got := next(stdout, "entries of ConfigMap shop/c: gone, k"); got != "  next: read each entry on the side that has it (a new or removed one has one text only), and the program's release notes about it" {
		t.Errorf("entry gone: %q\n%s", got, stdout)
	}
}

// A list that is cut says so.
func TestCompareCutListSaysOthers(t *testing.T) {
	switchCompare(t)
	maps := func(count int, namespace string) string {
		out := ""
		for _, name := range []string{"a1", "a2", "a3", "a4"}[:count] {
			out += object3("ConfigMap", name, namespace+"data: {k: v}\n")
		}
		return out
	}
	const reason = "objects that state their namespace in one render only: "
	for count, cut := range map[int]bool{1: false, 4: true} {
		_, stdout, _ := opening(t, compareDeployment+maps(count, "  namespace: shop\n"), webImage("2.0.0")+maps(count, ""))
		_, after, found := strings.Cut(stdout, reason)
		line, _, _ := strings.Cut(after, "\n")
		if !found || strings.HasSuffix(line, "; and others)") != cut {
			t.Errorf("%d: %q\n%s", count, line, stdout)
		}
	}
	tags := func(count int) string {
		out := ""
		for _, tag := range []string{"a", "b", "c", "d"}[:count] {
			out += strings.Replace(moving("busybox:"+tag), "name: helper\n  namespace", "name: helper-"+tag+"\n  namespace", 1)
		}
		return out
	}
	for count, cut := range map[int]bool{3: false, 4: true} {
		first, _, _ := opening(t, compareDeployment+tags(count), webImage("2.0.0")+tags(count))
		if strings.Contains(first, "busybox:c and others)") != cut || !strings.Contains(first, "busybox:c") {
			t.Errorf("%d: %q", count, first)
		}
	}
}
