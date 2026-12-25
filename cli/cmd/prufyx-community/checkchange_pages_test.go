// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// pageBlock is the one YAML block of a "how do I put it into my repository"
// page.
func pageBlock(t *testing.T, page string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", page))
	if err != nil {
		t.Fatal(err)
	}
	blocks := regexp.MustCompile("(?s)\n```yaml\n(.*?)\n```\n").FindAllStringSubmatch(string(raw), -1)
	if len(blocks) != 1 {
		t.Fatalf("%s holds %d yaml blocks", page, len(blocks))
	}
	if err := yaml.Unmarshal([]byte(blocks[0][1]), into); err != nil {
		t.Fatal(err)
	}
}

type actionStep struct {
	Uses string
	With map[string]string
}

type actionFile struct {
	Inputs map[string]struct{ Default string }
	Runs   struct {
		Steps []struct {
			Name string
			If   string
			Env  map[string]string
		}
	}
}

func readAction(t *testing.T) actionFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action actionFile
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	return action
}

// scanRuns evaluates the condition of the Scan step for the inputs given: a list
// of comparisons of inputs with fixed words, any of which makes it run. A step
// without a condition always runs.
func scanRuns(t *testing.T, action actionFile, given map[string]string) bool {
	t.Helper()
	term := regexp.MustCompile(`^inputs\.([a-z0-9-]+) (==|!=) '([^']*)'$`)
	for _, step := range action.Runs.Steps {
		if step.Name != "Scan" {
			continue
		}
		if step.If == "" {
			return true
		}
		inner, open := strings.CutPrefix(step.If, "${{ ")
		inner, closed := strings.CutSuffix(inner, " }}")
		if !open || !closed {
			t.Fatalf("condition: %q", step.If)
		}
		runs := false
		for _, one := range strings.Split(inner, " || ") {
			found := term.FindStringSubmatch(one)
			if found == nil {
				t.Fatalf("condition term: %q", one)
			}
			input, declared := action.Inputs[found[1]]
			if !declared {
				t.Fatalf("the action has no input %q", found[1])
			}
			value, ok := given[found[1]]
			if !ok {
				value = input.Default
			}
			runs = runs || strings.EqualFold(value, found[3]) == (found[2] == "==")
		}
		return runs
	}
	t.Fatal("no Scan step")
	return false
}

// The scan is left out only for a change check that gives nothing the scan alone
// reads. Anything else runs it, and it refuses empty paths itself.
func TestScanStepIsLeftOutOnlyForAChangeCheck(t *testing.T) {
	action := readAction(t)
	if scanRuns(t, action, map[string]string{"compare": "true"}) {
		t.Error("the scan runs before a change check without paths")
	}
	for name, given := range map[string]map[string]string{
		"nothing":                   {},
		"no change check":           {"compare": "false"},
		"a misspelled change check": {"compare": "yes"},
		"paths":                     {"compare": "true", "paths": "clusters/"},
		"blank paths":               {"compare": "true", "paths": " "},
		"knowledge-db":              {"compare": "true", "knowledge-db": "db"},
		"require-basis":             {"compare": "true", "require-basis": "reviewed"},
		"resource scope":            {"compare": "true", "resource-scope-complete": "true"},
		"target api apply":          {"compare": "true", "target-api-apply-required": "true"},
		"fail-on":                   {"compare": "true", "fail-on": "unknown"},
		"fail-on none":              {"compare": "true", "fail-on": "none"},
		"report format":             {"compare": "true", "format": "sarif"},
	} {
		if !scanRuns(t, action, given) {
			t.Errorf("%s: the scan is left out", name)
		}
	}
}

// The workflow of the GitHub page gives the action only inputs it has, runs the
// change check alone, and needs no Kubernetes version to say what changes.
func TestGitHubPageWorkflow(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct{ Steps []actionStep }
	}
	pageBlock(t, "put-in-your-repository-github.md", &workflow)
	var given map[string]string
	for _, step := range workflow.Jobs["compare"].Steps {
		if strings.HasPrefix(step.Uses, "prufyx/prufyx@") {
			given = step.With
			// The commit is looked up by the reader; no hash and no movable tag.
			if step.Uses != "prufyx/prufyx@<full commit SHA of v0.1.0-beta.4>" {
				t.Errorf("uses: %q", step.Uses)
			}
		}
	}
	action := readAction(t)
	// The file is copied with two values changed: the Kubernetes version in `to`
	// and the commit of the release after `prufyx/prufyx@`. The program is the
	// release the page is for, not a build from source.
	if len(given) != 3 || given["compare"] != "true" || given["version"] != "v0.1.0-beta.4" || given["to"] != "kubernetes=1.34.0" {
		t.Fatalf("with: %v", given)
	}
	for _, placeholder := range []string{"OWNER", "REPO", "GROUP", "PROJECT", "example.com"} {
		for _, block := range pageFences(t, "put-in-your-repository-github.md", "yaml") {
			if strings.Contains(block, placeholder) {
				t.Errorf("the workflow holds %s, which has to be edited", placeholder)
			}
		}
	}
	if _, has := given["paths"]; has || scanRuns(t, action, given) {
		t.Errorf("the workflow of the page runs the scan: %v", given)
	}
	for name := range given {
		if _, ok := action.Inputs[name]; !ok {
			t.Errorf("the action has no input %q", name)
		}
	}
	// The variables a step gets from the inputs, as action.yml maps them.
	from := regexp.MustCompile(`^\$\{\{ inputs\.([a-z0-9-]+) \}\}$`)
	variables := func(step string) []string {
		var out []string
		for _, one := range action.Runs.Steps {
			if one.Name != step {
				continue
			}
			for variable, value := range one.Env {
				if found := from.FindStringSubmatch(value); found != nil {
					set, ok := given[found[1]]
					if !ok {
						set = action.Inputs[found[1]].Default
					}
					out = append(out, variable+"="+set)
				}
			}
		}
		if len(out) == 0 {
			t.Fatalf("no step %q", step)
		}
		return out
	}

	c := twoFolders(t, "flux", fluxEdit)
	repo, base, head := c.commitFolders(t)
	asCheckedOut(t, repo)
	check := c.github(t, repo, base, head, variables("Check the change")...)
	if check.code != 0 || !strings.HasPrefix(check.report, "Prufyx change check: UNKNOWN.") || !strings.Contains(check.summary, "Checks done:") ||
		strings.Contains(check.report, notStated) {
		t.Fatalf("change check: exit %d\n%s", check.code, check.log)
	}
	// Without the one line to change, the check still says what changes. Here no
	// check can then hold one side against the other, so the job fails.
	version := given["to"]
	delete(given, "to")
	check = c.github(t, repo, base, head, variables("Check the change")...)
	if check.code == 0 || !strings.Contains(check.report, "6.5.0 -> 6.6.0") || !strings.Contains(check.report, "Checks done:") ||
		!strings.Contains(check.report, notStated) || !strings.Contains(check.report, "nothing was compared") {
		t.Fatalf("without a version: exit %d\n%s", check.code, check.log)
	}
	given["to"] = version
	t.Run("with helm", func(t *testing.T) {
		c := pageExample(t)
		repo, base, head := c.commitFolders(t)
		asCheckedOut(t, repo)
		check := c.github(t, repo, base, head, variables("Check the change")...)
		if check.code != 0 || !strings.Contains(check.report, "2.2.0") || !strings.Contains(check.report, "Checks done:") {
			t.Fatalf("change check: exit %d\n%s", check.code, check.log)
		}
		t.Log(check.report)
	})
}

// asCheckedOut gives the files the modes a checkout on a runner gives them,
// whatever the umask of this machine is.
func asCheckedOut(t *testing.T, dir string) {
	t.Helper()
	if err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		return os.Chmod(path, 0o644)
	}); err != nil {
		t.Fatal(err)
	}
}

// pageExample is a made-up repository with a chart of its own and a folder of
// plain manifests, before and after an image tag change, rendered by the helm of
// this machine where one is installed.
func pageExample(t *testing.T) change {
	t.Helper()
	installed, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	c := twoFolders(t, "ownchart", imageEdit)
	for _, dir := range []string{c.before, c.after} {
		writeFile(t, filepath.Join(dir, "clusters", "web.yaml"), deployment, 0o600)
	}
	if err := os.Remove(filepath.Join(c.dir, "path", "helm")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(installed, filepath.Join(c.dir, "path", "helm")); err != nil {
		t.Fatal(err)
	}
	return c
}

// The include of the GitLab page gives the component only inputs it declares,
// and the job runs with them. The page's own file repeats the rules of the job:
// GitLab does not start merge request pipelines for rules in an included file.
func TestGitLabPageInclude(t *testing.T) {
	var pipeline struct {
		Include []struct {
			Local  string
			Inputs map[string]string
		}
		Job struct {
			Rules []map[string]string
		} `yaml:"prufyx-compare"`
	}
	pageBlock(t, "put-in-your-repository-gitlab.md", &pipeline)
	if len(pipeline.Include) != 1 || pipeline.Include[0].Local != ".gitlab/prufyx-compare.yml" || pipeline.Include[0].Inputs["image"] == "" {
		t.Fatalf("include: %+v", pipeline.Include)
	}
	if rules := readComponent(t).job.Rules; len(rules) == 0 || !reflect.DeepEqual(pipeline.Job.Rules, rules) {
		t.Fatalf("rules of the page %v, of the component %v", pipeline.Job.Rules, rules)
	}
	inputs := pipeline.Include[0].Inputs
	declared := readComponent(t).spec.Spec.Inputs
	for name := range inputs {
		if _, ok := declared[name]; !ok {
			t.Errorf("the component has no input %q", name)
		}
	}
	c := twoFolders(t, "flux", fluxEdit)
	repo, base, head := c.commitFolders(t)
	run := c.gitlab(t, repo, base, head, inputs)
	if run.code != 0 || !strings.HasPrefix(run.report, "Prufyx change check: UNKNOWN.") || !strings.Contains(run.report, "Checks done:") {
		t.Fatalf("exit %d\n%s", run.code, run.log)
	}
	// Without the line `to` the component's own default is used and the check
	// still says what changes. Here no check can then hold one side against the
	// other, so the job fails.
	if declared["to"].Default != "" {
		t.Fatalf("the component's to default is %v", declared["to"].Default)
	}
	run = c.gitlab(t, repo, base, head, map[string]string{"image": inputs["image"], "to": ""})
	if run.code == 0 || !strings.Contains(run.report, "6.5.0 -> 6.6.0") || !strings.Contains(run.report, notStated) ||
		!strings.Contains(run.report, "nothing was compared") {
		t.Fatalf("without a version: exit %d\n%s", run.code, run.log)
	}
	t.Run("with helm", func(t *testing.T) {
		c := pageExample(t)
		repo, base, head := c.commitFolders(t)
		run := c.gitlab(t, repo, base, head, inputs)
		if run.code != 0 || !strings.Contains(run.report, "2.2.0") || !strings.Contains(run.report, "Checks done:") {
			t.Fatalf("exit %d\n%s", run.code, run.log)
		}
	})
}
