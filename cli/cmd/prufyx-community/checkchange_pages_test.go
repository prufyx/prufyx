// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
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

// The workflow of the GitHub page gives the action only inputs it has, and the
// scan and the change check it turns on both run and do not fail the job.
func TestGitHubPageWorkflow(t *testing.T) {
	var workflow struct {
		Jobs map[string]struct{ Steps []actionStep }
	}
	pageBlock(t, "put-in-your-repository-github.md", &workflow)
	var given map[string]string
	for _, step := range workflow.Jobs["check-change"].Steps {
		if strings.HasPrefix(step.Uses, "prufyx/prufyx@") {
			given = step.With
		}
	}
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var action struct {
		Inputs map[string]struct{ Default string }
		Runs   struct {
			Steps []struct {
				Name string
				Env  map[string]string
			}
		}
	}
	if err := yaml.Unmarshal(raw, &action); err != nil {
		t.Fatal(err)
	}
	if given["check-change"] != "true" || given["version"] != "source" {
		t.Fatalf("with: %v", given)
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
	for _, dir := range []string{c.before, c.after} {
		writeFile(t, filepath.Join(dir, "clusters", "web.yaml"), deployment, 0o600)
	}
	repo, base, head := c.commitFolders(t)
	asCheckedOut(t, repo)
	check := c.github(t, repo, base, head, variables("Check the change")...)
	if check.code != 0 || !strings.HasPrefix(check.report, "Prufyx change check: UNKNOWN.") || !strings.Contains(check.summary, "Checks done:") {
		t.Fatalf("change check: exit %d\n%s", check.code, check.log)
	}
	// The scan runs in the checkout, on what the check left installed.
	temp := filepath.Join(c.dir, "github")
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "action", "run.sh"))
	if err != nil {
		t.Fatal(err)
	}
	log, code := c.skin(t, script, repo, append(variables("Scan"), "RUNNER_TEMP="+temp,
		"GITHUB_OUTPUT="+filepath.Join(temp, "scan-out"), "GITHUB_STEP_SUMMARY="+filepath.Join(temp, "scan-summary")))
	if code != 0 {
		t.Fatalf("scan: exit %d\n%s", code, log)
	}
	t.Run("with helm", func(t *testing.T) {
		c := pageExample(t)
		repo, base, head := c.commitFolders(t)
		asCheckedOut(t, repo)
		check := c.github(t, repo, base, head, variables("Check the change")...)
		if check.code != 0 || !strings.Contains(check.report, "2.2.0") || !strings.Contains(check.report, "Checks done:") {
			t.Fatalf("change check: exit %d\n%s", check.code, check.log)
		}
		temp := filepath.Join(c.dir, "github")
		log, code := c.skin(t, script, repo, append(variables("Scan"), "RUNNER_TEMP="+temp,
			"GITHUB_OUTPUT="+filepath.Join(temp, "scan-out"), "GITHUB_STEP_SUMMARY="+filepath.Join(temp, "scan-summary")))
		if code != 0 {
			t.Fatalf("scan: exit %d\n%s", code, log)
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
// and the job runs with them.
func TestGitLabPageInclude(t *testing.T) {
	var pipeline struct {
		Include []struct {
			Local  string
			Inputs map[string]string
		}
	}
	pageBlock(t, "put-in-your-repository-gitlab.md", &pipeline)
	if len(pipeline.Include) != 1 || pipeline.Include[0].Local != ".gitlab/prufyx-check-change.yml" || pipeline.Include[0].Inputs["image"] == "" {
		t.Fatalf("include: %+v", pipeline.Include)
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
	t.Run("with helm", func(t *testing.T) {
		c := pageExample(t)
		repo, base, head := c.commitFolders(t)
		run := c.gitlab(t, repo, base, head, inputs)
		if run.code != 0 || !strings.Contains(run.report, "2.2.0") || !strings.Contains(run.report, "Checks done:") {
			t.Fatalf("exit %d\n%s", run.code, run.log)
		}
	})
}
