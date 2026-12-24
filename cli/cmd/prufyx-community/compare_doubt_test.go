// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Whatever cannot be told is not compared, and what is not compared fails.

const oldIngress = "apiVersion: extensions/v1beta1\nkind: Ingress\nmetadata: {name: web, namespace: apps}\nspec:\n  backend: {serviceName: web, servicePort: 80}\n"

const configMap = "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"

// doubtCases are changes with no version line the planner knows, that were
// taken for harmless.
func doubtCases() []uncompared {
	file := func(name, before, after string) func(*testing.T, change) {
		return func(t *testing.T, c change) { c.sides(t, name, before, after) }
	}
	chart := func(name string) func(*testing.T, change) {
		return func(t *testing.T, c change) {
			c.sides(t, "c/Chart.yaml", "apiVersion: v2\nname: c\nversion: 1.0.0\n", "apiVersion: v2\nname: c\nversion: 1.0.0\n")
			c.sides(t, "c/"+name, "one\n", "two\n")
		}
	}
	values := func(before, after string) func(*testing.T, change) {
		return file("settings.yaml", before, after)
	}
	cases := []uncompared{
		{name: "an integer image tag", setUp: values("imageTag: 16\n", "imageTag: 17\n")},
		{name: "a major version as a text", setUp: values("postgresVersion: \"16\"\n", "postgresVersion: \"17\"\n")},
		{name: "a number under a versions map", setUp: values("versions: {postgres: 16}\n", "versions: {postgres: 17}\n")},
		{name: "a release number", setUp: values("releaseNumber: 4\n", "releaseNumber: 5\n")},
		{name: "a channel", setUp: values("updateChannel: stable1\n", "updateChannel: stable2\n")},
		{name: "a changed kind", setUp: values("kind: Alpha\n", "kind: Beta\n")},
		{name: "a helmfile template", setUp: file("helmfile.yaml.gotmpl", "version: 1\n", "version: 2\n")},
		{name: "a terraform release", setUp: file("infra/main.tf", "resource \"helm_release\" \"a\" {\n  version = \"1.0.0\"\n}\n", "resource \"helm_release\" \"a\" {\n  version = \"2.0.0\"\n}\n")},
		{name: "a values file in JSON", setUp: file("apps/values.json", "{\"tag\": 1}\n", "{\"tag\": 2}\n")},
		{name: "a text file of a chart", setUp: chart("files/list.txt")},
		{name: "a markdown file a template reads", setUp: func(t *testing.T, c change) {
			chart("README.md")(t, c)
			c.sides(t, "c/templates/cm.yaml", "{{ .Files.Get \"README.md\" }}\n", "{{ .Files.Get \"README.md\" }}\n")
		}},
	}
	for i := range cases {
		cases[i].reason = "cannot tell"
		// The planner reads this one and names another cause; the file is named.
		if cases[i].name == "a helmfile template" {
			cases[i].reason = "not compared: helmfile.yaml.gotmpl"
		}
	}
	return cases
}

func TestDoubtFails(t *testing.T) {
	for _, one := range doubtCases() {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", nil)
			one.setUp(t, c)
			repo, base, head := c.commitFolders(t)
			for _, policy := range []string{"unknown", "blocked", "none"} {
				report, note, code := c.compareFolders(t, policy)
				fails := policy != "none"
				if (code == 11) != fails || (code == 0) == fails || !strings.Contains(report, one.reason) || strings.Contains(report, noStepLine) {
					t.Errorf("--fail-on %q: %d\n%s\n%s", policy, code, report, note)
				}
				for name, r := range map[string]skinRun{
					"github": c.github(t, repo, base, head, "PRUFYX_IN_CHECK_FAIL_ON="+policy),
					"gitlab": c.gitlab(t, repo, base, head, map[string]string{"fail-on": policy}),
				} {
					if (r.code != 0) != fails {
						t.Errorf("%s fail-on %q: exit %d\n%s", name, policy, r.code, r.log)
					}
				}
			}
		})
	}
}

// A file that is not known is named, also when the change holds no version line.
func TestUnknownFileIsNamed(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.sides(t, "helmfile.yaml.gotmpl", "a\n", "b\n")
	c.sides(t, "infra/main.tf", "a\n", "b\n")
	report, note, code := c.compareFolders(t, "blocked")
	if code != 11 || !strings.Contains(report, "helmfile.yaml.gotmpl") || !strings.Contains(report, "infra/main.tf") {
		t.Errorf("%d\n%s\n%s", code, report, note)
	}
	report, _, code = c.compareFolders(t, "blocked", "--redact")
	if code != 11 || strings.Contains(report, "gotmpl") || strings.Contains(report, "main.tf") {
		t.Errorf("redacted: %d\n%s", code, report)
	}
}

// Documentation outside a chart or a kustomization is no doubt.
func TestDocumentationStillPasses(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	for _, name := range []string{"README.md", "docs/guide.rst", "LICENSE", "docs/a.svg", "CODEOWNERS"} {
		c.sides(t, name, "one\n", "two\n")
	}
	if report, note, code := c.compareFolders(t, "unknown"); code != 0 || report != noStepLine+"\n" {
		t.Errorf("%d\n%s\n%s", code, report, note)
	}
}

// An object on an API version the target does not serve is found without a
// version line, and every policy fails.
func TestAddedObjectNotServed(t *testing.T) {
	for _, one := range []struct {
		name   string
		args   []string
		edits  map[string][2]string
		want   int
		report string
	}{
		{"no step", nil, nil, 11, "extensions/v1beta1"},
		{"no step, decided", []string{"--from", "kubernetes=1.21.14", "--distribution", "official_upstream"}, nil, 10, "BLOCKED"},
		{"beside a step", nil, fluxEdit, 11, "extensions/v1beta1"},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			c.sides(t, "other/ingress.yaml", "", oldIngress)
			t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
			for _, policy := range []string{"unknown", "blocked", "none"} {
				args := append([]string{"compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.25.3", "--fail-on", policy}, one.args...)
				report, note, code := runArgs(args...)
				want := one.want
				if code != want || !strings.Contains(report, one.report) || !strings.Contains(note, "does not serve") {
					t.Errorf("--fail-on %q: %d, want %d\n%s\n%s", policy, code, want, report, note)
				}
			}
		})
	}
}

// One planned step does not speak for the files outside it.
func TestFilesOutsideTheStep(t *testing.T) {
	const because = "changed files were not compared"
	for _, one := range []struct{ name, file, before, after string }{
		{"a terraform file", "infra/main.tf", "a\n", "b\n"},
		{"another image", "other/values.yaml", "imageTag: 16\n", "imageTag: 17\n"},
		{"a new custom resource", "other/cr.yaml", "", "apiVersion: example.com/v1\nkind: Widget\nmetadata: {name: a}\n"},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", fluxEdit)
			c.sides(t, one.file, one.before, one.after)
			repo, base, head := c.commitFolders(t)
			for _, policy := range []string{"unknown", "blocked", "none"} {
				report, note, code := c.compareFolders(t, policy)
				fails := policy != "none"
				if (code == 11) != fails || !strings.Contains(report, one.file) || !strings.Contains(report, "Checks done:") {
					t.Errorf("--fail-on %q: %d\n%s\n%s", policy, code, report, note)
				}
				unknownLines(t, report)
				if fails && !strings.Contains(note, because) {
					t.Errorf("--fail-on %q: %q", policy, note)
				}
				for name, r := range map[string]skinRun{
					"github": c.github(t, repo, base, head, "PRUFYX_IN_CHECK_FAIL_ON="+policy),
					"gitlab": c.gitlab(t, repo, base, head, map[string]string{"fail-on": policy}),
				} {
					if (r.code != 0) != fails {
						t.Errorf("%s fail-on %q: exit %d\n%s", name, policy, r.code, r.log)
					}
				}
			}
			report, _, _ := c.compareFolders(t, "blocked", "--redact")
			if strings.Contains(report, one.file) {
				t.Errorf("redacted:\n%s", report)
			}
		})
	}
	t.Run("documentation and values beside the step", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		c.sides(t, "README.md", "one\n", "two\n")
		c.sides(t, "other/values.yaml", "replicaCount: 2\n", "replicaCount: 3\n")
		report, note, code := c.compareFolders(t, "blocked")
		if code != 0 || !strings.Contains(report, notChecked+"other/values.yaml") {
			t.Errorf("%d\n%s\n%s", code, report, note)
		}
	})
}

// The added manifest is named and fails, whether or not a lock or a folder
// covers it, and whether or not the render worked.
func TestAddedPodDisruptionBudgetBesideAChart(t *testing.T) {
	const pdb = "apiVersion: policy/v1beta1\nkind: PodDisruptionBudget\nmetadata: {name: x, namespace: apps}\nspec: {minAvailable: 1}\n"
	for _, mode := range []string{"", "fail"} {
		c := twoFolders(t, "flux", fluxEdit)
		c.sides(t, "apps/x/pdb.yaml", "", pdb)
		writeFile(t, filepath.Join(c.dir, "helm.mode"), mode, 0o600)
		t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
		for _, policy := range []string{"unknown", "blocked", "none"} {
			report, note, code := runArgs("compare", "--before", c.before, "--after", c.after, "--to", "kubernetes=1.31.0", "--fail-on", policy)
			if code != 11 && code != 10 || !strings.Contains(report, "apps/x/pdb.yaml") || !strings.Contains(report, "policy/v1beta1") || !strings.Contains(note, "does not serve") {
				t.Errorf("%s --fail-on %q: %d\n%s\n%s", mode, policy, code, report, note)
			}
		}
	}
}

// The lock file of the planned dependency is covered only when nothing but that
// dependency moved in it.
func TestLockOfTheStep(t *testing.T) {
	lock := func(digest, loki, other string) string {
		return "dependencies:\n- name: loki\n  repository: https://charts.example.com/loki\n  version: " + loki +
			"\n- name: other\n  repository: https://charts.example.com/other\n  version: " + other +
			"\ndigest: sha256:" + digest + "\ngenerated: \"2026-01-01T00:00:00Z\"\n"
	}
	for _, one := range []struct {
		name, other string
		code        int
	}{
		{"only the step", "1.0.0", 0},
		{"a second dependency moves", "1.1.0", 11},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "umbrella", map[string][2]string{"charts/logging/Chart.yaml": {"version: 5.41.0", "version: 5.42.0"}})
			c.sides(t, "charts/logging/Chart.lock", lock("aa", "5.41.0", "1.0.0"), lock("bb", "5.42.0", one.other))
			report, note, code := c.compareFolders(t, "blocked")
			if code != one.code || !strings.Contains(report, "step: chart dependency") {
				t.Errorf("%d\n%s\n%s", code, report, note)
			}
		})
	}
}

// Neither wrapper gives --from or --distribution an argument that hides the
// advice to declare them.
func TestEmptyFromIsNotStated(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	report, note, _ := c.check(t, append(declared(), "--from", "", "--distribution", "", "--cluster-matches-old")...)
	if !strings.Contains(report, "flags --from and --distribution") {
		t.Errorf("%s\n%s", report, note)
	}
}

// A submodule would be written as an empty folder.
func TestSkinsRefuseASubmodule(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.sides(t, "README.md", "one\n", "two\n")
	repo, base, _ := c.commitFolders(t)
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	writeFile(t, filepath.Join(repo, ".gitmodules"), "[submodule \"charts\"]\n\tpath = charts\n\turl = https://example.com/charts\n\tignore = all\n", 0o600)
	git("add", ".gitmodules")
	git("update-index", "--add", "--cacheinfo", "160000,"+base+",charts")
	git("commit", "-qm", "submodule")
	head := git("rev-parse", "HEAD")
	for name, r := range map[string]skinRun{
		"github": c.github(t, repo, base, head, "PRUFYX_IN_CHECK_FAIL_ON=none"),
		"gitlab": c.gitlab(t, repo, base, head, map[string]string{"fail-on": "none"}),
	} {
		if r.code == 0 || r.report != "" || !strings.Contains(r.log, "submodule") {
			t.Errorf("%s: exit %d\n%s", name, r.code, r.log)
		}
	}
}

// The attributes of the change do not rewrite the files that are compared.
func TestSkinsIgnoreAttributes(t *testing.T) {
	c := twoFolders(t, "flux", nil)
	c.sides(t, "settings.yaml", "a: 1\n", "a: 2\n")
	c.sides(t, ".gitattributes", "", "*.yaml text eol=crlf\n")
	repo, base, head := c.commitFolders(t)
	c.binary = "#!/usr/bin/env bash\nif grep -rq $'\\r' \"$3\" \"$5\"; then echo CRLF; else echo PLAIN; fi\n" +
		"echo 'prufyx: no upgrade step in this change; nothing was compared' >&2\n"
	for name, r := range map[string]skinRun{"github": c.github(t, repo, base, head), "gitlab": c.gitlab(t, repo, base, head, nil)} {
		if r.code != 0 || r.report != "PLAIN\n" {
			t.Errorf("%s: exit %d %q\n%s", name, r.code, r.report, r.log)
		}
	}
}
