// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	wrapperPrufyx = "#!/usr/bin/env bash\nPRUFYX_TEST_AS_MAIN=1 exec \"$TEST_BINARY\" \"$@\"\n"
	projectURL    = "https://github.com/example-org/gitops"
)

// blockingHelm renders a Deployment whose selector, which may not change,
// differs between the two chart versions.
const blockingHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
label=one
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then label=two; fi
  shift
done
printf 'apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: web, namespace: apps}\nspec:\n  selector: {matchLabels: {app: %s}}\n  template:\n    metadata: {labels: {app: %s}}\n    spec:\n      containers: [{name: web, image: "example.com/web:1.0.0"}]\n' "$label" "$label"
`

// change is a repository before and after a change, as two plain folders.
// binary, when set, is the prufyx the skins call instead of the one under test.
type change struct{ dir, before, after, binary string }

func (c change) skinPrufyx() string {
	if c.binary != "" {
		return c.binary
	}
	return wrapperPrufyx
}

func writeFile(t *testing.T, path, text string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		t.Fatal(err)
	}
}

func twoFolders(t *testing.T, fixture string, edits map[string][2]string) change {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("uses shell scripts as helm")
	}
	dir := t.TempDir()
	c := change{dir: dir, before: filepath.Join(dir, "before"), after: filepath.Join(dir, "after")}
	source := filepath.Join("..", "..", "internal", "updaterender", "testdata", fixture)
	if err := filepath.WalkDir(source, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err == nil {
			relative, _ := filepath.Rel(source, path)
			writeFile(t, filepath.Join(c.before, relative), string(raw), 0o600)
			writeFile(t, filepath.Join(c.after, relative), string(raw), 0o600)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	for file, edit := range edits {
		c.edit(t, file, edit[0], edit[1])
	}
	writeFile(t, filepath.Join(dir, "path", "helm"), fakeHelm, 0o700)
	return c
}

func (c change) edit(t *testing.T, file, old, new string) {
	t.Helper()
	path := filepath.Join(c.after, file)
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), old) {
		t.Fatalf("%s does not hold %q: %v", file, old, err)
	}
	writeFile(t, path, strings.Replace(string(raw), old, new, 1), 0o600)
}

func (c change) helmRan() bool {
	_, err := os.Stat(filepath.Join(c.dir, "helm.argv"))
	return err == nil
}

// check runs the core as a user does on a laptop.
func (c change) check(t *testing.T, args ...string) (string, string, int) {
	t.Helper()
	t.Setenv("PATH", filepath.Join(c.dir, "path")+string(os.PathListSeparator)+os.Getenv("PATH"))
	var stdout, stderr bytes.Buffer
	all := append([]string{"compare", "--before", c.before, "--after", c.after}, args...)
	code := run(context.Background(), all, &stdout, &stderr)
	return stdout.String(), stderr.String(), code
}

// unknownLines says that every line that says UNKNOWN carries one next step.
func unknownLines(t *testing.T, report string) {
	t.Helper()
	for _, line := range strings.Split(report, "\n") {
		if strings.Contains(line, "UNKNOWN") && strings.Count(line, "Next step: ") != 1 {
			t.Errorf("UNKNOWN line without one next step: %q", line)
		}
	}
}

var dateRE = regexp.MustCompile(`20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:`)

func (c change) noTraces(t *testing.T, texts ...string) {
	t.Helper()
	for _, text := range texts {
		if strings.Contains(text, c.dir) || strings.Contains(text, os.TempDir()+"/prufyx") || strings.Contains(text, "SUPERSECRET") || dateRE.MatchString(text) {
			t.Errorf("a path, a time or rendered content is in the output:\n%s", text)
		}
	}
}

func declared() []string { return []string{"--to", "kubernetes=1.34.0"} }

func TestCheckChangeAnswers(t *testing.T) {
	for _, one := range []struct {
		name, fixture string
		edits         map[string][2]string
		args          []string
		want          []string
	}{
		{"flux", "flux", fluxEdit, nil, []string{"step: Flux HelmRelease", "6.5.0 -> 6.6.0", "What was rendered, with helm v3.99.0:"}},
		{"argo", "argo", argoEdit, []string{"--repository-url", projectURL, "--branch", "main"}, []string{"step: Argo CD Application", "7.3.0 -> 7.4.0"}},
		{"own chart image", "ownchart", imageEdit, nil, []string{"step: image of the repository's own chart"}},
		{"raw manifest", "real-raw", rawEdit, nil, []string{"step: image of a raw manifest", "What was compared, without rendering:"}},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, one.fixture, one.edits)
			args := append(declared(), one.args...)
			report, stderr, code := c.check(t, args...)
			if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN.") || !strings.Contains(report, "Checks done:") {
				t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
			}
			for _, want := range one.want {
				if !strings.Contains(report, want) {
					t.Errorf("want %q in\n%s", want, report)
				}
			}
			unknownLines(t, report)
			c.noTraces(t, report, stderr)
			if again, _, _ := c.check(t, args...); again != report {
				t.Errorf("two runs differ:\n%s\n%s", report, again)
			}
			markdown, _, code := c.check(t, append(args, "--format", "markdown")...)
			if code != 11 || !strings.HasPrefix(markdown, "# Prufyx change check: UNKNOWN.") || strings.Contains(markdown, "`") {
				t.Errorf("markdown %d\n%s", code, markdown)
			}
			unknownLines(t, markdown)
			encoded, _, code := c.check(t, append(args, "--format", "json")...)
			if code != 11 || !strings.Contains(encoded, `"schema": "prufyx.io/compare-repository/v1alpha1"`) || !strings.Contains(encoded, `"verdict": "UNKNOWN"`) || !strings.Contains(encoded, `"nextStep": "`) || !strings.Contains(encoded, `"compared": true`) {
				t.Errorf("json %d\n%s", code, encoded)
			}
			c.noTraces(t, markdown, encoded)
			if strings.Contains(stderr, "nothing was compared") || strings.Contains(stderr, "--fail-on") {
				t.Errorf("notes: %q", stderr)
			}
		})
	}
}

func TestCheckChangeBlocked(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	writeFile(t, filepath.Join(c.dir, "path", "helm"), blockingHelm, 0o700)
	report, stderr, code := c.check(t, append(declared(), "--cluster-matches-old")...)
	if code != 10 || !strings.HasPrefix(report, "Prufyx change check: BLOCKED\n") {
		t.Fatalf("exit %d\n%s\n%s", code, report, stderr)
	}
	// Without the declaration the same folders are not BLOCKED.
	if report, _, code := c.check(t, declared()...); code != 11 || strings.Contains(report, "change check: BLOCKED") {
		t.Errorf("exit %d\n%s", code, report)
	}
}

func (c change) unknown(t *testing.T, reason string, args ...string) string {
	t.Helper()
	report, stderr, code := c.check(t, args...)
	if code != 11 || !strings.HasPrefix(report, "Prufyx change check: UNKNOWN: ") || !strings.Contains(report, reason) || strings.Contains(report, "Checks done:") ||
		!strings.Contains(report, "Nothing was compared. This is not a pass") || !strings.Contains(stderr, "prufyx: nothing was compared\n") {
		t.Errorf("exit %d, want %q\n%s\n%s", code, reason, report, stderr)
	}
	unknownLines(t, report)
	c.noTraces(t, report, stderr)
	return report
}

func TestCheckChangeNoAnswer(t *testing.T) {
	t.Run("argo values without the repository address", func(t *testing.T) {
		c := twoFolders(t, "argo", argoEdit)
		c.unknown(t, "a values file is not a file of this repository", declared()...)
		c.unknown(t, "a values file is not a file of this repository", append(declared(), "--repository-url", "https://gitlab.example.com/example-org/gitops")...)
		c.unknown(t, "a values file is not a file of this repository", append(declared(), "--repository-url", projectURL+"-other")...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("changed template of the own chart", func(t *testing.T) {
		c := twoFolders(t, "ownchart", imageEdit)
		c.edit(t, "charts/web/templates/deployment.yaml", "replicas:", "replicas: 9 #")
		c.unknown(t, "changes more than the version", declared()...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("new file in the own chart", func(t *testing.T) {
		c := twoFolders(t, "ownchart", imageEdit)
		writeFile(t, filepath.Join(c.after, "charts/web/templates/new.yaml"), "a: 1\n", 0o600)
		c.unknown(t, "changes more than the version", declared()...)
	})
	t.Run("ApplicationSet", func(t *testing.T) {
		c := twoFolders(t, "argo", nil)
		set := "apiVersion: argoproj.io/v1alpha1\nkind: ApplicationSet\nmetadata: {name: s}\nspec:\n  template:\n    spec:\n      source:\n        chart: grafana\n        repoURL: https://charts.example.com/grafana\n        targetRevision: 7.3.0\n"
		writeFile(t, filepath.Join(c.before, "set.yaml"), set, 0o600)
		writeFile(t, filepath.Join(c.after, "set.yaml"), strings.Replace(set, "7.3.0", "7.4.0", 1), 0o600)
		c.unknown(t, "not a chart or image step", declared()...)
	})
	t.Run("kustomize images", func(t *testing.T) {
		c := twoFolders(t, "flux", nil)
		text := "resources: [a.yaml]\nimages:\n  - name: web\n    newTag: 1.0.0\n"
		writeFile(t, filepath.Join(c.before, "kustomization.yaml"), text, 0o600)
		writeFile(t, filepath.Join(c.after, "kustomization.yaml"), strings.Replace(text, "1.0.0", "1.1.0", 1), 0o600)
		c.unknown(t, "or a file that is not there", declared()...)
	})
	t.Run("renamed file", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		if err := os.Rename(filepath.Join(c.after, "apps/podinfo/repository.yaml"), filepath.Join(c.after, "repository.yaml")); err != nil {
			t.Fatal(err)
		}
		c.unknown(t, "renames, copies or changes a binary file", declared()...)
	})
	t.Run("binary change", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.before, "logo.png"), "\x00one", 0o600)
		writeFile(t, filepath.Join(c.after, "logo.png"), "\x00two", 0o600)
		c.unknown(t, "binary file", declared()...)
	})
	t.Run("changed file over the size bound", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.after, "big.yaml"), strings.Repeat("a", 8<<20+1), 0o600)
		c.unknown(t, "too large", declared()...)
	})
	t.Run("control character in a file name", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.after, "a\n+++ b"), "x\n", 0o600)
		c.unknown(t, "control character", declared()...)
	})
	t.Run("config outside the folder", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.dir, "outside.yaml"), "x: 1\n", 0o600)
		c.unknown(t, "configuration file cannot be read", "--config", "../outside.yaml")
	})
	t.Run("helm fails", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.dir, "helm.mode"), "fail", 0o600)
		c.unknown(t, "helm could not render", declared()...)
	})
	t.Run("helm renders too much", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		writeFile(t, filepath.Join(c.dir, "helm.mode"), "big", 0o600)
		c.unknown(t, "8 MiB", declared()...)
	})
	t.Run("new render without the new tag", func(t *testing.T) {
		c := twoFolders(t, "ownchart", imageEdit)
		writeFile(t, filepath.Join(c.dir, "helm.mode"), "same", 0o600)
		c.unknown(t, "does not use the new tag", declared()...)
	})
	t.Run("no helm", func(t *testing.T) {
		c := twoFolders(t, "flux", fluxEdit)
		t.Setenv("PATH", t.TempDir())
		if err := os.Remove(filepath.Join(c.dir, "path", "helm")); err != nil {
			t.Fatal(err)
		}
		c.unknown(t, "helm is not installed", declared()...)
	})
}

// A link is never followed, whichever side holds it.
func TestCheckChangeLinks(t *testing.T) {
	link := func(t *testing.T, target, path string) {
		t.Helper()
		_ = os.Remove(path)
		if err := os.Symlink(target, path); err != nil {
			t.Fatal(err)
		}
	}
	outside := func(t *testing.T, c change) string {
		path := filepath.Join(c.dir, "outside.yaml")
		writeFile(t, path, "SUPERSECRET: true\n", 0o600)
		return path
	}
	args := append(declared(), "--repository-url", projectURL, "--branch", "main")
	t.Run("values file", func(t *testing.T) {
		c := twoFolders(t, "argo", argoEdit)
		secret := outside(t, c)
		link(t, secret, filepath.Join(c.before, "values/grafana.yaml"))
		link(t, secret, filepath.Join(c.after, "values/grafana.yaml"))
		c.unknown(t, "a values file is not a file of this repository", args...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("folder of the values file, missing values ignored", func(t *testing.T) {
		c := twoFolders(t, "argo", argoEdit)
		for _, side := range []string{c.before, c.after} {
			file := filepath.Join(side, "apps/grafana.yaml")
			raw, _ := os.ReadFile(file)
			writeFile(t, file, strings.Replace(string(raw), "      helm:\n", "      helm:\n        ignoreMissingValueFiles: true\n", 1), 0o600)
			if err := os.Rename(filepath.Join(side, "values"), filepath.Join(side, "real")); err != nil {
				t.Fatal(err)
			}
			link(t, "real", filepath.Join(side, "values"))
		}
		c.unknown(t, "a values file is not a file of this repository", args...)
	})
	t.Run("in the own chart", func(t *testing.T) {
		c := twoFolders(t, "ownchart", imageEdit)
		secret := outside(t, c)
		link(t, secret, filepath.Join(c.before, "charts/web/templates/extra.yaml"))
		link(t, secret, filepath.Join(c.after, "charts/web/templates/extra.yaml"))
		c.unknown(t, "a symbolic link or an oversized file is in the chart", declared()...)
		if c.helmRan() {
			t.Error("helm ran")
		}
	})
	t.Run("added by the change to the own chart", func(t *testing.T) {
		c := twoFolders(t, "ownchart", imageEdit)
		link(t, outside(t, c), filepath.Join(c.after, "charts/web/templates/extra.yaml"))
		c.unknown(t, "changes more than the version", declared()...)
	})
}

func TestCheckChangeUsage(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	for _, args := range [][]string{
		{"--format", "sarif"},
		{"--fail-on", "never"},
		{"--fail-on", "blocked,unknown"},
		{"--password=hunter2secret"},
		{"--repository-url", "https://user:hunter2secret@example.com/a/b"},
		{"--repository-url", "git@example.com:a/b"},
		{"--repository-url", "https://user:pass@example.com/a/b"},
		{"--unknown-flag"},
		{"extra"},
		{"--before", c.before},
	} {
		if report, note, code := c.check(t, append(declared(), args...)...); code != 2 || report != "" || strings.Contains(note, "hunter2secret") {
			t.Errorf("%q: exit %d %q %q", args, code, report, note)
		}
	}
	missing := change{dir: c.dir, before: c.before, after: filepath.Join(c.dir, "nothing")}
	if report, _, code := missing.check(t, declared()...); code != 2 || report != "" {
		t.Errorf("missing folder: %d %q", code, report)
	}
	file := change{dir: c.dir, before: filepath.Join(c.before, "apps/podinfo/release.yaml"), after: c.after}
	if _, _, code := file.check(t, declared()...); code != 2 {
		t.Errorf("a file as a folder: %d", code)
	}
	var stdout, stderr bytes.Buffer
	run(context.Background(), []string{"--help"}, &stdout, &stderr)
	if strings.Contains(stdout.String()+stderr.String(), "check-change") {
		t.Error("check-change is in the help")
	}
}

// commitFolders is a git repository whose base commit is the before folder and
// whose head commit is the after folder.
func (c change) commitFolders(t *testing.T) (repo, base, head string) {
	t.Helper()
	for _, tool := range []string{"bash", "git"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skip(tool + " is not available")
		}
	}
	repo = filepath.Join(c.dir, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	git := func(args ...string) string {
		cmd := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(from, message string) string {
		git("rm", "-rqf", "--ignore-unmatch", ".")
		if err := os.CopyFS(repo, os.DirFS(from)); err != nil {
			t.Fatal(err)
		}
		git("add", "-A")
		git("commit", "-qm", message, "--allow-empty")
		return git("rev-parse", "HEAD")
	}
	git("init", "-q")
	base = commit(c.before, "base")
	head = commit(c.after, "head")
	return repo, base, head
}

type skinRun struct {
	report, log, summary string
	code                 int
}

func (c change) skin(t *testing.T, script, repo string, env []string) (string, int) {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", script)
	cmd.Dir = repo
	cmd.Env = append([]string{
		"PATH=" + filepath.Join(c.dir, "path") + ":" + os.Getenv("PATH"), "HOME=" + c.dir, "TEST_BINARY=" + self,
	}, env...)
	out, err := cmd.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok {
		return string(out), exit.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return string(out), 0
}

// github runs the step of the Action as a pull request run does.
func (c change) github(t *testing.T, repo, base, head string, env ...string) skinRun {
	t.Helper()
	temp := filepath.Join(c.dir, "github")
	if err := os.RemoveAll(temp); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(temp, "prufyx-action", "bin", "prufyx"), c.skinPrufyx(), 0o700)
	script, err := filepath.Abs(filepath.Join("..", "..", "..", "scripts", "action", "compare.sh"))
	if err != nil {
		t.Fatal(err)
	}
	log, code := c.skin(t, script, repo, append([]string{
		"RUNNER_TEMP=" + temp, "GITHUB_OUTPUT=" + filepath.Join(temp, "out"), "GITHUB_STEP_SUMMARY=" + filepath.Join(temp, "summary"),
		"GITHUB_SERVER_URL=https://github.com", "GITHUB_REPOSITORY=example-org/gitops", "GITHUB_BASE_REF=main", "GITHUB_TOKEN=token-value",
		"PRUFYX_IN_BASE_SHA=" + base, "PRUFYX_IN_HEAD_SHA=" + head, "PRUFYX_IN_TO=kubernetes=1.34.0",
	}, env...))
	r := skinRun{log: log, code: code}
	out, _ := os.ReadFile(filepath.Join(temp, "out"))
	for _, line := range strings.Split(string(out), "\n") {
		if path, ok := strings.CutPrefix(line, "compare-report="); ok {
			raw, _ := os.ReadFile(path)
			r.report = string(raw)
		}
	}
	summary, _ := os.ReadFile(filepath.Join(temp, "summary"))
	r.summary = string(summary)
	return r
}

type component struct {
	spec struct {
		Spec struct {
			Inputs map[string]struct {
				Default any `yaml:"default"`
			} `yaml:"inputs"`
		} `yaml:"spec"`
	}
	job struct {
		Rules     []map[string]string `yaml:"rules"`
		Variables map[string]string   `yaml:"variables"`
		Script    []string            `yaml:"script"`
		Artifacts struct {
			When  string   `yaml:"when"`
			Paths []string `yaml:"paths"`
		} `yaml:"artifacts"`
	}
}

func readComponent(t *testing.T) component {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "templates", "compare.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var out component
	decoder := yaml.NewDecoder(bytes.NewReader(raw))
	if err := decoder.Decode(&out.spec); err != nil {
		t.Fatal(err)
	}
	var jobs map[string]yaml.Node
	if err := decoder.Decode(&jobs); err != nil {
		t.Fatal(err)
	}
	job, ok := jobs["prufyx-compare"]
	if !ok {
		t.Fatal("the component has no job")
	}
	if err := job.Decode(&out.job); err != nil {
		t.Fatal(err)
	}
	return out
}

var inputRE = regexp.MustCompile(`\$\[\[ inputs\.([a-z-]+) \]\]`)

// gitlab runs the job of the component as a merge request pipeline does, with
// the inputs given and the defaults of the others.
func (c change) gitlab(t *testing.T, repo, base, head string, inputs map[string]string, env ...string) skinRun {
	t.Helper()
	part := readComponent(t)
	script := filepath.Join(c.dir, "gitlab.sh")
	writeFile(t, script, strings.Join(part.job.Script, "\n"), 0o600)
	writeFile(t, filepath.Join(c.dir, "path", "prufyx"), c.skinPrufyx(), 0o700)
	given := map[string]string{"to": "kubernetes=1.34.0"}
	for name, value := range inputs {
		given[name] = value
	}
	variables := []string{}
	for name, value := range part.job.Variables {
		value = inputRE.ReplaceAllStringFunc(value, func(found string) string {
			key := inputRE.FindStringSubmatch(found)[1]
			input, declared := part.spec.Spec.Inputs[key]
			if !declared {
				t.Fatalf("input %s is not declared", key)
			}
			if set, ok := given[key]; ok {
				return set
			}
			text, _ := yaml.Marshal(input.Default)
			return strings.Trim(strings.TrimSpace(string(text)), `"`)
		})
		variables = append(variables, name+"="+value)
	}
	log, code := c.skin(t, script, repo, append(append(variables,
		"CI_PROJECT_DIR="+repo, "CI_PROJECT_URL="+projectURL, "CI_MERGE_REQUEST_TARGET_BRANCH_NAME=main",
		"CI_MERGE_REQUEST_DIFF_BASE_SHA="+base, "CI_COMMIT_SHA="+head, "CI_JOB_TOKEN=token-value", "TMPDIR="+t.TempDir()), env...))
	r := skinRun{log: log, code: code}
	files, _ := filepath.Glob(filepath.Join(repo, "prufyx-change-report", "*"))
	if len(files) == 1 {
		raw, _ := os.ReadFile(files[0])
		r.report = string(raw)
	}
	return r
}

// The same two folders give byte-identical reports through the core and through
// both skins.
func TestCheckChangeSkinsAgree(t *testing.T) {
	for _, one := range []struct {
		name, fixture string
		edits         map[string][2]string
		helm          string
		cluster       bool
		code          int
		fails         bool
	}{
		{"argo", "argo", argoEdit, fakeHelm, false, 11, false},
		{"flux blocked", "flux", fluxEdit, blockingHelm, true, 10, true},
		{"raw manifest", "real-raw", rawEdit, fakeHelm, false, 11, false},
		{"nothing compared", "flux", fluxEdit, "#!/bin/sh\nexit 1\n", false, 11, true},
		{"no upgrade step", "flux", nil, fakeHelm, false, 0, false},
	} {
		for _, format := range []string{"text", "markdown", "json"} {
			t.Run(one.name+" "+format, func(t *testing.T) {
				c := twoFolders(t, one.fixture, one.edits)
				writeFile(t, filepath.Join(c.dir, "path", "helm"), one.helm, 0o700)
				repo, base, head := c.commitFolders(t)
				args := append(declared(), "--repository-url", projectURL, "--branch", "main", "--format", format)
				env := []string{"PRUFYX_IN_FORMAT=" + format}
				inputs := map[string]string{"format": format}
				if one.cluster {
					args = append(args, "--cluster-matches-old")
					env = append(env, "PRUFYX_IN_CLUSTER_MATCHES_OLD=true")
					inputs["cluster-matches-old"] = "true"
				}
				core, stderr, code := c.check(t, args...)
				if code != one.code || core == "" {
					t.Fatalf("core: %d\n%s%s", code, core, stderr)
				}
				github := c.github(t, repo, base, head, env...)
				gitlab := c.gitlab(t, repo, base, head, inputs)
				if github.report != core {
					t.Errorf("GitHub differs from the core:\n%q\n%q\n%s", github.report, core, github.log)
				}
				if gitlab.report != core {
					t.Errorf("GitLab differs from the core:\n%q\n%q\n%s", gitlab.report, core, gitlab.log)
				}
				want := 0
				if one.fails {
					want = one.code
				}
				if (github.code != 0) != one.fails || gitlab.code != want {
					t.Errorf("exit: github %d, gitlab %d, core %d", github.code, gitlab.code, code)
				}
				if !strings.Contains(github.summary, strings.ReplaceAll(core, "`", "")) {
					t.Errorf("summary:\n%s", github.summary)
				}
				for _, text := range []string{github.log, gitlab.log, github.summary, core} {
					if strings.Contains(text, "token-value") || strings.Contains(text, "SUPERSECRET") {
						t.Errorf("a token or rendered content:\n%s", text)
					}
				}
			})
		}
	}
}

// removedAPIHelm renders an API version that the target does not serve.
const removedAPIHelm = `#!/usr/bin/env bash
if [ "$1" = version ]; then echo v3.99.0; exit 0; fi
label=one
while [ "$#" -gt 0 ]; do
  if [ "$1" = --version ] && [ "$2" = 6.6.0 ]; then label=two; fi
  shift
done
printf 'apiVersion: policy/v1beta1\nkind: PodDisruptionBudget\nmetadata: {name: web, namespace: apps, labels: {v: %s}}\nspec: {minAvailable: 1}\n' "$label"
`

// A job fails as --fail-on says; the default of both skins is blocked.
func TestCheckChangeSkinsFailOn(t *testing.T) {
	for _, one := range []struct {
		name    string
		edits   map[string][2]string
		helm    string
		cluster bool
		fails   map[string]bool
	}{
		// An UNKNOWN comparison fails a job only when fail-on unknown asks
		// for it; nothing compared fails it unless fail-on is none.
		{"compared, unknown", fluxEdit, fakeHelm, false, map[string]bool{"": false, "unknown": true, "blocked": false, "none": false}},
		{"blocked", fluxEdit, blockingHelm, true, map[string]bool{"": true, "unknown": true, "blocked": true, "none": false}},
		{"API version not served", fluxEdit, removedAPIHelm, false, map[string]bool{"": true, "unknown": true, "blocked": true, "none": true}},
		{"nothing compared", fluxEdit, "#!/bin/sh\nexit 1\n", false, map[string]bool{"": true, "unknown": true, "blocked": true, "none": false}},
		{"no upgrade step", nil, fakeHelm, false, map[string]bool{"": false, "unknown": false, "blocked": false, "none": false}},
	} {
		t.Run(one.name, func(t *testing.T) {
			c := twoFolders(t, "flux", one.edits)
			writeFile(t, filepath.Join(c.dir, "path", "helm"), one.helm, 0o700)
			repo, base, head := c.commitFolders(t)
			for failOn, fails := range one.fails {
				env := []string{}
				inputs := map[string]string{}
				if failOn != "" {
					env, inputs["fail-on"] = []string{"PRUFYX_IN_CHECK_FAIL_ON=" + failOn}, failOn
				}
				if one.cluster {
					env, inputs["cluster-matches-old"] = append(env, "PRUFYX_IN_CLUSTER_MATCHES_OLD=true"), "true"
				}
				github, gitlab := c.github(t, repo, base, head, env...), c.gitlab(t, repo, base, head, inputs)
				if (github.code != 0) != fails || (gitlab.code != 0) != fails || github.report == "" || github.report != gitlab.report {
					t.Errorf("fail-on %q: github %d, gitlab %d\n%s\n%s", failOn, github.code, gitlab.code, github.log, gitlab.log)
				}
			}
		})
	}
}

// A password in a container argument or in a Secret is printed nowhere.
func TestCheckChangePrintsNoPassword(t *testing.T) {
	c := twoFolders(t, "real-raw", rawEdit)
	for _, side := range []string{c.before, c.after} {
		path := filepath.Join(side, rawManifest)
		raw, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(raw), "- query\n") {
			t.Fatalf("the fixture has changed: %v", err)
		}
		writeFile(t, path, strings.Replace(string(raw), "- query\n", "- query\n        - --http.password=hunter2secret\n        - --log.level=hunter3secret\n", 1), 0o600)
	}
	for _, format := range []string{"text", "markdown", "json"} {
		report, note, code := c.check(t, append(declared(), "--format", format)...)
		if code != 11 || !strings.Contains(report, "raw manifest") || strings.Contains(report+note, "hunter2secret") || strings.Contains(report+note, "hunter3secret") {
			t.Errorf("%s: %d\n%s%s", format, code, report, note)
		}
	}
}

func TestCheckChangeSkinsRefuse(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	repo, base, head := c.commitFolders(t)
	// What a skin does not accept, or cannot obtain, fails it.
	for name, r := range map[string]skinRun{
		"github fail-on": c.github(t, repo, base, head, "PRUFYX_IN_CHECK_FAIL_ON=never"),
		"gitlab fail-on": c.gitlab(t, repo, base, head, map[string]string{"fail-on": "never"}),
		"github format":  c.github(t, repo, base, head, "PRUFYX_IN_FORMAT=../x"),
		"gitlab format":  c.gitlab(t, repo, base, head, map[string]string{"format": "../x"}),
		"github redact":  c.github(t, repo, base, head, "PRUFYX_IN_REDACT=yes"),
		"gitlab redact":  c.gitlab(t, repo, base, head, map[string]string{"redact": "yes"}),
		"github no base": c.github(t, repo, strings.Repeat("0", 40), head),
		"gitlab no base": c.gitlab(t, repo, strings.Repeat("0", 40), head, nil),
		"github no pr":   c.github(t, repo, "", ""),
		"gitlab no mr":   c.gitlab(t, repo, "", head, nil),
	} {
		if r.code == 0 || r.report != "" {
			t.Errorf("%s: exit %d\n%s%s", name, r.code, r.report, r.log)
		}
	}
}

// The base branch may have moved on: only what the request changes is checked.
func TestCheckChangeSkinMergeBase(t *testing.T) {
	c := twoFolders(t, "flux", fluxEdit)
	repo, base, head := c.commitFolders(t)
	git := func(args ...string) string {
		out, err := exec.Command("git", append([]string{"-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "core.hooksPath=/dev/null"}, args...)...).Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	git("checkout", "-q", base)
	writeFile(t, filepath.Join(repo, "other.yaml"), "version: 1.0.0\n", 0o600)
	git("add", "-A")
	git("commit", "-qm", "moved on")
	tip := git("rev-parse", "HEAD")
	core, _, _ := c.check(t, append(declared(), "--repository-url", projectURL, "--branch", "main")...)
	if r := c.github(t, repo, tip, head); r.report != core {
		t.Errorf("github:\n%s\n%s", r.report, r.log)
	}
}

func TestCheckChangeSkinText(t *testing.T) {
	part := readComponent(t)
	if strings.Contains(strings.Join(part.job.Script, "\n"), "$[[") {
		t.Error("an input is written into the script text")
	}
	if part.spec.Spec.Inputs["image"].Default != nil {
		t.Error("the image has a default, but none is published")
	}
	if part.job.Artifacts.When != "always" || len(part.job.Artifacts.Paths) != 1 {
		t.Errorf("artifacts: %+v", part.job.Artifacts)
	}
	action, err := os.ReadFile(filepath.Join("..", "..", "..", "action.yml"))
	if err != nil {
		t.Fatal(err)
	}
	_, after, found := strings.Cut(string(action), "\n  compare:\n")
	block, _, _ := strings.Cut(after, "\n  compare-")
	if !found || !strings.Contains(block, `default: "false"`) || !strings.Contains(string(action), "if: ${{ !cancelled() && inputs.compare == 'true' }}") {
		t.Error("the step is not off by default")
	}
	for _, name := range []string{"to", "from", "distribution", "config", "cluster-matches-old", "redact", "format", "fail-on"} {
		if _, ok := part.spec.Spec.Inputs[name]; !ok {
			t.Errorf("the component has no input %s", name)
		}
	}
	for _, name := range []string{"compare-cluster-matches-old", "compare-format", "compare-fail-on"} {
		if !strings.Contains(string(action), "\n  "+name+":\n") {
			t.Errorf("the Action has no input %s", name)
		}
	}
	if part.spec.Spec.Inputs["fail-on"].Default != "blocked" {
		t.Errorf("the component's fail-on default is %v", part.spec.Spec.Inputs["fail-on"].Default)
	}
	_, tail, _ := strings.Cut(string(action), "\n  compare-fail-on:\n")
	input, _, _ := strings.Cut(tail, "\noutputs:")
	if !strings.HasSuffix(strings.TrimSpace(input), "default: blocked") {
		t.Errorf("the Action's compare-fail-on default:\n%s", input)
	}
}
